//! Source metadata paired with a reusable prepared endpoint identity.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tacacsrs_config::{TacacsPlusServer, TacacsPlusServerExt, TacacsPlusServerType};
use tacacsrs_config::prepare::PrepareOptions;
use tacacsrs_networking::routed::{Endpoint, OperationKind};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct SocketBudgetKey {
    host: String,
    port: u16,
    source: Option<tacacsrs_networking::SourceBinding>,
    egress_interface: Option<String>,
    vrf: Option<String>,
}

impl From<&tacacsrs_networking::PreparedEndpoint> for SocketBudgetKey {
    fn from(endpoint: &tacacsrs_networking::PreparedEndpoint) -> Self {
        let host = endpoint.address().host();
        let host = host
            .parse::<std::net::IpAddr>()
            .map_or_else(|_| host.to_ascii_lowercase(), |ip| ip.to_canonical().to_string());
        Self {
            host,
            port: endpoint.address().port(),
            source: endpoint.local_binding().source().cloned(),
            egress_interface: endpoint
                .local_binding()
                .egress_interface()
                .map(str::to_owned),
            vrf: endpoint.local_binding().vrf().map(str::to_owned),
        }
    }
}

pub(super) type SocketBudgets =
    HashMap<SocketBudgetKey, Arc<tacacsrs_networking::PhysicalSocketBudget>>;

pub(super) struct PreparedServer {
    pub(super) server: Arc<TacacsPlusServer>,
    pub(super) endpoint: Endpoint,
    pub(super) counters: tacacsrs_networking::ServerCounters,
    pub(super) client_certificate_sha256: Option<String>,
    pub(super) log_identity: Arc<tacacsrs_logging::EndpointLogIdentity>,
    pub(super) failure_rollup: tacacsrs_logging::FailureRollupTable<3>,
    last_config_gen: AtomicU64,
}

impl Drop for PreparedServer {
    fn drop(&mut self) {
        // Flush any suppressed failures recorded by in-flight leases on a removed server
        // between the last periodic tick and final Arc release.
        self.flush_failure_summaries(
            self.last_config_gen.load(Ordering::Relaxed),
            crate::upstream::telemetry::DEFAULT_FAILURE_ROLLUP_WINDOW_SECS,
        );
    }
}

impl PreparedServer {
    /// Reuse a destination budget only if all pools retain their authentication role.
    /// Otherwise an old prompt could hold the last permit needed by a new
    /// authentication request ahead of its continuation in the FIFO.
    pub(super) fn reusable_servers(
        previous: &[Arc<Self>],
        next: &[Arc<TacacsPlusServer>],
    ) -> Vec<Arc<Self>> {
        let replaced: HashSet<_> = previous
            .iter()
            .filter(|old| {
                let auth = TacacsPlusServerType::AUTHENTICATION;
                old.server.single_connection
                    && !next.iter().any(|server| {
                        (!old.server.supports_server_type(auth)
                            || server.supports_server_type(auth))
                            && Self::compatible(server, std::iter::once(*old)).is_some()
                    })
            })
            .map(|old| SocketBudgetKey::from(old.endpoint.prepared()))
            .collect();
        previous
            .iter()
            .filter(|old| {
                !old.server.single_connection
                    || !replaced.contains(&SocketBudgetKey::from(old.endpoint.prepared()))
            })
            .cloned()
            .collect()
    }

    pub(super) fn compatible<'a>(
        server: &TacacsPlusServer,
        candidates: impl Iterator<Item = &'a Arc<Self>>,
    ) -> Option<&'a Arc<Self>> {
        if !server.single_connection {
            return None;
        }
        // All materialized settings except routing metadata and the shared cap
        // must match. Compare before building any native context for an alias.
        let TacacsPlusServer {
            name: _,
            server_type: _,
            max_connections: _,
            address,
            port,
            domain_name,
            sni_enabled,
            client_identity,
            server_authentication,
            shared_secret,
            source_ip,
            source_interface,
            vrf_instance,
            egress_interface,
            binding_policy,
            single_connection,
            timeout,
            max_in_flight_per_connection,
            connection_selection,
            congestion_control,
        } = server;
        candidates
            .filter(|candidate| {
                let other = &candidate.server;
                address == &other.address
                    && port == &other.port
                    && single_connection == &other.single_connection
                    && domain_name == &other.domain_name
                    && sni_enabled == &other.sni_enabled
                    && source_ip == &other.source_ip
                    && source_interface == &other.source_interface
                    && vrf_instance == &other.vrf_instance
                    && egress_interface == &other.egress_interface
                    && binding_policy == &other.binding_policy
                    && timeout == &other.timeout
                    && max_in_flight_per_connection == &other.max_in_flight_per_connection
                    && connection_selection == &other.connection_selection
                    && congestion_control == &other.congestion_control
                    && client_identity == &other.client_identity
                    && server_authentication == &other.server_authentication
                    && shared_secret == &other.shared_secret
            })
            .min_by_key(|candidate| candidate.server.name != server.name)
    }

    pub(super) fn new<'a>(
        server: Arc<TacacsPlusServer>,
        options: PrepareOptions,
        budgets: &mut SocketBudgets,
        candidates: impl Iterator<Item = &'a Arc<Self>>,
    ) -> anyhow::Result<Self> {
        server.pool_options()?;
        let operations = [
            (OperationKind::Authentication, TacacsPlusServerType::AUTHENTICATION),
            (OperationKind::Authorization, TacacsPlusServerType::AUTHORIZATION),
            (OperationKind::Accounting, TacacsPlusServerType::ACCOUNTING),
        ]
        .into_iter()
        .filter_map(|(operation, capability)| {
            server.supports_server_type(capability).then_some(operation)
        });
        let endpoint = match Self::compatible(&server, candidates) {
            Some(owner)
                if owner.server.name == server.name
                    && owner.server.server_type == server.server_type =>
            {
                owner.endpoint.clone()
            }
            Some(owner) => owner.endpoint.pool_alias_with_payload(
                &server.name,
                operations,
                options.route_payload(&server.name)?,
            ),
            None => {
                let mut prepared = tacacsrs_config::prepare::prepare_endpoint(&server, options)?;
                if prepared.single_connection() {
                    let budget = budgets
                        .entry(SocketBudgetKey::from(&prepared))
                        .or_insert_with(|| prepared.socket_budget())
                        .clone();
                    prepared = prepared.with_shared_socket_budget(budget);
                }
                Endpoint::new(&server.name, prepared, operations)
            }
        };
        let counters = endpoint.prepared().counters();
        let client_certificate_sha256 = endpoint.prepared().client_certificate_sha256();
        let log_identity = Arc::clone(endpoint.prepared().log_identity());
        Ok(Self {
            server,
            endpoint,
            counters,
            client_certificate_sha256,
            log_identity,
            failure_rollup: tacacsrs_logging::FailureRollupTable::new(),
            last_config_gen: AtomicU64::new(0),
        })
    }

    /// Applies the lowest configured cap per destination after catalog commit.
    pub(super) fn apply_committed_socket_caps(servers: &[Arc<Self>]) {
        let mut grouped: HashMap<
            SocketBudgetKey,
            (Arc<tacacsrs_networking::PhysicalSocketBudget>, u16),
        > = HashMap::new();
        for server in servers {
            let endpoint = server.endpoint.prepared();
            if !endpoint.single_connection() {
                continue;
            }
            let cap = server.server.max_connections;
            grouped
                .entry(SocketBudgetKey::from(endpoint))
                .and_modify(|(_, minimum)| *minimum = (*minimum).min(cap))
                .or_insert_with(|| (endpoint.socket_budget(), cap));
        }
        for (budget, cap) in grouped.into_values() {
            budget.set_configured_max(usize::from(cap));
        }
    }

    pub(crate) fn note_generation(&self, config_gen: u64) {
        self.last_config_gen.store(config_gen, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_failure(
        &self,
        service: crate::config::PolicyService,
        config_gen: u64,
        operation: OperationKind,
        fault: tacacsrs_logging::FaultCode,
        outcome: tacacsrs_logging::FailureOutcome,
        detail: &dyn std::fmt::Display,
    ) {
        let outcome = if fault == tacacsrs_logging::FaultCode::RequestDeadlineElapsed {
            tacacsrs_logging::FailureOutcome::TerminalFailure
        } else {
            outcome
        };
        self.last_config_gen.store(config_gen, Ordering::Relaxed);
        if self
            .failure_rollup
            .record(operation.index(), fault, outcome)
            .should_emit()
        {
            crate::upstream::telemetry::emit_server_attempt_failure(
                &self.log_identity,
                service,
                config_gen,
                operation,
                fault,
                outcome,
                detail,
            );
        }
    }

    pub(crate) fn flush_failure_summaries(&self, config_gen: u64, window_secs: u64) {
        self.failure_rollup.drain_suppressed(|bucket| {
            crate::upstream::telemetry::emit_server_failure_summary(
                &self.log_identity,
                config_gen,
                window_secs,
                bucket,
            );
        });
    }
}
