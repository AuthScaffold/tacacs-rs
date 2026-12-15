//! Source metadata paired with a reusable prepared endpoint identity.

use std::collections::HashMap;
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
    pub(super) fn new<'a>(
        server: Arc<TacacsPlusServer>,
        options: PrepareOptions,
        budgets: &mut SocketBudgets,
        candidates: impl Iterator<Item = &'a Arc<Self>>,
    ) -> anyhow::Result<Self> {
        let prepared = tacacsrs_config::prepare::prepare_endpoint(&server, options)?;
        let operations = [
            (OperationKind::Authentication, TacacsPlusServerType::AUTHENTICATION),
            (OperationKind::Authorization, TacacsPlusServerType::AUTHORIZATION),
            (OperationKind::Accounting, TacacsPlusServerType::ACCOUNTING),
        ]
        .into_iter()
        .filter_map(|(operation, capability)| {
            server.supports_server_type(capability).then_some(operation)
        });
        let endpoint = if prepared.single_connection() {
            let budget = budgets
                .entry(SocketBudgetKey::from(&prepared))
                .or_insert_with(|| prepared.socket_budget())
                .clone();
            // Compare the complete materialized configuration, including credentials.
            // Only routing metadata and the destination-wide cap may differ.
            let mut comparable = server.as_ref().clone();
            let compatible = candidates
                .filter(|candidate| {
                    Arc::ptr_eq(&budget, &candidate.endpoint.prepared().socket_budget())
                })
                .filter(|candidate| {
                    comparable.name.clone_from(&candidate.server.name);
                    comparable.server_type = candidate.server.server_type;
                    comparable.max_connections = candidate.server.max_connections;
                    &comparable == candidate.server.as_ref()
                })
                .min_by_key(|candidate| candidate.server.name != server.name);
            match compatible {
                Some(owner)
                    if owner.server.name == server.name
                        && owner.server.server_type == server.server_type =>
                {
                    owner.endpoint.clone()
                }
                Some(owner) => owner.endpoint.pool_alias(&server.name, operations),
                None => Endpoint::new(
                    &server.name,
                    prepared.with_shared_socket_budget(budget),
                    operations,
                ),
            }
        } else {
            Endpoint::new(&server.name, prepared, operations)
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
    pub(super) fn apply_committed_socket_caps(servers: &[Arc<Self>]) -> SocketBudgets {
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
        grouped
            .into_iter()
            .map(|(key, (budget, cap))| {
                budget.set_configured_max(usize::from(cap));
                (key, budget)
            })
            .collect()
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
