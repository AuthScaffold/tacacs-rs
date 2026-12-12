//! Source metadata paired with a reusable prepared endpoint identity.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tacacsrs_config::{TacacsPlusServer, TacacsPlusServerExt, TacacsPlusServerType};
use tacacsrs_config::prepare::PrepareOptions;
use tacacsrs_networking::routed::{Endpoint, OperationKind};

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
    pub(super) fn new(
        server: Arc<TacacsPlusServer>,
        options: PrepareOptions,
    ) -> anyhow::Result<Self> {
        Self::new_with_shared_budget(server, options, None)
    }

    pub(super) fn new_with_shared_budget(
        server: Arc<TacacsPlusServer>,
        options: PrepareOptions,
        shared_budget: Option<Arc<tacacsrs_networking::PhysicalSocketBudget>>,
    ) -> anyhow::Result<Self> {
        let mut prepared = tacacsrs_config::prepare::prepare_endpoint(&server, options)?;
        if let Some(budget) = shared_budget {
            prepared = prepared.with_shared_socket_budget(budget);
        }
        let counters = prepared.counters();
        let client_certificate_sha256 = prepared.client_certificate_sha256();
        let operations = [
            (OperationKind::Authentication, TacacsPlusServerType::AUTHENTICATION),
            (OperationKind::Authorization, TacacsPlusServerType::AUTHORIZATION),
            (OperationKind::Accounting, TacacsPlusServerType::ACCOUNTING),
        ]
        .into_iter()
        .filter_map(|(operation, capability)| {
            server.supports_server_type(capability).then_some(operation)
        });
        let endpoint = Endpoint::new(&server.name, prepared, operations);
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

    /// Applies this server's configured `max-connections` onto its shared
    /// [`tacacsrs_networking::PhysicalSocketBudget`] only after the candidate server set commits.
    pub(super) fn apply_committed_socket_cap(&self) {
        let max_conns = usize::from(
            self.endpoint
                .prepared()
                .pool_options()
                .max_connections()
                .get(),
        );
        self.endpoint
            .prepared()
            .socket_budget()
            .set_configured_max(max_conns);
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
