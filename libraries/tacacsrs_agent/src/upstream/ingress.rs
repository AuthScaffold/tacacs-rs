//! Lock-free manager-lifetime local ingress counters.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use tacacsrs_config::{IngressOperationStatistics, LocalIngressStatistics};
use tacacsrs_protocol::operations::OperationOutcome;

use crate::config::PolicyService;

use super::OperationKind;

#[repr(align(64))]
#[derive(Default)]
pub(crate) struct IngressRow {
    requests: AtomicU64,
    in_flight: AtomicU64,
    successes: AtomicU64,
    policy_denials: AtomicU64,
    protocol_errors: AtomicU64,
    unsupported_responses: AtomicU64,
    execution_failures: AtomicU64,
    cancelled: AtomicU64,
    local_error_replies: AtomicU64,
    downstream_write_failures: AtomicU64,
}

impl IngressRow {
    fn start(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    fn complete(&self, outcome: OperationOutcome) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        let counter = match outcome {
            OperationOutcome::Success => &self.successes,
            OperationOutcome::PolicyDenial => &self.policy_denials,
            OperationOutcome::ProtocolError => &self.protocol_errors,
            OperationOutcome::Unsupported => &self.unsupported_responses,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn fail(&self, local_error_written: bool, downstream_write_failed: bool) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        self.execution_failures.fetch_add(1, Ordering::Relaxed);
        if local_error_written {
            self.local_error_replies.fetch_add(1, Ordering::Relaxed);
        }
        if downstream_write_failed {
            self.downstream_write_failures
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn cancel(&self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        self.cancelled.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self, index: usize) -> IngressOperationStatistics {
        let is_proxy = index >= 3;
        IngressOperationStatistics {
            service: if is_proxy {
                "tacacs-proxy"
            } else {
                "client-api"
            },
            operation: OperationKind::ALL[index % 3].name(),
            requests: self.requests.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            successes: self.successes.load(Ordering::Relaxed),
            policy_denials: self.policy_denials.load(Ordering::Relaxed),
            protocol_errors: self.protocol_errors.load(Ordering::Relaxed),
            unsupported_responses: self.unsupported_responses.load(Ordering::Relaxed),
            execution_failures: self.execution_failures.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            local_error_replies: is_proxy.then(|| self.local_error_replies.load(Ordering::Relaxed)),
            downstream_write_failures: is_proxy
                .then(|| self.downstream_write_failures.load(Ordering::Relaxed)),
        }
    }
}

pub(crate) struct IngressStatistics {
    started_at: SystemTime,
    rows: [IngressRow; 6],
}

const fn row_index(service: PolicyService, operation: OperationKind) -> usize {
    let service = match service {
        PolicyService::ClientApi => 0,
        PolicyService::TacacsProxy => 1,
    };
    service * 3 + operation.index()
}

impl IngressStatistics {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            started_at: SystemTime::now(),
            rows: std::array::from_fn(|_| IngressRow::default()),
        })
    }

    /// Starts a borrowed request scope without cloning [`Arc`] or allocating.
    pub(crate) fn begin(
        &self,
        service: PolicyService,
        operation: OperationKind,
    ) -> IngressGuard<'_> {
        let row = &self.rows[row_index(service, operation)];
        row.start();
        IngressGuard { row: Some(row) }
    }

    /// Starts a `'static` single-owner request handle for spawned proxy tasks.
    pub(crate) fn start(
        self: &Arc<Self>,
        service: PolicyService,
        operation: OperationKind,
    ) -> IngressRequest {
        let index = row_index(service, operation);
        self.rows[index].start();
        #[allow(clippy::cast_possible_truncation, reason = "row_index is always 0..6")]
        IngressRequest {
            statistics: Some(Arc::clone(self)),
            row: index as u8,
        }
    }

    pub(crate) fn snapshot(&self) -> LocalIngressStatistics {
        LocalIngressStatistics {
            discontinuity_time: Some(self.started_at),
            service_operations: self
                .rows
                .iter()
                .enumerate()
                .map(|(index, row)| row.snapshot(index))
                .collect(),
            admission: Vec::new(),
        }
    }
}

/// Zero-allocation borrowed RAII guard for futures borrowing the router.
pub(crate) struct IngressGuard<'a> {
    row: Option<&'a IngressRow>,
}

impl IngressGuard<'_> {
    pub(crate) fn complete(mut self, outcome: OperationOutcome) {
        if let Some(row) = self.row.take() {
            row.complete(outcome);
        }
    }

    pub(crate) fn fail(mut self) {
        if let Some(row) = self.row.take() {
            row.fail(false, false);
        }
    }
}

impl Drop for IngressGuard<'_> {
    fn drop(&mut self) {
        if let Some(row) = self.row.take() {
            row.cancel();
        }
    }
}

/// Single-owner `'static` RAII guard for spawned proxy session tasks.
pub(crate) struct IngressRequest {
    statistics: Option<Arc<IngressStatistics>>,
    row: u8,
}

impl IngressRequest {
    pub(crate) fn complete(mut self, outcome: OperationOutcome) {
        if let Some(statistics) = self.statistics.take() {
            statistics.rows[usize::from(self.row)].complete(outcome);
        }
    }

    pub(crate) fn fail(mut self, local_error_written: bool, downstream_write_failed: bool) {
        if let Some(statistics) = self.statistics.take() {
            statistics.rows[usize::from(self.row)]
                .fail(local_error_written, downstream_write_failed);
        }
    }
}

impl Drop for IngressRequest {
    fn drop(&mut self) {
        if let Some(statistics) = self.statistics.take() {
            statistics.rows[usize::from(self.row)].cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_outcomes_are_exclusive_and_cancellation_releases_gauge() {
        let statistics = IngressStatistics::new();
        let start = || statistics.start(PolicyService::TacacsProxy, OperationKind::Accounting);
        start().complete(OperationOutcome::Success);
        start().complete(OperationOutcome::ProtocolError);
        start().fail(true, false);
        start().fail(false, true);
        drop(start());
        let active = start();

        statistics
            .begin(PolicyService::ClientApi, OperationKind::Authorization)
            .complete(OperationOutcome::PolicyDenial);
        drop(statistics.begin(PolicyService::ClientApi, OperationKind::Authorization));

        let snapshot = statistics.snapshot();
        let client_row = &snapshot.service_operations[1];
        assert_eq!(client_row.requests, 2);
        assert_eq!(client_row.in_flight, 0);
        assert_eq!(client_row.policy_denials, 1);
        assert_eq!(client_row.cancelled, 1);
        assert_eq!(client_row.local_error_replies, None);
        assert_eq!(client_row.downstream_write_failures, None);

        let proxy_row = &snapshot.service_operations[5];
        assert_eq!(proxy_row.requests, 6);
        assert_eq!(proxy_row.in_flight, 1);
        assert_eq!(proxy_row.successes, 1);
        assert_eq!(proxy_row.protocol_errors, 1);
        assert_eq!(proxy_row.execution_failures, 2);
        assert_eq!(proxy_row.local_error_replies, Some(1));
        assert_eq!(proxy_row.downstream_write_failures, Some(1));
        assert_eq!(proxy_row.cancelled, 1);
        drop(active);
        assert_eq!(statistics.snapshot().service_operations[5].in_flight, 0);
    }
}
