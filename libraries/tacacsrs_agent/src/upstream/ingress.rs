//! Fixed-cardinality logical ingress counters, independent of upstream epochs.

use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use tacacsrs_config::{IngressOperationStatistics, LocalIngressStatistics};
use tacacsrs_protocol::operations::OperationOutcome;

use crate::config::PolicyService;

use super::OperationKind;

pub(crate) struct IngressStatistics {
    started_at: SystemTime,
    rows: [Mutex<IngressOperationStatistics>; 6],
}

fn index(service: PolicyService, operation: OperationKind) -> usize {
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
            rows: std::array::from_fn(|index| {
                Mutex::new(IngressOperationStatistics {
                    service: if index < 3 {
                        "client-api"
                    } else {
                        "tacacs-proxy"
                    }
                    .into(),
                    operation: OperationKind::ALL[index % 3].name().into(),
                    ..Default::default()
                })
            }),
        })
    }

    fn update(
        &self,
        service: PolicyService,
        operation: OperationKind,
        update: impl FnOnce(&mut IngressOperationStatistics),
    ) {
        let mut row = self.rows[index(service, operation)]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        update(&mut row);
    }

    pub(crate) fn start(
        self: &Arc<Self>,
        service: PolicyService,
        operation: OperationKind,
    ) -> IngressRequest {
        self.update(service, operation, |row| {
            row.requests = row.requests.saturating_add(1);
            row.in_flight = row.in_flight.saturating_add(1);
        });
        IngressRequest(Arc::new(RequestState {
            statistics: Arc::clone(self),
            service,
            operation,
            finished: AtomicBool::new(false),
            deadline_recorded: AtomicBool::new(false),
        }))
    }

    pub(crate) fn routing_exhausted(&self, service: PolicyService, operation: OperationKind) {
        self.update(service, operation, |row| {
            row.routing_exhaustions = row.routing_exhaustions.saturating_add(1);
        });
    }

    pub(crate) fn snapshot(&self) -> LocalIngressStatistics {
        LocalIngressStatistics {
            discontinuity_time: Some(self.started_at),
            service_operations: self
                .rows
                .iter()
                .map(|row| {
                    row.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                })
                .collect(),
            admission: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct IngressRequest(Arc<RequestState>);

struct RequestState {
    statistics: Arc<IngressStatistics>,
    service: PolicyService,
    operation: OperationKind,
    finished: AtomicBool,
    deadline_recorded: AtomicBool,
}

impl IngressRequest {
    pub(crate) fn deadline_expired(&self) {
        if !self.0.deadline_recorded.swap(true, Ordering::Relaxed) {
            self.0
                .statistics
                .update(self.0.service, self.0.operation, |row| {
                    row.request_deadline_expiries = row.request_deadline_expiries.saturating_add(1);
                });
        }
    }

    pub(crate) fn complete(&self, outcome: OperationOutcome) {
        self.0.finish(|row| {
            let count = match outcome {
                OperationOutcome::Success => &mut row.successes,
                OperationOutcome::PolicyDenial => &mut row.policy_denials,
                OperationOutcome::ProtocolError => &mut row.protocol_errors,
                OperationOutcome::Unsupported => &mut row.unsupported_responses,
            };
            *count = count.saturating_add(1);
        });
    }

    pub(crate) fn execution_failed(&self, local_error_written: bool, write_failed: bool) {
        self.0.finish(|row| {
            row.execution_failures = row.execution_failures.saturating_add(1);
            row.local_error_replies = row
                .local_error_replies
                .saturating_add(u64::from(local_error_written));
            row.downstream_write_failures = row
                .downstream_write_failures
                .saturating_add(u64::from(write_failed));
        });
    }
}

impl RequestState {
    fn finish(&self, update: impl FnOnce(&mut IngressOperationStatistics)) {
        if self.finished.swap(true, Ordering::Relaxed) {
            return;
        }
        self.statistics.update(self.service, self.operation, |row| {
            row.in_flight -= 1;
            update(row);
        });
    }
}

impl Drop for RequestState {
    fn drop(&mut self) {
        self.finish(|row| row.cancelled = row.cancelled.saturating_add(1));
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
        start().execution_failed(true, false);
        start().execution_failed(false, true);
        drop(start());
        let active = start();
        let snapshot = statistics.snapshot();
        let row = &snapshot.service_operations[5];
        assert_eq!(row.requests, 6);
        assert_eq!(row.in_flight, 1);
        assert_eq!(row.successes, 1);
        assert_eq!(row.protocol_errors, 1);
        assert_eq!(row.execution_failures, 2);
        assert_eq!(row.local_error_replies, 1);
        assert_eq!(row.downstream_write_failures, 1);
        assert_eq!(row.cancelled, 1);
        drop(active);
        assert_eq!(statistics.snapshot().service_operations[5].in_flight, 0);
    }
}
