//! Cold-path operational failure logging and periodic rollup flushing for the agent.

use std::fmt;

use tacacsrs_logging::{
    DrainedFailureBucket, EndpointLogIdentity, FailureOutcome, FaultCode, JsonField,
};

use crate::config::PolicyService;
use crate::upstream::OperationKind;
use crate::upstream::admission::AdmissionError;

/// Default periodic flush interval (in seconds) for suppressed failure rollups.
pub(crate) const DEFAULT_FAILURE_ROLLUP_WINDOW_SECS: u64 = 10;

pub(crate) const fn service_surface_name(service: PolicyService) -> &'static str {
    match service {
        PolicyService::ClientApi => "client_api",
        PolicyService::TacacsProxy => "tacacs_proxy",
    }
}

pub(crate) const fn ingress_slot_index(service: PolicyService, operation: OperationKind) -> usize {
    let base = match service {
        PolicyService::ClientApi => 0,
        PolicyService::TacacsProxy => 3,
    };
    base + operation.index()
}

pub(crate) const fn classify_admission_fault(error: &AdmissionError) -> FaultCode {
    match error {
        AdmissionError::Closed => FaultCode::ServiceClosed,
        AdmissionError::BodyTooLarge { .. } => FaultCode::AdmissionBodyTooLarge,
        AdmissionError::CapacityTimeout { .. } => FaultCode::RequestDeadlineElapsed,
        AdmissionError::RateLimited => FaultCode::AdmissionRateLimited,
        AdmissionError::Full => FaultCode::AdmissionQueueFull,
        AdmissionError::NoEligibleServer { .. } | AdmissionError::Unavailable { .. } => {
            FaultCode::NoEligibleServer
        }
    }
}

#[cold]
#[inline(never)]
pub(crate) fn emit_server_attempt_failure(
    endpoint: &EndpointLogIdentity,
    service: PolicyService,
    config_gen: u64,
    operation: OperationKind,
    fault: FaultCode,
    outcome: FailureOutcome,
    detail: &dyn fmt::Display,
) {
    let server = endpoint.server_fields(None);
    if fault == FaultCode::RequestDeadlineElapsed {
        tracing::warn!(
            event = "ingress.deadline.elapsed",
            code = fault.as_str(),
            config_gen,
            surface = service_surface_name(service),
            operation = operation.name(),
            server = %JsonField(&server),
            "Caller deadline elapsed during an upstream attempt"
        );
        return;
    }
    let disposition = match outcome {
        FailureOutcome::TerminalFailure => "terminal",
        FailureOutcome::FailoverRescued => "failover",
    };
    tracing::warn!(
        event = "upstream.request.failed",
        code = fault.as_str(),
        config_gen,
        surface = service_surface_name(service),
        operation = operation.name(),
        disposition,
        server = %JsonField(&server),
        error = %detail,
        "Upstream TACACS+ operation failed on server"
    );
}

#[cold]
#[inline(never)]
pub(crate) fn emit_server_failure_summary(
    endpoint: &EndpointLogIdentity,
    config_gen: u64,
    window_secs: u64,
    bucket: DrainedFailureBucket,
) {
    let server = endpoint.server_fields(None);
    let operation = OperationKind::ALL[bucket.operation_index].name();
    if bucket.fault == FaultCode::RequestDeadlineElapsed {
        tracing::warn!(
            event = "ingress.deadline.summary",
            code = bucket.fault.as_str(),
            config_gen,
            server = %JsonField(&server),
            operation,
            window_secs,
            count = bucket.total,
            suppressed = bucket.suppressed,
            "Caller deadlines elapsed during upstream attempts"
        );
        return;
    }
    tracing::warn!(
        event = "upstream.failure.summary",
        code = bucket.fault.as_str(),
        config_gen,
        server = %JsonField(&server),
        operation,
        window_secs,
        count = bucket.total,
        suppressed = bucket.suppressed,
        terminal_failures = bucket.terminal_failures,
        failover_rescued = bucket.failover_rescued,
        "Aggregated upstream TACACS+ server failures in window"
    );
}

#[cold]
#[inline(never)]
pub(crate) fn emit_ingress_rejection(
    service: PolicyService,
    config_gen: u64,
    operation: OperationKind,
    fault: FaultCode,
    detail: &dyn fmt::Display,
) {
    tracing::warn!(
        event = "ingress.request.rejected",
        code = fault.as_str(),
        config_gen,
        surface = service_surface_name(service),
        operation = operation.name(),
        error = %detail,
        "Rejected local TACACS+ request before upstream exchange"
    );
}

#[cold]
#[inline(never)]
pub(crate) fn emit_ingress_rejection_summary(
    config_gen: u64,
    window_secs: u64,
    bucket: DrainedFailureBucket,
) {
    let surface = if bucket.operation_index >= 3 {
        "tacacs_proxy"
    } else {
        "client_api"
    };
    let operation = OperationKind::ALL[bucket.operation_index % 3].name();
    tracing::warn!(
        event = "ingress.rejection.summary",
        code = bucket.fault.as_str(),
        config_gen,
        surface,
        operation,
        window_secs,
        count = bucket.total,
        suppressed = bucket.suppressed,
        "Aggregated local TACACS+ ingress rejections in window"
    );
}
