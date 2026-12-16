//! Classified upstream request failures used by routing and replay policy.

use tacacsrs_networking::retry::AttemptDisposition;
use tacacsrs_networking::routed::ExchangeFailure;
use tacacsrs_networking::{FixedExchangeError, TransmissionState};
use tacacsrs_protocol::failure::{DeliveryState, FailureCategory, FailureFacts, FailurePhase};
use tacacsrs_protocol::failure::ServiceError;

pub(crate) fn classify_binding_failure(
    error: &anyhow::Error,
) -> (FailureCategory, tacacsrs_logging::FaultCode) {
    use tacacsrs_logging::{FaultClassified as _, FaultCode};
    if let Some(admission) = error.downcast_ref::<crate::upstream::AdmissionError>() {
        let fault = crate::upstream::telemetry::classify_admission_fault(admission);
        let category = match admission {
            crate::upstream::AdmissionError::Full
            | crate::upstream::AdmissionError::RateLimited => FailureCategory::Overloaded,
            crate::upstream::AdmissionError::Closed => FailureCategory::Cancelled,
            crate::upstream::AdmissionError::NoEligibleServer { .. }
            | crate::upstream::AdmissionError::Unavailable { .. } => FailureCategory::Unavailable,
            _ => FailureCategory::Deadline,
        };
        return (category, fault);
    }
    if error
        .chain()
        .any(|cause| cause.is::<tacacsrs_networking::admission::QueueFullError>())
    {
        (FailureCategory::Overloaded, FaultCode::AdmissionQueueFull)
    } else if let Some(elapsed) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<tacacsrs_networking::DeadlineElapsed>())
    {
        (FailureCategory::Deadline, elapsed.fault_code())
    } else {
        (FailureCategory::Unavailable, FaultCode::NoEligibleServer)
    }
}

/// Conservative transmission state for one upstream request attempt.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum AttemptFailureKind {
    /// Local request preparation failed before server selection could matter.
    InvalidRequest,
    /// Local operation admission queue rejected the request before waiting on wire contention.
    LocalOverload,
    /// The request did not reach a transport.
    NotSent,
    /// The request can have reached the server without a valid reply.
    OutcomeUnknown,
    /// The server returned a correctly framed reply that failed validation.
    InvalidReply,
}

/// Upstream request error with replay-relevant transmission state.
#[derive(Debug)]
pub(crate) struct UpstreamRequestError {
    kind: AttemptFailureKind,
    category: Option<FailureCategory>,
    fault: tacacsrs_logging::FaultCode,
    source: anyhow::Error,
}

impl UpstreamRequestError {
    pub(crate) fn invalid_request(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: AttemptFailureKind::InvalidRequest,
            category: None,
            fault: tacacsrs_logging::FaultCode::InvalidClientRequest,
            source: source.into(),
        }
    }

    pub(crate) fn not_sent(source: impl Into<anyhow::Error>) -> Self {
        let source = source.into();
        let fault = tacacsrs_networking::classify_exchange_fault(&source);
        Self {
            kind: AttemptFailureKind::NotSent,
            category: None,
            fault,
            source,
        }
    }

    pub(crate) fn outcome_unknown(source: impl Into<anyhow::Error>) -> Self {
        let source = source.into();
        let fault = tacacsrs_networking::classify_exchange_fault(&source);
        Self {
            kind: AttemptFailureKind::OutcomeUnknown,
            category: None,
            fault,
            source,
        }
    }

    pub(crate) fn invalid_reply(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: AttemptFailureKind::InvalidReply,
            category: Some(FailureCategory::Protocol),
            fault: tacacsrs_logging::FaultCode::ProtocolReplyInvalid,
            source: source.into(),
        }
    }

    #[cfg(test)]
    pub(crate) fn protocol_transport_error(source: impl Into<anyhow::Error>) -> Self {
        Self {
            kind: AttemptFailureKind::OutcomeUnknown,
            category: Some(FailureCategory::Protocol),
            fault: tacacsrs_logging::FaultCode::ProtocolFrameInvalid,
            source: source.into(),
        }
    }

    pub(crate) fn from_fixed(error: FixedExchangeError, context: String) -> Self {
        let kind = if error.is_queue_full() {
            AttemptFailureKind::LocalOverload
        } else {
            match error.transmission_state() {
                TransmissionState::NotSent => AttemptFailureKind::NotSent,
                TransmissionState::OutcomeUnknown => AttemptFailureKind::OutcomeUnknown,
                TransmissionState::InvalidReply => AttemptFailureKind::InvalidReply,
            }
        };
        let category = error.known_category();
        let fault = error.fault_code();
        let source = if kind == AttemptFailureKind::LocalOverload {
            error.into_error()
        } else {
            error.into_error().context(context)
        };
        Self {
            kind,
            category,
            fault,
            source,
        }
    }

    #[must_use]
    pub(crate) const fn is_local_overload(&self) -> bool {
        matches!(self.kind, AttemptFailureKind::LocalOverload)
    }

    /// Returns the retry disposition, or `None` when local validation/overload rejected the request.
    #[must_use]
    pub(crate) const fn disposition(&self) -> Option<AttemptDisposition> {
        match self.kind {
            AttemptFailureKind::InvalidRequest | AttemptFailureKind::LocalOverload => None,
            AttemptFailureKind::NotSent => Some(AttemptDisposition::NotSent),
            AttemptFailureKind::OutcomeUnknown | AttemptFailureKind::InvalidReply => {
                Some(AttemptDisposition::OutcomeUnknown)
            }
        }
    }

    /// Classifies this error for routed failure reporting.
    #[must_use]
    pub(crate) fn exchange_failure(&self) -> ExchangeFailure {
        match self.kind {
            AttemptFailureKind::InvalidRequest | AttemptFailureKind::LocalOverload => {
                ExchangeFailure::LocalRejection
            }
            AttemptFailureKind::InvalidReply => ExchangeFailure::InvalidReply,
            AttemptFailureKind::NotSent | AttemptFailureKind::OutcomeUnknown => {
                tacacsrs_networking::routed::classify_anyhow_exchange_error(&self.source)
            }
        }
    }

    #[must_use]
    pub(crate) fn is_timeout(&self) -> bool {
        tacacsrs_networking::routed::is_anyhow_timeout(&self.source)
    }

    #[must_use]
    pub(crate) fn is_setup_cancelled(&self) -> bool {
        matches!(self.kind, AttemptFailureKind::NotSent)
            && tacacsrs_networking::routed::is_anyhow_setup_cancelled(&self.source)
    }

    #[must_use]
    pub(crate) const fn fault_code(&self) -> tacacsrs_logging::FaultCode {
        self.fault
    }

    pub(crate) fn into_service_error(self) -> ServiceError {
        let (category, phase, delivery) = match self.kind {
            AttemptFailureKind::InvalidRequest => {
                (FailureCategory::InvalidRequest, FailurePhase::Validation, DeliveryState::NotSent)
            }
            AttemptFailureKind::LocalOverload => {
                (FailureCategory::Overloaded, FailurePhase::Admission, DeliveryState::NotSent)
            }
            AttemptFailureKind::NotSent => {
                (FailureCategory::Transport, FailurePhase::Upstream, DeliveryState::NotSent)
            }
            AttemptFailureKind::OutcomeUnknown | AttemptFailureKind::InvalidReply => {
                (FailureCategory::Transport, FailurePhase::Upstream, DeliveryState::OutcomeUnknown)
            }
        };
        let is_timeout = self.is_timeout();
        let category = self.category.unwrap_or(if is_timeout {
            FailureCategory::Deadline
        } else {
            category
        });
        ServiceError::new(self.to_string(), FailureFacts::new(category, phase, delivery))
    }
}

impl std::fmt::Display for UpstreamRequestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for UpstreamRequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

#[cfg(test)]
mod tests {
    use tacacsrs_protocol::failure::RetryAdvice;
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn review_round4_binding_caller_deadline_follows_error_sources() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;
        use std::time::Duration;
        use tacacsrs_networking::{
            ConnectOptions, ConnectPreflight, PreparedEndpoint, PreparedTransport, RequestDeadline,
        };
        use tacacsrs_networking::routed::{Endpoint, OperationKind, RoutedClient};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default().with_preflight(ConnectPreflight::AccountingWatchdog),
        );
        let client =
            RoutedClient::new(vec![Endpoint::new("preflight", endpoint, OperationKind::ALL)]);
        let interval = Duration::from_secs(30);
        let mut owner = std::pin::pin!(client.bind(OperationKind::Accounting, interval));
        assert!(poll_fn(|cx| Poll::Ready(owner.as_mut().poll(cx)))
            .await
            .is_pending());
        let (mut peer, _) = listener.accept().await.unwrap();
        assert!(matches!(
            tacacsrs_networking::PacketReader::new(None)
                .read_packet(&mut peer)
                .await,
            tacacsrs_networking::PacketReadResult::Success(_)
        ));
        let deadline = RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let budget = tacacsrs_networking::admission::OperationQueueBudget::new(1);
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        let error = permit
            .scope_wire_activation(client.bind(OperationKind::Accounting, interval))
            .await
            .err()
            .unwrap();
        assert!(error
            .chain()
            .any(|cause| cause.is::<tacacsrs_networking::PacketNotSent>()));
        assert_eq!(
            classify_binding_failure(&error),
            (FailureCategory::Deadline, tacacsrs_logging::FaultCode::RequestDeadlineElapsed)
        );
    }

    #[test]
    fn review_round4_binding_preserves_server_timeout_code() {
        let error = anyhow::Error::new(tacacsrs_networking::DeadlineElapsed::server());
        assert_eq!(
            classify_binding_failure(&error),
            (FailureCategory::Deadline, tacacsrs_logging::FaultCode::ServerTimeout)
        );
    }

    #[test]
    fn invalid_replies_fail_the_operation_without_replay() {
        let invalid = UpstreamRequestError::invalid_reply(anyhow::anyhow!("malformed reply"));
        let lost = UpstreamRequestError::outcome_unknown(anyhow::anyhow!("connection reset"));
        let local = UpstreamRequestError::invalid_request(anyhow::anyhow!("bad request"));

        assert_eq!(invalid.exchange_failure(), ExchangeFailure::InvalidReply);
        assert_eq!(invalid.disposition(), Some(AttemptDisposition::OutcomeUnknown));
        assert_eq!(lost.exchange_failure(), ExchangeFailure::Upstream);
        assert_eq!(local.exchange_failure(), ExchangeFailure::LocalRejection);
        assert_eq!(local.disposition(), None);
    }

    #[test]
    fn service_errors_preserve_delivery_independently_of_retry_advice() {
        let invalid =
            UpstreamRequestError::invalid_request(anyhow::anyhow!("failure")).into_service_error();
        let uncertain =
            UpstreamRequestError::outcome_unknown(anyhow::anyhow!("failure")).into_service_error();
        let malformed_reply =
            UpstreamRequestError::invalid_reply(anyhow::anyhow!("malformed reply"))
                .into_service_error();
        let deadline =
            UpstreamRequestError::outcome_unknown(tacacsrs_networking::DeadlineElapsed::server())
                .into_service_error();
        assert_eq!(invalid.message, uncertain.message);
        assert_eq!(invalid.facts.retry_advice(), RetryAdvice::Never);
        assert_eq!(uncertain.facts.retry_advice(), RetryAdvice::Never);
        assert_eq!(malformed_reply.facts.category(), FailureCategory::Protocol);
        assert_eq!(malformed_reply.facts.delivery(), DeliveryState::OutcomeUnknown);
        assert_eq!(malformed_reply.facts.retry_advice(), RetryAdvice::Never);
        assert_eq!(deadline.facts.category(), FailureCategory::Deadline);
        assert_eq!(deadline.facts.delivery(), DeliveryState::OutcomeUnknown);
        assert_eq!(deadline.facts.retry_advice(), RetryAdvice::Never);
        assert_eq!(invalid.facts.delivery(), DeliveryState::NotSent);
        assert_eq!(uncertain.facts.delivery(), DeliveryState::OutcomeUnknown);
        assert_ne!(invalid.facts.category(), uncertain.facts.category());

        let unsent = UpstreamRequestError {
            kind: AttemptFailureKind::NotSent,
            category: None,
            fault: tacacsrs_logging::FaultCode::TcpConnectFailed,
            source: anyhow::anyhow!("failure"),
        }
        .into_service_error();
        assert_eq!(unsent.facts.delivery(), DeliveryState::NotSent);
        assert_eq!(unsent.facts.retry_advice(), RetryAdvice::AfterRecovery);
    }
}
