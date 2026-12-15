//! Transmission-aware errors for fixed request and reply exchanges.

use std::sync::Arc;

use tacacsrs_logging::{FaultClassified, FaultCode};
use tacacsrs_protocol::failure::FailureCategory;

/// A packet rejected before the shared connection writer accepted it.
///
/// This error applies only to the packet that the call tried to send, not to
/// earlier packets in the same conversation.
#[derive(Debug)]
pub struct PacketNotSent {
    reason: &'static str,
    fault: FaultCode,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl PacketNotSent {
    pub(crate) const fn new(fault: FaultCode, reason: &'static str) -> Self {
        Self {
            reason,
            fault,
            source: None,
        }
    }

    pub(crate) fn from_source<E>(fault: FaultCode, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::with_reason_and_source(
            fault,
            "TACACS+ packet deadline expired before wire transmission",
            source,
        )
    }

    pub(crate) fn with_reason_and_source<E>(
        fault: FaultCode,
        reason: &'static str,
        source: E,
    ) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self {
            reason,
            fault,
            source: Some(Box::new(source)),
        }
    }
}

impl FaultClassified for PacketNotSent {
    fn fault_code(&self) -> FaultCode {
        self.fault
    }
}

impl std::fmt::Display for PacketNotSent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.reason)
    }
}

impl std::error::Error for PacketNotSent {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ProtocolFailure {
    fault: FaultCode,
    source: Arc<anyhow::Error>,
}

impl ProtocolFailure {
    fn new(fault: FaultCode, source: anyhow::Error) -> Self {
        Self {
            fault,
            source: Arc::new(source),
        }
    }
}

impl FaultClassified for ProtocolFailure {
    fn fault_code(&self) -> FaultCode {
        self.fault
    }
}

impl std::fmt::Display for ProtocolFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TACACS+ protocol failure")
    }
}

impl std::error::Error for ProtocolFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref().as_ref())
    }
}

pub(crate) fn protocol_frame_failure(source: impl Into<anyhow::Error>) -> anyhow::Error {
    anyhow::Error::new(ProtocolFailure::new(FaultCode::ProtocolFrameInvalid, source.into()))
}

pub(crate) fn protocol_reply_failure(source: impl Into<anyhow::Error>) -> anyhow::Error {
    anyhow::Error::new(ProtocolFailure::new(FaultCode::ProtocolReplyInvalid, source.into()))
}

pub(crate) fn copy_protocol_failure(source: &anyhow::Error) -> Option<anyhow::Error> {
    source
        .downcast_ref::<ProtocolFailure>()
        .cloned()
        .map(anyhow::Error::new)
}

/// Whether a failed fixed exchange can have reached the TACACS+ server.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TransmissionState {
    /// The request was not submitted to a transport.
    NotSent,
    /// The request was submitted, but no valid reply established its outcome.
    OutcomeUnknown,
    /// The server returned a correctly framed reply that failed operation validation.
    ///
    /// The reply proves delivery, but not the result of the request, so a
    /// replay can still duplicate its side effects.
    InvalidReply,
}

/// Fixed-exchange error with conservative transmission state.
#[derive(Debug)]
pub struct FixedExchangeError {
    state: TransmissionState,
    source: anyhow::Error,
}

impl FixedExchangeError {
    pub(crate) fn not_sent(source: impl Into<anyhow::Error>) -> Self {
        Self {
            state: TransmissionState::NotSent,
            source: source.into(),
        }
    }

    pub(crate) fn outcome_unknown(source: impl Into<anyhow::Error>) -> Self {
        Self {
            state: TransmissionState::OutcomeUnknown,
            source: source.into(),
        }
    }

    pub(crate) fn from_round_trip(source: anyhow::Error) -> Self {
        if source.is::<PacketNotSent>() {
            Self::not_sent(source)
        } else {
            Self::outcome_unknown(source)
        }
    }

    pub(crate) fn protocol_outcome_unknown(source: impl Into<anyhow::Error>) -> Self {
        Self::outcome_unknown(protocol_reply_failure(source))
    }

    pub(crate) fn invalid_reply(source: impl Into<anyhow::Error>) -> Self {
        Self {
            state: TransmissionState::InvalidReply,
            source: protocol_reply_failure(source),
        }
    }

    /// Returns the conservative transmission state.
    #[must_use]
    pub const fn transmission_state(&self) -> TransmissionState {
        self.state
    }

    /// Returns the operational [`FaultCode`] classified for this exchange failure.
    #[must_use]
    pub fn fault_code(&self) -> FaultCode {
        match self.state {
            TransmissionState::InvalidReply => FaultCode::ProtocolReplyInvalid,
            TransmissionState::NotSent | TransmissionState::OutcomeUnknown => {
                crate::classify_exchange_fault(&self.source)
            }
        }
    }

    /// Returns whether this error represents a local admission queue-full rejection.
    #[must_use]
    pub fn is_queue_full(&self) -> bool {
        self.source
            .chain()
            .any(|cause| cause.is::<crate::admission::QueueFullError>())
    }

    /// Returns whether connection setup was cancelled before transmission (`SetupCancelled`).
    #[must_use]
    pub fn is_setup_cancelled(&self) -> bool {
        self.state == TransmissionState::NotSent
            && crate::routed::is_anyhow_setup_cancelled(&self.source)
    }

    /// Returns a known failure category from the detailed error chain.
    #[must_use]
    pub fn known_category(&self) -> Option<FailureCategory> {
        if self.is_queue_full() {
            Some(FailureCategory::Overloaded)
        } else if self.source.is::<ProtocolFailure>() {
            Some(FailureCategory::Protocol)
        } else {
            None
        }
    }

    /// Returns whether this error was caused by an elapsed deadline or timer.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        crate::routed::is_anyhow_timeout(&self.source)
    }

    /// Classifies this error for routed failure reporting.
    #[must_use]
    pub fn exchange_failure(&self) -> crate::routed::ExchangeFailure {
        if self.is_queue_full() {
            crate::routed::ExchangeFailure::LocalRejection
        } else if self.state == TransmissionState::InvalidReply {
            crate::routed::ExchangeFailure::InvalidReply
        } else if self.state == TransmissionState::NotSent && self.is_timeout() {
            crate::routed::ExchangeFailure::UnsentTimeout
        } else if self.is_timeout() {
            crate::routed::ExchangeFailure::TimedOut
        } else {
            crate::routed::ExchangeFailure::Upstream
        }
    }

    /// Converts this classified error to its detailed error chain.
    #[must_use]
    pub fn into_error(self) -> anyhow::Error {
        self.source
    }
}

impl FaultClassified for FixedExchangeError {
    fn fault_code(&self) -> FaultCode {
        Self::fault_code(self)
    }
}

impl std::fmt::Display for FixedExchangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for FixedExchangeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct TypedRoot;

    impl std::fmt::Display for TypedRoot {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("typed root")
        }
    }

    impl std::error::Error for TypedRoot {}

    fn is_typed_root(error: &(dyn std::error::Error + 'static)) -> bool {
        error.is::<TypedRoot>()
    }

    #[test]
    fn protocol_category_is_independent_of_transmission_state_and_context() {
        let error = FixedExchangeError::outcome_unknown(
            protocol_reply_failure(anyhow::anyhow!("invalid reply")).context("response rejected"),
        );

        assert_eq!(error.transmission_state(), TransmissionState::OutcomeUnknown);
        assert_eq!(error.known_category(), Some(FailureCategory::Protocol));
        assert_eq!(error.fault_code(), FaultCode::ProtocolReplyInvalid);
        assert_eq!(
            format!("{error:#}"),
            "response rejected: TACACS+ protocol failure: invalid reply"
        );
    }

    #[test]
    fn copied_protocol_failure_retains_its_detailed_chain() {
        let original =
            protocol_frame_failure(anyhow::Error::new(TypedRoot).context("header parse failed"));
        let copied = copy_protocol_failure(&original).unwrap();

        for error in [&original, &copied] {
            assert!(error.is::<ProtocolFailure>());
            assert!(error.chain().any(is_typed_root));
            assert_eq!(crate::classify_exchange_fault(error), FaultCode::ProtocolFrameInvalid);
            assert_eq!(
                format!("{error:#}"),
                "TACACS+ protocol failure: header parse failed: typed root"
            );
        }
    }

    #[test]
    fn transport_and_deadline_errors_have_no_known_category() {
        for error in [
            FixedExchangeError::not_sent(anyhow::anyhow!("connect failed")),
            FixedExchangeError::outcome_unknown(crate::DeadlineElapsed::server()),
        ] {
            assert_eq!(error.known_category(), None);
        }
    }
}
