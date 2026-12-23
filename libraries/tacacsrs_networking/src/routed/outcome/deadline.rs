//! Attribute a server deadline without changing endpoint or request state.

use crate::transport_observation::SetupTimeout;
use crate::TransportPhase;

use super::FailureKind;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DeadlineDecision {
    Defer,
    Fail(FailureKind),
}

pub(super) enum Timeout {
    Decided(DeadlineDecision),
    Connected { setup_settled: bool },
    Submitted,
    Unconfirmed,
}

impl Timeout {
    /// Ignored deadlines leave the terminal report available to a later outcome.
    pub(super) fn from_setup(phase: TransportPhase, setup: Option<SetupTimeout>) -> Option<Self> {
        use DeadlineDecision::{Defer, Fail};
        use TransportPhase::{Abandoned, Connected, Session, Unsent};

        Some(match (phase, setup) {
            (_, Some(SetupTimeout::Ignored)) | (Abandoned, None) => return None,
            (Unsent, _) => Self::Decided(Fail(FailureKind::CapacityTimeout)),
            (_, Some(SetupTimeout::Pending)) => Self::Decided(Defer),
            (_, Some(SetupTimeout::Transport)) => Self::Decided(Fail(FailureKind::Transport)),
            (Session, _) => Self::Submitted,
            (Connected, setup) => Self::Connected {
                setup_settled: setup.is_some(),
            },
            (_, Some(SetupTimeout::Operation)) => Self::Decided(Fail(FailureKind::SetupTimeout)),
            (_, None) => Self::Unconfirmed,
        })
    }

    pub(super) fn classify(self, shared: bool, connecting: bool) -> DeadlineDecision {
        use DeadlineDecision::Fail;
        match self {
            Self::Decided(decision) => decision,
            Self::Submitted
            | Self::Unconfirmed
            | Self::Connected {
                setup_settled: false,
            } if connecting => Fail(FailureKind::Transport),
            Self::Submitted => Fail(FailureKind::Server),
            Self::Connected { .. } if shared && !connecting => Fail(FailureKind::CapacityTimeout),
            Self::Connected { .. } | Self::Unconfirmed => Fail(FailureKind::SetupTimeout),
        }
    }
}

#[cfg(test)]
mod attribution_model;

#[cfg(test)]
mod tests {
    use super::*;
    use DeadlineDecision::{Defer, Fail};
    use TransportPhase::{Abandoned, Connected, Connecting, Session, Unsent};

    #[test]
    fn setup_progress_and_submission_determine_timeout_scope() {
        for (phase, setup, shared, connecting, expected) in [
            (Abandoned, None, false, true, None),
            (Unsent, Some(SetupTimeout::Ignored), true, false, None),
            (
                Unsent,
                Some(SetupTimeout::Pending),
                true,
                true,
                Some(Fail(FailureKind::CapacityTimeout)),
            ),
            (Connecting, Some(SetupTimeout::Pending), false, true, Some(Defer)),
            (Connecting, None, true, false, Some(Fail(FailureKind::SetupTimeout))),
            (Connected, None, true, false, Some(Fail(FailureKind::CapacityTimeout))),
            (Connected, None, false, false, Some(Fail(FailureKind::SetupTimeout))),
            (Connected, None, true, true, Some(Fail(FailureKind::Transport))),
            (
                Connected,
                Some(SetupTimeout::Operation),
                true,
                true,
                Some(Fail(FailureKind::SetupTimeout)),
            ),
            (
                Session,
                Some(SetupTimeout::Transport),
                true,
                false,
                Some(Fail(FailureKind::Transport)),
            ),
            (Session, Some(SetupTimeout::Operation), true, false, Some(Fail(FailureKind::Server))),
            (Session, None, true, true, Some(Fail(FailureKind::Transport))),
        ] {
            assert_eq!(
                Timeout::from_setup(phase, setup)
                    .map(|timeout| timeout.classify(shared, connecting)),
                expected,
                "{phase:?}"
            );
        }
    }
}
