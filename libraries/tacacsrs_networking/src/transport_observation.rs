//! Track which transport a routed attempt used and whether it reached the wire.

use std::sync::{Arc, Mutex};

mod epoch;
mod setup;

pub use epoch::{TransportEpoch, TransportOrigin};
pub(crate) use epoch::{SetupTimeout, with_current_origins};
pub(crate) use setup::{PendingConnect, SetupCancelled, SetupProgress};

#[derive(Debug, Default)]
enum Observation {
    #[default]
    Unbound,
    Pending(Arc<SetupProgress>),
    Transport(TransportOrigin, Submission),
}

impl Observation {
    fn reserved_origin(&self) -> Option<&TransportOrigin> {
        match self {
            Self::Transport(origin, phase) if *phase != Submission::Unreserved => Some(origin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Submission {
    Unreserved,
    Reserved,
    Submitted,
    Withdrawn,
}

/// Progress of one routed exchange toward an upstream session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPhase {
    /// The exchange is opening or waiting for a new TCP or TLS transport.
    Connecting,
    /// The dial was cancelled; a live poll may still settle the setup result.
    Abandoned,
    /// The transport is available or negotiating. A reserved session may still await submission.
    Connected,
    /// Packet submission has begun and delivery cannot yet be ruled out.
    Session,
    /// The writer rejected the packet or it was withdrawn before the writer claimed it.
    Unsent,
}

/// Transport identity and progress captured for one routed exchange.
#[derive(Debug, Clone)]
pub struct ObservedTransport {
    /// The originating transport identity used to fence outcome reports.
    pub origin: TransportOrigin,
    /// Whether the exchange was still setting up its transport.
    pub phase: TransportPhase,
}

impl ObservedTransport {
    /// Reports whether setup was still running when the deadline expired.
    pub(crate) fn was_connecting_at(&self, deadline: crate::RequestDeadline) -> bool {
        self.origin
            .connected_at()
            .map_or(self.phase == TransportPhase::Connecting, |connected| {
                connected >= deadline.expires_at()
            })
    }
}

/// Captures the session, connection attempt, or failed transport for one routed exchange.
///
/// Setup waiters share an origin and see when TCP or TLS setup completes, even
/// before they resume. A created session seals its origin before transmission.
#[derive(Debug, Clone, Default)]
pub(crate) struct TransportObservation {
    state: Arc<Mutex<Observation>>,
}

impl TransportObservation {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, Observation> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Unseals an attempt only when its result proves no request was transmitted.
    pub(crate) fn retry_not_sent(&self, failure: &crate::FixedExchangeError) {
        if failure.transmission_state() == crate::TransmissionState::NotSent {
            if let Observation::Transport(_, submission) = &mut *self.lock_state() {
                *submission = Submission::Unreserved;
            }
        }
    }

    /// Returns the captured transport origin and phase, when observed.
    #[must_use]
    pub(crate) fn observed(&self) -> Option<ObservedTransport> {
        match &*self.lock_state() {
            Observation::Unbound => None,
            Observation::Pending(setup) => {
                setup.origin().cloned().map(|origin| ObservedTransport {
                    phase: origin.setup_phase(),
                    origin,
                })
            }
            Observation::Transport(origin, submission) => Some(ObservedTransport {
                origin: origin.clone(),
                phase: match submission {
                    Submission::Unreserved | Submission::Reserved => TransportPhase::Connected,
                    Submission::Submitted => TransportPhase::Session,
                    Submission::Withdrawn => TransportPhase::Unsent,
                },
            }),
        }
    }

    pub(crate) fn awaiting_submission(&self) -> bool {
        matches!(*self.lock_state(), Observation::Transport(_, Submission::Reserved))
    }

    /// A reservation seals the transport identity before packet submission begins.
    pub(crate) fn submitted(&self) {
        if let Observation::Transport(_, phase @ Submission::Reserved) = &mut *self.lock_state() {
            *phase = Submission::Submitted;
        }
    }

    pub(crate) fn withdrawn(&self) {
        if let Observation::Transport(_, phase @ Submission::Submitted) = &mut *self.lock_state() {
            *phase = Submission::Withdrawn;
        }
    }

    pub(crate) fn pending(&self, setup: Arc<SetupProgress>) -> anyhow::Result<()> {
        self.bind_setup(Observation::Pending(setup))
    }

    pub(crate) fn transport(&self, origin: TransportOrigin) -> anyhow::Result<()> {
        self.bind_setup(Observation::Transport(origin, Submission::Unreserved))
    }

    fn bind_setup(&self, setup: Observation) -> anyhow::Result<()> {
        let mut state = self.lock_state();
        anyhow::ensure!(
            state.reserved_origin().is_none(),
            "Transport observation is already bound to a session"
        );
        *state = setup;
        Ok(())
    }

    pub(crate) fn reserve_session(&self, mut origin: TransportOrigin) -> anyhow::Result<()> {
        let mut state = self.lock_state();
        if let Some(previous) = state.reserved_origin() {
            anyhow::ensure!(
                previous.same_source(&origin),
                "Transport observation cannot be rebound to a different session transport"
            );
        } else {
            if let Observation::Pending(setup) = &*state {
                origin.inherit_setup(setup.origin());
            }
            *state = Observation::Transport(origin, Submission::Reserved);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_proven_unsent_attempts_can_rebind_to_a_sibling() {
        let epoch = TransportEpoch::default();
        let first = epoch.advance();
        let sibling = epoch.sibling_origin().unwrap();
        for failure in [
            crate::FixedExchangeError::outcome_unknown(anyhow::anyhow!("write started")),
            crate::FixedExchangeError::invalid_reply(anyhow::anyhow!("invalid reply")),
        ] {
            let observation = TransportObservation::default();
            observation.reserve_session(first.clone()).unwrap();
            observation.submitted();
            observation.retry_not_sent(&failure);
            assert!(observation.reserve_session(sibling.clone()).is_err());
            assert!(observation.observed().unwrap().origin.same_source(&first));
        }

        let observation = TransportObservation::default();
        observation.reserve_session(first.clone()).unwrap();
        observation.submitted();
        let failure = crate::FixedExchangeError::from_round_trip(
            crate::PacketNotSent::new(
                tacacsrs_logging::FaultCode::ConnClosedMidFlight,
                "writer closed before transmission",
            )
            .into(),
        );
        observation.retry_not_sent(&failure);
        let unsent = observation.observed().unwrap();
        assert_eq!(unsent.phase, TransportPhase::Connected);
        assert!(unsent.origin.same_source(&first));
        observation.transport(sibling.clone()).unwrap();
        observation.reserve_session(sibling.clone()).unwrap();
        observation.submitted();
        let observed = observation.observed().unwrap();
        assert_eq!(observed.phase, TransportPhase::Session);
        assert!(observed.origin.same_source(&sibling));
        assert!(!observed.origin.same_source(&first));
    }
}
