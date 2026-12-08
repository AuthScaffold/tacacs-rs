//! Session-origin observations that remain fenced across an owner's reconnects.

use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Default)]
struct EpochState {
    epoch: u64,
    shared: Arc<AtomicBool>,
}

/// Monotonic transport identities owned by one reconnecting client.
#[derive(Debug, Clone, Default)]
pub struct TransportEpoch {
    current: Arc<Mutex<EpochState>>,
}

impl TransportEpoch {
    /// Captures the current transport identity without advancing it.
    #[must_use]
    pub fn current_origin(&self) -> TransportOrigin {
        let current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TransportOrigin {
            epoch: Some(current.epoch),
            shared: Some(Arc::clone(&current.shared)),
            current: Some(Arc::clone(&self.current)),
        }
    }

    /// Starts a new transport attempt and invalidates earlier origin stamps.
    #[must_use]
    pub fn advance(&self) -> TransportOrigin {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current.epoch = current.epoch.wrapping_add(1);
        current.shared = Arc::default();
        TransportOrigin {
            epoch: Some(current.epoch),
            shared: Some(Arc::clone(&current.shared)),
            current: Some(Arc::clone(&self.current)),
        }
    }

    /// Starts a new transport attempt unless `recorded` names a failure of the current one.
    ///
    /// The check and the advance share the epoch lock, so a failure recorded
    /// through [`TransportOrigin::with_current`] cannot be overtaken by a
    /// replacement that a concurrent caller starts. `recorded` runs under the
    /// epoch lock and must not lock this tracker again.
    pub(crate) fn advance_unless_failed(
        &self,
        recorded: impl FnOnce() -> Option<TransportOrigin>,
    ) -> Result<TransportOrigin, TransportOrigin> {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(failed) = recorded().filter(|failed| {
            failed.epoch == Some(current.epoch)
                && failed
                    .current
                    .as_ref()
                    .is_some_and(|tracker| Arc::ptr_eq(tracker, &self.current))
        }) {
            return Err(failed);
        }
        current.epoch = current.epoch.wrapping_add(1);
        current.shared = Arc::default();
        Ok(TransportOrigin {
            epoch: Some(current.epoch),
            shared: Some(Arc::clone(&current.shared)),
            current: Some(Arc::clone(&self.current)),
        })
    }
}

/// Immutable originating transport identity, independent of the client's current socket.
#[derive(Debug, Clone)]
pub struct TransportOrigin {
    epoch: Option<u64>,
    current: Option<Arc<Mutex<EpochState>>>,
    shared: Option<Arc<AtomicBool>>,
}

impl TransportOrigin {
    /// Identifies an immutable connector transport, or an unshared session.
    ///
    /// Reconnecting owners must use stamps from [`TransportEpoch`] instead.
    #[must_use]
    pub const fn fixed(shared_epoch: Option<u64>) -> Self {
        Self {
            epoch: shared_epoch,
            current: None,
            shared: None,
        }
    }

    /// Returns the originating shared epoch, excluding unshared sessions.
    #[must_use]
    pub fn shared_epoch(&self) -> Option<u64> {
        self.epoch.filter(|_| {
            self.shared
                .as_ref()
                .is_none_or(|shared| shared.load(Ordering::Acquire))
        })
    }

    /// Marks this originating transport as successfully negotiated for sharing.
    pub fn confirm_shared(&self) {
        if let Some(shared) = &self.shared {
            shared.store(true, Ordering::Release);
        }
    }

    pub(crate) fn with_current<Output>(&self, action: impl FnOnce() -> Output) -> Option<Output> {
        match &self.current {
            Some(current) => {
                let current = current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (Some(current.epoch) == self.epoch).then(action)
            }
            None => Some(action()),
        }
    }

    pub(crate) fn same_source(&self, other: &Self) -> bool {
        self.epoch == other.epoch
            && match (&self.current, &other.current) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
    }
}

#[derive(Debug, Default)]
enum Observation {
    #[default]
    Unbound,
    Pending(Arc<OnceLock<TransportOrigin>>),
    Transport(TransportOrigin),
    Session(TransportOrigin),
}

/// Progress of one routed exchange toward a usable transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPhase {
    /// The exchange is opening or waiting for a new TCP or TLS transport.
    Connecting,
    /// The exchange holds a session, or waits on an established transport.
    Connected,
}

/// Transport identity and progress captured for one routed exchange.
#[derive(Debug, Clone)]
pub struct ObservedTransport {
    /// The originating transport identity used to fence outcome reports.
    pub origin: TransportOrigin,
    /// Whether the exchange was still setting up its transport.
    pub phase: TransportPhase,
}

/// Captures the session, connection attempt, or failed transport for one routed exchange.
///
/// Setup waiters share an attempt stamp. A created session seals its origin
/// before any request is transmitted.
#[derive(Debug, Clone, Default)]
pub(crate) struct TransportObservation {
    state: Arc<Mutex<Observation>>,
}

impl TransportObservation {
    /// Returns the captured transport origin and phase, when observed.
    #[must_use]
    pub(crate) fn observed(&self) -> Option<ObservedTransport> {
        match &*self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Observation::Unbound => None,
            Observation::Pending(origin) => origin.get().cloned().map(|origin| ObservedTransport {
                origin,
                phase: TransportPhase::Connecting,
            }),
            Observation::Transport(origin) | Observation::Session(origin) => {
                Some(ObservedTransport {
                    origin: origin.clone(),
                    phase: TransportPhase::Connected,
                })
            }
        }
    }

    pub(crate) fn pending(&self, origin: Arc<OnceLock<TransportOrigin>>) -> anyhow::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        anyhow::ensure!(
            !matches!(*state, Observation::Session(_)),
            "Transport observation is already bound to a session"
        );
        *state = Observation::Pending(origin);
        Ok(())
    }

    /// Records that a dedicated transport is being opened for this exchange.
    ///
    /// Dedicated sessions do not share a transport, so the origin carries no epoch.
    pub(crate) fn connecting_dedicated(&self) -> anyhow::Result<()> {
        self.pending(Arc::new(OnceLock::from(TransportOrigin::fixed(None))))
    }

    pub(crate) fn transport(&self, origin: TransportOrigin) -> anyhow::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        anyhow::ensure!(
            !matches!(*state, Observation::Session(_)),
            "Transport observation is already bound to a session"
        );
        *state = Observation::Transport(origin);
        Ok(())
    }

    pub(crate) fn session(&self, origin: TransportOrigin) -> anyhow::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Observation::Session(previous) = &*state {
            anyhow::ensure!(
                previous.same_source(&origin),
                "Transport observation cannot be rebound to a different session transport"
            );
        } else {
            *state = Observation::Session(origin);
        }
        Ok(())
    }
}

/// Locks source trackers in address order so multi-endpoint completion cannot invert locks.
pub(crate) fn with_current_origins<Output>(
    origins: &[TransportOrigin],
    action: impl FnOnce(&[bool]) -> Output,
) -> Output {
    let mut trackers = origins
        .iter()
        .filter_map(|origin| origin.current.clone())
        .collect::<Vec<_>>();
    trackers.sort_by_key(Arc::as_ptr);
    trackers.dedup_by(|left, right| Arc::ptr_eq(left, right));
    let guards = trackers
        .iter()
        .map(|tracker| {
            tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        })
        .collect::<Vec<_>>();
    let current = origins
        .iter()
        .map(|origin| match &origin.current {
            None => true,
            Some(source) => trackers.iter().zip(&guards).any(|(tracker, guard)| {
                Arc::ptr_eq(tracker, source) && Some(guard.epoch) == origin.epoch
            }),
        })
        .collect::<Vec<_>>();
    action(&current)
}
