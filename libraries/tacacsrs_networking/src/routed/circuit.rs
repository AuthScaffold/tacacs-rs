//! Per-endpoint operation circuit state.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

#[derive(Debug, Default)]
struct CircuitState {
    revision: u64,
    opened_at: Option<Instant>,
    recovery_trial_active: bool,
}

/// Circuit state shared by callers of one endpoint operation.
#[derive(Debug, Default)]
pub(super) struct OperationCircuit {
    state: Mutex<CircuitState>,
    changed: tokio::sync::Notify,
}

pub(super) struct CircuitSnapshot {
    pub(super) revision: u64,
    pub(super) on_hold: bool,
    pub(super) trial_in_progress: bool,
    pub(super) recovery_eligible_in: Option<Duration>,
}

impl OperationCircuit {
    pub(super) fn snapshot(&self, now: Instant, interval: Duration) -> CircuitSnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        CircuitSnapshot {
            revision: state.revision,
            on_hold: state.opened_at.is_some(),
            trial_in_progress: state.recovery_trial_active,
            recovery_eligible_in: state
                .opened_at
                .map(|at| interval.saturating_sub(now.saturating_duration_since(at))),
        }
    }

    pub(super) fn trial_changed(&self) -> tokio::sync::futures::Notified<'_> {
        self.changed.notified()
    }

    pub(super) fn trial_active(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recovery_trial_active
    }

    pub(super) fn is_open(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .opened_at
            .is_some()
    }

    #[cfg(test)]
    pub(super) fn open(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.opened_at = Some(Instant::now());
        state.recovery_trial_active = false;
        state.revision = state.revision.wrapping_add(1);
        self.changed.notify_waiters();
    }

    /// Returns the current revision, which changes on every open or close.
    pub(super) fn revision(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .revision
    }

    /// Opens the circuit if no other outcome changed it after `revision`.
    ///
    /// An already open circuit restarts its recovery interval.
    pub(super) fn open_if_unchanged(&self, revision: u64) -> bool {
        self.open_at_revision(revision, true)
    }

    /// A settled setup timeout cannot overwrite a recovery request that started while it waited.
    pub(super) fn open_after_setup_if_unchanged(&self, revision: u64) -> bool {
        self.open_at_revision(revision, false)
    }

    fn open_at_revision(&self, revision: u64, allow_active_trial: bool) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision || (!allow_active_trial && state.recovery_trial_active) {
            return false;
        }
        state.opened_at = Some(Instant::now());
        state.recovery_trial_active = false;
        state.revision = state.revision.wrapping_add(1);
        self.changed.notify_waiters();
        true
    }

    fn resolve_recovery(&self, revision: u64, succeeded: Option<bool>) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision || !state.recovery_trial_active {
            return false;
        }
        match succeeded {
            Some(true) => state.opened_at = None,
            Some(false) => state.opened_at = Some(Instant::now()),
            None => {}
        }
        state.recovery_trial_active = false;
        state.revision = state.revision.wrapping_add(1);
        self.changed.notify_waiters();
        true
    }

    fn release_recovery(&self, revision: u64) -> Option<u64> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision || !state.recovery_trial_active {
            return None;
        }
        state.recovery_trial_active = false;
        state.revision = state.revision.wrapping_add(1);
        self.changed.notify_waiters();
        Some(state.revision)
    }

    fn resolve_released_recovery(&self, revision: u64, succeeded: bool) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision || state.recovery_trial_active || state.opened_at.is_none() {
            return false;
        }
        state.opened_at = if succeeded {
            None
        } else {
            Some(Instant::now())
        };
        state.revision = state.revision.wrapping_add(1);
        self.changed.notify_waiters();
        true
    }

    pub(super) fn try_begin_recovery(
        self: &Arc<Self>,
        recovery_interval: Duration,
    ) -> Option<RecoveryPermit> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let opened_at = state.opened_at?;
        if state.recovery_trial_active || opened_at.elapsed() < recovery_interval {
            return None;
        }
        state.recovery_trial_active = true;
        Some(RecoveryPermit {
            circuit: Arc::clone(self),
            revision: state.revision,
        })
    }
}

/// Lease that limits a half-open circuit to one real recovery request.
pub(super) struct RecoveryPermit {
    circuit: Arc<OperationCircuit>,
    revision: u64,
}

impl RecoveryPermit {
    pub(super) fn release(self) -> Option<ReleasedRecoveryPermit> {
        let revision = self.circuit.release_recovery(self.revision)?;
        Some(ReleasedRecoveryPermit {
            circuit: Arc::clone(&self.circuit),
            revision,
        })
    }

    pub(super) fn succeed(&self) -> bool {
        self.circuit.resolve_recovery(self.revision, Some(true))
    }

    pub(super) fn fail(&self) {
        self.circuit.resolve_recovery(self.revision, Some(false));
    }
}

/// Fenced completion rights after a challenge releases trial admission.
pub(super) struct ReleasedRecoveryPermit {
    circuit: Arc<OperationCircuit>,
    revision: u64,
}

impl ReleasedRecoveryPermit {
    pub(super) const fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn succeed(&self) -> bool {
        self.circuit.resolve_released_recovery(self.revision, true)
    }

    pub(super) fn fail(&self) {
        self.circuit.resolve_released_recovery(self.revision, false);
    }
}

impl Drop for RecoveryPermit {
    fn drop(&mut self) {
        self.circuit.resolve_recovery(self.revision, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn deferred_setup_timeout_does_not_supersede_an_active_recovery_trial() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        let revision = circuit.revision();
        let trial = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        assert!(!circuit.open_after_setup_if_unchanged(revision));
        assert!(trial.succeed());
        assert!(!circuit.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_success_cannot_close_a_newer_failure() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        let stale = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        circuit.open();
        let current = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        stale.succeed();
        assert!(circuit.is_open());
        assert!(circuit.try_begin_recovery(Duration::ZERO).is_none());
        current.succeed();
        assert!(!circuit.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_failure_or_drop_cannot_release_a_newer_trial() {
        for fail in [false, true] {
            let circuit = Arc::new(OperationCircuit::default());
            circuit.open();
            let stale = circuit.try_begin_recovery(Duration::ZERO).unwrap();
            circuit.open();
            let current = circuit.try_begin_recovery(Duration::ZERO).unwrap();
            if fail {
                stale.fail();
            }
            drop(stale);
            assert!(circuit.try_begin_recovery(Duration::ZERO).is_none());
            current.succeed();
            assert!(!circuit.is_open());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_recovery_trial_starts_after_the_interval() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();

        assert!(circuit.try_begin_recovery(Duration::from_secs(5)).is_none());
        tokio::time::advance(Duration::from_secs(5)).await;

        let permit = circuit
            .try_begin_recovery(Duration::from_secs(5))
            .expect("one recovery trial");
        assert!(circuit.try_begin_recovery(Duration::from_secs(5)).is_none());
        permit.succeed();
        assert!(!circuit.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_recovery_permit_allows_another_trial() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        tokio::time::advance(Duration::from_secs(1)).await;

        drop(
            circuit
                .try_begin_recovery(Duration::from_secs(1))
                .expect("first trial"),
        );
        assert!(circuit.try_begin_recovery(Duration::from_secs(1)).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn released_recovery_trial_allows_another_trial_without_clearing_open_state() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        let recovery = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        let released = recovery.release().expect("the active trial is released");

        assert!(circuit.is_open());
        assert!(!circuit.trial_active());
        let next = circuit
            .try_begin_recovery(Duration::ZERO)
            .expect("another request can claim the recovery trial");
        assert!(circuit.trial_active());
        assert!(!released.succeed(), "an old completion cannot close a new trial");
        drop(next);
        assert!(circuit.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn released_recovery_trial_can_complete_if_no_new_trial_started() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        let released = circuit
            .try_begin_recovery(Duration::ZERO)
            .unwrap()
            .release()
            .expect("the active trial is released");

        assert!(released.succeed());
        assert!(!circuit.is_open());
    }
}
