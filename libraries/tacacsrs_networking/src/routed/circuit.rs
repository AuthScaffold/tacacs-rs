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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CircuitOpenOutcome {
    StaleRevision,
    Opened,
    HoldExtended,
}

impl CircuitOpenOutcome {
    pub(super) const fn changed(self) -> bool {
        !matches!(self, Self::StaleRevision)
    }

    pub(super) const fn should_log_open(self) -> bool {
        matches!(self, Self::Opened)
    }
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

    pub(super) fn open(&self) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let newly_opened = state.opened_at.is_none();
        self.open_locked(&mut state);
        newly_opened
    }

    pub(super) fn revision(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .revision
    }

    /// Opens the circuit if no other outcome changed it after `revision`.
    ///
    /// An already open circuit, including an active or challenge-released
    /// recovery trial at `revision`, restarts its recovery interval. Returns
    /// [`CircuitOpenOutcome::Opened`] only for a genuine closed-to-open
    /// transition and [`CircuitOpenOutcome::HoldExtended`] when resetting an
    /// already-open circuit's hold interval.
    pub(super) fn open_if_unchanged(&self, revision: u64) -> CircuitOpenOutcome {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision {
            return CircuitOpenOutcome::StaleRevision;
        }
        let was_closed = state.opened_at.is_none();
        self.open_locked(&mut state);
        if was_closed {
            CircuitOpenOutcome::Opened
        } else {
            CircuitOpenOutcome::HoldExtended
        }
    }

    fn open_locked(&self, state: &mut CircuitState) {
        state.opened_at = Some(Instant::now());
        state.recovery_trial_active = false;
        state.revision = state.revision.wrapping_add(1);
        self.changed.notify_waiters();
    }

    pub(super) fn closed_revision(&self) -> Option<u64> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.opened_at.is_none().then_some(state.revision)
    }

    fn release_trial_admission(&self, revision: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision || !state.recovery_trial_active {
            return;
        }
        state.recovery_trial_active = false;
        self.changed.notify_waiters();
    }

    fn close_trial(&self, revision: u64) -> Option<u64> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision || state.opened_at.is_none() {
            return None;
        }
        state.opened_at = None;
        state.recovery_trial_active = false;
        state.revision = state.revision.wrapping_add(1);
        let closed_revision = state.revision;
        self.changed.notify_waiters();
        Some(closed_revision)
    }

    fn cancel_trial(&self, revision: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.revision != revision || !state.recovery_trial_active {
            return;
        }
        state.recovery_trial_active = false;
        state.revision = state.revision.wrapping_add(1);
        self.changed.notify_waiters();
    }

    pub(super) fn recovery_revision(&self, interval: Duration) -> Option<u64> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (!state.recovery_trial_active && state.opened_at?.elapsed() >= interval)
            .then_some(state.revision)
    }

    pub(super) fn try_begin_recovery(
        self: &Arc<Self>,
        recovery_interval: Duration,
    ) -> Option<RecoveryPermit> {
        let revision = self.recovery_revision(recovery_interval)?;
        self.claim_recovery(revision)
    }

    pub(super) fn claim_recovery(self: &Arc<Self>, revision: u64) -> Option<RecoveryPermit> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.recovery_trial_active || state.opened_at.is_none() || state.revision != revision {
            return None;
        }
        state.revision = state.revision.wrapping_add(1);
        state.recovery_trial_active = true;
        Some(RecoveryPermit {
            circuit: Arc::clone(self),
            revision: state.revision,
            holding_admission: true,
        })
    }
}

/// Fenced recovery-trial token across active admission and intermediate challenges.
pub(super) struct RecoveryPermit {
    circuit: Arc<OperationCircuit>,
    revision: u64,
    holding_admission: bool,
}

impl RecoveryPermit {
    pub(super) const fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn release_admission(&mut self) {
        if self.holding_admission {
            self.holding_admission = false;
            self.circuit.release_trial_admission(self.revision);
        }
    }

    pub(super) fn succeed(mut self) -> Option<u64> {
        self.holding_admission = false;
        self.circuit.close_trial(self.revision)
    }
}

impl Drop for RecoveryPermit {
    fn drop(&mut self) {
        if self.holding_admission {
            self.circuit.cancel_trial(self.revision);
        }
    }
}

#[cfg(test)]
mod recovery_model;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn deferred_setup_timeout_does_not_supersede_an_active_recovery_trial() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        let revision = circuit.revision();
        let trial = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        assert_eq!(circuit.open_if_unchanged(revision), CircuitOpenOutcome::StaleRevision);
        assert_eq!(trial.succeed(), circuit.closed_revision());
        assert!(!circuit.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_success_cannot_close_a_newer_failure() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        let stale = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        circuit.open();
        let current = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        assert!(stale.succeed().is_none());
        assert!(circuit.is_open());
        assert!(circuit.try_begin_recovery(Duration::ZERO).is_none());
        assert_eq!(current.succeed(), circuit.closed_revision());
        assert!(!circuit.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_failure_or_drop_cannot_release_a_newer_trial() {
        for reopen in [false, true] {
            let circuit = Arc::new(OperationCircuit::default());
            circuit.open();
            let stale = circuit.try_begin_recovery(Duration::ZERO).unwrap();
            circuit.open();
            let current = circuit.try_begin_recovery(Duration::ZERO).unwrap();
            if reopen {
                assert_eq!(
                    circuit.open_if_unchanged(stale.revision()),
                    CircuitOpenOutcome::StaleRevision
                );
            }
            drop(stale);
            assert!(circuit.try_begin_recovery(Duration::ZERO).is_none());
            assert_eq!(current.succeed(), circuit.closed_revision());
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
        assert_eq!(permit.succeed(), circuit.closed_revision());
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
        let mut recovery = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        let revision = recovery.revision();
        recovery.release_admission();
        assert_eq!(recovery.revision(), revision);

        assert!(circuit.is_open());
        assert!(!circuit.trial_active());
        let next = circuit
            .try_begin_recovery(Duration::ZERO)
            .expect("another request can claim the recovery trial");
        assert!(circuit.trial_active());
        assert_eq!(circuit.open_if_unchanged(revision), CircuitOpenOutcome::StaleRevision);
        assert!(recovery.succeed().is_none(), "an old completion cannot close a new trial");
        drop(next);
        assert!(circuit.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn released_recovery_trial_can_complete_if_no_new_trial_started() {
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        let mut recovery = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        recovery.release_admission();

        assert_eq!(recovery.succeed(), circuit.closed_revision());
        assert!(!circuit.is_open());
    }

    #[tokio::test(start_paused = true)]
    async fn active_and_released_trials_restart_interval_via_single_open_transition() {
        let interval = Duration::from_secs(10);
        for release_first in [false, true] {
            let circuit = Arc::new(OperationCircuit::default());
            assert_eq!(circuit.open_if_unchanged(circuit.revision()), CircuitOpenOutcome::Opened);
            // Repeated last-resort failures on an already-open circuit extend the hold without
            // reporting another fresh open transition.
            for _ in 0..5 {
                assert_eq!(
                    circuit.open_if_unchanged(circuit.revision()),
                    CircuitOpenOutcome::HoldExtended
                );
            }
            tokio::time::advance(interval).await;

            let mut trial = circuit.try_begin_recovery(interval).unwrap();
            let revision = trial.revision();
            if release_first {
                trial.release_admission();
            }
            assert_eq!(circuit.open_if_unchanged(revision), CircuitOpenOutcome::HoldExtended);
            drop(trial);

            assert!(circuit.is_open());
            assert!(!circuit.trial_active());
            assert!(circuit.try_begin_recovery(interval).is_none());
            tokio::time::advance(interval).await;
            assert!(circuit.try_begin_recovery(interval).is_some());
        }
    }
}
