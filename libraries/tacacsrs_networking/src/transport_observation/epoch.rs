//! Transport generations and the evidence retained after a dial finishes.

use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::time::Instant;

use crate::RequestDeadline;

use super::TransportPhase;

#[derive(Debug, Default)]
struct EpochProgress {
    shared: AtomicBool,
    isolated_member_failure: AtomicBool,
    setup: OnceLock<SetupStamp>,
}

#[derive(Debug)]
struct SetupStamp {
    abandoned_at: OnceLock<Instant>,
    completion: OnceLock<SetupCompletion>,
    deferred: Mutex<Option<Vec<DeferredSetupTimeout>>>,
}

impl Default for SetupStamp {
    fn default() -> Self {
        Self {
            abandoned_at: OnceLock::new(),
            completion: OnceLock::new(),
            deferred: Mutex::new(Some(Vec::new())),
        }
    }
}

struct DeferredSetupTimeout {
    deadline: RequestDeadline,
    report: Box<dyn FnOnce(&TransportOrigin) + Send>,
}

impl std::fmt::Debug for DeferredSetupTimeout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeferredSetupTimeout")
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SetupTimeout {
    Pending,
    Ignored,
    Transport,
    Operation,
}

impl SetupStamp {
    fn timeout_at(&self, deadline: RequestDeadline) -> SetupTimeout {
        let completion = self.completion.get();
        if matches!(completion, Some(SetupCompletion::Failed | SetupCompletion::Expired)) {
            return SetupTimeout::Transport;
        }
        if self
            .abandoned_at
            .get()
            .is_some_and(|at| *at < deadline.expires_at())
        {
            return SetupTimeout::Ignored;
        }
        match completion {
            Some(SetupCompletion::Cancelled) => SetupTimeout::Ignored,
            Some(SetupCompletion::Connected(at)) if *at < deadline.expires_at() => {
                SetupTimeout::Operation
            }
            Some(_) => SetupTimeout::Transport,
            None => SetupTimeout::Pending,
        }
    }
}

#[derive(Debug)]
pub(super) enum SetupCompletion {
    Connected(Instant),
    Failed,
    Expired,
    Cancelled,
}

#[derive(Debug, Default)]
struct EpochState {
    epoch: u64,
    generation_open: bool,
    progress: Arc<EpochProgress>,
}

impl EpochState {
    fn advance(&mut self, open: bool) {
        self.epoch = self.epoch.wrapping_add(1);
        self.generation_open = open;
        self.progress = Arc::default();
    }
}

/// Monotonic transport identities owned by one reconnecting client.
#[derive(Debug, Clone, Default)]
pub struct TransportEpoch {
    current: Arc<Mutex<EpochState>>,
}

impl TransportEpoch {
    fn lock(&self) -> std::sync::MutexGuard<'_, EpochState> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn origin(&self, epoch: u64, progress: Arc<EpochProgress>) -> TransportOrigin {
        TransportOrigin {
            epoch: Some(epoch),
            progress: Some(progress),
            current: Some(Arc::clone(&self.current)),
        }
    }

    fn begin(&self, current: &mut EpochState, preserve: bool) -> TransportOrigin {
        if preserve && current.generation_open {
            return self.origin(current.epoch, Arc::default());
        }
        current.advance(true);
        self.origin(current.epoch, Arc::clone(&current.progress))
    }

    /// Captures a sibling socket identity within the active pool generation, if open.
    ///
    /// Unlike [`Self::advance`], this preserves `current.epoch` so surviving and
    /// draining pool members remain valid in [`TransportOrigin::with_current`], while
    /// allocating an independent [`EpochProgress`] setup stamp for the new socket.
    #[must_use]
    pub(crate) fn sibling_origin(&self) -> Option<TransportOrigin> {
        let current = self.lock();
        current
            .generation_open
            .then(|| self.origin(current.epoch, Arc::default()))
    }

    /// Invalidates the current pool generation without starting a new socket setup.
    pub(crate) fn invalidate(&self) {
        self.lock().advance(false);
    }

    /// Captures the current transport identity without advancing it.
    #[must_use]
    pub fn current_origin(&self) -> TransportOrigin {
        let current = self.lock();
        self.origin(current.epoch, Arc::clone(&current.progress))
    }

    /// Starts a new transport attempt and invalidates earlier origin stamps.
    #[must_use]
    pub fn advance(&self) -> TransportOrigin {
        self.begin(&mut self.lock(), false)
    }

    /// Joins the active un-failed pool generation when draining conversations are still live
    /// on a rotated socket, or advances to a new epoch otherwise.
    pub(crate) fn join_or_advance(
        &self,
        pool_state: impl FnOnce() -> (bool, bool),
    ) -> TransportOrigin {
        let mut current = self.lock();
        let (preserve_draining_epoch, has_recorded_failure) = pool_state();
        self.begin(&mut current, preserve_draining_epoch && !has_recorded_failure)
    }

    /// Joins the active pool generation while draining conversations remain live, or opens a
    /// fresh epoch unless `recorded` names a failure of the current pool generation.
    pub(crate) fn join_or_advance_unless_failed(
        &self,
        preserve_draining_epoch: impl FnOnce() -> bool,
        recorded: impl FnOnce() -> Option<TransportOrigin>,
    ) -> Result<TransportOrigin, TransportOrigin> {
        let mut current = self.lock();
        if let Some(failed) = recorded().filter(|failed| {
            failed.epoch == Some(current.epoch)
                && failed
                    .current
                    .as_ref()
                    .is_some_and(|tracker| Arc::ptr_eq(tracker, &self.current))
        }) {
            return Err(failed);
        }
        Ok(self.begin(&mut current, preserve_draining_epoch()))
    }

    /// Starts a new transport attempt unless `recorded` names a failure of the current one.
    ///
    /// The check and the advance share the epoch lock, so a failure recorded
    /// through [`TransportOrigin::with_current`] cannot be overtaken by a
    /// replacement that a concurrent caller starts. `recorded` runs under the
    /// epoch lock and must not lock this tracker again.
    #[cfg(test)]
    pub(crate) fn advance_unless_failed(
        &self,
        recorded: impl FnOnce() -> Option<TransportOrigin>,
    ) -> Result<TransportOrigin, TransportOrigin> {
        self.join_or_advance_unless_failed(|| false, recorded)
    }
}

/// Immutable originating transport identity, independent of the client's current socket.
#[derive(Debug, Clone)]
pub struct TransportOrigin {
    epoch: Option<u64>,
    current: Option<Arc<Mutex<EpochState>>>,
    progress: Option<Arc<EpochProgress>>,
}

impl TransportOrigin {
    pub(super) fn dedicated() -> Self {
        Self {
            progress: Some(Arc::default()),
            ..Self::fixed(None)
        }
    }

    pub(super) fn inherit_setup(&mut self, started: Option<&Self>) {
        if self.progress.is_none() {
            self.progress = started.and_then(|origin| origin.progress.clone());
        }
    }

    /// Identifies an immutable connector transport, or an unshared session.
    ///
    /// Reconnecting owners must use stamps from [`TransportEpoch`] instead.
    #[must_use]
    pub const fn fixed(shared_epoch: Option<u64>) -> Self {
        Self {
            epoch: shared_epoch,
            current: None,
            progress: None,
        }
    }

    /// Returns the raw pool generation epoch of this origin, regardless of single-connect confirmation.
    #[must_use]
    pub(crate) const fn raw_epoch(&self) -> Option<u64> {
        self.epoch
    }

    /// Returns the originating shared epoch, excluding unshared sessions.
    #[must_use]
    pub fn shared_epoch(&self) -> Option<u64> {
        self.epoch.filter(|_| {
            self.progress
                .as_ref()
                .is_none_or(|progress| progress.shared.load(Ordering::Acquire))
        })
    }

    /// Marks this originating transport as successfully negotiated for sharing.
    pub fn confirm_shared(&self) {
        if let Some(progress) = &self.progress {
            progress.shared.store(true, Ordering::Release);
        }
    }

    /// Marks that this pooled socket failed while at least one healthy sibling remained in the pool.
    pub(crate) fn mark_isolated_member_failure(&self) {
        if let Some(progress) = &self.progress {
            progress
                .isolated_member_failure
                .store(true, Ordering::Release);
        }
    }

    /// Reports whether this origin belongs to a pooled member whose failure was isolated by siblings.
    #[must_use]
    pub(crate) fn is_isolated_member_failure(&self) -> bool {
        self.progress
            .as_ref()
            .is_some_and(|progress| progress.isolated_member_failure.load(Ordering::Acquire))
    }

    pub(super) fn completion(&self) -> Option<&SetupCompletion> {
        self.setup_stamp()?.completion.get()
    }

    fn setup_stamp(&self) -> Option<&SetupStamp> {
        self.progress.as_ref()?.setup.get()
    }

    #[cfg(test)]
    pub(crate) fn has_setup_stamp(&self) -> bool {
        self.setup_stamp().is_some()
    }

    pub(super) fn begin_setup(&self) {
        if let Some(progress) = &self.progress {
            let _ = progress.setup.set(SetupStamp::default());
        }
    }

    pub(super) fn abandon_setup(&self, at: Instant) {
        if let Some(stamp) = self
            .setup_stamp()
            .filter(|stamp| stamp.completion.get().is_none())
        {
            let _ = stamp.abandoned_at.set(at);
        }
    }

    pub(super) fn complete(&self, result: SetupCompletion) {
        if let Some(stamp) = self.setup_stamp() {
            let connected = matches!(result, SetupCompletion::Connected(_));
            let mut deferred = stamp
                .deferred
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if stamp.completion.set(result).is_ok() && !connected {
                deferred.take();
            }
        }
    }

    pub(crate) fn connected_at(&self) -> Option<Instant> {
        match self.completion()? {
            SetupCompletion::Connected(at) => Some(*at),
            _ => None,
        }
    }

    pub(crate) fn setup_expired(&self) -> bool {
        matches!(self.completion(), Some(SetupCompletion::Expired))
    }

    pub(crate) fn setup_failed(&self) -> bool {
        matches!(self.completion(), Some(SetupCompletion::Failed | SetupCompletion::Expired))
    }

    pub(crate) fn setup_timeout_at(&self, deadline: RequestDeadline) -> Option<SetupTimeout> {
        self.setup_stamp().map(|stamp| stamp.timeout_at(deadline))
    }

    pub(crate) fn defer_setup_timeout(
        &self,
        deadline: RequestDeadline,
        report: impl FnOnce(&Self) + Send + 'static,
    ) {
        let Some(stamp) = self.setup_stamp() else {
            return;
        };
        let mut deferred = stamp
            .deferred
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let outcome = stamp.timeout_at(deadline);
        if matches!(outcome, SetupTimeout::Pending | SetupTimeout::Operation) {
            if let Some(deferred) = &mut *deferred {
                deferred.push(DeferredSetupTimeout {
                    deadline,
                    report: Box::new(report),
                });
                return;
            }
        }
        drop(deferred);
        if outcome == SetupTimeout::Operation {
            report(self);
        }
    }

    pub(super) fn settle_setup_timeouts(&self) {
        let Some(stamp) = self.setup_stamp() else {
            return;
        };
        let deferred = stamp
            .deferred
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        for timeout in deferred.into_iter().flatten() {
            if stamp.timeout_at(timeout.deadline) == SetupTimeout::Operation {
                (timeout.report)(self);
            }
        }
    }

    pub(crate) fn setup_phase(&self) -> TransportPhase {
        match self.completion() {
            Some(SetupCompletion::Connected(_)) => TransportPhase::Connected,
            Some(SetupCompletion::Cancelled) => TransportPhase::Abandoned,
            None if self
                .setup_stamp()
                .is_some_and(|stamp| stamp.abandoned_at.get().is_some()) =>
            {
                TransportPhase::Abandoned
            }
            _ => TransportPhase::Connecting,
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
            && match (&self.progress, &other.progress) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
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
