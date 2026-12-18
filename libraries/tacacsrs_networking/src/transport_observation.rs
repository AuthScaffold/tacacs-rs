//! Session-origin observations that remain fenced across an owner's reconnects.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::{DeadlineElapsed, ExchangeDeadline, RequestDeadline};
use crate::single_connect::SharedConnectionCache;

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
enum SetupCompletion {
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

/// Monotonic transport identities owned by one reconnecting client.
#[derive(Debug, Clone, Default)]
pub struct TransportEpoch {
    current: Arc<Mutex<EpochState>>,
}

impl TransportEpoch {
    /// Captures a sibling socket identity within the active pool generation, if open.
    ///
    /// Unlike [`Self::advance`], this preserves `current.epoch` so surviving and
    /// draining pool members remain valid in [`TransportOrigin::with_current`], while
    /// allocating an independent [`EpochProgress`] setup stamp for the new socket.
    #[must_use]
    pub(crate) fn sibling_origin(&self) -> Option<TransportOrigin> {
        let current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !current.generation_open {
            return None;
        }
        Some(TransportOrigin {
            epoch: Some(current.epoch),
            progress: Some(Arc::default()),
            current: Some(Arc::clone(&self.current)),
        })
    }

    /// Invalidates the current pool generation without starting a new socket setup.
    pub(crate) fn invalidate(&self) {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current.epoch = current.epoch.wrapping_add(1);
        current.generation_open = false;
        current.progress = Arc::default();
    }

    /// Captures the current transport identity without advancing it.
    #[must_use]
    pub fn current_origin(&self) -> TransportOrigin {
        let current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TransportOrigin {
            epoch: Some(current.epoch),
            progress: Some(Arc::clone(&current.progress)),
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
        current.generation_open = true;
        current.progress = Arc::default();
        TransportOrigin {
            epoch: Some(current.epoch),
            progress: Some(Arc::clone(&current.progress)),
            current: Some(Arc::clone(&self.current)),
        }
    }

    /// Joins the active un-failed pool generation when draining conversations are still live
    /// on a rotated socket, or advances to a new epoch otherwise.
    pub(crate) fn join_or_advance(
        &self,
        pool_state: impl FnOnce() -> (bool, bool),
    ) -> TransportOrigin {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (preserve_draining_epoch, has_recorded_failure) = pool_state();
        if !preserve_draining_epoch || !current.generation_open || has_recorded_failure {
            current.epoch = current.epoch.wrapping_add(1);
            current.generation_open = true;
            current.progress = Arc::default();
            TransportOrigin {
                epoch: Some(current.epoch),
                progress: Some(Arc::clone(&current.progress)),
                current: Some(Arc::clone(&self.current)),
            }
        } else {
            TransportOrigin {
                epoch: Some(current.epoch),
                progress: Some(Arc::default()),
                current: Some(Arc::clone(&self.current)),
            }
        }
    }

    /// Joins the active pool generation while draining conversations remain live, or opens a
    /// fresh epoch unless `recorded` names a failure of the current pool generation.
    pub(crate) fn join_or_advance_unless_failed(
        &self,
        preserve_draining_epoch: impl FnOnce() -> bool,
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
        if !preserve_draining_epoch() || !current.generation_open {
            current.epoch = current.epoch.wrapping_add(1);
            current.generation_open = true;
            current.progress = Arc::default();
            Ok(TransportOrigin {
                epoch: Some(current.epoch),
                progress: Some(Arc::clone(&current.progress)),
                current: Some(Arc::clone(&self.current)),
            })
        } else {
            Ok(TransportOrigin {
                epoch: Some(current.epoch),
                progress: Some(Arc::default()),
                current: Some(Arc::clone(&self.current)),
            })
        }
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
        current.generation_open = true;
        current.progress = Arc::default();
        Ok(TransportOrigin {
            epoch: Some(current.epoch),
            progress: Some(Arc::clone(&current.progress)),
            current: Some(Arc::clone(&self.current)),
        })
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

    fn completion(&self) -> Option<&SetupCompletion> {
        self.setup_stamp()?.completion.get()
    }

    fn setup_stamp(&self) -> Option<&SetupStamp> {
        self.progress.as_ref()?.setup.get()
    }

    #[cfg(test)]
    pub(crate) fn has_setup_stamp(&self) -> bool {
        self.setup_stamp().is_some()
    }

    fn begin_setup(&self) {
        if let Some(progress) = &self.progress {
            let _ = progress.setup.set(SetupStamp::default());
        }
    }

    fn abandon_setup(&self, at: Instant) {
        if let Some(stamp) = self
            .setup_stamp()
            .filter(|stamp| stamp.completion.get().is_none())
        {
            let _ = stamp.abandoned_at.set(at);
        }
    }

    fn complete(&self, result: SetupCompletion) {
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

    fn settle_setup_timeouts(&self) {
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

/// Store the earliest group inline. A single follower or a burst sharing
/// one deadline needs no tree allocation.
#[derive(Debug, Default)]
struct FollowerDeadlines {
    earliest: Option<(Instant, usize)>,
    later: BTreeMap<Instant, usize>,
}

impl FollowerDeadlines {
    fn insert(&mut self, deadline: Instant) {
        match &mut self.earliest {
            None => self.earliest = Some((deadline, 1)),
            Some((at, count)) if *at == deadline => *count += 1,
            Some(first) if deadline < first.0 => {
                let (at, count) = std::mem::replace(first, (deadline, 1));
                self.later.insert(at, count);
            }
            Some(_) => *self.later.entry(deadline).or_default() += 1,
        }
    }

    fn remove(&mut self, deadline: Instant) {
        if let Some((at, count)) = &mut self.earliest {
            if *at == deadline {
                *count -= 1;
                if *count == 0 {
                    self.earliest = self.later.pop_first();
                }
                return;
            }
        }
        if let std::collections::btree_map::Entry::Occupied(mut entry) = self.later.entry(deadline)
        {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

#[derive(Debug, Default)]
struct SetupState {
    server_deadlines: FollowerDeadlines,
    polling: bool,
    abandoned_at: Option<Instant>,
    pending_expiry: Option<Instant>,
    release_requested: bool,
    released: bool,
}

pub(crate) type PendingConnect = Mutex<Option<Arc<SetupProgress>>>;

/// Arbitrates setup completion, timeout, and cancellation before the dial slot is released.
#[derive(Debug, Default)]
pub(crate) struct SetupProgress {
    origin: OnceLock<TransportOrigin>,
    cache: Weak<SharedConnectionCache>,
    pending: Weak<PendingConnect>,
    owner_deadline: Option<ExchangeDeadline>,
    state: Mutex<SetupState>,
    changed: Notify,
}

impl SetupProgress {
    pub(crate) fn shared(
        cache: &Arc<SharedConnectionCache>,
        pending: &Arc<PendingConnect>,
        owner_deadline: Option<ExchangeDeadline>,
    ) -> Self {
        Self {
            cache: Arc::downgrade(cache),
            pending: Arc::downgrade(pending),
            owner_deadline,
            ..Self::default()
        }
    }

    pub(crate) fn dedicated(
        owner_deadline: Option<ExchangeDeadline>,
        cache: Option<&Arc<SharedConnectionCache>>,
    ) -> Self {
        let origin = TransportOrigin {
            progress: Some(Arc::default()),
            ..TransportOrigin::fixed(None)
        };
        origin.begin_setup();
        Self {
            origin: OnceLock::from(origin),
            cache: cache.map(Arc::downgrade).unwrap_or_default(),
            owner_deadline,
            ..Self::default()
        }
    }

    pub(crate) fn sibling(
        origin: TransportOrigin,
        owner_deadline: Option<ExchangeDeadline>,
    ) -> Self {
        origin.begin_setup();
        Self {
            origin: OnceLock::from(origin),
            owner_deadline,
            ..Self::default()
        }
    }

    pub(crate) fn start(&self, origin: TransportOrigin) -> anyhow::Result<()> {
        origin.begin_setup();
        self.origin
            .set(origin)
            .map_err(|_| anyhow::anyhow!("A connection attempt already has a transport origin"))
    }

    pub(crate) fn origin(&self) -> Option<&TransportOrigin> {
        self.origin.get()
    }

    pub(crate) fn deadline(&self) -> Option<RequestDeadline> {
        self.owner_deadline.map(ExchangeDeadline::deadline)
    }

    pub(crate) const fn exchange_deadline(&self) -> Option<ExchangeDeadline> {
        self.owner_deadline
    }

    fn completion(&self) -> Option<&SetupCompletion> {
        self.origin()?.completion()
    }

    fn complete(&self, result: SetupCompletion) {
        if let Some(origin) = self.origin().filter(|origin| origin.completion().is_none()) {
            if matches!(result, SetupCompletion::Failed | SetupCompletion::Expired) {
                if let Some(cache) = self.cache.upgrade() {
                    cache.record_setup_failure(origin);
                }
            }
            origin.complete(result);
            self.wake_waiters();
        }
    }

    fn due_expiry(&self, state: &SetupState, now: Instant) -> Option<Instant> {
        self.owner_deadline
            .and_then(ExchangeDeadline::server_deadline)
            .map(RequestDeadline::expires_at)
            .into_iter()
            .chain(state.pending_expiry)
            .chain(state.server_deadlines.earliest.map(|(at, _)| at))
            .min()
            .filter(|deadline| {
                *deadline <= now
                    && state
                        .abandoned_at
                        .is_none_or(|abandoned| *deadline <= abandoned)
            })
    }

    fn observe_expiry(&self, state: &mut SetupState, now: Instant, open: bool) {
        if !open {
            self.complete(SetupCompletion::Cancelled);
        } else if let Some(expiry) = self.due_expiry(state, now) {
            if state.polling {
                // The expired waiter can leave before the live poll publishes its result.
                state.pending_expiry = Some(expiry);
            } else {
                self.complete(SetupCompletion::Expired);
            }
        }
    }

    fn observe_deadline<'a>(
        &'a self,
        deadline: Option<ExchangeDeadline>,
        is_open: impl Fn() -> bool + Send + 'a,
    ) -> anyhow::Result<impl Drop + 'a> {
        let server_deadline = deadline
            .and_then(ExchangeDeadline::server_deadline)
            .filter(|waiter| {
                self.deadline()
                    .is_none_or(|owner| waiter.expires_at() <= owner.expires_at())
            })
            .map(RequestDeadline::expires_at);
        if let Some(server_deadline) = server_deadline {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if Instant::now() >= server_deadline {
                return Err(DeadlineElapsed::server().into());
            }
            if !state.released
                && self.completion().is_none()
                && state
                    .abandoned_at
                    .is_none_or(|abandoned| server_deadline <= abandoned)
            {
                state.server_deadlines.insert(server_deadline);
            } else {
                return Ok(SetupDeadline {
                    setup: self,
                    deadline: None,
                    is_open,
                });
            }
        } else if let Some(deadline) = deadline {
            deadline.check()?;
        }
        Ok(SetupDeadline {
            setup: self,
            deadline: server_deadline,
            is_open,
        })
    }

    pub(crate) fn wake_waiters(&self) {
        self.changed.notify_waiters();
    }

    pub(crate) async fn wait_released(&self) {
        loop {
            let changed = self.changed.notified();
            if self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .released
            {
                return;
            }
            changed.await;
        }
    }

    pub(crate) fn cancel(&self, open: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.request_cancel(&mut state, open);
    }

    pub(crate) fn release(&self, open: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.release_requested = true;
        self.request_cancel(&mut state, open);
        self.release_if_idle(&mut state);
    }

    fn request_cancel(&self, state: &mut SetupState, open: bool) {
        let now = Instant::now();
        let abandoned_at = self
            .deadline()
            .map_or(now, |deadline| now.min(deadline.expires_at()));
        self.mark_abandoned(state, abandoned_at);
        self.observe_expiry(state, now, open);
        if !state.polling {
            self.complete(SetupCompletion::Cancelled);
        }
    }

    fn mark_abandoned(&self, state: &mut SetupState, at: Instant) {
        let abandoned_at = *state.abandoned_at.get_or_insert(at);
        if let Some(origin) = self.origin() {
            origin.abandon_setup(abandoned_at);
        }
    }

    fn release_if_idle(&self, state: &mut SetupState) {
        if state.polling || !state.release_requested || state.released {
            return;
        }
        if let Some(pending) = self.pending.upgrade() {
            let mut slot = pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot
                .as_ref()
                .is_some_and(|current| std::ptr::eq(current.as_ref(), self))
            {
                *slot = None;
            }
        }
        state.released = true;
        state.server_deadlines = FollowerDeadlines::default();
        self.wake_waiters();
    }

    fn check_poll(&self, state: &SetupState, now: Instant, open: bool) -> anyhow::Result<()> {
        if !open {
            self.complete(SetupCompletion::Cancelled);
        } else if self.due_expiry(state, now).is_some() {
            self.complete(SetupCompletion::Expired);
        }
        if matches!(self.completion(), Some(SetupCompletion::Expired)) {
            return Err(DeadlineElapsed::server().into());
        }
        if matches!(self.completion(), Some(SetupCompletion::Cancelled)) {
            return Err(SetupCancelled.into());
        }
        if self
            .deadline()
            .is_some_and(|deadline| now >= deadline.expires_at())
        {
            self.complete(SetupCompletion::Cancelled);
            let elapsed = self
                .owner_deadline
                .map_or_else(DeadlineElapsed::caller, ExchangeDeadline::elapsed);
            return Err(elapsed.into());
        }
        Ok(())
    }

    fn begin_poll(&self, open: bool) -> anyhow::Result<SetupPollGuard<'_>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.check_poll(&state, Instant::now(), open)?;
        state.polling = true;
        Ok(SetupPollGuard {
            setup: self,
            finished: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn hold_ready_poll(&self) -> impl FnOnce(Instant) + '_ {
        let poll = self.begin_poll(true).unwrap();
        move |completed_at| {
            assert!(matches!(
                poll.finish(Poll::Ready(Ok(())), completed_at, true),
                Poll::Ready(Ok(()))
            ));
        }
    }

    pub(crate) fn poll<Output>(
        &self,
        is_open: impl Fn() -> bool,
        poll_transport: impl FnOnce() -> Poll<anyhow::Result<Output>>,
    ) -> Poll<anyhow::Result<Output>> {
        // A host callback may block inside a transport poll. Cancellation
        // records intent and returns; the live poll retains the slot until it
        // publishes its result or confirms there is no result.
        let poll = self.begin_poll(is_open())?;
        let result = poll_transport();
        let completed_at = Instant::now();
        poll.finish(result, completed_at, is_open())
    }

    pub(crate) async fn wait_for_expiry(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if matches!(self.completion(), Some(SetupCompletion::Expired)) {
                return;
            }
            changed.await;
        }
    }

    pub(crate) async fn wait(
        &self,
        is_open: impl Fn() -> bool + Send + Sync,
        deadline: Option<ExchangeDeadline>,
        on_join: impl FnOnce() -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let _deadline = self.observe_deadline(deadline, &is_open)?;
        on_join()?;
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            anyhow::ensure!(is_open(), SetupCancelled);
            {
                let state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match self.completion() {
                    Some(SetupCompletion::Failed) => {
                        anyhow::bail!("The pending TACACS+ connection setup failed");
                    }
                    Some(SetupCompletion::Expired) => {
                        return Err(DeadlineElapsed::server().into());
                    }
                    _ if state.released => return Ok(()),
                    _ => {}
                }
            }
            match deadline {
                Some(deadline) => deadline.run(changed).await?,
                None => changed.await,
            }
        }
    }
}

struct SetupPollGuard<'setup> {
    setup: &'setup SetupProgress,
    finished: bool,
}

impl SetupPollGuard<'_> {
    fn finish<Output>(
        mut self,
        result: Poll<anyhow::Result<Output>>,
        completed_at: Instant,
        open: bool,
    ) -> Poll<anyhow::Result<Output>> {
        let mut state = self
            .setup
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Expiry is provisional while the poll owns the slot. A ready result
        // uses the time it returned, even if expiry was noticed before publication.
        let now = Instant::now();
        if let Some(deadline) = self
            .setup
            .deadline()
            .filter(|deadline| now >= deadline.expires_at())
        {
            // The owner can no longer adopt the transport, even if the timer
            // has not yet dropped its setup request.
            self.setup.mark_abandoned(&mut state, deadline.expires_at());
        }
        let checked_at = if result.is_ready() {
            completed_at
        } else {
            now
        };
        let outcome = self
            .setup
            .check_poll(&state, checked_at, open)
            .and_then(|()| {
                match &result {
                    Poll::Ready(Err(_)) => self.setup.complete(SetupCompletion::Failed),
                    Poll::Ready(Ok(_))
                        if state
                            .abandoned_at
                            .is_none_or(|abandoned| completed_at < abandoned) =>
                    {
                        self.setup
                            .complete(SetupCompletion::Connected(completed_at));
                    }
                    _ if state.abandoned_at.is_some() => {
                        self.setup.complete(SetupCompletion::Cancelled);
                        return Err(SetupCancelled.into());
                    }
                    _ => {}
                }
                Ok(())
            });
        if matches!(self.setup.completion(), Some(SetupCompletion::Connected(_))) {
            // Routing callbacks must not run under the setup locks. A shared
            // dial still owns its slot until these captured observations settle.
            drop(state);
            if let Some(origin) = self.setup.origin() {
                origin.settle_setup_timeouts();
            }
            state = self
                .setup
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        state.polling = false;
        self.setup.release_if_idle(&mut state);
        self.finished = true;
        drop(state);
        outcome?;
        result
    }
}

impl Drop for SetupPollGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut state = self
            .setup
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.setup.complete(SetupCompletion::Cancelled);
        state.polling = false;
        self.setup.release_if_idle(&mut state);
    }
}

struct SetupDeadline<'setup, Open: Fn() -> bool> {
    setup: &'setup SetupProgress,
    deadline: Option<Instant>,
    is_open: Open,
}

impl<Open: Fn() -> bool> Drop for SetupDeadline<'_, Open> {
    fn drop(&mut self) {
        if let Some(deadline) = self.deadline {
            // A terminal setup cannot acquire a new timeout. The owner clears
            // the whole index on release, even if followers outlive the dial.
            if self.setup.completion().is_some() {
                return;
            }
            let open = (self.is_open)();
            let mut state = self
                .setup
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.setup.observe_expiry(&mut state, Instant::now(), open);
            state.server_deadlines.remove(deadline);
        }
    }
}

#[derive(Debug)]
pub(crate) struct SetupCancelled;

impl std::fmt::Display for SetupCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TACACS+ connection setup was cancelled")
    }
}

impl std::error::Error for SetupCancelled {}

#[derive(Debug, Default)]
enum Observation {
    #[default]
    Unbound,
    Pending(Arc<SetupProgress>),
    Transport(TransportOrigin),
    Reserved(TransportOrigin),
    Session(TransportOrigin),
    Unsent(TransportOrigin),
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
    /// Unseals an attempt only when its result proves no request was transmitted.
    pub(crate) fn retry_not_sent(&self, failure: &crate::FixedExchangeError) {
        if failure.transmission_state() == crate::TransmissionState::NotSent {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Observation::Reserved(origin)
            | Observation::Session(origin)
            | Observation::Unsent(origin) = &*state
            {
                *state = Observation::Transport(origin.clone());
            }
        }
    }

    /// Returns the captured transport origin and phase, when observed.
    #[must_use]
    pub(crate) fn observed(&self) -> Option<ObservedTransport> {
        match &*self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Observation::Unbound => None,
            Observation::Pending(setup) => {
                setup.origin().cloned().map(|origin| ObservedTransport {
                    phase: origin.setup_phase(),
                    origin,
                })
            }
            Observation::Transport(origin) | Observation::Reserved(origin) => {
                Some(ObservedTransport {
                    origin: origin.clone(),
                    phase: TransportPhase::Connected,
                })
            }
            Observation::Session(origin) => Some(ObservedTransport {
                origin: origin.clone(),
                phase: TransportPhase::Session,
            }),
            Observation::Unsent(origin) => Some(ObservedTransport {
                origin: origin.clone(),
                phase: TransportPhase::Unsent,
            }),
        }
    }

    pub(crate) fn awaiting_submission(&self) -> bool {
        matches!(
            *self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Observation::Reserved(_)
        )
    }

    /// A reservation seals the transport identity before packet submission begins.
    pub(crate) fn submitted(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Observation::Reserved(origin) = &*state {
            *state = Observation::Session(origin.clone());
        }
    }

    pub(crate) fn withdrawn(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Observation::Session(origin) = &*state {
            *state = Observation::Unsent(origin.clone());
        }
    }

    pub(crate) fn pending(&self, setup: Arc<SetupProgress>) -> anyhow::Result<()> {
        self.bind_setup(Observation::Pending(setup))
    }

    pub(crate) fn transport(&self, origin: TransportOrigin) -> anyhow::Result<()> {
        self.bind_setup(Observation::Transport(origin))
    }

    fn bind_setup(&self, setup: Observation) -> anyhow::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        anyhow::ensure!(
            !matches!(
                *state,
                Observation::Reserved(_) | Observation::Session(_) | Observation::Unsent(_)
            ),
            "Transport observation is already bound to a session"
        );
        *state = setup;
        Ok(())
    }

    pub(crate) fn reserve_session(&self, mut origin: TransportOrigin) -> anyhow::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Observation::Reserved(previous)
        | Observation::Session(previous)
        | Observation::Unsent(previous) = &*state
        {
            anyhow::ensure!(
                previous.same_source(&origin),
                "Transport observation cannot be rebound to a different session transport"
            );
        } else {
            if origin.progress.is_none() {
                if let Observation::Pending(setup) = &*state {
                    origin.progress = setup.origin().and_then(|started| started.progress.clone());
                }
            }
            *state = Observation::Reserved(origin);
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn cancelling_one_of_two_equal_deadlines_keeps_the_other_registered() {
        let setup = SetupProgress::default();
        let now = Instant::now();
        let early = now + Duration::from_secs(1);
        let later = now + Duration::from_secs(2);
        let register = |at| {
            setup
                .observe_deadline(
                    Some(ExchangeDeadline::for_server(RequestDeadline::at(at))),
                    || true,
                )
                .unwrap()
        };
        let late = register(later);
        let first = register(early);
        let second = register(early);
        drop(first);
        assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), later), Some(early));
        drop(second);
        assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), later), Some(later));
        drop(late);
        assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), later), None);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_follower_survives_removal_while_poll_settles() {
        for depth in crate::complexity::DEPTHS {
            let setup = SetupProgress::default();
            let now = Instant::now();
            let early = now + Duration::from_secs(1);
            let later = now + Duration::from_secs(2);
            let poll = setup.hold_ready_poll();
            let mut followers: Vec<_> = (0..depth)
                .map(|index| {
                    let at = if index == 0 {
                        early
                    } else {
                        later
                    };
                    let deadline = ExchangeDeadline::for_server(RequestDeadline::at(at));
                    setup.observe_deadline(Some(deadline), || true).unwrap()
                })
                .collect();
            tokio::time::advance(Duration::from_secs(1)).await;
            drop(followers.swap_remove(0));
            tokio::time::advance(Duration::from_secs(1)).await;
            drop(followers);
            let mut state = setup.state.lock().unwrap();
            assert_eq!(setup.due_expiry(&state, later), Some(early));
            state.abandoned_at = Some(now);
            assert_eq!(setup.due_expiry(&state, later), None);
            state.abandoned_at = Some(early);
            assert_eq!(setup.due_expiry(&state, later), Some(early));
            drop(state);
            drop(poll);
        }
    }

    #[test]
    fn completed_setup_drops_followers_without_rechecking_client_lifecycle() {
        for depth in crate::complexity::DEPTHS {
            for outcome in [
                SetupCompletion::Connected(Instant::now()),
                SetupCompletion::Failed,
                SetupCompletion::Expired,
                SetupCompletion::Cancelled,
            ] {
                let setup = SetupProgress::default();
                setup.start(TransportEpoch::default().advance()).unwrap();
                let deadline = ExchangeDeadline::for_server(
                    RequestDeadline::after(Duration::from_secs(30)).unwrap(),
                );
                let open = || panic!("a settled dial must not reacquire the client lifecycle lock");
                let followers: Vec<_> = (0..depth)
                    .map(|_| setup.observe_deadline(Some(deadline), open).unwrap())
                    .collect();
                setup.complete(outcome);
                drop(followers);
                setup.release(true);
                assert!(setup
                    .state
                    .lock()
                    .unwrap()
                    .server_deadlines
                    .earliest
                    .is_none());
            }
        }
    }

    #[test]
    fn duplicate_deadlines_share_inline_storage_and_promote_as_a_group() {
        for depth in crate::complexity::DEPTHS {
            let mut deadlines = FollowerDeadlines::default();
            let now = Instant::now();
            let later = now + Duration::from_secs(1);
            let allocations = allocation_counter::measure(|| {
                for _ in 0..depth {
                    deadlines.insert(later);
                }
            });
            assert_eq!(allocations.count_total, 0);
            deadlines.insert(now);
            deadlines.remove(now);
            for count in (1..=depth).rev() {
                assert_eq!(deadlines.earliest, Some((later, count)));
                deadlines.remove(later);
            }
            assert_eq!(deadlines.earliest, None);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn withdrawing_the_minimum_promotes_deadlines_in_time_order() {
        for depth in crate::complexity::DEPTHS {
            let now = Instant::now();
            for descending in [false, true] {
                let setup = SetupProgress::default();
                let at = |i: usize| now + Duration::from_millis(i as u64 + 1);
                let mut followers: Vec<_> = (0..depth)
                    .map(|i| {
                        let index = if descending {
                            depth - 1 - i
                        } else {
                            i
                        };
                        let dl = ExchangeDeadline::for_server(RequestDeadline::at(at(index)));
                        setup.observe_deadline(Some(dl), || true).unwrap()
                    })
                    .collect();
                if !descending {
                    followers.reverse();
                }
                for i in 0..depth {
                    assert_eq!(
                        setup.due_expiry(&setup.state.lock().unwrap(), at(depth)),
                        Some(at(i))
                    );
                    drop(followers.pop().unwrap());
                }
                assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), at(depth)), None);
            }
        }
    }

    #[test]
    #[ignore = "manual scheduler complexity measurement"]
    fn backlog_cost_setup_deadlines() {
        use crate::complexity::{DEPTHS, measure};

        for depth in DEPTHS {
            let setup = SetupProgress::default();
            let now = Instant::now();
            let open = || true;
            let mut followers = Vec::with_capacity(depth);
            measure("setup-register", depth, depth, || {
                for i in 0..depth {
                    let at = now + Duration::from_secs(60) + Duration::from_nanos(i as u64);
                    let deadline = ExchangeDeadline::for_server(RequestDeadline::at(at));
                    followers.push(setup.observe_deadline(Some(deadline), open).unwrap());
                }
            });
            {
                let state = setup.state.lock().unwrap();
                measure("setup-check", depth, 1024, || {
                    for _ in 0..1024 {
                        std::hint::black_box(setup.due_expiry(std::hint::black_box(&state), now));
                    }
                });
            }
            measure("setup-cancel", depth, depth, || {
                while let Some(follower) = followers.pop() {
                    drop(follower);
                }
            });
            setup.start(TransportEpoch::default().advance()).unwrap();
            let deadline =
                ExchangeDeadline::for_server(RequestDeadline::at(now + Duration::from_secs(60)));
            for _ in 0..depth {
                followers.push(setup.observe_deadline(Some(deadline), open).unwrap());
            }
            setup.complete(SetupCompletion::Connected(Instant::now()));
            measure("setup-terminal", depth, depth, || followers.clear());
        }
    }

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

    #[tokio::test(start_paused = true)]
    async fn active_setup_expiry_uses_completion_time_not_publication_time() {
        for (shared, timely) in [(true, true), (true, false), (false, true), (false, false)] {
            let cache = Arc::new(SharedConnectionCache::default());
            let slot = Arc::<PendingConnect>::default();
            let server = RequestDeadline::after(Duration::from_secs(5)).unwrap();
            let budget = ExchangeDeadline::earliest(server, server);
            let setup = if shared {
                let setup = Arc::new(SetupProgress::shared(&cache, &slot, None));
                setup.start(cache.begin_transport()).unwrap();
                *slot.lock().unwrap() = Some(Arc::clone(&setup));
                setup
            } else {
                Arc::new(SetupProgress::dedicated(Some(budget), Some(&cache)))
            };
            let poll = setup.begin_poll(true).unwrap();
            let completed_at = if timely {
                Instant::now()
            } else {
                server.expires_at()
            };

            if shared {
                let mut waiting = Box::pin(setup.wait(|| true, Some(budget), || Ok(())));
                assert!(futures::poll!(&mut waiting).is_pending());
                tokio::time::advance(server.remaining()).await;
                assert!(waiting.await.unwrap_err().is::<DeadlineElapsed>());
                assert!(slot.lock().unwrap().is_some());
            } else {
                tokio::time::advance(server.remaining()).await;
                setup.cancel(true);
            }
            assert_eq!(
                setup.origin().unwrap().setup_timeout_at(server),
                Some(SetupTimeout::Pending)
            );
            assert!(cache.transport_failure_origin().is_none());

            let result = poll.finish(Poll::Ready(Ok(())), completed_at, true);
            match result {
                Poll::Ready(Ok(())) if timely => {
                    assert_eq!(setup.origin().unwrap().connected_at(), Some(completed_at));
                }
                Poll::Ready(Err(error)) if !timely => {
                    assert!(error.is::<DeadlineElapsed>());
                    assert!(setup.origin().unwrap().setup_expired());
                }
                _ => panic!("setup must classify expiry by its captured completion time"),
            }
            setup.release(true);
            assert!(slot.lock().unwrap().is_none());
            assert_eq!(cache.transport_failure_origin().is_some(), !timely);
        }
    }
}
