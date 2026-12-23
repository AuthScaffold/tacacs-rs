//! Shared dial ownership, follower deadlines and transport poll completion.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::{DeadlineElapsed, ExchangeDeadline, RequestDeadline};
use crate::single_connect::SharedConnectionCache;

use super::TransportOrigin;
use super::epoch::SetupCompletion;

#[cfg(test)]
mod ownership_model;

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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum SetupSlot {
    #[default]
    Idle,
    Polling,
    ReleaseAfterPoll,
    Released,
}

#[derive(Debug, Default)]
struct SetupState {
    server_deadlines: FollowerDeadlines,
    slot: SetupSlot,
    abandoned_at: Option<Instant>,
    pending_expiry: Option<Instant>,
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
    fn lock_state(&self) -> std::sync::MutexGuard<'_, SetupState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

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
        Self::started(TransportOrigin::dedicated(), owner_deadline, cache)
    }

    pub(crate) fn started(
        origin: TransportOrigin,
        owner_deadline: Option<ExchangeDeadline>,
        cache: Option<&Arc<SharedConnectionCache>>,
    ) -> Self {
        origin.begin_setup();
        Self {
            origin: OnceLock::from(origin),
            cache: cache.map(Arc::downgrade).unwrap_or_default(),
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
            if matches!(state.slot, SetupSlot::Polling | SetupSlot::ReleaseAfterPoll) {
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
            let mut state = self.lock_state();
            if Instant::now() >= server_deadline {
                return Err(DeadlineElapsed::server().into());
            }
            if state.slot != SetupSlot::Released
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
            if self.lock_state().slot == SetupSlot::Released {
                return;
            }
            changed.await;
        }
    }

    pub(crate) fn cancel(&self, open: bool) {
        let mut state = self.lock_state();
        self.request_cancel(&mut state, open);
    }

    pub(crate) fn release(&self, open: bool) {
        let mut state = self.lock_state();
        self.request_cancel(&mut state, open);
        match state.slot {
            SetupSlot::Idle => self.release_slot(&mut state),
            SetupSlot::Polling => state.slot = SetupSlot::ReleaseAfterPoll,
            SetupSlot::ReleaseAfterPoll | SetupSlot::Released => {}
        }
    }

    fn request_cancel(&self, state: &mut SetupState, open: bool) {
        let now = Instant::now();
        let abandoned_at = self
            .deadline()
            .map_or(now, |deadline| now.min(deadline.expires_at()));
        self.mark_abandoned(state, abandoned_at);
        self.observe_expiry(state, now, open);
        if state.slot == SetupSlot::Idle {
            self.complete(SetupCompletion::Cancelled);
        }
    }

    fn mark_abandoned(&self, state: &mut SetupState, at: Instant) {
        let abandoned_at = *state.abandoned_at.get_or_insert(at);
        if let Some(origin) = self.origin() {
            origin.abandon_setup(abandoned_at);
        }
    }

    fn finish_poll(&self, state: &mut SetupState) {
        if state.slot == SetupSlot::ReleaseAfterPoll {
            self.release_slot(state);
        } else {
            debug_assert_eq!(state.slot, SetupSlot::Polling);
            state.slot = SetupSlot::Idle;
        }
    }

    fn release_slot(&self, state: &mut SetupState) {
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
        state.slot = SetupSlot::Released;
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
        if let Some(deadline) = self
            .owner_deadline
            .filter(|d| now >= d.deadline().expires_at())
        {
            self.complete(SetupCompletion::Cancelled);
            return Err(deadline.elapsed().into());
        }
        Ok(())
    }

    fn begin_poll(&self, open: bool) -> anyhow::Result<SetupPollGuard<'_>> {
        let mut state = self.lock_state();
        self.check_poll(&state, Instant::now(), open)?;
        anyhow::ensure!(state.slot == SetupSlot::Idle, SetupCancelled);
        state.slot = SetupSlot::Polling;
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

    pub(crate) async fn drive<Output>(
        &self,
        is_open: impl Fn() -> bool,
        transport: impl std::future::Future<Output = anyhow::Result<Output>>,
    ) -> anyhow::Result<Output> {
        tokio::pin!(transport);
        let polled = std::future::poll_fn(|cx| {
            // A callback can block inside a poll. Retain the slot until the
            // result and its completion time have both been published.
            let guard = self.begin_poll(is_open())?;
            let result = transport.as_mut().poll(cx);
            guard.finish(result, Instant::now(), is_open())
        });
        let run = async {
            let Some(deadline) = self.owner_deadline else {
                return polled.await;
            };
            match deadline.run(polled).await {
                Ok(result) => result,
                Err(elapsed) => {
                    self.cancel(is_open());
                    Err(elapsed.into())
                }
            }
        };
        tokio::select! {
            biased;
            () = self.wait_for_expiry() => Err(DeadlineElapsed::server().into()),
            result = run => result,
        }
    }

    async fn wait_for_expiry(&self) {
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
                let state = self.lock_state();
                match self.completion() {
                    Some(SetupCompletion::Failed) => {
                        anyhow::bail!("The pending TACACS+ connection setup failed");
                    }
                    Some(SetupCompletion::Expired) => {
                        return Err(DeadlineElapsed::server().into());
                    }
                    _ if state.slot == SetupSlot::Released => return Ok(()),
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
        let mut state = self.setup.lock_state();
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
            state = self.setup.lock_state();
        }
        self.setup.finish_poll(&mut state);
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
        let mut state = self.setup.lock_state();
        self.setup.complete(SetupCompletion::Cancelled);
        self.setup.finish_poll(&mut state);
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
            let mut state = self.setup.lock_state();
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

#[cfg(test)]
mod tests;
