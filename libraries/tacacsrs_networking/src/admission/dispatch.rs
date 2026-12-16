//! Weighted dispatch from one retry FIFO and one normal FIFO per operation.
//!
//! One turn polls the routing future once. A pending probe has no capacity
//! yet: its waker makes it eligible again when a pool changes. Only a
//! successful grant advances the weighted selector. A retry keeps the
//! original grant's token charge and cannot pass an older retry.

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Wake, Waker};

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::{RequestDeadline, SharedOperationWeights, SmoothWrr};
use crate::routed::OperationKind;

use super::{AdmissionError, BucketState, OperationQueueBudget, TOKEN_COST};

struct DispatchState {
    local: [BucketState; 3],
    aggregate: BucketState,
    selection: SmoothWrr,
    polling: bool,
    closed: bool,
}

pub(super) struct Head {
    runnable: AtomicBool,
    pub(super) wake: Notify,
    position: AtomicUsize,
    owner: Weak<super::RequestAdmissionSlot>,
    deadline: RequestDeadline,
    paid: bool,
}

impl Head {
    pub(super) fn new(
        deadline: RequestDeadline,
        paid: bool,
        owner: Weak<super::RequestAdmissionSlot>,
    ) -> Arc<Self> {
        Arc::new(Self {
            runnable: AtomicBool::new(false),
            wake: Notify::new(),
            position: AtomicUsize::new(usize::MAX),
            owner,
            deadline,
            paid,
        })
    }

    pub(super) fn retired(&self) -> bool {
        self.position.load(Ordering::Acquire) == usize::MAX
    }
}

struct Entry {
    head: Arc<Head>,
    previous: Option<usize>,
    next: Option<usize>,
}

// Stable indices let a cancelled task release its place without walking
// the backlog. Only the FIFO ends participate in scheduling.
#[derive(Default)]
struct Fifo {
    entries: slab::Slab<Entry>,
    first: Option<usize>,
    last: Option<usize>,
}

impl Fifo {
    fn front(&self) -> Option<&Arc<Head>> {
        Some(&self.entries[self.first?].head)
    }

    fn push(&mut self, head: &Arc<Head>) {
        let index = self.entries.insert(Entry {
            head: Arc::clone(head),
            previous: self.last,
            next: None,
        });
        head.position.store(index, Ordering::Release);
        if let Some(last) = self.last.replace(index) {
            self.entries[last].next = Some(index);
        } else {
            self.first = Some(index);
        }
    }

    fn remove(&mut self, head: &Head) -> Option<Arc<Head>> {
        let index = head.position.swap(usize::MAX, Ordering::AcqRel);
        if self
            .entries
            .get(index)
            .is_none_or(|entry| !std::ptr::eq(entry.head.as_ref(), head))
        {
            return None;
        }
        let entry = self.entries.remove(index);
        if let Some(next) = entry.next {
            self.entries[next].previous = entry.previous;
        } else {
            self.last = entry.previous;
        }
        if let Some(previous) = entry.previous {
            self.entries[previous].next = entry.next;
            None
        } else {
            self.first = entry.next;
            self.front().cloned()
        }
    }
}

#[derive(Default)]
pub(super) struct Lanes {
    normal: Fifo,
    retry: Fifo,
}

impl super::QueueBudgetState {
    pub(super) fn expire_fronts(&mut self, now: Instant) {
        for retry in [true, false] {
            while let Some(head) = self
                .lanes
                .lane(retry)
                .front()
                .filter(|head| head.deadline.expires_at() <= now)
                .cloned()
            {
                let next = self.lanes.retire(&head);
                if let Some(owner) = head.owner.upgrade() {
                    if owner.deadline.expires_at() <= now {
                        owner.release_locked(self, true);
                    }
                }
                head.wake.notify_one();
                if let Some(next) = next {
                    next.wake.notify_one();
                }
            }
        }
    }
}

impl Lanes {
    fn lane(&mut self, retry: bool) -> &mut Fifo {
        if retry {
            &mut self.retry
        } else {
            &mut self.normal
        }
    }

    pub(super) fn push(&mut self, head: &Arc<Head>) {
        self.lane(head.paid).push(head);
    }

    pub(super) fn normal_len(&self) -> usize {
        self.normal.entries.len()
    }

    pub(super) fn is_front(&mut self, head: &Arc<Head>) -> bool {
        self.lane(head.paid)
            .front()
            .is_some_and(|front| Arc::ptr_eq(front, head))
    }

    pub(super) fn retire(&mut self, head: &Arc<Head>) -> Option<Arc<Head>> {
        self.lane(head.paid).remove(head)
    }

    pub(super) fn close(self) {
        for (_, entry) in self.normal.entries.into_iter().chain(self.retry.entries) {
            entry.head.position.store(usize::MAX, Ordering::Release);
            entry.head.wake.notify_one();
        }
    }

    fn candidate(&self, tokens: bool) -> (bool, Option<Arc<Head>>) {
        let ready = |head: &&Arc<Head>| head.runnable.load(Ordering::Acquire);
        let selected = self
            .retry
            .front()
            .filter(ready)
            .or_else(|| self.normal.front().filter(|head| tokens && ready(head)));
        (self.normal.first.is_some() || self.retry.first.is_some(), selected.cloned())
    }
}

impl Wake for Head {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.runnable.store(true, Ordering::Release);
        self.wake.notify_one();
    }
}

/// A shared dispatcher for operation FIFO heads and pinned turns.
///
/// The dispatcher never holds the state lock while polling a transport.
/// A poll that returns pending releases the turn before the task sleeps.
pub struct DispatchScheduler {
    state: Mutex<DispatchState>,
    queues: [OperationQueueBudget; 3],
    changed: Notify,
    weights: Arc<SharedOperationWeights>,
}

struct WaitingHead<'a> {
    scheduler: &'a DispatchScheduler,
    operation: OperationKind,
    head: Arc<Head>,
    polling: bool,
}

impl Drop for WaitingHead<'_> {
    fn drop(&mut self) {
        let mut state = self
            .scheduler
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.polling {
            state.polling = false;
        }
        let next = self.scheduler.queues[self.operation.index()]
            .0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lanes
            .retire(&self.head);
        drop(state);
        if self.head.paid {
            if let Some(owner) = self.head.owner.upgrade() {
                if owner.phase.load(Ordering::Acquire) == super::PHASE_QUEUED {
                    owner.unwind_aborted_or_expired_wait();
                }
            }
        }
        if let Some(next) = next {
            next.wake.notify_one();
        }
        self.scheduler.changed.notify_waiters();
    }
}

impl DispatchScheduler {
    /// Creates one-second burst buckets in [`OperationKind::ALL`] order.
    #[must_use]
    pub fn new(operations: [NonZeroU32; 3], aggregate: NonZeroU32) -> Self {
        let now = Instant::now();
        let bucket = |rate: NonZeroU32| BucketState {
            rate: u128::from(rate.get()),
            used: 0,
            last_update: now,
            waiters: 0,
            closed: false,
        };
        Self {
            state: Mutex::new(DispatchState {
                local: operations.map(bucket),
                aggregate: bucket(aggregate),
                selection: SmoothWrr::default(),
                polling: false,
                closed: false,
            }),
            queues: std::array::from_fn(|_| OperationQueueBudget::new(usize::MAX)),
            changed: Notify::new(),
            weights: Arc::default(),
        }
    }

    /// Returns the operation's shared normal and retry waiting budget.
    #[must_use]
    pub fn queue(&self, operation: OperationKind) -> &OperationQueueBudget {
        &self.queues[operation.index()]
    }

    /// Uses the same live weights as the endpoint schedulers.
    #[must_use]
    pub fn with_weights(mut self, weights: Arc<SharedOperationWeights>) -> Self {
        self.weights = weights;
        self
    }

    /// Updates rates in place without replacing pending FIFO queues.
    pub fn update(&self, operations: [NonZeroU32; 3], aggregate: NonZeroU32) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let update = |bucket: &mut BucketState, rate: NonZeroU32| {
            bucket.drain(now);
            bucket.rate = u128::from(rate.get());
            bucket.used = bucket.used.min(bucket.max_used());
        };
        for (bucket, rate) in state.local.iter_mut().zip(operations) {
            update(bucket, rate);
        }
        update(&mut state.aggregate, aggregate);
        drop(state);
        self.changed.notify_waiters();
    }

    /// Permanently closes every bucket and wakes pending admissions.
    pub fn close(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed = true;
        for queue in &self.queues {
            queue.close();
        }
        self.changed.notify_waiters();
    }

    #[cfg(test)]
    pub(super) fn try_acquire(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<bool, AdmissionError> {
        use futures::FutureExt as _;
        self.acquire(operation, deadline)
            .now_or_never()
            .transpose()
            .map(|result| result.is_some())
    }

    /// Paces a pinned turn without putting it behind a new session waiting
    /// for the connection the pinned conversation already owns.
    ///
    /// # Errors
    /// Returns an error on closure, expiry or infeasible pacing.
    pub async fn acquire_pinned(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<(), AdmissionError> {
        let index = operation.index();
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                deadline.check().map_err(|_| AdmissionError::Expired)?;
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
                let now = Instant::now();
                let wait = state.local[index]
                    .token_wait(now)
                    .max(state.aggregate.token_wait(now));
                if wait.is_zero() && !state.polling {
                    state.local[index].used += TOKEN_COST;
                    state.aggregate.used += TOKEN_COST;
                    return Ok(());
                }
                wait
            };
            if wait >= deadline.remaining() {
                return Err(AdmissionError::RateLimited);
            }
            deadline
                .run(async {
                    tokio::select! {
                        () = tokio::time::sleep(wait), if !wait.is_zero() => {}
                        () = &mut changed => {}
                    }
                })
                .await
                .map_err(|_| AdmissionError::Expired)?;
        }
    }

    /// Waits for both limits, preserving FIFO order among eligible admissions.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`] after closure, [`AdmissionError::Expired`]
    /// at expiry, or [`AdmissionError::RateLimited`] if tokens cannot arrive in time.
    pub async fn acquire(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<(), AdmissionError> {
        self.dispatch(operation, deadline, true, async { Ok::<_, std::convert::Infallible>(()) })
            .await
            .map(|_| ())
    }

    /// Polls a capacity probe and charges both buckets on the first grant for a request.
    ///
    /// `probe` must return the reservation before starting the packet exchange.
    /// Its own error is returned unchanged inside the outer admission result.
    ///
    /// # Errors
    /// Returns an admission error on closure, expiry, or infeasible pacing.
    pub async fn dispatch<T, E>(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
        allow_wait: bool,
        probe: impl Future<Output = Result<T, E>>,
    ) -> Result<Result<T, E>, AdmissionError> {
        deadline.check().map_err(|_| AdmissionError::Expired)?;
        let index = operation.index();
        let queue = self.queue(operation);
        let paid = super::with_slot(|slot| slot.charged.load(Ordering::Acquire)).unwrap_or(false);
        let initial = super::with_slot(|slot| {
            if !paid && Arc::ptr_eq(&slot.budget, &queue.0) {
                slot.initial.clone().filter(|head| !head.retired())
            } else {
                None
            }
        })
        .ok()
        .flatten();
        let head = if let Some(initial) = initial {
            initial
        } else {
            let owner = super::with_slot(|slot| {
                Arc::ptr_eq(&slot.budget, &queue.0).then(|| Arc::downgrade(slot))
            })
            .ok()
            .flatten()
            .unwrap_or_default();
            let head = Head::new(deadline, paid, owner);
            let mut state = queue.0.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.closed {
                return Err(AdmissionError::Closed);
            }
            state.expire_fronts(Instant::now());
            let limit = state.queued_limit;
            let lane = state.lanes.lane(paid);
            if lane.first.is_some() && (!allow_wait || lane.entries.len() >= limit) {
                return Err(AdmissionError::Full);
            }
            lane.push(&head);
            head
        };
        let mut ticket = WaitingHead {
            scheduler: self,
            operation,
            head,
            polling: false,
        };
        // When the preceding retry leaves, its successor must be eligible
        // before another task can take the normal head's turn.
        ticket.head.runnable.store(true, Ordering::Release);
        loop {
            deadline.check().map_err(|_| AdmissionError::Expired)?;
            {
                let mut state = queue.0.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
                if state.lanes.is_front(&ticket.head) {
                    break;
                }
            }
            if !allow_wait {
                return Err(AdmissionError::Full);
            }
            if paid {
                super::with_slot(|slot| slot.enter_wait(Some(deadline), true)).unwrap_or(Ok(()))?;
            }
            deadline
                .run(ticket.head.wake.notified())
                .await
                .map_err(|_| AdmissionError::Expired)?;
        }
        let waker = Waker::from(ticket.head.clone());
        let probe = super::DISPATCHING.scope((), probe);
        tokio::pin!(probe);
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (selection, wait) = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                deadline.check().map_err(|_| AdmissionError::Expired)?;
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
                let now = Instant::now();
                let waits = state.local.each_mut().map(|bucket| bucket.token_wait(now));
                let aggregate = state.aggregate.token_wait(now);
                let wait = if ticket.head.paid {
                    std::time::Duration::ZERO
                } else {
                    waits[index].max(aggregate)
                };
                let heads: [_; 3] = std::array::from_fn(|i| {
                    let mut queue = self.queues[i]
                        .0
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    queue.expire_fronts(now);
                    queue
                        .lanes
                        .candidate(waits[i].is_zero() && aggregate.is_zero())
                });
                let mut next = state.selection;
                let chosen = wait.is_zero()
                    && !state.polling
                    && heads[index]
                        .1
                        .as_ref()
                        .is_some_and(|head| Arc::ptr_eq(head, &ticket.head))
                    && next.select_ready(
                        heads.each_ref().map(|(pending, _)| *pending),
                        heads.each_ref().map(|(_, head)| head.is_some()),
                        self.weights.load(),
                    ) == Some(operation);
                if chosen {
                    state.polling = true;
                    ticket.polling = true;
                }
                (chosen.then_some(next), wait)
            };
            if let Some(next) = selection {
                ticket.head.runnable.store(false, Ordering::Release);
                let result = probe.as_mut().poll(&mut Context::from_waker(&waker));
                {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.polling = false;
                    ticket.polling = false;
                    if let Poll::Ready(result) = result {
                        deadline.check().map_err(|_| AdmissionError::Expired)?;
                        if result.is_ok() {
                            state.selection = next;
                            if !ticket.head.paid {
                                state.local[index].used += TOKEN_COST;
                                state.aggregate.used += TOKEN_COST;
                                let _ = super::with_slot(|slot| {
                                    slot.charged.store(true, Ordering::Release);
                                });
                            }
                        }
                        return Ok(result);
                    }
                }
                if !allow_wait {
                    return Err(AdmissionError::Full);
                }
                // A probe may wake itself before returning Pending. Give the
                // other ready heads a turn instead of repolling in a tight loop.
                let repoll = ticket.head.runnable.swap(false, Ordering::AcqRel);
                self.changed.notify_waiters();
                if repoll {
                    tokio::task::yield_now().await;
                    ticket.head.runnable.store(true, Ordering::Release);
                }
                continue;
            }
            if !wait.is_zero() && wait >= deadline.remaining() {
                return Err(AdmissionError::RateLimited);
            }
            if !allow_wait {
                return Err(AdmissionError::Full);
            }
            if paid {
                super::with_slot(|slot| slot.enter_wait(Some(deadline), true)).unwrap_or(Ok(()))?;
            }
            deadline
                .run(async {
                    tokio::select! {
                        () = tokio::time::sleep(wait), if !wait.is_zero() => {}
                        () = &mut changed => {}
                        () = ticket.head.wake.notified() => {}
                    }
                })
                .await
                .map_err(|_| AdmissionError::Expired)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn deep_retry_backlog_cannot_nominate_a_younger_entry() {
        let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let mut lanes = Lanes::default();
        let normal = Head::new(deadline, false, Weak::new());
        normal.runnable.store(true, Ordering::Release);
        lanes.push(&normal);
        let blocked = Head::new(deadline, true, Weak::new());
        lanes.push(&blocked);
        for _ in 0..100_000 {
            let retry = Head::new(deadline, true, Weak::new());
            retry.runnable.store(true, Ordering::Release);
            lanes.push(&retry);
        }
        assert!(Arc::ptr_eq(&lanes.candidate(true).1.unwrap(), &normal));
        assert!(lanes.candidate(false).1.is_none());
        blocked.runnable.store(true, Ordering::Release);
        assert!(Arc::ptr_eq(&lanes.candidate(true).1.unwrap(), &blocked));
    }

    async fn dispatched(
        scheduler: &DispatchScheduler,
        op: OperationKind,
        deadline: RequestDeadline,
    ) -> super::super::ActivePermit {
        let permit = scheduler
            .queue(op)
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        permit
            .scope_wire_activation(async {
                scheduler
                    .dispatch(op, deadline, true, async { Ok::<_, ()>(()) })
                    .await
                    .unwrap()
                    .unwrap();
                super::super::notify_wire_slot_acquired();
            })
            .await;
        permit
    }

    #[tokio::test(start_paused = true)]
    async fn a_self_waking_retry_yields_to_normal_work() {
        let rate = NonZeroU32::new(10).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Accounting;
        let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let permit = dispatched(&scheduler, op, deadline).await;
        let mut polls = 0;
        let probe = std::future::poll_fn(|cx| {
            polls += 1;
            if polls == 1 {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(Ok::<_, ()>(()))
            }
        });
        let mut retry =
            Box::pin(permit.scope_wire_activation(scheduler.dispatch(op, deadline, true, probe)));
        assert!(futures::poll!(&mut retry).is_pending());
        assert_eq!(scheduler.try_acquire(op, deadline), Ok(true));
        retry.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_retry_frees_capacity_while_the_original_permit_is_alive() {
        let rate = NonZeroU32::new(10).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Accounting;
        let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let queue = scheduler.queue(op);
        queue.update(1);
        let permit = dispatched(&scheduler, op, deadline).await;
        let mut retry = Box::pin(permit.scope_wire_activation(scheduler.dispatch(
            op,
            deadline,
            true,
            std::future::pending::<Result<(), ()>>(),
        )));
        assert!(futures::poll!(&mut retry).is_pending());
        assert_eq!(queue.snapshot().queued, 1);
        drop(retry);
        assert_eq!(queue.snapshot().queued, 0);
        let _next = queue.reserve(deadline).unwrap();
        drop(permit);
        assert_eq!(queue.snapshot().active, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_retry_head_can_overtake_normal_work() {
        let rate = NonZeroU32::new(10).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Authorization;
        let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let first = dispatched(&scheduler, op, deadline).await;
        let second = dispatched(&scheduler, op, deadline).await;
        let (release, capacity) = tokio::sync::oneshot::channel();
        let mut r1 =
            Box::pin(first.scope_wire_activation(scheduler.dispatch(op, deadline, true, capacity)));
        let mut r2 =
            Box::pin(second.scope_wire_activation(
                scheduler.dispatch(op, deadline, true, async { Ok::<_, ()>(2) }),
            ));
        assert!(futures::poll!(&mut r1).is_pending());
        assert!(futures::poll!(&mut r2).is_pending());
        assert_eq!(scheduler.try_acquire(op, deadline), Ok(true));
        assert!(futures::poll!(&mut r2).is_pending());
        release.send(1).unwrap();
        let mut normal = Box::pin(scheduler.acquire(op, deadline));
        assert!(futures::poll!(&mut normal).is_pending());
        assert_eq!(r1.await.unwrap().unwrap(), 1);
        assert!(futures::poll!(&mut normal).is_pending());
        assert_eq!(r2.await.unwrap().unwrap(), 2);
        normal.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_and_expiry_do_not_rotate_or_poll_later_retries() {
        let rate = NonZeroU32::new(10).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Authentication;
        let dl = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let first = dispatched(&scheduler, op, dl).await;
        let cancelled = dispatched(&scheduler, op, dl).await;
        let last = dispatched(&scheduler, op, dl).await;
        let short = RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let mut front = Box::pin(first.scope_wire_activation(scheduler.dispatch(
            op,
            short,
            true,
            std::future::pending::<Result<(), ()>>(),
        )));
        let mut middle =
            Box::pin(cancelled.scope_wire_activation(
                scheduler.dispatch(op, dl, true, async { Ok::<_, ()>(()) }),
            ));
        let mut tail =
            Box::pin(last.scope_wire_activation(
                scheduler.dispatch(op, dl, true, async { Ok::<_, ()>(()) }),
            ));
        assert!(futures::poll!(&mut front).is_pending());
        assert!(futures::poll!(&mut middle).is_pending());
        assert!(futures::poll!(&mut tail).is_pending());
        drop(middle);
        drop(cancelled);
        assert!(futures::poll!(&mut tail).is_pending());
        scheduler.acquire_pinned(op, dl).await.unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(front.await, Err(AdmissionError::Expired));
        tail.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn zero_queue_cannot_park_behind_an_active_poll_or_blocked_probe() {
        let rate = NonZeroU32::new(10).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let op = OperationKind::Accounting;
        let granted = scheduler
            .dispatch(op, deadline, false, async {
                let mut concurrent =
                    Box::pin(scheduler.dispatch(op, deadline, false, async { Ok::<_, ()>(()) }));
                assert_eq!(futures::poll!(&mut concurrent), Poll::Ready(Err(AdmissionError::Full)));
                Ok::<_, ()>(())
            })
            .await;
        assert_eq!(granted, Ok(Ok(())));
        let mut blocked = Box::pin(scheduler.dispatch(
            op,
            deadline,
            false,
            std::future::pending::<Result<(), ()>>(),
        ));
        assert_eq!(futures::poll!(&mut blocked), Poll::Ready(Err(AdmissionError::Full)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_single_returned_credit_goes_to_the_weighted_lane() {
        let rate = NonZeroU32::new(100).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let credit = AtomicBool::new(false);
        let changed = Notify::new();
        let submit = |op| {
            Box::pin(scheduler.dispatch(op, deadline, true, async {
                loop {
                    let wake = changed.notified();
                    if credit.swap(false, Ordering::AcqRel) {
                        return Ok::<_, ()>(());
                    }
                    wake.await;
                }
            }))
        };
        let mut heads = OperationKind::ALL.map(submit);
        let mut counts = [0; 3];
        for _ in 0..21 {
            for head in &mut heads {
                assert!(futures::poll!(head).is_pending());
            }
            credit.store(true, Ordering::Release);
            changed.notify_waiters();
            for i in (0..3).rev() {
                if let Poll::Ready(result) = futures::poll!(&mut heads[i]) {
                    result.unwrap().unwrap();
                    counts[i] += 1;
                    heads[i] = submit(OperationKind::ALL[i]);
                }
            }
            assert!(!credit.load(Ordering::Acquire));
        }
        assert_eq!(counts, [12, 6, 3]);
    }

    #[tokio::test(start_paused = true)]
    async fn unrelated_work_cannot_reset_parked_lanes_between_replies() {
        let rate = NonZeroU32::new(100).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let credit = AtomicBool::new(false);
        let changed = Notify::new();
        let submit = |op| {
            Box::pin(scheduler.dispatch(op, deadline, true, async {
                while !credit.swap(false, Ordering::AcqRel) {
                    changed.notified().await;
                }
                Ok::<_, ()>(())
            }))
        };
        let mut heads = [OperationKind::Authentication, OperationKind::Authorization].map(submit);
        let mut counts = [0; 2];
        for _ in 0..12 {
            for head in &mut heads {
                assert!(futures::poll!(head).is_pending());
            }
            scheduler
                .acquire(OperationKind::Accounting, deadline)
                .await
                .unwrap();
            credit.store(true, Ordering::Release);
            changed.notify_waiters();
            for i in 0..2 {
                if let Poll::Ready(result) = futures::poll!(&mut heads[i]) {
                    result.unwrap().unwrap();
                    counts[i] += 1;
                    heads[i] = submit(OperationKind::ALL[i]);
                }
            }
        }
        assert_eq!(counts, [8, 4]);
    }

    #[tokio::test(start_paused = true)]
    async fn paid_retry_can_wait_for_a_busy_backup_when_the_queue_has_space() {
        use super::super::{OperationQueueBudget, enter_wire_wait_guard, notify_wire_slot_acquired};
        let rate = NonZeroU32::new(1).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Authentication;
        let dl = RequestDeadline::after(Duration::from_millis(100)).unwrap();
        let budget = OperationQueueBudget::new(1);
        let permit = budget
            .reserve(dl)
            .unwrap()
            .into_dispatch_permit(dl)
            .unwrap();
        permit
            .scope_wire_activation(async {
                scheduler
                    .dispatch(op, dl, budget.allows_waiting(), async { Ok::<_, ()>(()) })
                    .await
                    .unwrap()
                    .unwrap();
                notify_wire_slot_acquired();
                let (release, ready) = tokio::sync::oneshot::channel();
                let mut retry =
                    Box::pin(scheduler.dispatch(op, dl, budget.allows_waiting(), async {
                        let wait = enter_wire_wait_guard(Some(dl.into()))?;
                        ready.await?;
                        wait.finish_pre_session_wait();
                        Ok::<_, anyhow::Error>(())
                    }));
                assert!(futures::poll!(&mut retry).is_pending());
                assert_eq!(budget.snapshot().queued, 1);
                release.send(()).unwrap();
                retry.await.unwrap().unwrap();
                notify_wire_slot_acquired();
                assert_eq!(budget.snapshot().queued, 0);
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn retry_keeps_the_original_charge_but_a_new_request_needs_a_token() {
        let one = NonZeroU32::new(1).unwrap();
        let scheduler = DispatchScheduler::new([one; 3], one);
        let deadline = RequestDeadline::after(Duration::from_millis(100)).unwrap();
        let op = OperationKind::Accounting;
        let budget = super::super::OperationQueueBudget::new(1);
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        permit
            .scope_wire_activation(async {
                for _ in 0..2 {
                    scheduler
                        .dispatch(op, deadline, true, async { Ok::<_, ()>(()) })
                        .await
                        .unwrap()
                        .unwrap();
                }
            })
            .await;
        assert_eq!(scheduler.acquire(op, deadline).await, Err(AdmissionError::RateLimited));
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_and_failed_probes_do_not_consume_the_shared_token() {
        let one = NonZeroU32::new(1).unwrap();
        let scheduler = DispatchScheduler::new([one; 3], one);
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let (release, capacity) = tokio::sync::oneshot::channel::<()>();
        let mut blocked =
            Box::pin(scheduler.dispatch(OperationKind::Authentication, deadline, true, capacity));
        assert!(futures::poll!(&mut blocked).is_pending());
        let failed = scheduler
            .dispatch(OperationKind::Authorization, deadline, true, async {
                Err::<(), _>("no eligible server")
            })
            .await
            .unwrap();
        assert_eq!(failed, Err("no eligible server"));
        assert!(scheduler
            .try_acquire(OperationKind::Accounting, deadline)
            .unwrap());
        release.send(()).unwrap();
        assert!(futures::poll!(&mut blocked).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        blocked.await.unwrap().unwrap();
        assert!(!scheduler
            .try_acquire(OperationKind::Accounting, deadline)
            .unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_capacity_follows_weights_even_when_low_weight_heads_poll_first() {
        let limiter =
            DispatchScheduler::new([NonZeroU32::new(100).unwrap(); 3], NonZeroU32::new(1).unwrap());
        let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        limiter
            .acquire(OperationKind::Accounting, deadline)
            .await
            .unwrap();
        let mut heads = OperationKind::ALL.map(|op| Box::pin(limiter.acquire(op, deadline)));
        let mut counts = [0; 3];
        for _ in 0..14 {
            for head in &mut heads {
                assert!(futures::poll!(head).is_pending());
            }
            tokio::time::advance(Duration::from_secs(1)).await;
            let mut dispatched = 0;
            for i in (0..3).rev() {
                if let std::task::Poll::Ready(result) = futures::poll!(&mut heads[i]) {
                    result.unwrap();
                    counts[i] += 1;
                    dispatched += 1;
                    heads[i] = Box::pin(limiter.acquire(OperationKind::ALL[i], deadline));
                }
            }
            assert_eq!(dispatched, 1);
        }
        assert_eq!(counts, [8, 4, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_and_cancelled_local_waits_preserve_aggregate_capacity() {
        for cancel in [false, true] {
            let four = NonZeroU32::new(4).unwrap();
            let limiter = DispatchScheduler::new([NonZeroU32::new(1).unwrap(), four, four], four);
            let deadline = RequestDeadline::after(std::time::Duration::from_secs(10)).unwrap();
            assert!(limiter
                .try_acquire(OperationKind::Authentication, deadline)
                .unwrap());
            if cancel {
                let mut waiting =
                    Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
                assert!(futures::poll!(&mut waiting).is_pending());
                drop(waiting);
            } else {
                assert_eq!(
                    limiter
                        .acquire(
                            OperationKind::Authentication,
                            RequestDeadline::after(Duration::from_millis(100)).unwrap()
                        )
                        .await,
                    Err(AdmissionError::RateLimited)
                );
            }
            for _ in 0..3 {
                assert!(
                    limiter
                        .try_acquire(OperationKind::Accounting, deadline)
                        .unwrap(),
                    "a rejected local wait spent an aggregate token"
                );
            }
            assert!(!limiter
                .try_acquire(OperationKind::Authorization, deadline)
                .unwrap());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expiration_during_a_wait_spends_neither_replenished_bucket() {
        let four = NonZeroU32::new(4).unwrap();
        let limiter = DispatchScheduler::new([NonZeroU32::new(1).unwrap(), four, four], four);
        let deadline = RequestDeadline::after(Duration::from_secs(2)).unwrap();
        assert!(limiter
            .try_acquire(OperationKind::Authentication, deadline)
            .unwrap());
        let mut waiting = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
        assert!(futures::poll!(&mut waiting).is_pending());
        for _ in 0..3 {
            assert!(limiter
                .try_acquire(OperationKind::Accounting, deadline)
                .unwrap());
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(waiting.await, Err(AdmissionError::Expired));
        let probe = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        assert!(limiter
            .try_acquire(OperationKind::Authentication, probe)
            .unwrap());
        for _ in 0..3 {
            assert!(
                limiter
                    .try_acquire(OperationKind::Accounting, probe)
                    .unwrap(),
                "expiry charged the replenished aggregate bucket"
            );
        }
        assert!(!limiter
            .try_acquire(OperationKind::Authorization, probe)
            .unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_an_aggregate_wait_preserves_operation_capacity() {
        let four = NonZeroU32::new(4).unwrap();
        let rates = [NonZeroU32::new(1).unwrap(), four, four];
        let limiter = DispatchScheduler::new(rates, four);
        let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        for _ in 0..4 {
            assert!(limiter
                .try_acquire(OperationKind::Accounting, deadline)
                .unwrap());
        }
        let mut waiting = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
        assert!(futures::poll!(&mut waiting).is_pending());
        drop(waiting);
        limiter.update(rates, NonZeroU32::new(8).unwrap());
        assert!(
            limiter
                .try_acquire(OperationKind::Authentication, deadline)
                .unwrap(),
            "the cancelled aggregate wait spent the operation token"
        );
        for _ in 0..3 {
            assert!(limiter
                .try_acquire(OperationKind::Authorization, deadline)
                .unwrap());
        }
        assert!(!limiter
            .try_acquire(OperationKind::Authorization, deadline)
            .unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn lowering_an_operation_rate_releases_its_aggregate_turn() {
        let four = NonZeroU32::new(4).unwrap();
        let limiter = DispatchScheduler::new([four; 3], four);
        let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        for operation in [
            OperationKind::Authentication,
            OperationKind::Authentication,
            OperationKind::Accounting,
            OperationKind::Accounting,
        ] {
            assert!(limiter.try_acquire(operation, deadline).unwrap());
        }
        let mut auth = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
        assert!(futures::poll!(&mut auth).is_pending());
        let mut accounting = Box::pin(limiter.acquire(OperationKind::Accounting, deadline));
        assert!(futures::poll!(&mut accounting).is_pending());
        limiter.update([NonZeroU32::new(1).unwrap(), four, four], four);
        assert!(futures::poll!(&mut auth).is_pending());
        assert!(futures::poll!(&mut accounting).is_pending());
        tokio::time::advance(Duration::from_millis(250)).await;
        assert!(matches!(futures::poll!(&mut accounting), std::task::Poll::Ready(Ok(()))));
        assert!(futures::poll!(&mut auth).is_pending());
    }

    #[tokio::test(start_paused = true)]
    async fn close_wakes_operation_and_aggregate_waiters_without_spending_tokens() {
        let one = NonZeroU32::new(1).unwrap();
        let limiter = DispatchScheduler::new([one; 3], one);
        let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        assert!(limiter
            .try_acquire(OperationKind::Authentication, deadline)
            .unwrap());
        let mut auth = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
        let mut accounting = Box::pin(limiter.acquire(OperationKind::Accounting, deadline));
        assert!(futures::poll!(&mut auth).is_pending());
        assert!(futures::poll!(&mut accounting).is_pending());
        limiter.close();
        assert_eq!(auth.await, Err(AdmissionError::Closed));
        assert_eq!(accounting.await, Err(AdmissionError::Closed));
        let state = &limiter.state.lock().unwrap().local[OperationKind::Accounting.index()];
        assert_eq!(state.used, 0);
        assert_eq!(state.waiters, 0);
    }
}
