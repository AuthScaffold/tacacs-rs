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
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::{RequestDeadline, SharedOperationWeights, SmoothWrr};
use crate::routed::OperationKind;

use super::rate::TokenBucket;
use super::{AdmissionError, OperationQueueBudget};

struct DispatchState {
    local: [TokenBucket; 3],
    aggregate: TokenBucket,
    selection: SmoothWrr,
    polling: bool,
    closed: bool,
}

impl DispatchState {
    fn token_waits(&mut self, now: Instant) -> [Duration; 3] {
        let aggregate = self.aggregate.token_wait(now);
        self.local
            .each_mut()
            .map(|bucket| bucket.token_wait(now).max(aggregate))
    }

    fn commit(&mut self, index: usize, selection: SmoothWrr, paid: bool) {
        self.selection = selection;
        if !paid {
            self.local[index].charge();
            self.aggregate.charge();
        }
    }
}

pub(super) struct Head {
    runnable: AtomicBool,
    pub(super) wake: Notify,
    position: AtomicUsize,
    deadline: RequestDeadline,
    paid: bool,
}

impl Head {
    pub(super) fn new(deadline: RequestDeadline, paid: bool) -> Self {
        Self {
            runnable: AtomicBool::new(false),
            wake: Notify::new(),
            position: AtomicUsize::new(usize::MAX),
            deadline,
            paid,
        }
    }

    pub(super) fn retired(&self) -> bool {
        self.position.load(Ordering::Acquire) == usize::MAX
    }
}

struct Entry {
    head: Arc<Head>,
    // Retiring the entry detaches the owner even if a probe retains its waker.
    owner: Weak<super::RequestAdmissionSlot>,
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
    fn front_entry(&self) -> Option<&Entry> {
        Some(&self.entries[self.first?])
    }

    fn front(&self) -> Option<&Arc<Head>> {
        Some(&self.front_entry()?.head)
    }

    fn push(&mut self, head: &Arc<Head>, owner: Weak<super::RequestAdmissionSlot>) {
        let index = self.entries.insert(Entry {
            head: Arc::clone(head),
            owner,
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
            // A cancelled predecessor can move its successor's next expiry
            // check earlier. No other follower needs to reset its timer.
            let next = &self.entries[entry.next?].head;
            (self.entries[previous].head.deadline.expires_at()
                < head.deadline.expires_at().min(next.deadline.expires_at()))
            .then(|| Arc::clone(next))
        } else {
            self.first = entry.next;
            if self.entries.is_empty()
                && self.entries.capacity() > crate::indexed_fifo::MAX_IDLE_CAPACITY
            {
                self.entries = slab::Slab::new();
            }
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
    fn expire_entry(&mut self, retry: bool, index: usize, now: Instant) -> Option<Arc<Head>> {
        let entry = &self.lanes.lane(retry).entries[index];
        let head = Arc::clone(&entry.head);
        let owner = entry.owner.upgrade();
        let next = self.lanes.retire(&head);
        if let Some(owner) = owner {
            if owner.deadline.expires_at() <= now {
                owner.release_locked(self, true);
            }
        }
        head.wake.notify_one();
        next
    }

    pub(super) fn expire_fronts(&mut self, now: Instant) {
        for retry in [true, false] {
            let mut successor = None;
            loop {
                let lane = self.lanes.lane(retry);
                let Some(index) = lane.first else {
                    break;
                };
                if lane.entries[index].head.deadline.expires_at() > now {
                    break;
                }
                successor = self.expire_entry(retry, index, now);
            }
            if let Some(next) = successor {
                next.wake.notify_one();
            }
        }
    }

    /// Returns the next time to recheck the queue, or `None` for the front.
    /// A reserved ticket might never be polled. Only its immediate successor
    /// needs to wake when it expires.
    pub(super) fn front_wait(
        &mut self,
        head: &Head,
        deadline: RequestDeadline,
    ) -> Result<Option<Instant>, AdmissionError> {
        let now = Instant::now();
        let expiry = deadline.expires_at().min(head.deadline.expires_at());
        if now >= expiry {
            return Err(AdmissionError::Expired);
        }
        if self.closed {
            return Err(AdmissionError::Closed);
        }
        self.expire_fronts(now);
        let index = head.position.load(Ordering::Acquire);
        loop {
            let lane = self.lanes.lane(head.paid);
            let entry = lane.entries.get(index).ok_or(AdmissionError::Expired)?;
            let Some(previous) = entry.previous else {
                return Ok(None);
            };
            let predecessor = lane.entries[previous].head.deadline.expires_at();
            if predecessor > now {
                return Ok(Some(expiry.min(predecessor)));
            }
            // We are the successor and are already running.
            self.expire_entry(head.paid, previous, now);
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

    pub(super) fn push(&mut self, head: &Arc<Head>, owner: Weak<super::RequestAdmissionSlot>) {
        self.lane(head.paid).push(head, owner);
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

/// A shared dispatcher for operation FIFO heads.
///
/// The dispatcher never holds the state lock while polling a transport.
/// A poll that returns pending releases the turn before the task sleeps.
pub struct DispatchScheduler {
    state: Mutex<DispatchState>,
    #[cfg(test)]
    state_locks: AtomicUsize,
    queues: [OperationQueueBudget; 3],
    changed: Notify,
    weights: Arc<SharedOperationWeights>,
}

struct WaitingHead<'a> {
    scheduler: &'a DispatchScheduler,
    operation: OperationKind,
    head: Arc<Head>,
    competing: bool,
    polling: bool,
    admission: super::AdmissionContext,
    wait: Option<super::WireWaitGuard>,
}

impl OperationQueueBudget {
    fn dispatch_head(
        &self,
        deadline: RequestDeadline,
        allow_wait: bool,
        admission: &super::AdmissionContext,
    ) -> Result<Arc<Head>, AdmissionError> {
        let (paid, initial, owner) = admission
            .slot
            .as_ref()
            .map(|slot| {
                let paid = slot.charged.load(Ordering::Acquire);
                if !Arc::ptr_eq(slot.budget(), &self.0) {
                    return (paid, None, Weak::new());
                }
                if !paid {
                    if let Some(head) = slot.initial.as_ref().filter(|head| !head.retired()) {
                        return (false, Some(Arc::clone(head)), Weak::new());
                    }
                }
                (paid, None, Arc::downgrade(slot))
            })
            .unwrap_or_default();
        if let Some(head) = initial {
            return Ok(head);
        }

        let head = Arc::new(Head::new(deadline, paid));
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        state.expire_fronts(Instant::now());
        let limit = state.queued_limit;
        let lane = state.lanes.lane(paid);
        if lane.first.is_some() && (!allow_wait || lane.entries.len() >= limit) {
            return Err(AdmissionError::Full);
        }
        lane.push(&head, owner);
        Ok(head)
    }

    fn candidate_at(&self, now: Instant, tokens: bool) -> (bool, Option<Arc<Head>>) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.expire_fronts(now);
        state.lanes.candidate(tokens)
    }
}

impl WaitingHead<'_> {
    fn enter_wait(
        &mut self,
        deadline: RequestDeadline,
        allow_wait: bool,
    ) -> Result<(), AdmissionError> {
        if !allow_wait {
            return Err(AdmissionError::Full);
        }
        if self.head.paid && self.wait.is_none() {
            self.wait =
                Some(super::WireWaitGuard::acquire(self.admission.slot.as_ref(), Some(deadline))?);
        }
        Ok(())
    }

    async fn wait_for_front(
        &mut self,
        deadline: RequestDeadline,
        allow_wait: bool,
    ) -> Result<(), AdmissionError> {
        let queue = self.scheduler.queue(self.operation);
        // Publish eligibility before a retiring retry exposes the normal head.
        self.head.runnable.store(true, Ordering::Release);
        loop {
            let wake_at = {
                let mut state = queue.0.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.front_wait(&self.head, deadline)?
            };
            let Some(wake_at) = wake_at else {
                return Ok(());
            };
            self.enter_wait(deadline, allow_wait)?;
            let _ = tokio::time::timeout_at(wake_at, self.head.wake.notified()).await;
        }
    }

    /// Reserve one poll under the dispatch lock. Only a successful grant
    /// commits the returned selector and consumes the two tokens.
    fn select(
        &mut self,
        deadline: RequestDeadline,
    ) -> Result<(Option<SmoothWrr>, Duration), AdmissionError> {
        let mut state = self.scheduler.lock_state();
        deadline.check().map_err(|_| AdmissionError::Expired)?;
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        let now = Instant::now();
        let waits = state.token_waits(now);
        let index = self.operation.index();
        let wait = if self.head.paid {
            Duration::ZERO
        } else {
            waits[index]
        };
        let heads: [_; 3] =
            std::array::from_fn(|i| self.scheduler.queues[i].candidate_at(now, waits[i].is_zero()));
        let mut next = state.selection;
        let chosen = wait.is_zero()
            && !state.polling
            && heads[index]
                .1
                .as_ref()
                .is_some_and(|head| Arc::ptr_eq(head, &self.head))
            && next.select_ready(
                heads.each_ref().map(|(pending, _)| *pending),
                heads.each_ref().map(|(_, head)| head.is_some()),
                self.scheduler.weights.load(),
            ) == Some(self.operation);
        if chosen {
            state.polling = true;
            self.polling = true;
        }
        Ok((chosen.then_some(next), wait))
    }
}

impl Drop for WaitingHead<'_> {
    fn drop(&mut self) {
        if self.polling {
            self.scheduler.lock_state().polling = false;
        }
        // A probe may already have retired its own head on activation.
        // A middle cancellation changes neither eligibility nor token state.
        let mut changed = self.competing;
        let next = if self.head.retired() {
            None
        } else {
            let mut queue = self.scheduler.queues[self.operation.index()]
                .0
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            changed = changed || queue.lanes.is_front(&self.head);
            queue.lanes.retire(&self.head)
        };
        drop(self.wait.take());
        if let Some(next) = next {
            next.wake.notify_one();
        }
        if changed {
            self.scheduler.changed.notify_waiters();
        }
    }
}

impl DispatchScheduler {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, DispatchState> {
        #[cfg(test)]
        self.state_locks.fetch_add(1, Ordering::Relaxed);
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates one-second burst buckets in [`OperationKind::ALL`] order.
    #[must_use]
    pub fn new(operations: [NonZeroU32; 3], aggregate: NonZeroU32) -> Self {
        let now = Instant::now();
        Self {
            #[cfg(test)]
            state_locks: AtomicUsize::new(0),
            state: Mutex::new(DispatchState {
                local: operations.map(|rate| TokenBucket::new(rate, now)),
                aggregate: TokenBucket::new(aggregate, now),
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
        let mut state = self.lock_state();
        let now = Instant::now();
        for (bucket, rate) in state.local.iter_mut().zip(operations) {
            bucket.update(rate, now);
        }
        state.aggregate.update(aggregate, now);
        drop(state);
        self.changed.notify_waiters();
    }

    /// Permanently closes every bucket and wakes pending admissions.
    pub fn close(&self) {
        self.lock_state().closed = true;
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

    /// Waits for both limits, preserving FIFO order among eligible admissions.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Full`] if waiting is prohibited, [`AdmissionError::Closed`] after closure, [`AdmissionError::Expired`]
    /// at expiry, or [`AdmissionError::RateLimited`] if tokens cannot arrive in time.
    pub async fn acquire(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<(), AdmissionError> {
        self.dispatch(operation, deadline, self.queue(operation).allows_waiting(), async {
            Ok::<_, std::convert::Infallible>(())
        })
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
        let admission = super::AdmissionContext::current();
        let head = self
            .queue(operation)
            .dispatch_head(deadline, allow_wait, &admission)?;
        let mut ticket = WaitingHead {
            scheduler: self,
            operation,
            head,
            competing: false,
            polling: false,
            admission,
            wait: None,
        };
        ticket.wait_for_front(deadline, allow_wait).await?;
        ticket.competing = true;
        let waker = Waker::from(ticket.head.clone());
        let probe = super::DISPATCHING.scope((), probe);
        tokio::pin!(probe);
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (selection, wait) = ticket.select(deadline)?;
            if let Some(next) = selection {
                ticket.head.runnable.store(false, Ordering::Release);
                let result = probe.as_mut().poll(&mut Context::from_waker(&waker));
                {
                    let mut state = self.lock_state();
                    state.polling = false;
                    ticket.polling = false;
                    if let Poll::Ready(result) = result {
                        deadline.check().map_err(|_| AdmissionError::Expired)?;
                        if result.is_ok() {
                            state.commit(index, next, ticket.head.paid);
                            if let Some(slot) = &ticket.admission.slot {
                                slot.charged.store(true, Ordering::Release);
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
            ticket.enter_wait(deadline, allow_wait)?;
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
mod tests;
