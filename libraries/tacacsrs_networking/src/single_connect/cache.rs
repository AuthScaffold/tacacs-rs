//! Shared-connection cache ownership for single-connection promotion.
//!
//! [`SharedConnectionCache`] is the single owner of the promoted shared
//! [`MultiplexedConnection`]. It keeps the cache slot, the epoch counter, the
//! closed flag, and the retiring list private so that no other scope can publish
//! a connection without passing through the guarded [`publish_if_current`] fence.
//!
//! # Publication fence
//!
//! A deferred promotion races against client shutdown and against a newer
//! negotiation epoch. The cache resolves both races under one write lock:
//!
//! ```text
//! acquire slot write lock
//!     |
//!     v
//! closed, or caller epoch != current epoch?
//!     |
//!     +-- yes --> drop the candidate connection, publish nothing
//!     |
//!     +-- no ---> upgrade the dedicated connection and store it
//! ```
//!
//! The closed flag and epoch are read while the write lock is held and *before*
//! the dedicated connection is upgraded, so a concurrent close or retirement can
//! never be overwritten by a late promotion.
//!
//! [`publish_if_current`]: SharedConnectionCache::publish_if_current

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::RwLock;

use crate::RequestDeadline;
use crate::connection::MultiplexedConnection;
use crate::connection::failure::record_failure;
use crate::session::SharedSession;
use crate::single_connect::SingleConnectionState;

pub(crate) enum PooledAcquire {
    Acquired {
        session: SharedSession,
        should_scale_out: bool,
    },
    Busy {
        should_scale_out: bool,
    },
    Empty,
}

/// Owns the pooled shared connections and retires them when the last owner drops.
///
/// Under light or moderate load, sessions pack onto connection `0` so extra
/// spillover connections go idle and close cleanly. Under heavy load or high
/// round-trip latency, additional connections up to `max_connections` join the
/// pool and absorb bursts without crossing per-connection server reply limits.
#[derive(Default)]
pub(crate) struct SharedConnectionCache {
    /// Active pooled shared connections in warm-packing preference order.
    slots: RwLock<Vec<Arc<MultiplexedConnection>>>,
    /// Synchronous mirror of `slots` so driver failure handlers can check
    /// whether healthy sibling connections survive without awaiting `slots`.
    live_mirrors: Mutex<Vec<Weak<MultiplexedConnection>>>,
    /// Epoch counter that invalidates promotions captured before a retirement.
    generation: AtomicU64,
    /// Set once the client closes; blocks any further publication.
    closed: AtomicBool,
    transport_failure: Mutex<Option<crate::TransportOrigin>>,
    transport_epoch: crate::TransportEpoch,
    confirmed_epoch: AtomicU64,
    /// Connections removed from `slots` that still have sessions draining.
    retiring: Mutex<Vec<Arc<MultiplexedConnection>>>,
}

impl SharedConnectionCache {
    pub(crate) fn begin_transport(&self) -> crate::TransportOrigin {
        self.transport_epoch.advance()
    }

    /// Allocates a sibling transport origin sharing the active pool generation's epoch.
    pub(crate) fn begin_sibling_transport(&self) -> Option<crate::TransportOrigin> {
        if self.closed.load(Ordering::Acquire) || self.confirmed_epoch.load(Ordering::Acquire) == 0
        {
            return None;
        }
        Some(self.transport_epoch.sibling_origin())
    }

    pub(crate) fn transport_epoch(&self) -> u64 {
        self.confirmed_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn transport_failure_origin(&self) -> Option<crate::TransportOrigin> {
        self.transport_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn current_transport_failure_origin(&self) -> Option<crate::TransportOrigin> {
        let origin = self.transport_failure_origin()?;
        let still_recorded = origin.with_current(|| {
            self.transport_failure_origin()
                .is_some_and(|recorded| recorded.same_source(&origin))
        });
        matches!(still_recorded, Some(true)).then_some(origin)
    }

    /// Synchronous count of live pooled connections.
    pub(crate) fn live_pooled_count(&self) -> usize {
        if self.closed.load(Ordering::Acquire) {
            return 0;
        }
        let mut mirrors = self
            .live_mirrors
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        mirrors.retain(|weak| {
            weak.upgrade().is_some_and(|conn| {
                !conn.driver_finished()
                    && (conn.can_create_sessions()
                        || conn.single_connection_state() == SingleConnectionState::Negotiating)
            })
        });
        mirrors.len()
    }

    /// Records a connection driver failure, isolating single-connection drops when healthy siblings survive.
    pub(crate) fn record_connection_failure(
        &self,
        failed_conn: &MultiplexedConnection,
        origin: &crate::TransportOrigin,
    ) {
        let has_healthy_sibling = {
            let mut mirrors = self
                .live_mirrors
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            mirrors.retain(|weak| {
                weak.upgrade().is_some_and(|conn| {
                    !std::ptr::eq(Arc::as_ptr(&conn), failed_conn) && !conn.driver_finished()
                })
            });
            mirrors
                .iter()
                .filter_map(Weak::upgrade)
                .any(|conn| conn.can_create_sessions() && !conn.driver_finished())
        };
        if has_healthy_sibling {
            origin.mark_isolated_member_failure();
        } else {
            self.record_transport_failure(origin);
        }
    }

    /// Records that the transport identified by `origin` failed.
    pub(crate) fn record_transport_failure(&self, origin: &crate::TransportOrigin) {
        let _recorded = origin.with_current(|| self.store_transport_failure(origin));
    }

    /// Publishes a failure from a native setup.
    pub(crate) fn record_setup_failure(&self, origin: &crate::TransportOrigin) {
        self.store_transport_failure(origin);
    }

    fn store_transport_failure(&self, origin: &crate::TransportOrigin) {
        *self
            .transport_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(origin.clone());
    }

    pub(crate) fn begin_transport_unless_failed(
        &self,
    ) -> Result<crate::TransportOrigin, crate::TransportOrigin> {
        self.transport_epoch
            .advance_unless_failed(|| self.transport_failure_origin())
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn sync_mirrors(&self, slots: &[Arc<MultiplexedConnection>]) {
        *self
            .live_mirrors
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = slots.iter().map(Arc::downgrade).collect();
    }

    /// Permanently blocks publication after the client closes.
    pub(crate) fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.confirmed_epoch.store(0, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.live_mirrors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        if let Ok(mut slots) = self.slots.try_write() {
            for connection in slots.drain(..) {
                self.retain_retiring(connection);
            }
        }
    }

    /// Returns the primary published shared connection, if any.
    #[cfg(test)]
    pub(crate) async fn current(&self) -> Option<Arc<MultiplexedConnection>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.slots.read().await.first().cloned()
    }

    /// Acquires a session from the pool using warm bin-packing on `slots[0]`
    /// and least-loaded spillover across `slots[1..]`.
    pub(crate) async fn acquire_pooled_session<OnAllRejected>(
        &self,
        on_all_rejected: OnAllRejected,
    ) -> PooledAcquire
    where
        OnAllRejected: FnOnce(&Arc<MultiplexedConnection>) + Send,
    {
        if self.closed.load(Ordering::Acquire) {
            return PooledAcquire::Empty;
        }
        let mut dead_found = false;
        let mut can_scale_out = true;
        {
            let slots = self.slots.read().await;
            if slots.is_empty() {
                return PooledAcquire::Empty;
            }
            let mut best_spillover: Option<(&Arc<MultiplexedConnection>, usize)> = None;
            let mut any_alive_or_negotiating = false;

            for conn in slots.iter() {
                if conn.driver_finished() {
                    dead_found = true;
                    continue;
                }
                let state = conn.single_connection_state();
                if state == SingleConnectionState::Negotiating {
                    any_alive_or_negotiating = true;
                    can_scale_out = false;
                    continue;
                }
                if !conn.can_create_sessions() {
                    dead_found = true;
                    continue;
                }
                any_alive_or_negotiating = true;
                let (load, window, soft_pack) = conn.load_window_and_soft_pack();
                if load < soft_pack || window < soft_pack {
                    can_scale_out = false;
                }
                if load < soft_pack && load < window {
                    match conn.try_create_session_within_window() {
                        Ok(Some(session)) => {
                            return PooledAcquire::Acquired {
                                session,
                                should_scale_out: false,
                            };
                        }
                        Ok(None) => {}
                        Err(_) => {
                            dead_found = true;
                            continue;
                        }
                    }
                } else if load < window
                    && best_spillover.is_none_or(|(_, best_load)| load < best_load)
                {
                    best_spillover = Some((conn, load));
                }
            }

            if let Some((candidate, _)) = best_spillover {
                match candidate.try_create_session_within_window() {
                    Ok(Some(session)) => {
                        return PooledAcquire::Acquired {
                            session,
                            should_scale_out: can_scale_out,
                        };
                    }
                    Ok(None) => {}
                    Err(_) => {
                        dead_found = true;
                    }
                }
            }

            if any_alive_or_negotiating && !dead_found {
                return PooledAcquire::Busy {
                    should_scale_out: can_scale_out,
                };
            }
        }

        // Prune dead/rejected connections under the write lock.
        let mut slots = self.slots.write().await;
        let mut last_removed = None;
        let mut i = 0;
        while i < slots.len() {
            let dead = slots[i].driver_finished()
                || (!slots[i].can_create_sessions()
                    && slots[i].single_connection_state() != SingleConnectionState::Negotiating);
            if dead {
                let removed = slots.remove(i);
                last_removed = Some(Arc::clone(&removed));
                self.retain_retiring(removed);
            } else {
                i += 1;
            }
        }
        self.sync_mirrors(&slots);
        if slots.is_empty() {
            if let Some(ref removed) = last_removed {
                on_all_rejected(removed);
            }
            self.confirmed_epoch.store(0, Ordering::Release);
            PooledAcquire::Empty
        } else {
            PooledAcquire::Busy {
                should_scale_out: can_scale_out,
            }
        }
    }

    /// Advances the epoch and moves all cached connections into retirement.
    pub(crate) async fn stop_accepting_new_sessions(&self) {
        let mut slots = self.slots.write().await;
        self.generation.fetch_add(1, Ordering::AcqRel);
        if !slots.is_empty() {
            self.confirmed_epoch.store(0, Ordering::Release);
            self.transport_epoch.invalidate();
            for connection in slots.drain(..) {
                self.retain_retiring(connection);
            }
        }
        self.sync_mirrors(&slots);
    }

    /// Gracefully moves an orphan-saturated connection out of `slots` into `retiring`
    /// without marking the endpoint transport failed or cancelling active sessions.
    pub(crate) async fn retire_draining_if_same(
        &self,
        connection: &Arc<MultiplexedConnection>,
        on_pool_empty: impl FnOnce() + Send,
    ) {
        let mut slots = self.slots.write().await;
        if let Some(pos) = slots.iter().position(|c| Arc::ptr_eq(c, connection)) {
            let removed = slots.remove(pos);
            if slots.is_empty() {
                on_pool_empty();
                self.confirmed_epoch.store(0, Ordering::Release);
            }
            self.sync_mirrors(&slots);
            self.retain_retiring(removed);
        }
    }

    /// Removes `connection` if still present; invokes `rejected` only if the pool becomes empty.
    #[cfg(test)]
    pub(crate) async fn clear_if_same(
        &self,
        connection: &Arc<MultiplexedConnection>,
        rejected: impl FnOnce() + Send,
    ) {
        let mut slots = self.slots.write().await;
        if let Some(pos) = slots.iter().position(|c| Arc::ptr_eq(c, connection)) {
            let removed = slots.remove(pos);
            if slots.is_empty() {
                rejected();
                self.confirmed_epoch.store(0, Ordering::Release);
            }
            self.sync_mirrors(&slots);
            self.retain_retiring(removed);
        }
    }

    /// Evicts a poisoned connection; invokes `rejected` only if the pool becomes empty.
    pub(crate) async fn evict_if_same(
        &self,
        connection: &Arc<MultiplexedConnection>,
        rejected: impl FnOnce() + Send,
    ) {
        let mut slots = self.slots.write().await;
        if let Some(pos) = slots.iter().position(|c| Arc::ptr_eq(c, connection)) {
            let removed = slots.remove(pos);
            if slots.is_empty() {
                rejected();
                self.confirmed_epoch.store(0, Ordering::Release);
            }
            self.sync_mirrors(&slots);
            removed.disable_new_sessions();
        }
    }

    /// Retires an extra (`index > 0`) spillover connection if it is completely idle.
    pub(crate) async fn retire_extra_if_idle(
        &self,
        candidate: &Arc<MultiplexedConnection>,
    ) -> bool {
        let mut slots = self.slots.write().await;
        if slots.len() <= 1 {
            return false;
        }
        let Some(pos) = slots.iter().position(|c| Arc::ptr_eq(c, candidate)) else {
            return true;
        };
        if pos == 0 {
            return false;
        }
        if !candidate.retire_for_scale_in() {
            return false;
        }
        let removed = slots.remove(pos);
        self.sync_mirrors(&slots);
        self.retain_retiring(removed);
        true
    }

    /// Publishes the initial negotiated connection only while the cache generation is current.
    pub(crate) async fn publish_if_current<Upgrade>(
        &self,
        expected_generation: u64,
        upgrade: Upgrade,
    ) where
        Upgrade: FnOnce() -> Option<Arc<MultiplexedConnection>> + Send,
    {
        let mut slots = self.slots.write().await;
        if self.closed.load(Ordering::Acquire)
            || expected_generation != self.generation.load(Ordering::Acquire)
        {
            return;
        }
        if let Some(connection) = upgrade() {
            connection.transport_origin().confirm_shared();
            self.confirmed_epoch.store(
                connection
                    .transport_origin()
                    .shared_epoch()
                    .unwrap_or_default(),
                Ordering::Release,
            );
            *self
                .transport_failure
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
            slots.clear();
            slots.push(connection);
            self.sync_mirrors(&slots);
        }
    }

    /// Appends an additional scale-out connection into the pool if `expected_generation` is current.
    pub(crate) async fn publish_scale_out_if_current(
        &self,
        expected_generation: u64,
        connection: Arc<MultiplexedConnection>,
        max_connections: usize,
    ) -> bool {
        let mut slots = self.slots.write().await;
        if self.closed.load(Ordering::Acquire)
            || expected_generation != self.generation.load(Ordering::Acquire)
            || slots.len() >= max_connections
        {
            connection.disable_new_sessions();
            return false;
        }
        connection.transport_origin().confirm_shared();
        slots.push(connection);
        self.sync_mirrors(&slots);
        true
    }

    /// Joins every retiring connection until `deadline`, keeping only the live ones.
    pub(crate) async fn retire_all_until(&self, deadline: RequestDeadline) -> anyhow::Result<()> {
        let retiring = self
            .retiring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut failure = None;
        for connection in retiring {
            if let Err(error) = connection.close_and_join(deadline).await {
                record_failure(&mut failure, error);
            }
        }
        self.retiring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|connection| !connection.driver_finished());
        failure.map_or(Ok(()), Err)
    }

    fn retain_retiring(&self, connection: Arc<MultiplexedConnection>) {
        let mut retiring = self.retiring.lock().unwrap_or_else(PoisonError::into_inner);
        retiring.retain(|connection| !connection.driver_finished());
        connection.disable_new_sessions();
        retiring.push(connection);
    }

    #[cfg(test)]
    pub(crate) async fn lock_for_test(&self) -> impl Drop + '_ {
        self.slots.write().await
    }

    #[cfg(test)]
    pub(crate) async fn store_for_test(&self, connection: Arc<MultiplexedConnection>) {
        let mut slots = self.slots.write().await;
        slots.clear();
        slots.push(connection);
        self.sync_mirrors(&slots);
    }

    #[cfg(test)]
    pub(crate) fn retiring_is_empty_for_test(&self) -> bool {
        self.retiring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }
}

impl Drop for SharedConnectionCache {
    fn drop(&mut self) {
        for connection in self.slots.get_mut().drain(..) {
            connection.disable_new_sessions();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SharedConnectionCache;

    // The upgrade closure returns `Option<Arc<MultiplexedConnection>>`; a `panic!` body
    // coerces to that type and fails the test if the fence ever calls it.

    #[tokio::test]
    async fn closed_cache_rejects_publication_without_invoking_upgrade() {
        let cache = SharedConnectionCache::default();
        cache.mark_closed();
        cache
            .publish_if_current(cache.generation(), || {
                panic!("the upgrade closure must not run when the cache is closed")
            })
            .await;
        assert!(cache.current().await.is_none());
    }

    #[tokio::test]
    async fn stale_generation_rejects_publication_without_invoking_upgrade() {
        let cache = SharedConnectionCache::default();
        let captured = cache.generation();
        cache.stop_accepting_new_sessions().await;
        assert_ne!(captured, cache.generation());
        cache
            .publish_if_current(captured, || {
                panic!("the upgrade closure must not run for a stale generation")
            })
            .await;
        assert!(cache.current().await.is_none());
    }

    #[tokio::test]
    async fn rejection_callback_runs_only_for_current_connection_under_cache_lock() {
        use std::sync::Arc;

        use crate::connection::MultiplexedConnection;

        let cache = SharedConnectionCache::default();
        let stale = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        let current = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        cache.store_for_test(current.clone()).await;
        cache
            .clear_if_same(&stale, || panic!("stale rejection must not update capability"))
            .await;
        assert!(Arc::ptr_eq(&cache.current().await.unwrap(), &current));
        let mut called = false;
        cache
            .clear_if_same(&current, || {
                assert!(cache.slots.try_write().is_err());
                called = true;
            })
            .await;
        assert!(called);
        assert!(cache.current().await.is_none());
    }
}
