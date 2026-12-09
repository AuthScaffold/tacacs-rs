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
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::RwLock;

use crate::RequestDeadline;
use crate::connection::MultiplexedConnection;
use crate::connection::failure::record_failure;

/// Owns the cached shared connection and retires it when the last owner drops.
///
/// The client holds this as a capability. It never reaches into the slot, epoch,
/// or retiring list directly; it calls the methods below instead.
#[derive(Default)]
pub(crate) struct SharedConnectionCache {
    /// The currently published shared connection, if negotiation promoted one.
    slot: RwLock<Option<Arc<MultiplexedConnection>>>,
    /// Epoch counter that invalidates promotions captured before a retirement.
    generation: AtomicU64,
    /// Set once the client closes; blocks any further publication.
    closed: AtomicBool,
    transport_failure: Mutex<Option<crate::TransportOrigin>>,
    transport_epoch: crate::TransportEpoch,
    confirmed_epoch: AtomicU64,
    /// Connections removed from the slot that still have sessions draining.
    retiring: Mutex<Vec<Arc<MultiplexedConnection>>>,
}

impl SharedConnectionCache {
    pub(crate) fn begin_transport(&self) -> crate::TransportOrigin {
        self.transport_epoch.advance()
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

    /// Records that the transport identified by `origin` failed.
    ///
    /// Setup and driver code call this before waking waiters, so any caller that
    /// observes the failure also observes this marker. If a replacement has
    /// already started, the epoch fence rejects the stale origin.
    pub(crate) fn record_transport_failure(&self, origin: &crate::TransportOrigin) {
        let _recorded = origin.with_current(|| self.store_transport_failure(origin));
    }

    /// Publishes a failure from a native setup.
    ///
    /// Shared setup still owns the pending slot, which prevents another dial
    /// from advancing the origin. Dedicated origins never advance. Neither
    /// path needs to wait for routing code that holds the epoch lock.
    pub(crate) fn record_setup_failure(&self, origin: &crate::TransportOrigin) {
        self.store_transport_failure(origin);
    }

    fn store_transport_failure(&self, origin: &crate::TransportOrigin) {
        *self
            .transport_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(origin.clone());
    }

    /// Starts a replacement transport unless the current transport has a recorded failure.
    ///
    /// The failure check and the epoch advance are atomic with
    /// [`Self::record_transport_failure`]. A caller that passed an earlier
    /// failure check therefore cannot start a replacement that hides a
    /// failure recorded in the meantime.
    ///
    /// # Errors
    /// Returns the recorded failure's origin when the current transport failed.
    pub(crate) fn begin_transport_unless_failed(
        &self,
    ) -> Result<crate::TransportOrigin, crate::TransportOrigin> {
        self.transport_epoch
            .advance_unless_failed(|| self.transport_failure_origin())
    }

    /// Returns the current epoch so a negotiation can detect later retirements.
    ///
    /// A promotion captures this value when it starts and presents it to
    /// [`Self::publish_if_current`] when the session completes.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Permanently blocks publication after the client closes.
    pub(crate) fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.confirmed_epoch.store(0, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut slot) = self.slot.try_write() {
            if let Some(connection) = slot.take() {
                self.retain_retiring(connection);
            }
        }
    }

    /// Returns the published shared connection without serializing callers.
    ///
    /// This is the hot path for shared-session creation; it only takes the read
    /// side of the slot lock.
    pub(crate) async fn current(&self) -> Option<Arc<MultiplexedConnection>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.slot.read().await.clone()
    }

    /// Advances the epoch and moves any cached connection into retirement.
    ///
    /// Bumping the epoch under the write lock fences every promotion that was
    /// captured earlier, so a slow negotiation cannot repopulate the slot after
    /// this returns.
    pub(crate) async fn stop_accepting_new_sessions(&self) {
        let mut slot = self.slot.write().await;
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Some(connection) = slot.take() {
            self.confirmed_epoch.store(0, Ordering::Release);
            self.retain_retiring(connection);
        }
    }

    /// Removes the cached connection only if it is the one the caller observed.
    ///
    /// A different connection can already occupy the slot after a reconnect, so
    /// the pointer identity check avoids retiring a healthy replacement.
    /// The callback updates capability state under the same cache lock.
    pub(crate) async fn clear_if_same(
        &self,
        connection: &Arc<MultiplexedConnection>,
        rejected: impl FnOnce() + Send,
    ) {
        let mut slot = self.slot.write().await;
        if slot
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, connection))
        {
            rejected();
            self.confirmed_epoch.store(0, Ordering::Release);
            if let Some(connection) = slot.take() {
                self.retain_retiring(connection);
            }
        }
    }

    /// Evicts a poisoned connection without keeping it in graceful retirement.
    pub(crate) async fn evict_if_same(
        &self,
        connection: &Arc<MultiplexedConnection>,
        rejected: impl FnOnce() + Send,
    ) {
        let mut slot = self.slot.write().await;
        if slot
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, connection))
        {
            rejected();
            self.confirmed_epoch.store(0, Ordering::Release);
            if let Some(connection) = slot.take() {
                connection.disable_new_sessions();
            }
        }
    }

    /// Publishes a promoted connection only while the cache is still current.
    ///
    /// The closed flag and `expected_generation` are checked while the write
    /// lock is held and before `upgrade` runs. When the fence rejects the
    /// publication, `upgrade` is never called and the candidate connection is
    /// dropped, so a late promotion cannot overwrite a close or a newer epoch.
    /// The callback can reject a stale negotiation epoch by returning `None`.
    pub(crate) async fn publish_if_current<Upgrade>(
        &self,
        expected_generation: u64,
        upgrade: Upgrade,
    ) where
        Upgrade: FnOnce() -> Option<Arc<MultiplexedConnection>> + Send,
    {
        let mut slot = self.slot.write().await;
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
            *slot = Some(connection);
        }
    }

    /// Joins every retiring connection until `deadline`, keeping only the live ones.
    ///
    /// Returns the first drain failure after attempting to join all connections.
    ///
    /// # Errors
    ///
    /// Returns a driver I/O error or task failure from a retiring connection.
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

    /// Disables new sessions on a connection and tracks it until its driver ends.
    ///
    /// Finished connections are pruned first so the retiring list cannot grow
    /// without bound across repeated reconnects.
    fn retain_retiring(&self, connection: Arc<MultiplexedConnection>) {
        let mut retiring = self.retiring.lock().unwrap_or_else(PoisonError::into_inner);
        retiring.retain(|connection| !connection.driver_finished());
        connection.disable_new_sessions();
        retiring.push(connection);
    }

    #[cfg(test)]
    pub(crate) async fn lock_for_test(&self) -> impl Drop + '_ {
        self.slot.write().await
    }

    #[cfg(test)]
    pub(crate) async fn store_for_test(&self, connection: Arc<MultiplexedConnection>) {
        *self.slot.write().await = Some(connection);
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
        if let Some(connection) = self.slot.get_mut().take() {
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
                assert!(cache.slot.try_write().is_err());
                called = true;
            })
            .await;
        assert!(called);
        assert!(cache.current().await.is_none());
    }
}
