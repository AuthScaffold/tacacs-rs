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

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::RwLock;
use tokio::time::Instant;

use crate::RequestDeadline;
use crate::connection::MultiplexedConnection;
use crate::connection::failure::record_failure;
use crate::session::SharedSession;
use crate::single_connect::SingleConnectionState;

/// Window after a scale-out dial within which an abrupt or peer-FIN incumbent close is treated as LRU eviction.
const SCALE_OUT_LRU_EVICTION_WINDOW: Duration = Duration::from_secs(2);

/// RAII guard tracking an in-progress replacement dial/negotiation so dying draining sockets
/// in `retiring` never poison the active pool epoch while replacement setup is running.
pub(crate) struct ReplacementDialGuard(Arc<SharedConnectionCache>);

impl Drop for ReplacementDialGuard {
    fn drop(&mut self) {
        let mut meta = self.0.lock_meta();
        meta.in_flight_replacement_dials = meta.in_flight_replacement_dials.saturating_sub(1);
    }
}

/// RAII guard tracking an in-progress scale-out sibling dial so accept-new / LRU-evict-old
/// incumbents are isolated and survive onto the incoming sibling.
pub(crate) struct SiblingDialGuard {
    cache: Arc<SharedConnectionCache>,
    repopulate_claimed: bool,
}

impl SiblingDialGuard {
    pub(crate) fn mark_repopulate_claimed(&mut self) {
        self.repopulate_claimed = true;
    }
}

impl Drop for SiblingDialGuard {
    fn drop(&mut self) {
        let mut meta = self.cache.lock_meta();
        meta.in_flight_sibling_dials = meta.in_flight_sibling_dials.saturating_sub(1);
        if !self.repopulate_claimed && meta.in_flight_sibling_dials == 0 {
            meta.lru_repopulate_tokens = 0;
        }
    }
}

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

#[derive(Default)]
struct PoolMeta {
    closed: bool,
    generation: u64,
    confirmed_epoch: u64,
    live_mirrors: Vec<Weak<MultiplexedConnection>>,
    retiring: Vec<Arc<MultiplexedConnection>>,
    in_flight_replacement_dials: usize,
    in_flight_sibling_dials: usize,
    lru_repopulate_tokens: usize,
    lru_clamp_pending: bool,
    last_scale_out_at: Option<Instant>,
}

impl PoolMeta {
    fn is_viable_member(conn: &Arc<MultiplexedConnection>) -> bool {
        !conn.driver_finished()
            && (conn.can_create_sessions()
                || conn.single_connection_state() == SingleConnectionState::Negotiating)
    }

    fn retain_retiring(&mut self, connection: Arc<MultiplexedConnection>) {
        self.retiring.retain(|conn| !conn.driver_finished());
        connection.disable_new_sessions();
        self.retiring.push(connection);
    }

    fn was_recent_scale_out(&self) -> bool {
        self.last_scale_out_at
            .is_some_and(|at| at.elapsed() <= SCALE_OUT_LRU_EVICTION_WINDOW)
    }

    fn preserve_epoch_on_dial(&mut self) -> bool {
        self.retiring.retain(|conn| !conn.driver_finished());
        (self.in_flight_sibling_dials > 0 && self.lru_repopulate_tokens > 0)
            || self.retiring.iter().any(|conn| conn.has_live_sessions())
    }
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
    /// Synchronized pool metadata, mirrors, retiring set, and dial/close fences.
    meta: Mutex<PoolMeta>,
    transport_failure: Mutex<Option<crate::TransportOrigin>>,
    transport_epoch: crate::TransportEpoch,
}

impl SharedConnectionCache {
    fn lock_meta(&self) -> std::sync::MutexGuard<'_, PoolMeta> {
        self.meta.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn begin_replacement_dial(self: &Arc<Self>) -> ReplacementDialGuard {
        self.lock_meta().in_flight_replacement_dials += 1;
        ReplacementDialGuard(Arc::clone(self))
    }

    pub(crate) fn begin_sibling_dial(self: &Arc<Self>) -> SiblingDialGuard {
        {
            let mut meta = self.lock_meta();
            meta.in_flight_sibling_dials += 1;
            meta.last_scale_out_at = Some(Instant::now());
        }
        SiblingDialGuard {
            cache: Arc::clone(self),
            repopulate_claimed: false,
        }
    }

    pub(crate) fn take_lru_eviction_detected(&self) -> bool {
        let mut meta = self.lock_meta();
        std::mem::replace(&mut meta.lru_clamp_pending, false)
    }

    /// Correlates a peer-initiated clean `IdleEof` on an active pooled member with an
    /// active or recent scale-out dial so accept-new / FIN-old peers still clamp and survive.
    pub(crate) fn note_peer_idle_eof(&self, eof_conn: &MultiplexedConnection) {
        let mut meta = self.lock_meta();
        let is_retiring = meta
            .retiring
            .iter()
            .any(|conn| std::ptr::eq(Arc::as_ptr(conn), eof_conn));
        if !is_retiring && (meta.in_flight_sibling_dials > 0 || meta.was_recent_scale_out()) {
            meta.lru_clamp_pending = true;
            if meta.in_flight_sibling_dials > 0 {
                meta.lru_repopulate_tokens = meta.lru_repopulate_tokens.saturating_add(1);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn begin_transport(&self) -> crate::TransportOrigin {
        self.transport_epoch.advance()
    }

    /// Joins the active un-failed pool generation when draining sessions or an incoming sibling
    /// dial remain live, or opens a fresh epoch otherwise.
    pub(crate) fn join_or_begin_transport(&self) -> crate::TransportOrigin {
        let preserve_epoch = self.lock_meta().preserve_epoch_on_dial();
        let has_failure = self.transport_failure_origin().is_some();
        self.transport_epoch
            .join_or_advance(preserve_epoch, has_failure)
    }

    /// Allocates a sibling transport origin sharing the active pool generation's epoch.
    pub(crate) fn begin_sibling_transport(&self) -> Option<crate::TransportOrigin> {
        {
            let meta = self.lock_meta();
            if meta.closed || meta.confirmed_epoch == 0 {
                return None;
            }
        }
        self.transport_epoch.sibling_origin()
    }

    pub(crate) fn transport_epoch(&self) -> u64 {
        self.lock_meta().confirmed_epoch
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

    /// Synchronous count of live usable or negotiating pooled connections.
    pub(crate) fn live_pooled_count(&self) -> usize {
        let mut meta = self.lock_meta();
        if meta.closed {
            return 0;
        }
        meta.live_mirrors.retain(|weak| {
            weak.upgrade()
                .is_some_and(|c| PoolMeta::is_viable_member(&c))
        });
        meta.live_mirrors.len()
    }

    /// Records a connection driver failure, atomically checking surviving viable members
    /// and in-progress replacement/scale-out dials under `PoolMeta`.
    pub(crate) fn record_connection_failure(
        &self,
        failed_conn: &MultiplexedConnection,
        origin: &crate::TransportOrigin,
    ) {
        let isolate = {
            let mut meta = self.lock_meta();
            meta.live_mirrors.retain(|weak| {
                weak.upgrade().is_some_and(|conn| {
                    !std::ptr::eq(Arc::as_ptr(&conn), failed_conn)
                        && PoolMeta::is_viable_member(&conn)
                })
            });
            let has_viable_sibling = !meta.live_mirrors.is_empty();
            let is_retiring = meta
                .retiring
                .iter()
                .any(|conn| std::ptr::eq(Arc::as_ptr(conn), failed_conn));
            let sibling_dialling = meta.in_flight_sibling_dials > 0;
            if !is_retiring && (sibling_dialling || meta.was_recent_scale_out()) {
                meta.lru_clamp_pending = true;
                if sibling_dialling {
                    meta.lru_repopulate_tokens = meta.lru_repopulate_tokens.saturating_add(1);
                }
            }
            let replacement_dialling = meta.in_flight_replacement_dials > 0;
            has_viable_sibling || (is_retiring && replacement_dialling) || sibling_dialling
        };
        if isolate {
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

    pub(crate) fn join_or_begin_transport_unless_failed(
        &self,
    ) -> Result<crate::TransportOrigin, crate::TransportOrigin> {
        let preserve_epoch = self.lock_meta().preserve_epoch_on_dial();
        self.transport_epoch
            .join_or_advance_unless_failed(preserve_epoch, || self.transport_failure_origin())
    }

    #[cfg(test)]
    pub(crate) fn begin_transport_unless_failed(
        &self,
    ) -> Result<crate::TransportOrigin, crate::TransportOrigin> {
        self.transport_epoch
            .advance_unless_failed(|| self.transport_failure_origin())
    }

    pub(crate) fn generation(&self) -> u64 {
        self.lock_meta().generation
    }

    /// Permanently blocks publication after the client closes under one `PoolMeta` fence.
    pub(crate) fn mark_closed(&self) {
        {
            let mut meta = self.lock_meta();
            meta.closed = true;
            meta.confirmed_epoch = 0;
            meta.generation = meta.generation.wrapping_add(1);
            meta.live_mirrors.clear();
            meta.lru_repopulate_tokens = 0;
        }
        if let Ok(mut slots) = self.slots.try_write() {
            let mut meta = self.lock_meta();
            for connection in slots.drain(..) {
                meta.retain_retiring(connection);
            }
        }
    }

    /// Returns the primary published shared connection, if any.
    #[cfg(test)]
    pub(crate) async fn current(&self) -> Option<Arc<MultiplexedConnection>> {
        if self.lock_meta().closed {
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
        if self.lock_meta().closed {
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
        let mut retired_now = Vec::new();
        while i < slots.len() {
            let dead = !PoolMeta::is_viable_member(&slots[i]);
            if dead {
                let removed = slots.remove(i);
                last_removed = Some(Arc::clone(&removed));
                retired_now.push(removed);
            } else {
                i += 1;
            }
        }
        {
            let mut meta = self.lock_meta();
            for conn in retired_now {
                meta.retain_retiring(conn);
            }
            if meta.closed {
                for conn in slots.drain(..) {
                    meta.retain_retiring(conn);
                }
                meta.confirmed_epoch = 0;
                meta.live_mirrors.clear();
                return PooledAcquire::Empty;
            }
            meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
            if slots.is_empty() {
                meta.confirmed_epoch = 0;
            }
        }
        if slots.is_empty() {
            if let Some(ref removed) = last_removed {
                on_all_rejected(removed);
            }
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
        if !slots.is_empty() {
            self.transport_epoch.invalidate();
        }
        let mut meta = self.lock_meta();
        meta.generation = meta.generation.wrapping_add(1);
        meta.confirmed_epoch = 0;
        meta.lru_repopulate_tokens = 0;
        for connection in slots.drain(..) {
            meta.retain_retiring(connection);
        }
        meta.live_mirrors.clear();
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
            let became_empty = slots.is_empty();
            {
                let mut meta = self.lock_meta();
                if became_empty {
                    meta.confirmed_epoch = 0;
                }
                meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
                meta.retain_retiring(removed);
            }
            if became_empty {
                on_pool_empty();
            }
        }
    }

    /// Removes `connection` if still present; invokes `rejected` only if the pool becomes empty.
    #[cfg(test)]
    pub(crate) async fn clear_if_same(
        &self,
        connection: &Arc<MultiplexedConnection>,
        rejected: impl FnOnce() + Send,
    ) {
        self.retire_draining_if_same(connection, rejected).await;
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
            let became_empty = slots.is_empty();
            {
                let mut meta = self.lock_meta();
                if became_empty {
                    meta.confirmed_epoch = 0;
                }
                meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
            }
            if became_empty {
                rejected();
            }
            removed.disable_new_sessions();
        }
    }

    /// Retires an extra (`index > 0`) spillover connection if it is completely idle
    /// and at least one other viable pooled connection remains.
    pub(crate) async fn retire_extra_if_idle(
        &self,
        candidate: &Arc<MultiplexedConnection>,
    ) -> bool {
        let mut slots = self.slots.write().await;
        let viable_others = slots
            .iter()
            .filter(|c| !Arc::ptr_eq(c, candidate) && PoolMeta::is_viable_member(c))
            .count();
        if viable_others == 0 {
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
        let mut meta = self.lock_meta();
        meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
        meta.retain_retiring(removed);
        true
    }

    /// Publishes the initial negotiated connection atomically under `slots` + `PoolMeta`.
    pub(crate) async fn publish_if_current<Upgrade>(
        &self,
        expected_generation: u64,
        upgrade: Upgrade,
    ) where
        Upgrade: FnOnce() -> Option<Arc<MultiplexedConnection>> + Send,
    {
        let mut slots = self.slots.write().await;
        {
            let meta = self.lock_meta();
            if meta.closed || expected_generation != meta.generation {
                return;
            }
        }
        if let Some(connection) = upgrade() {
            connection.transport_origin().confirm_shared();
            *self
                .transport_failure
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
            let mut meta = self.lock_meta();
            if meta.closed || expected_generation != meta.generation {
                meta.retain_retiring(connection);
                return;
            }
            slots.clear();
            meta.confirmed_epoch = connection
                .transport_origin()
                .shared_epoch()
                .unwrap_or_default();
            slots.push(connection);
            meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
        }
    }

    /// Appends an additional scale-out connection into the pool atomically under `slots` + `PoolMeta`.
    ///
    /// Does not call `confirm_shared()` prematurely; the new socket confirms shared capability
    /// on its own first validated single-connect reply per RFC 8907 §4.3.
    pub(crate) async fn publish_scale_out_if_current(
        &self,
        expected_generation: u64,
        connection: Arc<MultiplexedConnection>,
        max_connections: usize,
        dial_guard: &mut SiblingDialGuard,
        on_repopulated: impl FnOnce() + Send,
    ) -> bool {
        let mut slots = self.slots.write().await;
        let origin_current = connection
            .transport_origin()
            .with_current(|| true)
            .unwrap_or(false);
        let has_failure = self.current_transport_failure_origin().is_some();
        if !origin_current || has_failure || slots.len() >= max_connections {
            connection.disable_new_sessions();
            return false;
        }
        let was_empty = slots.is_empty();
        {
            let mut meta = self.lock_meta();
            if meta.closed || expected_generation != meta.generation {
                meta.retain_retiring(connection);
                return false;
            }
            if was_empty {
                if meta.lru_repopulate_tokens == 0 {
                    connection.disable_new_sessions();
                    return false;
                }
                meta.lru_repopulate_tokens -= 1;
                dial_guard.mark_repopulate_claimed();
                meta.confirmed_epoch = connection
                    .transport_origin()
                    .raw_epoch()
                    .unwrap_or_default();
            }
            meta.last_scale_out_at = Some(Instant::now());
            slots.push(connection);
            meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
        }
        if was_empty {
            on_repopulated();
        }
        true
    }

    /// Joins every retiring connection until `deadline`, keeping only the live ones.
    pub(crate) async fn retire_all_until(&self, deadline: RequestDeadline) -> anyhow::Result<()> {
        let retiring = self.lock_meta().retiring.clone();
        let mut failure = None;
        for connection in retiring {
            if let Err(error) = connection.close_and_join(deadline).await {
                record_failure(&mut failure, error);
            }
        }
        self.lock_meta()
            .retiring
            .retain(|connection| !connection.driver_finished());
        failure.map_or(Ok(()), Err)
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
        let mut meta = self.lock_meta();
        meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
    }

    #[cfg(test)]
    pub(crate) fn retiring_is_empty_for_test(&self) -> bool {
        self.lock_meta().retiring.is_empty()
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

    #[tokio::test]
    async fn publish_scale_out_rejects_empty_pool_and_obsolete_origin() {
        use std::sync::Arc;

        use crate::PoolOptions;
        use crate::connection::MultiplexedConnection;

        let cache = Arc::new(SharedConnectionCache::default());
        let primary_origin = cache.join_or_begin_transport();
        let primary = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            primary_origin,
            PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));
        let gen0 = cache.generation();
        cache
            .publish_if_current(gen0, || Some(Arc::clone(&primary)))
            .await;

        let sibling_origin = cache.begin_sibling_transport().unwrap();
        let sibling = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            sibling_origin,
            PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));

        let mut sib_guard = cache.begin_sibling_dial();
        // 1. Empty pool rejects scale-out publication even when generation did not change!
        cache.evict_if_same(&primary, || {}).await;
        assert!(
            !cache
                .publish_scale_out_if_current(gen0, Arc::clone(&sibling), 4, &mut sib_guard, || {})
                .await,
            "scale-out must never repopulate an empty pool"
        );
        assert!(cache.current().await.is_none());

        // 2. Re-seed a newer epoch pool with same `gen0` and verify obsolete-epoch sibling is rejected!
        let newer_origin = cache.join_or_begin_transport();
        let newer_primary = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            newer_origin,
            PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));
        let (_peer_a, client_a) = tokio::io::duplex(64);
        let (ra, wa) = tokio::io::split(client_a);
        newer_primary.run_with_halves(ra, wa);
        cache
            .publish_if_current(gen0, || Some(Arc::clone(&newer_primary)))
            .await;

        let stale_sibling = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            sibling.transport_origin(),
            PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));
        assert!(
            !cache
                .publish_scale_out_if_current(gen0, stale_sibling, 4, &mut sib_guard, || {})
                .await,
            "scale-out with obsolete TransportEpoch must be rejected"
        );
        drop(sib_guard);
        assert_eq!(cache.live_pooled_count(), 1);
        let _ = newer_primary.retire_for_scale_in();
    }

    #[tokio::test]
    async fn join_or_begin_transport_preserves_epoch_while_draining_session_lives() {
        use std::sync::Arc;

        use crate::PoolOptions;
        use crate::connection::MultiplexedConnection;

        let cache = Arc::new(SharedConnectionCache::default());
        let first_origin = cache.join_or_begin_transport_unless_failed().unwrap();
        let first_conn = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            first_origin.clone(),
            PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));
        let (_peer_b, client_b) = tokio::io::duplex(64);
        let (rb, wb) = tokio::io::split(client_b);
        first_conn.run_with_halves(rb, wb);
        cache
            .publish_if_current(cache.generation(), || Some(Arc::clone(&first_conn)))
            .await;

        // Pin a live session on `first_conn`, then gracefully rotate `first_conn` to `retiring`.
        let draining_session = first_conn.create_session().unwrap();
        cache.retire_draining_if_same(&first_conn, || {}).await;

        // Replacement socket joins the same epoch (so `first_origin.with_current` stays valid!),
        // while having a distinct per-socket `same_source` identity!
        let replacement_origin = cache.join_or_begin_transport_unless_failed().unwrap();
        assert!(first_origin.with_current(|| ()).is_some());
        assert!(!replacement_origin.same_source(&first_origin));

        // Once the draining session finishes, a subsequent cold dial advances to a new epoch!
        draining_session.complete();
        let next_epoch_origin = cache.join_or_begin_transport_unless_failed().unwrap();
        assert!(first_origin.with_current(|| ()).is_none());
        assert!(next_epoch_origin.with_current(|| ()).is_some());
    }

    #[tokio::test]
    async fn draining_socket_failure_during_in_progress_replacement_dial_is_isolated() {
        use std::sync::Arc;

        use crate::PoolOptions;
        use crate::connection::MultiplexedConnection;

        let cache = Arc::new(SharedConnectionCache::default());
        let first_origin = cache.join_or_begin_transport_unless_failed().unwrap();
        let first_conn = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            first_origin.clone(),
            PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));
        let (_peer, client_io) = tokio::io::duplex(64);
        let (r, w) = tokio::io::split(client_io);
        first_conn.run_with_halves(r, w);
        cache
            .publish_if_current(cache.generation(), || Some(Arc::clone(&first_conn)))
            .await;

        let _draining_getpass = first_conn.create_session().unwrap();
        cache.retire_draining_if_same(&first_conn, || {}).await;

        // Replacement B begins dialing and joins epoch E while holding `ReplacementDialGuard`.
        let dial_guard = cache.begin_replacement_dial();
        let replacement_origin = cache.join_or_begin_transport_unless_failed().unwrap();
        assert!(first_origin.with_current(|| ()).is_some());

        // Draining socket A wedges/resets BEFORE B finishes connecting and publishing!
        cache.record_connection_failure(&first_conn, &first_origin);
        assert!(
            first_origin.is_isolated_member_failure(),
            "dying draining socket must be isolated while replacement dial is in progress"
        );
        assert!(
            cache.current_transport_failure_origin().is_none(),
            "draining socket death must NOT poison active pool epoch against replacement B"
        );
        assert!(replacement_origin.with_current(|| ()).is_some());
        drop(dial_guard);
    }

    #[tokio::test]
    async fn accept_new_evict_old_lru_peer_survives_onto_sibling_and_flags_clamp() {
        use std::sync::Arc;

        use crate::PoolOptions;
        use crate::connection::MultiplexedConnection;

        let cache = Arc::new(SharedConnectionCache::default());
        let incumbent_origin = cache.join_or_begin_transport_unless_failed().unwrap();
        let incumbent = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            incumbent_origin.clone(),
            PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));
        let (_p1, c1) = tokio::io::duplex(64);
        let (r1, w1) = tokio::io::split(c1);
        incumbent.run_with_halves(r1, w1);
        let gen0 = cache.generation();
        cache
            .publish_if_current(gen0, || Some(Arc::clone(&incumbent)))
            .await;

        // Begin sibling scale-out B; peer accepts B and immediately LRU-evicts incumbent A before B publishes!
        let mut sibling_dial = cache.begin_sibling_dial();
        let sibling_origin = cache.begin_sibling_transport().unwrap();
        cache.record_connection_failure(&incumbent, &incumbent_origin);
        cache.evict_if_same(&incumbent, || {}).await;
        assert!(incumbent_origin.is_isolated_member_failure());
        assert!(cache.current_transport_failure_origin().is_none());

        let sibling = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            sibling_origin,
            PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));
        let (_p2, c2) = tokio::io::duplex(64);
        let (r2, w2) = tokio::io::split(c2);
        sibling.run_with_halves(r2, w2);

        let mut repopulated = false;
        assert!(
            cache
                .publish_scale_out_if_current(
                    gen0,
                    Arc::clone(&sibling),
                    4,
                    &mut sibling_dial,
                    || {
                        repopulated = true;
                    },
                )
                .await,
            "incoming sibling must survive and repopulate pool when sole incumbent was LRU-evicted mid-dial"
        );
        drop(sibling_dial);
        assert!(repopulated);
        assert!(cache.take_lru_eviction_detected());
        assert_eq!(cache.live_pooled_count(), 1);
        let _ = sibling.retire_for_scale_in();
    }
}
