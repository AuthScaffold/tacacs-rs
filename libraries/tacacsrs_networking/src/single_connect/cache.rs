//! Shared-connection pool publication and retirement.
//!
//! Publication locks the pool slots, then the transport epoch, then pool metadata.
//! Negotiation settles only inside those fences. A rejected candidate stays in
//! the retiring set so its live sessions and driver remain owned through teardown.
//!
//! Orphan rotation rechecks sibling availability under the slots write lock and
//! disables admission under the candidate's session-manager lock. Concurrent
//! rotations cannot each remove what they observed as a non-final usable socket.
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

/// Post-publish window (`500ms`) within which an abrupt mid-flight I/O reset of an
/// incumbent socket is correlated with plain-TCP accept-new / evict-old connection caps.
const POST_PUBLISH_ABRUPT_EVICTION_WINDOW: Duration = Duration::from_millis(500);

/// Maximum duration (`2s`) an uncompleted sibling negotiation can veto further scale-out.
const MAX_NEGOTIATION_SCALE_OUT_VETO: Duration = Duration::from_secs(2);

/// RAII guard tracking an in-progress replacement dial/negotiation so dying draining sockets
/// in `retiring` never poison the active pool epoch while replacement setup is running.
pub(crate) struct ReplacementDialGuard(Weak<SharedConnectionCache>);

impl Drop for ReplacementDialGuard {
    fn drop(&mut self) {
        let Some(cache) = self.0.upgrade() else {
            return;
        };
        let mut meta = cache.lock_meta();
        meta.in_flight_replacement_dials = meta.in_flight_replacement_dials.saturating_sub(1);
    }
}

/// RAII guard tracking an in-progress scale-out sibling dial so accept-new / LRU-evict-old
/// incumbents are isolated and survive onto the incoming sibling.
pub(crate) struct SiblingDialGuard {
    cache: Arc<SharedConnectionCache>,
    failure_sequence: u64,
    origin: crate::TransportOrigin,
}

impl Drop for SiblingDialGuard {
    fn drop(&mut self) {
        let finalized = self.origin.with_current(|| {
            let mut meta = self.cache.lock_meta();
            meta.finish_sibling_dial();
            if !meta.closed
                && meta.in_flight_sibling_dials == 0
                && meta.member_failure_sequence != self.failure_sequence
                && !meta
                    .live_mirrors
                    .iter()
                    .filter_map(Weak::upgrade)
                    .any(|conn| PoolMeta::is_viable_member(&conn))
            {
                self.cache.store_transport_failure(&self.origin);
            }
        });
        if finalized.is_none() {
            self.cache.lock_meta().finish_sibling_dial();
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

enum PoolSelection {
    Ready(PooledAcquire),
    Prune { should_scale_out: bool },
}

#[derive(Default)]
struct PoolMeta {
    closed: bool,
    generation: u64,
    confirmed_epoch: u64,
    live_mirrors: Vec<Weak<MultiplexedConnection>>,
    starting: Vec<Arc<MultiplexedConnection>>,
    retiring: Vec<Arc<MultiplexedConnection>>,
    joined_failure: Option<anyhow::Error>,
    in_flight_replacement_dials: usize,
    in_flight_sibling_dials: usize,
    lru_repopulate_tokens: usize,
    member_failure_sequence: u64,
    last_scale_out_published_at: Option<Instant>,
}

impl PoolMeta {
    fn finish_start(&mut self, connection: &Arc<MultiplexedConnection>) {
        self.starting
            .retain(|pending| !Arc::ptr_eq(pending, connection));
    }

    fn retire_starting(&mut self) {
        while let Some(connection) = self.starting.pop() {
            self.retain_retiring(connection);
        }
    }

    fn finish_sibling_dial(&mut self) {
        self.in_flight_sibling_dials = self.in_flight_sibling_dials.saturating_sub(1);
        self.lru_repopulate_tokens = self.lru_repopulate_tokens.min(self.in_flight_sibling_dials);
    }

    fn is_viable_member(conn: &Arc<MultiplexedConnection>) -> bool {
        !conn.driver_finished()
            && (conn.can_create_sessions()
                || conn.single_connection_state() == SingleConnectionState::Negotiating)
    }

    fn retain_retiring(&mut self, connection: Arc<MultiplexedConnection>) {
        self.finish_start(&connection);
        self.reap_finished();
        connection.disable_new_sessions();
        if !self
            .retiring
            .iter()
            .any(|retired| Arc::ptr_eq(retired, &connection))
        {
            self.retiring.push(connection);
        }
    }

    fn reap_finished(&mut self) {
        let failure = &mut self.joined_failure;
        for members in [&mut self.starting, &mut self.retiring] {
            members.retain(|connection| match connection.try_join_finished() {
                Some(result) => {
                    if let Err(error) = result {
                        record_failure(failure, error);
                    }
                    false
                }
                None => true,
            });
        }
    }

    fn preserve_epoch_on_dial(&mut self) -> bool {
        self.reap_finished();
        (self.in_flight_sibling_dials > 0 && self.lru_repopulate_tokens > 0)
            || self
                .live_mirrors
                .iter()
                .filter_map(Weak::upgrade)
                .any(|conn| Self::is_viable_member(&conn))
            || self.retiring.iter().any(|conn| conn.has_live_sessions())
    }
}

/// Owns the pooled shared connections and retires them when the last owner drops.
///
/// The default policy packs light traffic onto fast connections. The
/// least-outstanding policy shares traffic among open connections instead.
#[derive(Default)]
pub(crate) struct SharedConnectionCache {
    /// Active pooled shared connections in warm-packing preference order.
    slots: RwLock<Vec<Arc<MultiplexedConnection>>>,
    /// Next slot to prefer on equal load, only for least-outstanding pools.
    next_tie: Option<Mutex<usize>>,
    /// Synchronized pool metadata, mirrors, retiring set, and dial/close fences.
    meta: Mutex<PoolMeta>,
    transport_failure: Mutex<Option<crate::TransportOrigin>>,
    transport_epoch: crate::TransportEpoch,
    #[cfg(test)]
    ranking_scratch_slots: std::sync::atomic::AtomicUsize,
}

impl SharedConnectionCache {
    pub(crate) fn new(mode: crate::CongestionControl) -> Self {
        let mut cache = Self::default();
        if mode == crate::CongestionControl::LeastOutstanding {
            cache.next_tie = Some(Mutex::new(0));
        }
        cache
    }

    fn lock_meta(&self) -> std::sync::MutexGuard<'_, PoolMeta> {
        self.meta.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn begin_replacement_dial(self: &Arc<Self>) -> ReplacementDialGuard {
        self.lock_meta().in_flight_replacement_dials += 1;
        ReplacementDialGuard(Arc::downgrade(self))
    }

    /// Owns the driver before spawning it. Publication only changes eligibility.
    pub(crate) fn start_driver(
        &self,
        connection: &Arc<MultiplexedConnection>,
        transport: crate::transport::BoxedTransport,
    ) -> anyhow::Result<()> {
        let mut meta = self.lock_meta();
        anyhow::ensure!(!meta.closed, "The TACACS+ connection pool is closed");
        meta.reap_finished();
        meta.starting.push(Arc::clone(connection));
        connection.run(transport);
        Ok(())
    }

    pub(crate) fn begin_sibling_dial(
        self: &Arc<Self>,
        origin: &crate::TransportOrigin,
    ) -> SiblingDialGuard {
        let mut meta = self.lock_meta();
        meta.in_flight_sibling_dials += 1;
        SiblingDialGuard {
            cache: Arc::clone(self),
            failure_sequence: meta.member_failure_sequence,
            origin: origin.clone(),
        }
    }

    /// Correlates a peer-initiated clean `IdleEof` on an active pooled member with an
    /// active sibling dial so an incoming sibling can repopulate an emptied pool without
    /// falsely clamping `dynamic_max` behind a multi-node load-balanced VIP.
    pub(crate) fn note_peer_idle_eof(&self, eof_conn: &MultiplexedConnection) {
        let mut meta = self.lock_meta();
        let is_retiring = meta
            .retiring
            .iter()
            .any(|conn| std::ptr::eq(Arc::as_ptr(conn), eof_conn));
        if !is_retiring && meta.in_flight_sibling_dials > 0 {
            meta.lru_repopulate_tokens = meta
                .in_flight_sibling_dials
                .min(meta.lru_repopulate_tokens + 1);
        }
    }

    #[cfg(test)]
    pub(crate) fn begin_transport(&self) -> crate::TransportOrigin {
        self.transport_epoch.advance()
    }

    /// Joins the active un-failed pool generation when draining sessions or an incoming sibling
    /// dial remain live, or opens a fresh epoch otherwise.
    pub(crate) fn join_or_begin_transport(&self) -> crate::TransportOrigin {
        self.transport_epoch.join_or_advance(|| {
            (self.lock_meta().preserve_epoch_on_dial(), self.transport_failure_origin().is_some())
        })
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
        failed_conn.disable_new_sessions();
        let _ = origin.with_current(|| {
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
            let just_published = meta
                .last_scale_out_published_at
                .is_some_and(|at| at.elapsed() <= POST_PUBLISH_ABRUPT_EVICTION_WINDOW);
            if !is_retiring && (sibling_dialling || just_published) {
                failed_conn.record_eviction();
                if sibling_dialling {
                    meta.lru_repopulate_tokens = meta
                        .in_flight_sibling_dials
                        .min(meta.lru_repopulate_tokens + 1);
                    meta.member_failure_sequence = meta.member_failure_sequence.wrapping_add(1);
                }
            }
            let replacement_dialling = meta.in_flight_replacement_dials > 0;
            if has_viable_sibling || (is_retiring && replacement_dialling) || sibling_dialling {
                origin.mark_isolated_member_failure();
            } else {
                self.store_transport_failure(origin);
            }
        });
    }

    /// Records that the transport identified by `origin` failed.
    #[cfg(test)]
    pub(crate) fn record_transport_failure(&self, origin: &crate::TransportOrigin) {
        let _recorded = origin.with_current(|| self.store_transport_failure(origin));
    }

    /// Publishes a failure from a native setup.
    pub(crate) fn record_setup_failure(&self, origin: &crate::TransportOrigin) {
        let _ = origin.with_current(|| {
            let meta = self.lock_meta();
            if meta
                .live_mirrors
                .iter()
                .filter_map(Weak::upgrade)
                .any(|connection| PoolMeta::is_viable_member(&connection))
            {
                origin.mark_isolated_member_failure();
            } else if !meta.closed {
                self.store_transport_failure(origin);
            }
        });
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
        self.transport_epoch.join_or_advance_unless_failed(
            || self.lock_meta().preserve_epoch_on_dial(),
            || self.transport_failure_origin(),
        )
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
            meta.retire_starting();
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

    /// Ranks eligible pool members and reserves a session under the current turn.
    // Keep each scratch tier out of the caller's stack frame.
    #[inline(never)]
    fn rank_pool<const CAPACITY: usize>(
        &self,
        slots: &[Arc<MultiplexedConnection>],
        claim: &crate::scheduler::PoolClaim<'_>,
    ) -> PoolSelection {
        /// Jitter tolerance (`2ms`) within which two same-AZ VIP nodes are treated as equal-speed.
        const FAST_BAND_JITTER_NS: u64 = 2_000_000;

        if self.lock_meta().closed {
            return PoolSelection::Ready(PooledAcquire::Empty);
        }
        let mut dead_found = false;
        let mut should_scale_out = false;
        {
            if slots.is_empty() {
                return PoolSelection::Ready(PooledAcquire::Empty);
            }
            // Serialize the load snapshot and successful cursor advance, including
            // callers that do not have a queued turn. Never hold this guard over I/O.
            let mut cursor = self
                .next_tie
                .as_ref()
                .map(|next| next.lock().unwrap_or_else(PoisonError::into_inner));
            let next = cursor.as_deref().map(|index| *index % slots.len());
            let mut any_alive_or_negotiating = false;
            let mut any_negotiating = false;
            let mut viable_count = 0_usize;
            let mut min_srtt_ns: Option<u64> = None;
            let mut orphan_pressure = false;

            #[derive(Clone, Copy)]
            struct Candidate<'a> {
                conn: &'a Arc<MultiplexedConnection>,
                index: usize,
                load: usize,
                window: usize,
                soft_pack: usize,
                srtt_ns: Option<u64>,
                clamped: bool,
                orphan_saturated: bool,
            }
            let mut storage = [None; CAPACITY];
            #[cfg(test)]
            self.ranking_scratch_slots
                .store(storage.len(), std::sync::atomic::Ordering::Relaxed);
            let mut count = 0;

            for (index, conn) in slots.iter().enumerate() {
                if conn.driver_finished() {
                    dead_found = true;
                    continue;
                }
                let state = conn.single_connection_state();
                if state == SingleConnectionState::Negotiating {
                    any_alive_or_negotiating = true;
                    if conn.age() < MAX_NEGOTIATION_SCALE_OUT_VETO {
                        any_negotiating = true;
                    }
                    viable_count += 1;
                    continue;
                }
                if !conn.can_create_sessions() {
                    dead_found = true;
                    continue;
                }
                any_alive_or_negotiating = true;
                viable_count += 1;
                let crate::session::PoolSelectionMetrics {
                    load,
                    window,
                    soft_pack,
                    srtt_ns,
                    clamped,
                    orphan_saturated,
                } = conn.pool_selection_metrics();
                if window == 0 {
                    continue;
                }
                orphan_pressure |= orphan_saturated;
                if let Some(rtt) = srtt_ns {
                    min_srtt_ns = Some(min_srtt_ns.map_or(rtt, |cur| cur.min(rtt)));
                }
                let candidate = Candidate {
                    conn,
                    index,
                    load,
                    window,
                    soft_pack,
                    srtt_ns,
                    clamped,
                    orphan_saturated,
                };
                if let Some(entry) = storage.get_mut(count) {
                    *entry = Some(candidate);
                    count += 1;
                }
            }
            let candidates = &mut storage[..count];

            // All sockets share one band when latency is observational only.
            let fast_band_limit_ns = min_srtt_ns
                .filter(|_| next.is_none())
                .map(|min_rtt| (min_rtt.saturating_mul(5) / 4).saturating_add(FAST_BAND_JITTER_NS));
            let in_fast_band = |srtt_ns: Option<u64>| -> bool {
                match (srtt_ns, fast_band_limit_ns) {
                    (Some(rtt), Some(limit)) => rtt <= limit,
                    (None, _) | (_, None) => true,
                }
            };

            // Scale out when no sibling is currently negotiating AND either:
            // (a) every fast-band socket has reached `soft_pack` (with `window >= soft_pack`), OR
            // (b) only 1 socket is open and its backend VIP node is actively congestion-clamped (`load >= 2`).
            if !any_negotiating && !candidates.is_empty() {
                let any_unclamped_fast_headroom = candidates.iter().flatten().any(|c| {
                    in_fast_band(c.srtt_ns)
                        && !c.orphan_saturated
                        && !c.clamped
                        && (c.load < c.soft_pack || c.window < c.soft_pack)
                });
                let single_clamped_under_load =
                    viable_count == 1 && candidates[0].is_some_and(|c| c.clamped && c.load >= 2);
                let all_fast_at_soft_pack = !candidates.iter().flatten().any(|c| {
                    in_fast_band(c.srtt_ns)
                        && !c.orphan_saturated
                        && (c.load < c.soft_pack || c.window < c.soft_pack)
                });
                // Establish a replacement before withdrawing the last prompt-bearing
                // socket; unused permit snapshots alone do not guarantee a replacement.
                should_scale_out = (viable_count == 1 && orphan_pressure)
                    || single_clamped_under_load
                    || (all_fast_at_soft_pack && !any_unclamped_fast_headroom);
            }

            // Latency-based modes prefer discovery, then fast sockets with
            // packing headroom, then the shortest expected delay.
            let default_rtt = min_srtt_ns.unwrap_or(1_000_000).max(1);
            candidates.sort_unstable_by_key(|candidate| {
                let Some(c) = candidate else {
                    return (3_u8, 0_u128, usize::MAX);
                };
                if let Some(first) = next {
                    (1_u8, c.load as u128, (c.index + slots.len() - first) % slots.len())
                } else if c.srtt_ns.is_none() && c.load == 0 {
                    (0_u8, 0_u128, c.index)
                } else if in_fast_band(c.srtt_ns) && c.load < c.soft_pack {
                    (1_u8, u128::from(c.srtt_ns.unwrap_or(default_rtt)), c.index)
                } else {
                    let est_rtt = u128::from(c.srtt_ns.unwrap_or(default_rtt));
                    let sed = est_rtt.saturating_mul((c.load as u128) + 1);
                    (2_u8, sed, c.index)
                }
            });

            for chosen in candidates.iter().flatten().filter(|c| c.load < c.window) {
                match claim.reserve(|| chosen.conn.try_create_session_within_window()) {
                    Ok(Some(session)) => {
                        if let Some(index) = cursor.as_deref_mut() {
                            *index = chosen.index + 1;
                        }
                        return PoolSelection::Ready(PooledAcquire::Acquired {
                            session,
                            should_scale_out,
                        });
                    }
                    Ok(None) => {}
                    Err(_) => {
                        dead_found = true;
                    }
                }
            }

            if any_alive_or_negotiating && !dead_found {
                return PoolSelection::Ready(PooledAcquire::Busy { should_scale_out });
            }
        }
        PoolSelection::Prune { should_scale_out }
    }

    /// Claims a ranked session, pruning rejected members when no session was acquired.
    pub(crate) async fn acquire_pooled_session<OnAllRejected>(
        &self,
        claim: &crate::scheduler::PoolClaim<'_>,
        on_all_rejected: OnAllRejected,
    ) -> PooledAcquire
    where
        OnAllRejected: FnOnce(&Arc<MultiplexedConnection>) + Send,
    {
        let selection = {
            let slots = self.slots.read().await;
            match slots.len() {
                0..=4 => self.rank_pool::<4>(&slots, claim),
                5..=16 => self.rank_pool::<16>(&slots, claim),
                17..=64 => self.rank_pool::<64>(&slots, claim),
                _ => self.rank_pool::<{ crate::MAX_CONNECTIONS_PER_SERVER_LIMIT as usize }>(
                    &slots, claim,
                ),
            }
        };
        let should_scale_out = match selection {
            PoolSelection::Ready(result) => return result,
            PoolSelection::Prune { should_scale_out } => should_scale_out,
        };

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
            PooledAcquire::Busy { should_scale_out }
        }
    }

    /// Advances the epoch and moves all cached connections into retirement.
    pub(crate) async fn stop_accepting_new_sessions(&self) {
        let mut slots = self.slots.write().await;
        if !slots.is_empty() {
            self.transport_epoch.invalidate();
        }
        let mut meta = self.lock_meta();
        meta.retire_starting();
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
            let has_other = slots
                .iter()
                .any(|conn| !Arc::ptr_eq(conn, connection) && PoolMeta::is_viable_member(conn));
            if !connection.retire_for_orphan_rotation(has_other) {
                return;
            }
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
        } else {
            connection.disable_new_sessions();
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
            let empty = slots.is_empty();
            {
                let mut meta = self.lock_meta();
                if empty {
                    meta.confirmed_epoch = 0;
                }
                meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
                meta.retain_retiring(removed);
            }
            if empty {
                rejected();
            }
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
                rejected();
            }
        }
    }

    /// Promotes the lowest-EWMA-RTT viable connection to `slots[0]` and retires any
    /// slower/extra (`index >= 1`) connections that have been completely idle for `idle_timeout`.
    ///
    /// Returns the number of viable connections remaining in `slots`.
    pub(crate) async fn prune_idle_non_best_connections<OnAllRejected>(
        &self,
        idle_timeout: Duration,
        on_all_rejected: OnAllRejected,
    ) -> usize
    where
        OnAllRejected: FnOnce(&Arc<MultiplexedConnection>) + Send,
    {
        {
            let slots = self.slots.read().await;
            if slots.len() == 1 && PoolMeta::is_viable_member(&slots[0]) {
                return 1;
            }
        }
        let mut slots = self.slots.write().await;
        let mut last_dead_removed = None;
        let mut retired_now = Vec::new();
        let mut idx = 0;
        while idx < slots.len() {
            if !PoolMeta::is_viable_member(&slots[idx]) {
                let removed = slots.remove(idx);
                last_dead_removed = Some(Arc::clone(&removed));
                retired_now.push(removed);
            } else {
                idx += 1;
            }
        }
        // Snapshot each socket's RTT once (`sort_by_cached_key`) so concurrent replies
        // cannot violate `Ord` consistency, keeping the fastest VIP node at `slots[0]`.
        slots.sort_by_cached_key(|conn| match conn.smoothed_rtt_ns() {
            Some(srtt) => (0_u8, srtt),
            None => (1_u8, u64::MAX),
        });
        if slots.len() > 1 {
            let mut i = 1;
            while i < slots.len() {
                let idle_long_enough = slots[i].wire_in_flight() == 0
                    && !slots[i].has_live_sessions()
                    && slots[i].idle_since().elapsed() >= idle_timeout;
                if idle_long_enough && slots[i].retire_for_scale_in() {
                    retired_now.push(slots.remove(i));
                } else {
                    i += 1;
                }
            }
        }
        let became_empty = slots.is_empty();
        {
            let mut meta = self.lock_meta();
            for conn in retired_now {
                meta.retain_retiring(conn);
            }
            meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
            if became_empty {
                meta.confirmed_epoch = 0;
            }
        }
        if became_empty {
            if let Some(ref removed) = last_dead_removed {
                on_all_rejected(removed);
            }
        }
        slots.len()
    }

    /// Settles negotiation under the same epoch and membership fence as publication.
    /// `settle` returns the negotiated capability, or `None` for an obsolete probe.
    pub(crate) async fn publish_if_current(
        &self,
        expected_generation: u64,
        connection: &Arc<MultiplexedConnection>,
        settle: impl FnOnce() -> Option<bool> + Send,
    ) -> bool {
        let mut slots = self.slots.write().await;
        let origin = connection.transport_origin();
        let accepted = origin
            .with_current(|| {
                let mut meta = self.lock_meta();
                if meta.closed || expected_generation != meta.generation {
                    return false;
                }
                match settle() {
                    Some(true) => {
                        meta.finish_start(connection);
                        origin.confirm_shared();
                        *self
                            .transport_failure
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = None;
                        meta.confirmed_epoch = origin.shared_epoch().unwrap_or_default();
                        if !slots.iter().any(|conn| Arc::ptr_eq(conn, connection)) {
                            slots.push(Arc::clone(connection));
                        }
                        meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
                        true
                    }
                    Some(false) => {
                        meta.retain_retiring(Arc::clone(connection));
                        true
                    }
                    None => false,
                }
            })
            .unwrap_or(false);
        if !accepted {
            self.lock_meta().retain_retiring(Arc::clone(connection));
        }
        for member in slots.iter() {
            member.notify_pool_changed();
        }
        accepted
    }

    /// Appends an additional scale-out connection into the pool atomically under `slots` + `PoolMeta`.
    ///
    /// Does not call `confirm_shared()` prematurely; the new socket confirms shared capability
    /// on its own first validated single-connect reply per RFC 8907 §4.3.
    pub(crate) async fn publish_scale_out_if_current(
        &self,
        expected_generation: u64,
        connection: Arc<MultiplexedConnection>,
        socket_budget: &crate::PhysicalSocketBudget,
        _dial_guard: &mut SiblingDialGuard,
        on_repopulated: impl FnOnce() + Send,
    ) -> bool {
        let mut slots = self.slots.write().await;
        let origin = connection.transport_origin();
        let published = origin
            .with_current(|| {
                if self
                    .transport_failure_origin()
                    .is_some_and(|failed| failed.raw_epoch() == origin.raw_epoch())
                {
                    return false;
                }
                let mut meta = self.lock_meta();
                if meta.closed
                    || expected_generation != meta.generation
                    || !PoolMeta::is_viable_member(&connection)
                {
                    return false;
                }
                slots.retain(|member| {
                    if PoolMeta::is_viable_member(member) {
                        true
                    } else {
                        meta.retain_retiring(Arc::clone(member));
                        false
                    }
                });
                meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
                let was_empty = slots.is_empty();
                if was_empty {
                    meta.confirmed_epoch = 0;
                }
                if !socket_budget.allows_scale_out_publication() {
                    return false;
                }
                if was_empty {
                    if meta.lru_repopulate_tokens == 0 {
                        return false;
                    }
                    meta.lru_repopulate_tokens -= 1;
                    meta.confirmed_epoch = connection
                        .transport_origin()
                        .raw_epoch()
                        .unwrap_or_default();
                }
                meta.last_scale_out_published_at = Some(Instant::now());
                meta.finish_start(&connection);
                slots.push(Arc::clone(&connection));
                meta.live_mirrors = slots.iter().map(Arc::downgrade).collect();
                for member in slots.iter() {
                    member.notify_pool_changed();
                }
                if was_empty {
                    on_repopulated();
                }
                true
            })
            .unwrap_or(false);
        if !published {
            connection.disable_new_sessions();
            self.lock_meta().retain_retiring(connection);
        }
        published
    }

    /// Joins every retiring connection until `deadline`, keeping only the live ones.
    pub(crate) async fn retire_all_until(&self, deadline: RequestDeadline) -> anyhow::Result<()> {
        let retiring = self.lock_meta().retiring.clone();
        for connection in retiring {
            if let Err(error) = connection.close_and_join(deadline).await {
                record_failure(&mut self.lock_meta().joined_failure, error);
            }
        }
        let mut meta = self.lock_meta();
        meta.reap_finished();
        meta.joined_failure.take().map_or(Ok(()), Err)
    }

    #[cfg(test)]
    pub(crate) async fn lock_for_test(&self) -> impl Drop + '_ {
        self.slots.write().await
    }

    #[cfg(test)]
    pub(crate) fn ranking_scratch_slots_for_test(&self) -> usize {
        self.ranking_scratch_slots
            .load(std::sync::atomic::Ordering::Relaxed)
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
mod tests;
