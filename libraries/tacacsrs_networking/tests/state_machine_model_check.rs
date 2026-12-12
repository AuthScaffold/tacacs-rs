//! Explicit-state breadth-first model checker (TLC-style exhaustive state-space verification)
//! for the concurrent state machines in `tacacsrs-networking`:
//!
//! 1. **Admission Queue & Contention State Machine** (`OptimisticActive -> Queued -> WireActive -> Released`):
//!    Proves exact gauge conservation (`active`, `queued`) and hard `queued <= queued_limit`
//!    (including `queued == 0` when `queued_limit == 0`) across all concurrent arrival,
//!    rate-wait, wire-wait, failover re-queue, and cancellation interleavings.
//! 2. **Wire Cliff, Orphan Retention & Diagnostics Publication State Machine**:
//!    Proves `server_unanswered <= CLIFF` across caller timeouts, `>1s` delays, late server
//!    replies, and graceful orphan-saturation socket rotation, plus monotonic lockstep
//!    diagnostics fencing (`disconnected => published_wire == 0`).
//! 3. **Pool Epoch Sibling Fencing State Machine**:
//!    Proves that scaling out sibling connections preserves `TransportOrigin::with_current`
//!    failure attribution on surviving primary connections while fencing retired generations.
//!
//! Each model also runs a negative mutation check confirming the BFS explorer actively
//! discovers minimal counterexample traces for the pre-fix concurrency bugs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;

/// Exhaustive breadth-first explicit-state model checker (isomorphic to TLC's safety search).
///
/// Explores 100% of states reachable from `init` under `next_states` and checks `invariant`
/// on every state. Returns `Ok(visited_count)` if `invariant` holds everywhere, or
/// `Err(counterexample_trace)` with a shortest action sequence from `init` to a violation.
fn bfs_verify<S, FNext, FInv>(
    init: S,
    mut next_states: FNext,
    mut invariant: FInv,
) -> Result<usize, Vec<(&'static str, S)>>
where
    S: Clone + Eq + Hash,
    FNext: FnMut(&S) -> Vec<(&'static str, S)>,
    FInv: FnMut(&S) -> Result<(), &'static str>,
{
    if invariant(&init).is_err() {
        return Err(vec![("Init", init)]);
    }
    let mut visited: HashSet<S> = HashSet::new();
    let mut parent: HashMap<S, (S, &'static str)> = HashMap::new();
    let mut queue: VecDeque<S> = VecDeque::new();

    visited.insert(init.clone());
    queue.push_back(init);

    while let Some(state) = queue.pop_front() {
        for (action, succ) in next_states(&state) {
            if !visited.contains(&succ) {
                if invariant(&succ).is_err() {
                    let mut trace = vec![(action, succ)];
                    let mut cur = state;
                    while let Some((prev, act)) = parent.remove(&cur) {
                        trace.push((act, cur));
                        cur = prev;
                    }
                    trace.push(("Init", cur));
                    trace.reverse();
                    return Err(trace);
                }
                visited.insert(succ.clone());
                parent.insert(succ.clone(), (state.clone(), action));
                queue.push_back(succ);
            }
        }
    }

    Ok(visited.len())
}

// ============================================================================
// Model 1: RequestAdmissionSlot + Wire Contention + Failover Re-Queueing
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ReqPhase {
    Idle,
    /// Legacy buggy snapshot state (`immediate == true` captured at ingress).
    BuggySnapshotImmediate,
    OptimisticActive,
    Queued,
    WireActive,
    Released,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AdmissionState {
    queued_limit: u8,
    wire_capacity: u8,
    wire_in_use: u8,
    active_gauge: u8,
    queued_gauge: u8,
    /// Counts tasks physically parked at a rate/wire contention barrier.
    parked_waiters: u8,
    reqs: [ReqPhase; 3],
}

fn step_admission(
    s: &AdmissionState,
    buggy_snapshot_mode: bool,
) -> Vec<(&'static str, AdmissionState)> {
    let mut out = Vec::new();
    for i in 0..s.reqs.len() {
        match s.reqs[i] {
            ReqPhase::Idle => {
                let mut next = s.clone();
                if buggy_snapshot_mode {
                    // Pre-fix bug: snapshots `wire_in_use < wire_capacity && parked_waiters == 0`
                    // without reserving wire capacity atomically.
                    let immediate = s.wire_in_use < s.wire_capacity && s.parked_waiters == 0;
                    if immediate {
                        next.active_gauge += 1;
                        next.reqs[i] = ReqPhase::BuggySnapshotImmediate;
                        out.push(("ReserveSnapshotImmediate", next));
                    } else if s.queued_gauge < s.queued_limit {
                        next.queued_gauge += 1;
                        next.reqs[i] = ReqPhase::Queued;
                        out.push(("ReserveQueued", next));
                    } else {
                        next.reqs[i] = ReqPhase::Released;
                        out.push(("RejectIngressFull", next));
                    }
                } else if s.queued_gauge == 0 {
                    next.active_gauge += 1;
                    next.reqs[i] = ReqPhase::OptimisticActive;
                    out.push(("ReserveOptimistic", next));
                } else if s.queued_gauge < s.queued_limit {
                    next.queued_gauge += 1;
                    next.reqs[i] = ReqPhase::Queued;
                    out.push(("ReserveBehindQueue", next));
                } else {
                    next.reqs[i] = ReqPhase::Released;
                    out.push(("RejectIngressFull", next));
                }
            }
            ReqPhase::BuggySnapshotImmediate => {
                if s.wire_in_use < s.wire_capacity && s.parked_waiters == 0 {
                    let mut next = s.clone();
                    next.wire_in_use += 1;
                    next.reqs[i] = ReqPhase::WireActive;
                    out.push(("FastAcquireWire", next));
                } else {
                    // Pre-fix bug: task already finished admission with `immediate=true`,
                    // so when it hits `TurnScheduler`, it parks without checking `queued_limit`!
                    let mut next = s.clone();
                    next.parked_waiters += 1;
                    next.reqs[i] = ReqPhase::Queued;
                    out.push(("BuggyParkWithoutQueueCheck", next));
                }
            }
            ReqPhase::OptimisticActive => {
                // Fast path: wire slot free and no waiters ahead.
                if s.wire_in_use < s.wire_capacity && s.parked_waiters == 0 {
                    let mut next = s.clone();
                    next.wire_in_use += 1;
                    next.reqs[i] = ReqPhase::WireActive;
                    out.push(("AcquireWireFast", next));
                }
                // Contended path (rate limiter or wire barrier): atomic `enter_wait`.
                {
                    let mut next = s.clone();
                    if s.queued_gauge < s.queued_limit {
                        next.active_gauge -= 1;
                        next.queued_gauge += 1;
                        next.parked_waiters += 1;
                        next.reqs[i] = ReqPhase::Queued;
                        out.push(("EnterContendedWait", next));
                    } else {
                        next.active_gauge -= 1;
                        next.reqs[i] = ReqPhase::Released;
                        out.push(("RejectAtContentionQueueFull", next));
                    }
                }
                // Caller cancellation/drop while optimistic.
                {
                    let mut next = s.clone();
                    next.active_gauge -= 1;
                    next.reqs[i] = ReqPhase::Released;
                    out.push(("DropOptimistic", next));
                }
            }
            ReqPhase::Queued => {
                // Wake from contention and acquire wire slot (`notify_wire_slot_acquired`).
                if s.wire_in_use < s.wire_capacity {
                    let mut next = s.clone();
                    next.wire_in_use += 1;
                    if !buggy_snapshot_mode {
                        next.queued_gauge -= 1;
                        next.active_gauge += 1;
                    }
                    next.parked_waiters = next.parked_waiters.saturating_sub(1);
                    next.reqs[i] = ReqPhase::WireActive;
                    out.push(("PromoteQueuedToWire", next));
                }
                // Cancel/expire while queued.
                {
                    let mut next = s.clone();
                    if buggy_snapshot_mode {
                        next.active_gauge = next.active_gauge.saturating_sub(1);
                    } else {
                        next.queued_gauge -= 1;
                    }
                    next.parked_waiters = next.parked_waiters.saturating_sub(1);
                    next.reqs[i] = ReqPhase::Released;
                    out.push(("CancelQueued", next));
                }
            }
            ReqPhase::WireActive => {
                // Complete or drop wire session.
                {
                    let mut next = s.clone();
                    next.wire_in_use -= 1;
                    next.active_gauge -= 1;
                    next.reqs[i] = ReqPhase::Released;
                    out.push(("CompleteWire", next));
                }
                // Pre-send `NotSent` failover onto a contended backup server (`WireActive -> enter_wait`).
                if !buggy_snapshot_mode {
                    let mut next = s.clone();
                    next.wire_in_use -= 1;
                    if s.queued_gauge < s.queued_limit {
                        next.active_gauge -= 1;
                        next.queued_gauge += 1;
                        next.parked_waiters += 1;
                        next.reqs[i] = ReqPhase::Queued;
                        out.push(("FailoverIntoContendedBackup", next));
                    } else {
                        next.active_gauge -= 1;
                        next.reqs[i] = ReqPhase::Released;
                        out.push(("FailoverRejectedQueueFull", next));
                    }
                }
            }
            ReqPhase::Released => {}
        }
    }
    out
}

#[test]
fn bfs_model_proves_admission_queue_conservation_and_zero_queue_strictness() {
    for queued_limit in 0..=2 {
        let init = AdmissionState {
            queued_limit,
            wire_capacity: 1,
            wire_in_use: 0,
            active_gauge: 0,
            queued_gauge: 0,
            parked_waiters: 0,
            reqs: [ReqPhase::Idle; 3],
        };
        let visited = bfs_verify(
            init,
            |s| step_admission(s, false),
            |s| {
                let opt_or_wire = u8::try_from(
                    s.reqs
                        .iter()
                        .filter(|&&p| {
                            matches!(p, ReqPhase::OptimisticActive | ReqPhase::WireActive)
                        })
                        .count(),
                )
                .unwrap();
                let queued =
                    u8::try_from(s.reqs.iter().filter(|&&p| p == ReqPhase::Queued).count())
                        .unwrap();
                let wire = u8::try_from(
                    s.reqs
                        .iter()
                        .filter(|&&p| p == ReqPhase::WireActive)
                        .count(),
                )
                .unwrap();

                if s.active_gauge != opt_or_wire {
                    return Err("active gauge drifted from OptimisticActive + WireActive");
                }
                if s.queued_gauge != queued {
                    return Err("queued gauge drifted from Queued slots");
                }
                if s.wire_in_use != wire || s.wire_in_use > s.wire_capacity {
                    return Err("wire_in_use violated physical capacity");
                }
                if s.queued_gauge > s.queued_limit || s.parked_waiters > s.queued_limit {
                    return Err("parked waiters exceeded max-queued-requests");
                }
                if s.reqs.iter().all(|&p| p == ReqPhase::Released)
                    && (s.active_gauge != 0 || s.queued_gauge != 0 || s.wire_in_use != 0)
                {
                    return Err("leaked gauge after all requests released");
                }
                Ok(())
            },
        )
        .expect(
            "fixed admission model must satisfy all invariants across 100% of reachable states",
        );
        assert!(visited > 40, "expected non-trivial state space, explored {visited} states");
    }

    // Negative mutation proof: pre-fix `has_immediate_capacity` snapshot violates `parked_waiters <= 0`!
    let buggy_init = AdmissionState {
        queued_limit: 0,
        wire_capacity: 1,
        wire_in_use: 0,
        active_gauge: 0,
        queued_gauge: 0,
        parked_waiters: 0,
        reqs: [ReqPhase::Idle; 3],
    };
    let counterexample = bfs_verify(
        buggy_init,
        |s| step_admission(s, true),
        |s| {
            if s.parked_waiters > s.queued_limit {
                return Err("TOCTOU bypass parked waiter with max_queued_requests = 0");
            }
            Ok(())
        },
    )
    .expect_err("BFS checker must catch the pre-fix TOCTOU snapshot race");
    assert!(counterexample.len() <= 5);
}

// ============================================================================
// Model 2: Server Cliff Conservation, Orphan Rotation & Lockstep Diagnostics
// ============================================================================

const MODEL_CLIFF: u8 = 4;
const MODEL_WINDOW: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SocketModel {
    in_pool: bool,
    open: bool,
    active_routes: u8,
    orphaned_routes: u8,
    /// Aged (`>= 1s`) orphans still awaiting server reply on this open socket.
    aged_orphans: u8,
    /// Ground-truth unanswered packets sitting in the upstream server's per-socket queue.
    server_unanswered: u8,
    /// Published diagnostics gauges (`ConnectionScope`).
    diag_disconnected: bool,
    diag_wire: u8,
    diag_orphan: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CliffModelState {
    sockets: [SocketModel; 2],
    /// Pending stale unlocked diagnostics tuple `(sock_idx, wire, orphan)` when testing pre-fix bug.
    pending_stale_diag: Option<(u8, u8, u8)>,
    dispatched_total: u8,
}

impl SocketModel {
    const fn empty_closed() -> Self {
        Self {
            in_pool: false,
            open: false,
            active_routes: 0,
            orphaned_routes: 0,
            aged_orphans: 0,
            server_unanswered: 0,
            diag_disconnected: false,
            diag_wire: 0,
            diag_orphan: 0,
        }
    }

    const fn fresh_pooled() -> Self {
        Self {
            in_pool: true,
            open: true,
            active_routes: 0,
            orphaned_routes: 0,
            aged_orphans: 0,
            server_unanswered: 0,
            diag_disconnected: false,
            diag_wire: 0,
            diag_orphan: 0,
        }
    }

    const fn wire_in_flight(&self, buggy_expire_orphan_credits: bool) -> u8 {
        if buggy_expire_orphan_credits {
            self.active_routes + (self.orphaned_routes - self.aged_orphans)
        } else {
            self.active_routes + self.orphaned_routes
        }
    }
}

fn sync_socket_diag(sock: &mut SocketModel, buggy_expire_orphan_credits: bool) {
    if !sock.diag_disconnected {
        sock.diag_wire = sock.wire_in_flight(buggy_expire_orphan_credits);
        sock.diag_orphan = if buggy_expire_orphan_credits {
            sock.orphaned_routes - sock.aged_orphans
        } else {
            sock.orphaned_routes
        };
    }
}

fn step_cliff_model(
    s: &CliffModelState,
    buggy_expire_orphan_credits: bool,
    buggy_unlocked_diag: bool,
) -> Vec<(&'static str, CliffModelState)> {
    const MAX_DISPATCHES: u8 = 7;
    let mut out = Vec::new();

    // Flush a delayed pre-unlock stale diagnostics snapshot (only reachable in buggy_unlocked_diag mode).
    if let Some((idx, w, o)) = s.pending_stale_diag {
        let mut next = s.clone();
        next.pending_stale_diag = None;
        let sock = &mut next.sockets[usize::from(idx)];
        // Pre-fix bug: `set_active_wire` had no `disconnected` fence and ran outside `ManagerState` lock!
        sock.diag_wire = w;
        sock.diag_orphan = o;
        out.push(("FlushStaleUnlockedDiag", next));
    }

    for idx in 0..2 {
        let sock = s.sockets[idx];

        // Open a fresh replacement socket in an unused slot if no pooled socket is open.
        if !sock.open
            && !s.sockets.iter().any(|peer| peer.in_pool && peer.open)
            && s.dispatched_total < MAX_DISPATCHES
        {
            let mut next = s.clone();
            next.sockets[idx] = SocketModel::fresh_pooled();
            out.push(("DialReplacementSocket", next));
        }

        if !sock.open {
            continue;
        }

        // 1. Send a new packet on an open pooled socket if `wire_in_flight < MODEL_WINDOW`.
        let wif = sock.wire_in_flight(buggy_expire_orphan_credits);
        if sock.in_pool && wif < MODEL_WINDOW && s.dispatched_total < MAX_DISPATCHES {
            let mut next = s.clone();
            next.dispatched_total += 1;
            let ns = &mut next.sockets[idx];
            ns.active_routes += 1;
            ns.server_unanswered += 1;
            sync_socket_diag(ns, buggy_expire_orphan_credits);
            if buggy_unlocked_diag && next.pending_stale_diag.is_none() {
                next.pending_stale_diag =
                    Some((u8::try_from(idx).unwrap(), ns.diag_wire, ns.diag_orphan));
            }
            out.push(("SendPacket", next));
        }

        // 2. Caller deadline expires on an active route -> transitions to Orphaned while packet stays on server!
        if sock.active_routes > 0 {
            let mut next = s.clone();
            let ns = &mut next.sockets[idx];
            ns.active_routes -= 1;
            ns.orphaned_routes += 1;
            sync_socket_diag(ns, buggy_expire_orphan_credits);
            out.push(("CallerTimeoutOrphansRoute", next));
        }

        // 3. 1 second elapses while server is still stalled -> orphan ages (`>= 1s`).
        if sock.orphaned_routes > sock.aged_orphans {
            let mut next = s.clone();
            let ns = &mut next.sockets[idx];
            ns.aged_orphans += 1;
            sync_socket_diag(ns, buggy_expire_orphan_credits);
            out.push(("AgeOrphanPast1s", next));
        }

        // 4. Graceful orphan-saturation rotation: when aged orphans consume >= 50% of window (`>= 2`),
        // rotate socket out of `in_pool` into draining (`retiring`), closing once `active_routes == 0`.
        if !buggy_expire_orphan_credits && sock.in_pool && sock.aged_orphans >= 2 {
            let mut next = s.clone();
            let ns = &mut next.sockets[idx];
            ns.in_pool = false;
            if ns.active_routes == 0 {
                ns.open = false;
                ns.orphaned_routes = 0;
                ns.aged_orphans = 0;
                ns.server_unanswered = 0;
                ns.diag_disconnected = true;
                ns.diag_wire = 0;
                ns.diag_orphan = 0;
            }
            out.push(("RotateOrphanSaturatedSocket", next));
        }

        // 5. Server finishes processing an active route's reply.
        if sock.active_routes > 0 && sock.server_unanswered > 0 {
            let mut next = s.clone();
            let ns = &mut next.sockets[idx];
            ns.active_routes -= 1;
            ns.server_unanswered -= 1;
            if !ns.in_pool && ns.active_routes == 0 {
                ns.open = false;
                ns.orphaned_routes = 0;
                ns.aged_orphans = 0;
                ns.server_unanswered = 0;
                ns.diag_disconnected = true;
                ns.diag_wire = 0;
                ns.diag_orphan = 0;
            } else {
                sync_socket_diag(ns, buggy_expire_orphan_credits);
            }
            out.push(("DeliverActiveReply", next));
        }

        // 6. Server finishes processing a delayed orphan reply.
        if sock.orphaned_routes > 0 && sock.server_unanswered > 0 {
            let mut next = s.clone();
            let ns = &mut next.sockets[idx];
            if ns.aged_orphans > 0 {
                ns.aged_orphans -= 1;
            }
            ns.orphaned_routes -= 1;
            ns.server_unanswered -= 1;
            sync_socket_diag(ns, buggy_expire_orphan_credits);
            out.push(("DiscardLateOrphanReply", next));
        }

        // 7. Peer abruptly resets/closes socket.
        {
            let mut next = s.clone();
            let ns = &mut next.sockets[idx];
            ns.in_pool = false;
            ns.open = false;
            ns.active_routes = 0;
            ns.orphaned_routes = 0;
            ns.aged_orphans = 0;
            ns.server_unanswered = 0;
            ns.diag_disconnected = true;
            ns.diag_wire = 0;
            ns.diag_orphan = 0;
            out.push(("PeerDisconnect", next));
        }
    }

    out
}

#[test]
fn bfs_model_proves_wire_cliff_safety_and_lockstep_diagnostics_fencing() {
    let init = CliffModelState {
        sockets: [SocketModel::fresh_pooled(), SocketModel::empty_closed()],
        pending_stale_diag: None,
        dispatched_total: 0,
    };

    let visited = bfs_verify(
        init.clone(),
        |s| step_cliff_model(s, false, false),
        |s| {
            for sock in &s.sockets {
                if sock.server_unanswered > MODEL_CLIFF {
                    return Err("upstream per-connection packet cliff exceeded");
                }
                if sock.open && sock.wire_in_flight(false) < sock.server_unanswered {
                    return Err("wire_in_flight undercounted physical unanswered packets");
                }
                if sock.diag_disconnected && (sock.diag_wire != 0 || sock.diag_orphan != 0) {
                    return Err("disconnected socket resurrected non-zero diagnostics gauge");
                }
                if sock.open
                    && (sock.diag_wire != sock.wire_in_flight(false)
                        || sock.diag_orphan != sock.orphaned_routes)
                {
                    return Err("diagnostics gauge drifted from ManagerState");
                }
            }
            Ok(())
        },
    )
    .expect("fixed wire/orphan/diagnostics model must hold across 100% of reachable states");
    assert!(visited > 200, "explored {visited} states");

    // Negative mutation proof A: expiring orphan wire credits after 1s breaches `MODEL_CLIFF = 4`!
    assert!(
        bfs_verify(
            init.clone(),
            |s| step_cliff_model(s, true, false),
            |s| {
                for sock in &s.sockets {
                    if sock.server_unanswered > MODEL_CLIFF {
                        return Err("upstream cliff breached by 1s orphan credit recycling");
                    }
                }
                Ok(())
            },
        )
        .is_err(),
        "BFS checker must catch pre-fix 1s orphan credit recycling cliff violation"
    );

    // Negative mutation proof B: post-unlock diagnostics publication resurrects gauges after disconnect!
    assert!(
        bfs_verify(
            init,
            |s| step_cliff_model(s, false, true),
            |s| {
                for sock in &s.sockets {
                    if sock.diag_disconnected && sock.diag_wire != 0 {
                        return Err("stale post-unlock diagnostics resurrected wire gauge");
                    }
                }
                Ok(())
            },
        )
        .is_err(),
        "BFS checker must catch pre-fix post-unlock diagnostics resurrection"
    );
}

// ============================================================================
// Model 3: Pool Epoch Sibling Scale-Out vs. Pool Retirement Fencing
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolEpochState {
    current_epoch: u8,
    primary_origin: Option<u8>,
    sibling_origin: Option<u8>,
    retired_origin: Option<u8>,
    recorded_failure_epoch: Option<u8>,
}

fn step_pool_epoch(
    s: &PoolEpochState,
    buggy_scale_out_advances: bool,
) -> Vec<(&'static str, PoolEpochState)> {
    const MAX_EPOCH: u8 = 4;
    let mut out = Vec::new();

    // 1. Open primary connection (`begin_transport` advances epoch).
    if s.primary_origin.is_none() && s.current_epoch < MAX_EPOCH {
        let mut next = s.clone();
        next.current_epoch += 1;
        next.primary_origin = Some(next.current_epoch);
        out.push(("DialPrimary", next));
    }

    // 2. Scale out secondary sibling connection while primary is alive.
    if s.primary_origin.is_some() && s.sibling_origin.is_none() && s.current_epoch < MAX_EPOCH {
        let mut next = s.clone();
        if buggy_scale_out_advances {
            next.current_epoch += 1;
            next.sibling_origin = Some(next.current_epoch);
        } else {
            next.sibling_origin = Some(next.current_epoch);
        }
        out.push(("ScaleOutSibling", next));
    }

    // 3. Sibling drops alone while primary survives -> isolated without recording pool TransportFailure.
    if s.sibling_origin.is_some() && s.primary_origin.is_some() {
        let mut next = s.clone();
        next.sibling_origin = None;
        out.push(("DropSiblingIsolated", next));
    }

    // 4. Primary drops when sibling is already gone (last connection in pool fails!):
    // `origin.with_current` records failure iff `origin == current_epoch`.
    if let (Some(p_ep), None) = (s.primary_origin, s.sibling_origin) {
        let mut next = s.clone();
        next.primary_origin = None;
        if p_ep == next.current_epoch {
            next.recorded_failure_epoch = Some(p_ep);
        }
        out.push(("DropLastPrimary", next));
    }

    // 5. Retire entire pool (`stop_accepting_new_sessions` invalidates epoch and moves primary to retired).
    if let Some(p_ep) = s.primary_origin {
        if s.current_epoch < MAX_EPOCH {
            let mut next = s.clone();
            next.current_epoch += 1;
            next.retired_origin = Some(p_ep);
            next.primary_origin = None;
            next.sibling_origin = None;
            next.recorded_failure_epoch = None;
            out.push(("RetirePoolGeneration", next));
        }
    }

    // 6. Late failure on a retired generation connection attempts `origin.with_current`.
    if let Some(r_ep) = s.retired_origin {
        let mut next = s.clone();
        next.retired_origin = None;
        if r_ep == next.current_epoch {
            next.recorded_failure_epoch = Some(r_ep);
        }
        out.push(("LateRetiredSocketError", next));
    }

    out
}

#[test]
fn bfs_model_proves_sibling_scale_out_preserves_primary_fencing_and_blocks_retired() {
    let init = PoolEpochState {
        current_epoch: 0,
        primary_origin: None,
        sibling_origin: None,
        retired_origin: None,
        recorded_failure_epoch: None,
    };

    // Check transition invariant: whenever `DropLastPrimary` fires, `recorded_failure_epoch` MUST be `Some`,
    // and `LateRetiredSocketError` MUST NEVER overwrite `recorded_failure_epoch`!
    let visited = bfs_verify(
        init.clone(),
        |s| {
            step_pool_epoch(s, false)
                .into_iter()
                .map(|(act, mut next)| {
                    if act == "DropLastPrimary" && next.recorded_failure_epoch.is_none() {
                        // Tag unrecorded failure as a sentinel (`u8::MAX`) so state invariant flags it.
                        next.recorded_failure_epoch = Some(u8::MAX);
                    }
                    if act == "LateRetiredSocketError"
                        && next.recorded_failure_epoch != s.recorded_failure_epoch
                    {
                        next.recorded_failure_epoch = Some(u8::MAX - 1);
                    }
                    (act, next)
                })
                .collect()
        },
        |s| {
            if s.recorded_failure_epoch == Some(u8::MAX) {
                return Err("primary pool failure lost after sibling scale-out");
            }
            if s.recorded_failure_epoch == Some(u8::MAX - 1) {
                return Err("late retired socket poisoned newer pool epoch");
            }
            Ok(())
        },
    )
    .expect(
        "sibling epoch model must satisfy both liveness attribution and stale-generation fencing",
    );
    assert!(visited > 15, "explored {visited} states");

    // Negative mutation proof: `begin_transport()` on sibling scale-out loses primary failure in 4 steps!
    let ce = bfs_verify(
        init,
        |s| {
            step_pool_epoch(s, true)
                .into_iter()
                .map(|(act, mut next)| {
                    if act == "DropLastPrimary" && next.recorded_failure_epoch.is_none() {
                        next.recorded_failure_epoch = Some(u8::MAX);
                    }
                    (act, next)
                })
                .collect()
        },
        |s| {
            if s.recorded_failure_epoch == Some(u8::MAX) {
                return Err("primary failure dropped after scale-out advanced epoch");
            }
            Ok(())
        },
    )
    .expect_err("BFS checker must catch pre-fix sibling epoch advance bug");
    let actions: Vec<&str> = ce.iter().map(|(a, _)| *a).collect();
    assert_eq!(
        actions,
        vec![
            "Init",
            "DialPrimary",
            "ScaleOutSibling",
            "DropSiblingIsolated",
            "DropLastPrimary"
        ]
    );
}
