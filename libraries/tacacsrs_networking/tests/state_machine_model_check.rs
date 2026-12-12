//! Formal explicit-state model checking with [`stateright`] for the concurrent state
//! machines in `tacacsrs-networking`:
//!
//! 1. [`AdmissionModel`]: Verifies safety (`Property::always`), temporal liveness
//!    (`Property::eventually`), and non-vacuity (`Property::sometimes`) across
//!    `OptimisticActive -> Queued -> WireActive -> Released`, including `queued_limit == 0`
//!    contention rejection and backup failover re-queueing.
//! 2. [`CliffModel`]: Verifies hard per-connection server cliff conservation
//!    (`server_unanswered <= CLIFF`), orphan credit retention past `1s`, graceful
//!    orphan-saturation rotation, and lockstep diagnostics fencing.
//! 3. [`PoolEpochModel`]: Verifies that scaling out sibling connections preserves
//!    `TransportOrigin::with_current` failure attribution on surviving primary sockets
//!    while fencing retired pool generations.
//!
//! Each suite also runs negative mutation checks asserting `stateright` discovers
//! minimal counterexample paths when pre-fix concurrency bugs are reintroduced.

use stateright::{Checker, Model, Property};

// ============================================================================
// Model 1: RequestAdmissionSlot + Wire Contention + Failover Re-Queueing
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ReqPhase {
    Idle,
    BuggySnapshotImmediate,
    OptimisticActive,
    Queued,
    WireActive,
    Released,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AdmissionState {
    wire_in_use: u8,
    active_gauge: u8,
    queued_gauge: u8,
    parked_waiters: u8,
    saw_contention_reject: bool,
    reqs: [ReqPhase; 3],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AdmissionAction {
    Arrive(usize),
    AcquireWireFast(usize),
    EnterContendedWait(usize),
    DropOptimistic(usize),
    PromoteQueuedToWire(usize),
    CancelQueued(usize),
    CompleteWire(usize),
    FailoverIntoContendedBackup(usize),
}

struct AdmissionModel {
    queued_limit: u8,
    wire_capacity: u8,
    buggy_snapshot_mode: bool,
}

impl Model for AdmissionModel {
    type State = AdmissionState;
    type Action = AdmissionAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![AdmissionState {
            wire_in_use: 0,
            active_gauge: 0,
            queued_gauge: 0,
            parked_waiters: 0,
            saw_contention_reject: false,
            reqs: [ReqPhase::Idle; 3],
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        for i in 0..state.reqs.len() {
            match state.reqs[i] {
                ReqPhase::Idle => actions.push(AdmissionAction::Arrive(i)),
                ReqPhase::BuggySnapshotImmediate => {
                    if state.wire_in_use < self.wire_capacity && state.parked_waiters == 0 {
                        actions.push(AdmissionAction::AcquireWireFast(i));
                    } else {
                        actions.push(AdmissionAction::EnterContendedWait(i));
                    }
                }
                ReqPhase::OptimisticActive => {
                    if state.wire_in_use < self.wire_capacity && state.parked_waiters == 0 {
                        actions.push(AdmissionAction::AcquireWireFast(i));
                    }
                    actions.push(AdmissionAction::EnterContendedWait(i));
                    actions.push(AdmissionAction::DropOptimistic(i));
                }
                ReqPhase::Queued => {
                    if state.wire_in_use < self.wire_capacity {
                        actions.push(AdmissionAction::PromoteQueuedToWire(i));
                    }
                    actions.push(AdmissionAction::CancelQueued(i));
                }
                ReqPhase::WireActive => {
                    actions.push(AdmissionAction::CompleteWire(i));
                    if !self.buggy_snapshot_mode {
                        actions.push(AdmissionAction::FailoverIntoContendedBackup(i));
                    }
                }
                ReqPhase::Released => {}
            }
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        match action {
            AdmissionAction::Arrive(i) => {
                if self.buggy_snapshot_mode {
                    let immediate = s.wire_in_use < self.wire_capacity && s.parked_waiters == 0;
                    if immediate {
                        next.active_gauge += 1;
                        next.reqs[i] = ReqPhase::BuggySnapshotImmediate;
                    } else if s.queued_gauge < self.queued_limit {
                        next.queued_gauge += 1;
                        next.reqs[i] = ReqPhase::Queued;
                    } else {
                        next.reqs[i] = ReqPhase::Released;
                    }
                } else if s.queued_gauge == 0 {
                    next.active_gauge += 1;
                    next.reqs[i] = ReqPhase::OptimisticActive;
                } else if s.queued_gauge < self.queued_limit {
                    next.queued_gauge += 1;
                    next.reqs[i] = ReqPhase::Queued;
                } else {
                    next.reqs[i] = ReqPhase::Released;
                }
            }
            AdmissionAction::AcquireWireFast(i) => {
                next.wire_in_use += 1;
                next.reqs[i] = ReqPhase::WireActive;
            }
            AdmissionAction::EnterContendedWait(i) => {
                if s.reqs[i] == ReqPhase::BuggySnapshotImmediate {
                    next.parked_waiters += 1;
                    next.reqs[i] = ReqPhase::Queued;
                } else if s.queued_gauge < self.queued_limit {
                    next.active_gauge -= 1;
                    next.queued_gauge += 1;
                    next.parked_waiters += 1;
                    next.reqs[i] = ReqPhase::Queued;
                } else {
                    next.active_gauge -= 1;
                    next.saw_contention_reject = true;
                    next.reqs[i] = ReqPhase::Released;
                }
            }
            AdmissionAction::DropOptimistic(i) => {
                next.active_gauge -= 1;
                next.reqs[i] = ReqPhase::Released;
            }
            AdmissionAction::PromoteQueuedToWire(i) => {
                next.wire_in_use += 1;
                if !self.buggy_snapshot_mode {
                    next.queued_gauge -= 1;
                    next.active_gauge += 1;
                }
                next.parked_waiters = next.parked_waiters.saturating_sub(1);
                next.reqs[i] = ReqPhase::WireActive;
            }
            AdmissionAction::CancelQueued(i) => {
                if self.buggy_snapshot_mode {
                    next.active_gauge = next.active_gauge.saturating_sub(1);
                } else {
                    next.queued_gauge -= 1;
                }
                next.parked_waiters = next.parked_waiters.saturating_sub(1);
                next.reqs[i] = ReqPhase::Released;
            }
            AdmissionAction::CompleteWire(i) => {
                next.wire_in_use -= 1;
                next.active_gauge -= 1;
                next.reqs[i] = ReqPhase::Released;
            }
            AdmissionAction::FailoverIntoContendedBackup(i) => {
                next.wire_in_use -= 1;
                if s.queued_gauge < self.queued_limit {
                    next.active_gauge -= 1;
                    next.queued_gauge += 1;
                    next.parked_waiters += 1;
                    next.reqs[i] = ReqPhase::Queued;
                } else {
                    next.active_gauge -= 1;
                    next.saw_contention_reject = true;
                    next.reqs[i] = ReqPhase::Released;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::<Self>::always(
                "parked waiters bounded by max-queued-requests",
                |model, s| {
                    s.queued_gauge <= model.queued_limit && s.parked_waiters <= model.queued_limit
                },
            ),
            Property::<Self>::always("wire_in_use bounded by physical capacity", |model, s| {
                let wire = u8::try_from(
                    s.reqs
                        .iter()
                        .filter(|&&p| p == ReqPhase::WireActive)
                        .count(),
                )
                .unwrap();
                s.wire_in_use == wire && s.wire_in_use <= model.wire_capacity
            }),
        ];
        if !self.buggy_snapshot_mode {
            props.push(Property::<Self>::always(
                "exact active and queued gauge conservation",
                |_, s| {
                    let active = u8::try_from(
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
                    s.active_gauge == active && s.queued_gauge == queued
                },
            ));
            props.push(Property::<Self>::eventually(
                "all requests eventually release with zero leaked gauges",
                |_, s| {
                    s.reqs.iter().all(|&p| p == ReqPhase::Released)
                        && s.active_gauge == 0
                        && s.queued_gauge == 0
                        && s.wire_in_use == 0
                },
            ));
            props.push(Property::<Self>::sometimes(
                "witness: contention queue-full rejection is reachable",
                |_, s| s.saw_contention_reject,
            ));
        }
        props
    }
}

#[test]
fn stateright_proves_admission_queue_safety_liveness_and_catches_snapshot_toctou() {
    for queued_limit in 0..=2 {
        let checker = AdmissionModel {
            queued_limit,
            wire_capacity: 1,
            buggy_snapshot_mode: false,
        }
        .checker()
        .spawn_bfs()
        .join();
        checker.assert_properties();
        assert!(checker.unique_state_count() > 40);
    }

    // Negative mutation proof: pre-fix `has_immediate_capacity` snapshot violates `queued_limit == 0`!
    let buggy = AdmissionModel {
        queued_limit: 0,
        wire_capacity: 1,
        buggy_snapshot_mode: true,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy.assert_any_discovery("parked waiters bounded by max-queued-requests");
}

// ============================================================================
// Model 2: Server Cliff Conservation, Orphan Rotation & Lockstep Diagnostics
// ============================================================================

const MODEL_CLIFF: u8 = 4;
const MODEL_WINDOW: u8 = 3;
const MAX_DISPATCHES: u8 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SocketModel {
    in_pool: bool,
    open: bool,
    active_routes: u8,
    orphaned_routes: u8,
    aged_orphans: u8,
    server_unanswered: u8,
    diag_disconnected: bool,
    diag_wire: u8,
    diag_orphan: u8,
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

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CliffModelState {
    sockets: [SocketModel; 2],
    pending_stale_diag: Option<(u8, u8, u8)>,
    dispatched_total: u8,
    saw_rotation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CliffAction {
    FlushStaleUnlockedDiag,
    DialReplacementSocket(usize),
    SendPacket(usize),
    CallerTimeoutOrphansRoute(usize),
    AgeOrphanPast1s(usize),
    RotateOrphanSaturatedSocket(usize),
    DeliverActiveReply(usize),
    DiscardLateOrphanReply(usize),
    PeerDisconnect(usize),
}

struct CliffModel {
    buggy_expire_orphan_credits: bool,
    buggy_unlocked_diag: bool,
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

impl Model for CliffModel {
    type State = CliffModelState;
    type Action = CliffAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![CliffModelState {
            sockets: [SocketModel::fresh_pooled(), SocketModel::empty_closed()],
            pending_stale_diag: None,
            dispatched_total: 0,
            saw_rotation: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.pending_stale_diag.is_some() {
            actions.push(CliffAction::FlushStaleUnlockedDiag);
        }
        for idx in 0..2 {
            let sock = s.sockets[idx];
            if !sock.open
                && !s.sockets.iter().any(|peer| peer.in_pool && peer.open)
                && s.dispatched_total < MAX_DISPATCHES
            {
                actions.push(CliffAction::DialReplacementSocket(idx));
            }
            if !sock.open {
                continue;
            }
            let wif = sock.wire_in_flight(self.buggy_expire_orphan_credits);
            if sock.in_pool && wif < MODEL_WINDOW && s.dispatched_total < MAX_DISPATCHES {
                actions.push(CliffAction::SendPacket(idx));
            }
            if sock.active_routes > 0 {
                actions.push(CliffAction::CallerTimeoutOrphansRoute(idx));
            }
            if sock.orphaned_routes > sock.aged_orphans {
                actions.push(CliffAction::AgeOrphanPast1s(idx));
            }
            if !self.buggy_expire_orphan_credits && sock.in_pool && sock.aged_orphans >= 2 {
                actions.push(CliffAction::RotateOrphanSaturatedSocket(idx));
            }
            if sock.active_routes > 0 && sock.server_unanswered > 0 {
                actions.push(CliffAction::DeliverActiveReply(idx));
            }
            if sock.orphaned_routes > 0 && sock.server_unanswered > 0 {
                actions.push(CliffAction::DiscardLateOrphanReply(idx));
            }
            actions.push(CliffAction::PeerDisconnect(idx));
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        match action {
            CliffAction::FlushStaleUnlockedDiag => {
                let (idx, w, o) = next.pending_stale_diag.take()?;
                let sock = &mut next.sockets[usize::from(idx)];
                sock.diag_wire = w;
                sock.diag_orphan = o;
            }
            CliffAction::DialReplacementSocket(idx) => {
                next.sockets[idx] = SocketModel::fresh_pooled();
            }
            CliffAction::SendPacket(idx) => {
                next.dispatched_total += 1;
                let ns = &mut next.sockets[idx];
                ns.active_routes += 1;
                ns.server_unanswered += 1;
                sync_socket_diag(ns, self.buggy_expire_orphan_credits);
                if self.buggy_unlocked_diag && next.pending_stale_diag.is_none() {
                    next.pending_stale_diag =
                        Some((u8::try_from(idx).unwrap(), ns.diag_wire, ns.diag_orphan));
                }
            }
            CliffAction::CallerTimeoutOrphansRoute(idx) => {
                let ns = &mut next.sockets[idx];
                ns.active_routes -= 1;
                ns.orphaned_routes += 1;
                sync_socket_diag(ns, self.buggy_expire_orphan_credits);
            }
            CliffAction::AgeOrphanPast1s(idx) => {
                let ns = &mut next.sockets[idx];
                ns.aged_orphans += 1;
                sync_socket_diag(ns, self.buggy_expire_orphan_credits);
            }
            CliffAction::RotateOrphanSaturatedSocket(idx) => {
                next.saw_rotation = true;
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
            }
            CliffAction::DeliverActiveReply(idx) => {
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
                    sync_socket_diag(ns, self.buggy_expire_orphan_credits);
                }
            }
            CliffAction::DiscardLateOrphanReply(idx) => {
                let ns = &mut next.sockets[idx];
                if ns.aged_orphans > 0 {
                    ns.aged_orphans -= 1;
                }
                ns.orphaned_routes -= 1;
                ns.server_unanswered -= 1;
                sync_socket_diag(ns, self.buggy_expire_orphan_credits);
            }
            CliffAction::PeerDisconnect(idx) => {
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
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::<Self>::always("upstream per-socket packet cliff never exceeded", |_, s| {
                s.sockets
                    .iter()
                    .all(|sock| sock.server_unanswered <= MODEL_CLIFF)
            }),
            Property::<Self>::always(
                "disconnected socket never resurrects diagnostics gauges",
                |_, s| {
                    s.sockets.iter().all(|sock| {
                        !sock.diag_disconnected || (sock.diag_wire == 0 && sock.diag_orphan == 0)
                    })
                },
            ),
        ];
        if !self.buggy_expire_orphan_credits && !self.buggy_unlocked_diag {
            props.push(Property::<Self>::always(
                "lockstep wire accounting and diagnostics conservation",
                |_, s| {
                    s.sockets.iter().all(|sock| {
                        !sock.open
                            || (sock.wire_in_flight(false) >= sock.server_unanswered
                                && sock.diag_wire == sock.wire_in_flight(false)
                                && sock.diag_orphan == sock.orphaned_routes)
                    })
                },
            ));
            props.push(Property::<Self>::eventually(
                "sockets eventually drain to zero unanswered packets",
                |_, s| {
                    s.sockets
                        .iter()
                        .all(|sock| sock.server_unanswered == 0 && sock.diag_wire == 0)
                },
            ));
            props.push(Property::<Self>::sometimes(
                "witness: graceful orphan-saturation rotation is reachable",
                |_, s| s.saw_rotation,
            ));
        }
        props
    }
}

#[test]
fn stateright_proves_wire_cliff_safety_liveness_and_catches_orphan_and_diag_bugs() {
    let checker = CliffModel {
        buggy_expire_orphan_credits: false,
        buggy_unlocked_diag: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 200);

    // Negative mutation A: expiring orphan wire credits after 1s violates `MODEL_CLIFF`!
    let buggy_orphan = CliffModel {
        buggy_expire_orphan_credits: true,
        buggy_unlocked_diag: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_orphan.assert_any_discovery("upstream per-socket packet cliff never exceeded");

    // Negative mutation B: post-unlock diagnostics publication resurrects gauges after disconnect!
    let buggy_diag = CliffModel {
        buggy_expire_orphan_credits: false,
        buggy_unlocked_diag: true,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_diag.assert_any_discovery("disconnected socket never resurrects diagnostics gauges");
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
    lost_primary_failure: bool,
    stale_retired_poisoned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PoolEpochAction {
    DialPrimary,
    ScaleOutSibling,
    DropSiblingIsolated,
    DropLastPrimary,
    RetirePoolGeneration,
    LateRetiredSocketError,
}

struct PoolEpochModel {
    buggy_scale_out_advances: bool,
}

impl Model for PoolEpochModel {
    type State = PoolEpochState;
    type Action = PoolEpochAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![PoolEpochState {
            current_epoch: 0,
            primary_origin: None,
            sibling_origin: None,
            retired_origin: None,
            recorded_failure_epoch: None,
            lost_primary_failure: false,
            stale_retired_poisoned: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        const MAX_EPOCH: u8 = 4;
        if s.primary_origin.is_none() && s.current_epoch < MAX_EPOCH {
            actions.push(PoolEpochAction::DialPrimary);
        }
        if s.primary_origin.is_some() && s.sibling_origin.is_none() && s.current_epoch < MAX_EPOCH {
            actions.push(PoolEpochAction::ScaleOutSibling);
        }
        if s.sibling_origin.is_some() && s.primary_origin.is_some() {
            actions.push(PoolEpochAction::DropSiblingIsolated);
        }
        if s.primary_origin.is_some() && s.sibling_origin.is_none() {
            actions.push(PoolEpochAction::DropLastPrimary);
        }
        if s.primary_origin.is_some() && s.current_epoch < MAX_EPOCH {
            actions.push(PoolEpochAction::RetirePoolGeneration);
        }
        if s.retired_origin.is_some() {
            actions.push(PoolEpochAction::LateRetiredSocketError);
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        match action {
            PoolEpochAction::DialPrimary => {
                next.current_epoch += 1;
                next.primary_origin = Some(next.current_epoch);
                next.recorded_failure_epoch = None;
            }
            PoolEpochAction::ScaleOutSibling => {
                if self.buggy_scale_out_advances {
                    next.current_epoch += 1;
                }
                next.sibling_origin = Some(next.current_epoch);
            }
            PoolEpochAction::DropSiblingIsolated => {
                next.sibling_origin = None;
            }
            PoolEpochAction::DropLastPrimary => {
                let p_ep = next.primary_origin.take()?;
                if p_ep == next.current_epoch {
                    next.recorded_failure_epoch = Some(p_ep);
                } else {
                    next.lost_primary_failure = true;
                }
            }
            PoolEpochAction::RetirePoolGeneration => {
                let p_ep = next.primary_origin.take()?;
                next.current_epoch += 1;
                next.retired_origin = Some(p_ep);
                next.sibling_origin = None;
                next.recorded_failure_epoch = None;
            }
            PoolEpochAction::LateRetiredSocketError => {
                let r_ep = next.retired_origin.take()?;
                if r_ep == next.current_epoch {
                    next.recorded_failure_epoch = Some(r_ep);
                    next.stale_retired_poisoned = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::<Self>::always("primary pool failure attributed", |_, s| {
                !s.lost_primary_failure
            }),
            Property::<Self>::always("stale retired socket fenced", |_, s| {
                !s.stale_retired_poisoned
            }),
        ];
        if !self.buggy_scale_out_advances {
            props.push(Property::<Self>::sometimes(
                "witness: sibling scale-out is reachable",
                |_, s| s.sibling_origin.is_some(),
            ));
        }
        props
    }
}

#[test]
fn stateright_proves_sibling_epoch_fencing_and_discovers_exact_4_step_counterexample() {
    let checker = PoolEpochModel {
        buggy_scale_out_advances: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    checker.assert_properties();

    let buggy = PoolEpochModel {
        buggy_scale_out_advances: true,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy.assert_discovery(
        "primary pool failure attributed",
        vec![
            PoolEpochAction::DialPrimary,
            PoolEpochAction::ScaleOutSibling,
            PoolEpochAction::DropSiblingIsolated,
            PoolEpochAction::DropLastPrimary,
        ],
    );
}
