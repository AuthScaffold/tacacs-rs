//! Formal explicit-state model checking with [`stateright`] for the concurrent state
//! machines in `tacacsrs-networking`:
//!
//! 1. [`AdmissionModel`]: Verifies safety (`Property::always`), temporal liveness
//!    (`Property::eventually`), and non-vacuity (`Property::sometimes`) across
//!    `OptimisticActive -> SetupOwner / Queued -> WireActive -> Released`, including
//!    `queued_limit == 0` contention rejection, setup election separately from a
//!    destination-shared socket claim, and backup failover re-queueing. An elected
//!    owner leaves `pending_wire` only when committing a socket permit to a dial.
//!    The handoff model separately covers speculative permit release. An external
//!    generation can hold that permit until a separate release transition.
//! 2. [`WireCreditModel`]: Verifies the configured client request bound
//!    (`server_unanswered <= MODEL_HARD_LIMIT`), orphan credit retention past `1s`, graceful
//!    orphan-saturation rotation, and lockstep diagnostics fencing.
//!    Reply delivery is atomic in this abstraction; server processing and output
//!    queues are not modeled. Its bounds do not describe tac_plus-ng's reply queues.
//! 3. [`PoolEpochModel`]: Verifies that scaling out sibling connections preserves
//!    `TransportOrigin::with_current` failure attribution on surviving primary sockets,
//!    isolates single-socket failures from routed generation detachment while healthy
//!    siblings remain, and fences retired pool generations.
//! 4. [`UnifiedSocketAndSessionModel`]: Verifies that one physical connection budget
//!    bounds initial setup, scale-out, and draining pool sockets; dedicated fallback
//!    dispatches outside that pool budget. It also verifies that
//!    scale-in never evicts a live `GETPASS` prompt session, and that express `ABORT`
//!    never blocks behind a `hard_limit`-stalled `CONTINUE`.
//!
//! Each suite also runs negative mutation checks asserting `stateright` discovers
//! minimal counterexample paths when pre-fix concurrency bugs are reintroduced.
//! Admission and WRR models cover one client's scheduling domain, not ordering
//! between independent clients sharing a physical budget. [`HandoffModel`] adds
//! separate pre-session completion, owner promotion, sibling publication, and
//! re-wait transitions. Its finite traces assume an eventual release of busy
//! reply capacity; they do not prove runtime scheduling fairness.
//! [`StoredPoolModel`] separates scale-out eligibility checks, peer closure,
//! stale slot retention, maintenance pruning, and sibling publication.
//! [`pool_failure`] adds separate I/O failure observation, failure recording,
//! mirror rebuilding, publication acceptance/refusal, and dial-guard completion.
//! The epoch model below assumes settled membership; it does not cover those
//! transient steps. The single-request handoff model does not prove FIFO order:
//! randomized tests in `scheduler.rs` exercise the production turn scheduler
//! across two clients sharing a socket budget. Proxy ABORT admission and
//! configuration acceptance are covered by their production-boundary regressions,
//! not by the abstract writer-lane or socket-count models.
//! Atomic operation/aggregate rate admission is outside these state spaces.
//! Paused-clock tests in `admission/operation_rates.rs` exercise its production
//! cancellation, expiry, closure, and rate-update boundaries.
//! [`destination`] models a persistent socket holder, a competing pool,
//! driver registration before publication, and shutdown before the first reply.
//! Runtime task results and cancellation are exercised by `review_round9_*`,
//! `review_round10_*` and `connection/task.rs`, not by abstract join actions.

use std::collections::BTreeSet;

use stateright::{Checker, Model, Property};

#[path = "state_machine_model_check/pool_failure.rs"]
mod pool_failure;
#[path = "state_machine_model_check/destination.rs"]
mod destination;

// ============================================================================
// Model 1: RequestAdmissionSlot + Cold-Setup Owner Rank + Wire Contention
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ReqPhase {
    Idle,
    BuggySnapshotImmediate,
    OptimisticActive,
    SetupOwner,
    WaitingSetupPermit,
    Queued,
    WireActive,
    Released,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AdmissionState {
    cold_transport: bool,
    setup_in_progress: bool,
    external_socket_held: bool,
    setup_has_permit: bool,
    wire_in_use: u8,
    active_gauge: u8,
    queued_gauge: u8,
    parked_waiters: u8,
    next_seq: u8,
    pending_wire: BTreeSet<u8>,
    saw_contention_reject: bool,
    saw_queued_behind_setup: bool,
    req_seqs: [u8; 3],
    reqs: [ReqPhase; 3],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AdmissionAction {
    Arrive(usize),
    ClaimColdSetupOwner(usize),
    AcquireSetupPermit(usize),
    WaitForSetupPermit(usize),
    CancelSetup(usize),
    ReleaseExternalSocket,
    FinishColdSetup(usize),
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
    buggy_setup_owner_in_pending_wire: bool,
}

impl Model for AdmissionModel {
    type State = AdmissionState;
    type Action = AdmissionAction;

    fn init_states(&self) -> Vec<Self::State> {
        [false, true]
            .into_iter()
            .map(|external_socket_held| AdmissionState {
                cold_transport: true,
                setup_in_progress: false,
                external_socket_held,
                setup_has_permit: false,
                wire_in_use: 0,
                active_gauge: 0,
                queued_gauge: 0,
                parked_waiters: 0,
                next_seq: 1,
                pending_wire: BTreeSet::new(),
                saw_contention_reject: false,
                saw_queued_behind_setup: false,
                req_seqs: [0; 3],
                reqs: [ReqPhase::Idle; 3],
            })
            .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.external_socket_held {
            actions.push(AdmissionAction::ReleaseExternalSocket);
        }
        for i in 0..state.reqs.len() {
            match state.reqs[i] {
                ReqPhase::Idle => actions.push(AdmissionAction::Arrive(i)),
                ReqPhase::BuggySnapshotImmediate => {
                    if !state.cold_transport
                        && state.wire_in_use < self.wire_capacity
                        && state.parked_waiters == 0
                    {
                        actions.push(AdmissionAction::AcquireWireFast(i));
                    } else {
                        actions.push(AdmissionAction::EnterContendedWait(i));
                    }
                }
                ReqPhase::OptimisticActive => {
                    if state.cold_transport && !state.setup_in_progress {
                        actions.push(AdmissionAction::ClaimColdSetupOwner(i));
                    } else if !state.cold_transport
                        && state.wire_in_use < self.wire_capacity
                        && state.parked_waiters == 0
                    {
                        actions.push(AdmissionAction::AcquireWireFast(i));
                    }
                    if state.setup_in_progress || !state.cold_transport {
                        actions.push(AdmissionAction::EnterContendedWait(i));
                    }
                    actions.push(AdmissionAction::DropOptimistic(i));
                }
                ReqPhase::SetupOwner => {
                    if state.setup_has_permit {
                        actions.push(AdmissionAction::FinishColdSetup(i));
                    } else if !state.external_socket_held {
                        actions.push(AdmissionAction::AcquireSetupPermit(i));
                    } else {
                        actions.push(AdmissionAction::WaitForSetupPermit(i));
                    }
                    actions.push(AdmissionAction::CancelSetup(i));
                }
                ReqPhase::WaitingSetupPermit => {
                    if !state.external_socket_held {
                        actions.push(AdmissionAction::AcquireSetupPermit(i));
                    }
                    actions.push(AdmissionAction::CancelSetup(i));
                }
                ReqPhase::Queued => {
                    if !state.cold_transport && state.wire_in_use < self.wire_capacity {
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
                let seq = next.next_seq;
                next.next_seq += 1;
                next.req_seqs[i] = seq;
                if self.buggy_snapshot_mode {
                    let immediate =
                        !s.cold_transport || (!s.setup_in_progress && s.parked_waiters == 0);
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
                    next.pending_wire.insert(seq);
                    next.reqs[i] = ReqPhase::OptimisticActive;
                } else if s.queued_gauge < self.queued_limit {
                    next.queued_gauge += 1;
                    next.parked_waiters += 1;
                    next.pending_wire.insert(seq);
                    next.reqs[i] = ReqPhase::Queued;
                } else {
                    next.reqs[i] = ReqPhase::Released;
                }
            }
            AdmissionAction::ClaimColdSetupOwner(i) => {
                next.setup_in_progress = true;
                next.reqs[i] = ReqPhase::SetupOwner;
            }
            AdmissionAction::AcquireSetupPermit(i) => {
                next.setup_has_permit = true;
                if !self.buggy_setup_owner_in_pending_wire {
                    next.pending_wire.remove(&next.req_seqs[i]);
                }
                if s.reqs[i] == ReqPhase::WaitingSetupPermit {
                    next.queued_gauge -= 1;
                    next.parked_waiters -= 1;
                    next.active_gauge += 1;
                }
                next.reqs[i] = ReqPhase::SetupOwner;
            }
            AdmissionAction::WaitForSetupPermit(i) => {
                let rank =
                    u8::try_from(next.pending_wire.range(..=next.req_seqs[i]).count()).unwrap();
                next.active_gauge -= 1;
                if s.queued_gauge < self.queued_limit && rank <= self.queued_limit {
                    next.queued_gauge += 1;
                    next.parked_waiters += 1;
                    next.reqs[i] = ReqPhase::WaitingSetupPermit;
                } else {
                    next.pending_wire.remove(&next.req_seqs[i]);
                    next.setup_in_progress = false;
                    next.saw_contention_reject = true;
                    next.reqs[i] = ReqPhase::Released;
                }
            }
            AdmissionAction::CancelSetup(i) => {
                next.pending_wire.remove(&next.req_seqs[i]);
                if s.reqs[i] == ReqPhase::WaitingSetupPermit {
                    next.queued_gauge -= 1;
                    next.parked_waiters -= 1;
                } else {
                    next.active_gauge -= 1;
                }
                next.setup_in_progress = false;
                next.setup_has_permit = false;
                next.reqs[i] = ReqPhase::Released;
            }
            AdmissionAction::ReleaseExternalSocket => next.external_socket_held = false,
            AdmissionAction::FinishColdSetup(i) => {
                next.cold_transport = false;
                next.setup_in_progress = false;
                next.pending_wire.remove(&next.req_seqs[i]);
                next.wire_in_use += 1;
                next.reqs[i] = ReqPhase::WireActive;
            }
            AdmissionAction::AcquireWireFast(i) => {
                next.pending_wire.remove(&next.req_seqs[i]);
                next.wire_in_use += 1;
                next.reqs[i] = ReqPhase::WireActive;
            }
            AdmissionAction::EnterContendedWait(i) => {
                let seq = next.req_seqs[i];
                if s.reqs[i] == ReqPhase::BuggySnapshotImmediate {
                    next.parked_waiters += 1;
                    next.reqs[i] = ReqPhase::Queued;
                } else {
                    next.pending_wire.insert(seq);
                    let rank = u8::try_from(next.pending_wire.range(..=seq).count()).unwrap();
                    if s.queued_gauge < self.queued_limit && rank <= self.queued_limit {
                        next.active_gauge -= 1;
                        next.queued_gauge += 1;
                        next.parked_waiters += 1;
                        if s.setup_in_progress {
                            next.saw_queued_behind_setup = true;
                        }
                        next.reqs[i] = ReqPhase::Queued;
                    } else {
                        next.pending_wire.remove(&seq);
                        next.active_gauge -= 1;
                        next.saw_contention_reject = true;
                        next.reqs[i] = ReqPhase::Released;
                    }
                }
            }
            AdmissionAction::DropOptimistic(i) => {
                next.pending_wire.remove(&next.req_seqs[i]);
                next.active_gauge -= 1;
                next.reqs[i] = ReqPhase::Released;
            }
            AdmissionAction::PromoteQueuedToWire(i) => {
                next.pending_wire.remove(&next.req_seqs[i]);
                next.wire_in_use += 1;
                if !self.buggy_snapshot_mode {
                    next.queued_gauge -= 1;
                    next.active_gauge += 1;
                }
                next.parked_waiters = next.parked_waiters.saturating_sub(1);
                next.reqs[i] = ReqPhase::WireActive;
            }
            AdmissionAction::CancelQueued(i) => {
                next.pending_wire.remove(&next.req_seqs[i]);
                if self.buggy_snapshot_mode {
                    next.active_gauge = next.active_gauge.saturating_sub(1);
                } else {
                    next.queued_gauge -= 1;
                }
                next.parked_waiters = next.parked_waiters.saturating_sub(1);
                next.reqs[i] = ReqPhase::Released;
            }
            AdmissionAction::CompleteWire(i) => {
                next.pending_wire.remove(&next.req_seqs[i]);
                next.wire_in_use -= 1;
                next.active_gauge -= 1;
                next.reqs[i] = ReqPhase::Released;
            }
            AdmissionAction::FailoverIntoContendedBackup(i) => {
                let seq = next.req_seqs[i];
                next.wire_in_use -= 1;
                next.pending_wire.insert(seq);
                let rank = u8::try_from(next.pending_wire.range(..=seq).count()).unwrap();
                if s.queued_gauge < self.queued_limit && rank <= self.queued_limit {
                    next.active_gauge -= 1;
                    next.queued_gauge += 1;
                    next.parked_waiters += 1;
                    next.reqs[i] = ReqPhase::Queued;
                } else {
                    next.pending_wire.remove(&seq);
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
                                matches!(
                                    p,
                                    ReqPhase::OptimisticActive
                                        | ReqPhase::SetupOwner
                                        | ReqPhase::WireActive
                                )
                            })
                            .count(),
                    )
                    .unwrap();
                    let queued = u8::try_from(
                        s.reqs
                            .iter()
                            .filter(|&&p| {
                                matches!(p, ReqPhase::Queued | ReqPhase::WaitingSetupPermit)
                            })
                            .count(),
                    )
                    .unwrap();
                    s.active_gauge == active && s.queued_gauge == queued
                },
            ));
            props.push(Property::<Self>::always(
                "setup cannot own a permit held by an external generation",
                |_, s| !(s.external_socket_held && s.setup_has_permit),
            ));
            props.push(Property::<Self>::always(
                "a setup waiter retains its arrival claim",
                |_, s| {
                    s.reqs.iter().enumerate().all(|(i, phase)| {
                        *phase != ReqPhase::WaitingSetupPermit
                            || s.pending_wire.contains(&s.req_seqs[i])
                    })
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
            if self.queued_limit >= 1 {
                props.push(Property::<Self>::sometimes(
                    "witness: elected owner waits for another generation's socket",
                    |_, s| s.external_socket_held && s.reqs.contains(&ReqPhase::WaitingSetupPermit),
                ));
                props.push(Property::<Self>::sometimes(
                    "witness: waiter queues behind active cold-setup owner",
                    |_, s| s.saw_queued_behind_setup,
                ));
            }
        }
        props
    }
}

#[test]
fn stateright_proves_admission_queue_safety_liveness_and_catches_snapshot_and_setup_rank_bugs() {
    for queued_limit in 0..=2 {
        let checker = AdmissionModel {
            queued_limit,
            wire_capacity: 1,
            buggy_snapshot_mode: false,
            buggy_setup_owner_in_pending_wire: false,
        }
        .checker()
        .spawn_bfs()
        .join();
        checker.assert_properties();
        assert!(checker.unique_state_count() > 40);
    }

    // Negative mutation A: pre-fix `has_immediate_capacity` snapshot violates `queued_limit == 0`!
    let buggy = AdmissionModel {
        queued_limit: 0,
        wire_capacity: 1,
        buggy_snapshot_mode: true,
        buggy_setup_owner_in_pending_wire: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy.assert_any_discovery("parked waiters bounded by max-queued-requests");

    // Negative mutation B (Finding #6): keeping cold-setup owner in `pending_wire` makes queueing
    // a single waiter behind cold setup impossible (`rank == 2 > 1`) when `queued_limit == 1`!
    let buggy_setup_rank = AdmissionModel {
        queued_limit: 1,
        wire_capacity: 1,
        buggy_snapshot_mode: false,
        buggy_setup_owner_in_pending_wire: true,
    }
    .checker()
    .spawn_bfs()
    .join();
    // Request 0 arrives (`seq=1`), Request 1 arrives (`seq=2`), Request 0 claims a setup permit (`seq=1`
    // kept in `pending_wire`!), then Request 1 tries to wait and gets rejected (`rank=2 > 1`)!
    // Verify that in the fixed model, `[Arrive(0), Arrive(1), ClaimColdSetupOwner(0), AcquireSetupPermit(0), EnterContendedWait(1)]`
    // results in `queued_gauge == 1`, whereas in `buggy_setup_owner_in_pending_wire` it rejects!
    let s0 = &buggy_setup_rank.model().init_states()[0];
    let s1 = buggy_setup_rank
        .model()
        .next_state(s0, AdmissionAction::Arrive(0))
        .unwrap();
    let s2 = buggy_setup_rank
        .model()
        .next_state(&s1, AdmissionAction::Arrive(1))
        .unwrap();
    let s3 = buggy_setup_rank
        .model()
        .next_state(&s2, AdmissionAction::ClaimColdSetupOwner(0))
        .unwrap();
    let s4_buggy = buggy_setup_rank
        .model()
        .next_state(&s3, AdmissionAction::AcquireSetupPermit(0))
        .and_then(|state| {
            buggy_setup_rank
                .model()
                .next_state(&state, AdmissionAction::EnterContendedWait(1))
        })
        .unwrap();
    assert_eq!(s4_buggy.queued_gauge, 0, "buggy setup-owner rank falsely rejected waiter");
}

// ============================================================================
// Model 2: Client Wire Credit Conservation, Orphan Rotation & Lockstep Diagnostics
// ============================================================================

const MODEL_HARD_LIMIT: u8 = 4;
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
    window: u8,
    window_changed: bool,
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
            window: MODEL_WINDOW,
            window_changed: false,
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
            window: MODEL_WINDOW,
            window_changed: false,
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
struct WireCreditState {
    sockets: [SocketModel; 2],
    pending_stale_diag: Option<(u8, u8, u8)>,
    dispatched_total: u8,
    saw_rotation: bool,
    sent_above_window: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum WireCreditAction {
    FlushStaleUnlockedDiag,
    DialReplacementSocket(usize),
    SendPacket(usize),
    CallerTimeoutOrphansRoute(usize),
    AgeOrphanPast1s(usize),
    RotateOrphanSaturatedSocket(usize),
    DeliverActiveReply(usize),
    DiscardLateOrphanReply(usize),
    PeerDisconnect(usize),
    ReduceWindow(usize, u8),
}

struct WireCreditModel {
    buggy_expire_orphan_credits: bool,
    buggy_unlocked_diag: bool,
    buggy_recycle_adaptive_orphans: bool,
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

impl Model for WireCreditModel {
    type State = WireCreditState;
    type Action = WireCreditAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![WireCreditState {
            sockets: [SocketModel::fresh_pooled(), SocketModel::empty_closed()],
            pending_stale_diag: None,
            dispatched_total: 0,
            saw_rotation: false,
            sent_above_window: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.pending_stale_diag.is_some() {
            actions.push(WireCreditAction::FlushStaleUnlockedDiag);
        }
        for idx in 0..2 {
            let sock = s.sockets[idx];
            if !sock.open
                && !s.sockets.iter().any(|peer| peer.in_pool && peer.open)
                && s.dispatched_total < MAX_DISPATCHES
            {
                actions.push(WireCreditAction::DialReplacementSocket(idx));
            }
            if !sock.open {
                continue;
            }
            let wif = sock.wire_in_flight(self.buggy_expire_orphan_credits);
            let window_ready = if self.buggy_recycle_adaptive_orphans {
                sock.active_routes < sock.window && wif < MODEL_WINDOW
            } else {
                wif < sock.window
            };
            if sock.in_pool && window_ready && s.dispatched_total < MAX_DISPATCHES {
                actions.push(WireCreditAction::SendPacket(idx));
            }
            if !sock.window_changed {
                actions.push(WireCreditAction::ReduceWindow(idx, 1));
                actions.push(WireCreditAction::ReduceWindow(idx, 2));
            }
            if sock.active_routes > 0 {
                actions.push(WireCreditAction::CallerTimeoutOrphansRoute(idx));
            }
            if sock.orphaned_routes > sock.aged_orphans {
                actions.push(WireCreditAction::AgeOrphanPast1s(idx));
            }
            if !self.buggy_expire_orphan_credits && sock.in_pool && sock.aged_orphans >= 2 {
                actions.push(WireCreditAction::RotateOrphanSaturatedSocket(idx));
            }
            if sock.active_routes > 0 && sock.server_unanswered > 0 {
                actions.push(WireCreditAction::DeliverActiveReply(idx));
            }
            if sock.orphaned_routes > 0 && sock.server_unanswered > 0 {
                actions.push(WireCreditAction::DiscardLateOrphanReply(idx));
            }
            actions.push(WireCreditAction::PeerDisconnect(idx));
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        match action {
            WireCreditAction::ReduceWindow(idx, window) => {
                next.sockets[idx].window = window;
                next.sockets[idx].window_changed = true;
            }
            WireCreditAction::FlushStaleUnlockedDiag => {
                let (idx, w, o) = next.pending_stale_diag.take()?;
                let sock = &mut next.sockets[usize::from(idx)];
                sock.diag_wire = w;
                sock.diag_orphan = o;
            }
            WireCreditAction::DialReplacementSocket(idx) => {
                next.sockets[idx] = SocketModel::fresh_pooled();
            }
            WireCreditAction::SendPacket(idx) => {
                next.dispatched_total += 1;
                let ns = &mut next.sockets[idx];
                ns.active_routes += 1;
                ns.server_unanswered += 1;
                next.sent_above_window |= ns.server_unanswered > ns.window;
                sync_socket_diag(ns, self.buggy_expire_orphan_credits);
                if self.buggy_unlocked_diag && next.pending_stale_diag.is_none() {
                    next.pending_stale_diag =
                        Some((u8::try_from(idx).unwrap(), ns.diag_wire, ns.diag_orphan));
                }
            }
            WireCreditAction::CallerTimeoutOrphansRoute(idx) => {
                let ns = &mut next.sockets[idx];
                ns.active_routes -= 1;
                ns.orphaned_routes += 1;
                sync_socket_diag(ns, self.buggy_expire_orphan_credits);
            }
            WireCreditAction::AgeOrphanPast1s(idx) => {
                let ns = &mut next.sockets[idx];
                ns.aged_orphans += 1;
                sync_socket_diag(ns, self.buggy_expire_orphan_credits);
            }
            WireCreditAction::RotateOrphanSaturatedSocket(idx) => {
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
            WireCreditAction::DeliverActiveReply(idx) => {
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
            WireCreditAction::DiscardLateOrphanReply(idx) => {
                let ns = &mut next.sockets[idx];
                if ns.aged_orphans > 0 {
                    ns.aged_orphans -= 1;
                }
                ns.orphaned_routes -= 1;
                ns.server_unanswered -= 1;
                sync_socket_diag(ns, self.buggy_expire_orphan_credits);
            }
            WireCreditAction::PeerDisconnect(idx) => {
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
            Property::<Self>::always("new sends respect the current adaptive window", |_, s| {
                !s.sent_above_window
            }),
            Property::<Self>::always("configured unanswered-request bound respected", |_, s| {
                s.sockets
                    .iter()
                    .all(|sock| sock.server_unanswered <= MODEL_HARD_LIMIT)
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
fn stateright_checks_wire_credit_conservation_and_catches_orphan_and_diag_bugs() {
    let checker = WireCreditModel {
        buggy_expire_orphan_credits: false,
        buggy_unlocked_diag: false,
        buggy_recycle_adaptive_orphans: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 200);

    // Negative mutation A: recycling orphan credits violates the configured request bound.
    let buggy_orphan = WireCreditModel {
        buggy_expire_orphan_credits: true,
        buggy_unlocked_diag: false,
        buggy_recycle_adaptive_orphans: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_orphan.assert_any_discovery("configured unanswered-request bound respected");

    // Negative mutation B: post-unlock diagnostics publication resurrects gauges after disconnect!
    let buggy_diag = WireCreditModel {
        buggy_expire_orphan_credits: false,
        buggy_unlocked_diag: true,
        buggy_recycle_adaptive_orphans: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_diag.assert_any_discovery("disconnected socket never resurrects diagnostics gauges");
    let buggy_adaptive = WireCreditModel {
        buggy_expire_orphan_credits: false,
        buggy_unlocked_diag: false,
        buggy_recycle_adaptive_orphans: true,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_adaptive.assert_any_discovery("new sends respect the current adaptive window");
}

// ============================================================================
// Model 3: Pool Epoch Sibling Scale-Out, Routed Sibling Isolation & Fencing
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolEpochState {
    current_epoch: u8,
    primary_origin: Option<u8>,
    sibling_origin: Option<u8>,
    retired_origin: Option<u8>,
    recorded_failure_epoch: Option<u8>,
    sibling_marked_isolated: bool,
    routed_detached_healthy_pool: bool,
    lost_primary_failure: bool,
    stale_retired_poisoned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PoolEpochAction {
    DialPrimary,
    ScaleOutSibling,
    DropSiblingIsolated,
    ReportRoutedFailureFromDroppedSibling,
    DropLastPrimary,
    RetirePoolGeneration,
    LateRetiredSocketError,
}

struct PoolEpochModel {
    buggy_scale_out_advances: bool,
    buggy_unconditional_routed_detach: bool,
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
            sibling_marked_isolated: false,
            routed_detached_healthy_pool: false,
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
        if s.sibling_marked_isolated {
            actions.push(PoolEpochAction::ReportRoutedFailureFromDroppedSibling);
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
                next.sibling_marked_isolated = false;
            }
            PoolEpochAction::ScaleOutSibling => {
                if self.buggy_scale_out_advances {
                    next.current_epoch += 1;
                }
                next.sibling_origin = Some(next.current_epoch);
            }
            PoolEpochAction::DropSiblingIsolated => {
                next.sibling_origin = None;
                next.sibling_marked_isolated = true;
            }
            PoolEpochAction::ReportRoutedFailureFromDroppedSibling => {
                next.sibling_marked_isolated = false;
                // Fixed behavior (Finding #4): if sibling origin is marked isolated AND
                // `recorded_failure_epoch.is_none()` (primary is still healthy!), routed
                // outcome reporting does NOT detach the pool generation!
                let pool_still_healthy =
                    next.primary_origin.is_some() && next.recorded_failure_epoch.is_none();
                if self.buggy_unconditional_routed_detach && pool_still_healthy {
                    next.routed_detached_healthy_pool = true;
                }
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
                next.sibling_marked_isolated = false;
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
            Property::<Self>::always(
                "routed sibling failure never detaches healthy pool",
                |_, s| !s.routed_detached_healthy_pool,
            ),
        ];
        if !self.buggy_scale_out_advances && !self.buggy_unconditional_routed_detach {
            props.push(Property::<Self>::sometimes(
                "witness: sibling scale-out is reachable",
                |_, s| s.sibling_origin.is_some(),
            ));
        }
        props
    }
}

#[test]
fn stateright_proves_sibling_epoch_and_routed_isolation_invariants() {
    let checker = PoolEpochModel {
        buggy_scale_out_advances: false,
        buggy_unconditional_routed_detach: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    checker.assert_properties();

    // Negative mutation A (Round 1 Finding #3): `begin_transport()` on sibling scale-out.
    let buggy_epoch = PoolEpochModel {
        buggy_scale_out_advances: true,
        buggy_unconditional_routed_detach: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_epoch.assert_discovery(
        "primary pool failure attributed",
        vec![
            PoolEpochAction::DialPrimary,
            PoolEpochAction::ScaleOutSibling,
            PoolEpochAction::DropSiblingIsolated,
            PoolEpochAction::DropLastPrimary,
        ],
    );

    // Negative mutation B (Round 2 Finding #4): unconditional routed TransportFailure detach.
    let buggy_routed = PoolEpochModel {
        buggy_scale_out_advances: false,
        buggy_unconditional_routed_detach: true,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_routed.assert_discovery(
        "routed sibling failure never detaches healthy pool",
        vec![
            PoolEpochAction::DialPrimary,
            PoolEpochAction::ScaleOutSibling,
            PoolEpochAction::DropSiblingIsolated,
            PoolEpochAction::ReportRoutedFailureFromDroppedSibling,
        ],
    );
}

// ============================================================================
// Model 4: Unified Physical Socket Permits, Scale-In GETPASS Safety & Express ABORT
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SingleConnectMode {
    Initial,
    Negotiating,
    Supported,
    NotSupported,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct UnifiedPoolState {
    mode: SingleConnectMode,
    permits_held: u8,
    physical_sockets_open: u8,
    pooled_sockets: u8,
    draining_sockets: u8,
    dedicated_sockets: u8,
    /// True when a spillover socket holds a live `Idle + answered + !session_closed` GETPASS prompt.
    spillover_has_live_getpass: bool,
    getpass_evicted_by_scale_in: bool,
    /// Express queue items: `true` = `ABORT` (0 wire credit), `false` = `CONTINUE` (needs wire credit).
    express_abort_behind_blocked_continue: bool,
    abort_dispatched_at_hard_limit: bool,
    steps: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum UnifiedPoolAction {
    BeginInitialDial,
    AcceptSingleConnect,
    DeclineSingleConnect,
    CancelNegotiation,
    DialDedicatedSocket,
    CloseDedicatedSocket,
    ScaleOutSpillover,
    ParkGetpassPromptOnSpillover,
    AttemptSpilloverScaleIn,
    FinishGetpassOnSpillover,
    RotatePooledSocketToDraining,
    CloseDrainingSocket,
    QueueBlockedContinueThenAbortAtHardLimit,
    PullExpressLaneAtHardLimit,
}

struct UnifiedSocketAndSessionModel {
    max_connections: u8,
    buggy_uncounted_initial_or_draining: bool,
    buggy_scale_in_evicts_getpass: bool,
    buggy_continue_blocks_abort: bool,
    buggy_decline_retains_permit: bool,
}

impl Model for UnifiedSocketAndSessionModel {
    type State = UnifiedPoolState;
    type Action = UnifiedPoolAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![UnifiedPoolState {
            mode: SingleConnectMode::Initial,
            permits_held: 0,
            physical_sockets_open: 0,
            pooled_sockets: 0,
            draining_sockets: 0,
            dedicated_sockets: 0,
            spillover_has_live_getpass: false,
            getpass_evicted_by_scale_in: false,
            express_abort_behind_blocked_continue: false,
            abort_dispatched_at_hard_limit: false,
            steps: 0,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.steps >= 6 {
            return;
        }
        match s.mode {
            SingleConnectMode::Initial => {
                let can_dial = if self.buggy_uncounted_initial_or_draining {
                    s.pooled_sockets < self.max_connections
                } else {
                    s.permits_held < self.max_connections
                };
                if can_dial && s.pooled_sockets == 0 && s.dedicated_sockets == 0 {
                    actions.push(UnifiedPoolAction::BeginInitialDial);
                }
            }
            SingleConnectMode::Negotiating => {
                actions.push(UnifiedPoolAction::AcceptSingleConnect);
                actions.push(UnifiedPoolAction::DeclineSingleConnect);
                actions.push(UnifiedPoolAction::CancelNegotiation);
            }
            SingleConnectMode::NotSupported => {
                // Dedicated mode dispatches fire-when-ready (bounded at model horizon `<= 3` for finite BFS)
                // without consuming `PhysicalSocketBudget` permits even while the declined initial probe drains!
                if s.dedicated_sockets < 3 {
                    actions.push(UnifiedPoolAction::DialDedicatedSocket);
                }
                if s.dedicated_sockets > 0 {
                    actions.push(UnifiedPoolAction::CloseDedicatedSocket);
                }
            }
            SingleConnectMode::Supported => {
                let can_scale_out = if self.buggy_uncounted_initial_or_draining {
                    s.pooled_sockets < self.max_connections
                } else {
                    s.permits_held < self.max_connections && s.pooled_sockets < self.max_connections
                };
                if s.pooled_sockets >= 1 && can_scale_out {
                    actions.push(UnifiedPoolAction::ScaleOutSpillover);
                }
                if s.pooled_sockets >= 2 && !s.spillover_has_live_getpass {
                    actions.push(UnifiedPoolAction::ParkGetpassPromptOnSpillover);
                }
                if s.pooled_sockets >= 2 {
                    actions.push(UnifiedPoolAction::AttemptSpilloverScaleIn);
                }
                if s.spillover_has_live_getpass {
                    actions.push(UnifiedPoolAction::FinishGetpassOnSpillover);
                }
                if s.pooled_sockets >= 1 && !s.spillover_has_live_getpass {
                    actions.push(UnifiedPoolAction::RotatePooledSocketToDraining);
                }
                if s.pooled_sockets >= 1 && !s.express_abort_behind_blocked_continue {
                    actions.push(UnifiedPoolAction::QueueBlockedContinueThenAbortAtHardLimit);
                }
                if s.express_abort_behind_blocked_continue {
                    actions.push(UnifiedPoolAction::PullExpressLaneAtHardLimit);
                }
            }
        }
        if s.draining_sockets > 0 {
            actions.push(UnifiedPoolAction::CloseDrainingSocket);
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        next.steps += 1;
        match action {
            UnifiedPoolAction::BeginInitialDial => {
                next.mode = SingleConnectMode::Negotiating;
                next.physical_sockets_open += 1;
                next.pooled_sockets += 1;
                if !self.buggy_uncounted_initial_or_draining {
                    next.permits_held += 1;
                }
            }
            UnifiedPoolAction::AcceptSingleConnect => {
                next.mode = SingleConnectMode::Supported;
            }
            UnifiedPoolAction::DeclineSingleConnect => {
                next.mode = SingleConnectMode::NotSupported;
                next.pooled_sockets -= 1;
                next.dedicated_sockets += 1;
                if !self.buggy_uncounted_initial_or_draining && !self.buggy_decline_retains_permit {
                    next.permits_held -= 1;
                }
            }
            UnifiedPoolAction::CancelNegotiation => {
                next.mode = SingleConnectMode::Initial;
                next.physical_sockets_open -= 1;
                next.pooled_sockets -= 1;
                if !self.buggy_uncounted_initial_or_draining {
                    next.permits_held -= 1;
                }
            }
            UnifiedPoolAction::DialDedicatedSocket => {
                next.physical_sockets_open += 1;
                next.dedicated_sockets += 1;
            }
            UnifiedPoolAction::CloseDedicatedSocket => {
                next.physical_sockets_open -= 1;
                next.dedicated_sockets -= 1;
            }
            UnifiedPoolAction::ScaleOutSpillover => {
                next.physical_sockets_open += 1;
                next.pooled_sockets += 1;
                next.permits_held += 1;
            }
            UnifiedPoolAction::ParkGetpassPromptOnSpillover => {
                next.spillover_has_live_getpass = true;
            }
            UnifiedPoolAction::AttemptSpilloverScaleIn => {
                if s.spillover_has_live_getpass {
                    if self.buggy_scale_in_evicts_getpass {
                        next.getpass_evicted_by_scale_in = true;
                        next.spillover_has_live_getpass = false;
                        next.pooled_sockets -= 1;
                        next.physical_sockets_open -= 1;
                        next.permits_held = next.permits_held.saturating_sub(1);
                    }
                    // Fixed (Finding #13): `retire_for_scale_in` sees `live_sessions > 0` and keeps socket!
                } else {
                    next.pooled_sockets -= 1;
                    next.physical_sockets_open -= 1;
                    next.permits_held = next.permits_held.saturating_sub(1);
                }
            }
            UnifiedPoolAction::FinishGetpassOnSpillover => {
                next.spillover_has_live_getpass = false;
            }
            UnifiedPoolAction::RotatePooledSocketToDraining => {
                next.pooled_sockets -= 1;
                next.draining_sockets += 1;
                if next.pooled_sockets == 0 {
                    next.mode = SingleConnectMode::Initial;
                }
                // Pre-fix bug (Finding #5a): removing from `slots` freed pool capacity before socket closed!
                if self.buggy_uncounted_initial_or_draining {
                    next.permits_held = next.permits_held.saturating_sub(1);
                }
            }
            UnifiedPoolAction::CloseDrainingSocket => {
                next.draining_sockets -= 1;
                next.physical_sockets_open -= 1;
                if !self.buggy_uncounted_initial_or_draining {
                    next.permits_held -= 1;
                }
            }
            UnifiedPoolAction::QueueBlockedContinueThenAbortAtHardLimit => {
                next.express_abort_behind_blocked_continue = true;
            }
            UnifiedPoolAction::PullExpressLaneAtHardLimit => {
                if !self.buggy_continue_blocks_abort {
                    next.express_abort_behind_blocked_continue = false;
                    next.abort_dispatched_at_hard_limit = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::<Self>::always(
                "permits cover only pooled setup and draining sockets",
                |_, s| {
                    s.permits_held == s.pooled_sockets + s.draining_sockets
                        && s.physical_sockets_open
                            == s.pooled_sockets + s.draining_sockets + s.dedicated_sockets
                },
            ),
            Property::<Self>::always(
                "single-connect pooled and draining sockets never exceed max-connections",
                |model, s| (s.pooled_sockets + s.draining_sockets) <= model.max_connections,
            ),
            Property::<Self>::always(
                "scale-in never evicts a live GETPASS conversation",
                |_, s| !s.getpass_evicted_by_scale_in,
            ),
        ];
        if !self.buggy_uncounted_initial_or_draining
            && !self.buggy_scale_in_evicts_getpass
            && !self.buggy_continue_blocks_abort
            && !self.buggy_decline_retains_permit
        {
            props.push(Property::<Self>::sometimes(
                "witness: dedicated mode dispatches fire-when-ready past max-connections",
                |model, s| {
                    s.mode == SingleConnectMode::NotSupported
                        && s.dedicated_sockets > model.max_connections
                },
            ));
            props.push(Property::<Self>::sometimes(
                "witness: express ABORT dispatches past hard_limit-blocked CONTINUE",
                |_, s| s.abort_dispatched_at_hard_limit,
            ));
        }
        props
    }
}

#[test]
fn stateright_proves_unified_socket_cap_getpass_scale_in_and_express_abort() {
    for max_connections in [1_u8, 2_u8] {
        let checker = UnifiedSocketAndSessionModel {
            max_connections,
            buggy_uncounted_initial_or_draining: false,
            buggy_scale_in_evicts_getpass: false,
            buggy_continue_blocks_abort: false,
            buggy_decline_retains_permit: false,
        }
        .checker()
        .spawn_bfs()
        .join();
        checker.assert_properties();
    }

    // Negative mutation A (Finding #5): uncounted draining socket breaches `max_connections = 1`!
    let buggy_cap = UnifiedSocketAndSessionModel {
        max_connections: 1,
        buggy_uncounted_initial_or_draining: true,
        buggy_scale_in_evicts_getpass: false,
        buggy_continue_blocks_abort: false,
        buggy_decline_retains_permit: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_cap.assert_any_discovery(
        "single-connect pooled and draining sockets never exceed max-connections",
    );

    // Negative mutation B (Finding #13): `retire_if_idle` on scale-in evicts live `GETPASS` session!
    let buggy_scale_in = UnifiedSocketAndSessionModel {
        max_connections: 2,
        buggy_uncounted_initial_or_draining: false,
        buggy_scale_in_evicts_getpass: true,
        buggy_continue_blocks_abort: false,
        buggy_decline_retains_permit: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_scale_in.assert_any_discovery("scale-in never evicts a live GETPASS conversation");

    // Negative mutation C (Finding #11): `CONTINUE` at `hard_limit` blocks trailing `ABORT`!
    let buggy_abort = UnifiedSocketAndSessionModel {
        max_connections: 1,
        buggy_uncounted_initial_or_draining: false,
        buggy_scale_in_evicts_getpass: false,
        buggy_continue_blocks_abort: true,
        buggy_decline_retains_permit: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    let s0 = &buggy_abort.model().init_states()[0];
    let s1 = buggy_abort
        .model()
        .next_state(s0, UnifiedPoolAction::BeginInitialDial)
        .and_then(|state| {
            buggy_abort
                .model()
                .next_state(&state, UnifiedPoolAction::AcceptSingleConnect)
        })
        .unwrap();
    let s2 = buggy_abort
        .model()
        .next_state(&s1, UnifiedPoolAction::QueueBlockedContinueThenAbortAtHardLimit)
        .unwrap();
    let s3 = buggy_abort
        .model()
        .next_state(&s2, UnifiedPoolAction::PullExpressLaneAtHardLimit)
        .unwrap();
    assert!(!s3.abort_dispatched_at_hard_limit);
    UnifiedSocketAndSessionModel {
        max_connections: 1,
        buggy_uncounted_initial_or_draining: false,
        buggy_scale_in_evicts_getpass: false,
        buggy_continue_blocks_abort: false,
        buggy_decline_retains_permit: true,
    }
    .checker()
    .spawn_bfs()
    .join()
    .assert_any_discovery("permits cover only pooled setup and draining sockets");
}

// ============================================================================
// Model 5: Graceful Orphan Rotation, Last-Socket GETPASS Deferral & Stale Scale-Out
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RotationModelState {
    epoch: u8,
    pool_count: u8,
    primary_epoch: Option<u8>,
    draining_epoch: Option<u8>,
    draining_has_getpass: bool,
    primary_has_getpass: bool,
    primary_orphans_75pct: bool,
    primary_orphans_full: bool,
    replacement_dial_epoch: Option<u8>,
    inflight_scale_out_epoch: Option<u8>,
    scale_out_publication_done: bool,
    scale_out_repopulate_token: bool,
    deferred_setup: bool,
    setup_waiter_notified: bool,
    resumed_setup_waiter: bool,
    recovered_empty_pool: bool,
    invalid_scale_out_publication: bool,
    starved_behind_getpass_rotation: bool,
    lost_draining_getpass_outcome: bool,
    draining_wedge_poisoned_replacement: bool,
    steps: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RotationModelAction {
    OpenGetpassOnPrimary,
    SaturateOrphans75Pct,
    SaturateOrphansFully,
    StartScaleOutDial,
    RotatePrimaryOnOrphans,
    BeginReplacementDialAfterRotation,
    DrainingSocketWedgesDuringReplacementDial,
    FinishReplacementDialAfterRotation,
    PublishInFlightScaleOut,
    FinishScaleOutGuard,
    PeerClosesPrimaryDuringScaleOut,
    AdvanceEmptyEpoch,
    DeferSetup,
    ResumeDeferredSetup,
    CompleteGetpassOnPrimary,
    CompleteDrainingGetpass,
}

struct DrainingRotationAndScaleOutModel {
    max_connections: u8,
    buggy_rotate_last_socket_with_getpass: bool,
    buggy_replacement_advances_draining_epoch: bool,
    buggy_publish_scale_out_on_empty_or_stale: bool,
    buggy_draining_wedge_unisolated_during_dial: bool,
    buggy_missing_setup_wake: bool,
}

impl Model for DrainingRotationAndScaleOutModel {
    type State = RotationModelState;
    type Action = RotationModelAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![RotationModelState {
            epoch: 1,
            pool_count: 1,
            primary_epoch: Some(1),
            draining_epoch: None,
            draining_has_getpass: false,
            primary_has_getpass: false,
            primary_orphans_75pct: false,
            primary_orphans_full: false,
            replacement_dial_epoch: None,
            inflight_scale_out_epoch: None,
            scale_out_publication_done: false,
            scale_out_repopulate_token: false,
            deferred_setup: false,
            setup_waiter_notified: false,
            resumed_setup_waiter: false,
            recovered_empty_pool: false,
            invalid_scale_out_publication: false,
            starved_behind_getpass_rotation: false,
            lost_draining_getpass_outcome: false,
            draining_wedge_poisoned_replacement: false,
            steps: 0,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.steps >= 7 {
            return;
        }
        if s.primary_epoch.is_some() && !s.primary_has_getpass {
            actions.push(RotationModelAction::OpenGetpassOnPrimary);
        }
        if s.primary_epoch.is_some() && !s.primary_orphans_75pct {
            actions.push(RotationModelAction::SaturateOrphans75Pct);
        }
        if s.primary_epoch.is_some() && s.primary_orphans_75pct && !s.primary_orphans_full {
            actions.push(RotationModelAction::SaturateOrphansFully);
        }
        if s.pool_count >= 1
            && s.pool_count + u8::from(s.draining_epoch.is_some()) < self.max_connections
            && s.inflight_scale_out_epoch.is_none()
            && s.replacement_dial_epoch.is_none()
        {
            actions.push(RotationModelAction::StartScaleOutDial);
        }
        if s.primary_epoch.is_some() && s.primary_orphans_75pct && s.draining_epoch.is_none() {
            let has_other_pooled = s.pool_count > 1;
            let defer = !self.buggy_rotate_last_socket_with_getpass
                && s.primary_has_getpass
                && !has_other_pooled
                && !s.primary_orphans_full;
            if !defer {
                actions.push(RotationModelAction::RotatePrimaryOnOrphans);
            }
        }
        if s.pool_count == 0 && s.replacement_dial_epoch.is_none() {
            if s.inflight_scale_out_epoch.is_some() && !s.deferred_setup {
                actions.push(RotationModelAction::DeferSetup);
            } else if s.inflight_scale_out_epoch.is_none()
                && !s.deferred_setup
                && u8::from(s.draining_epoch.is_some()) < self.max_connections
            {
                actions.push(RotationModelAction::BeginReplacementDialAfterRotation);
            }
        }
        if s.deferred_setup && s.setup_waiter_notified {
            actions.push(RotationModelAction::ResumeDeferredSetup);
        }
        if s.replacement_dial_epoch.is_some() && s.draining_epoch.is_some() {
            actions.push(RotationModelAction::DrainingSocketWedgesDuringReplacementDial);
        }
        if s.replacement_dial_epoch.is_some() {
            actions.push(RotationModelAction::FinishReplacementDialAfterRotation);
        }
        if s.inflight_scale_out_epoch.is_some() {
            if s.scale_out_publication_done {
                actions.push(RotationModelAction::FinishScaleOutGuard);
            } else {
                actions.push(RotationModelAction::PublishInFlightScaleOut);
                if s.primary_epoch.is_some() {
                    actions.push(RotationModelAction::PeerClosesPrimaryDuringScaleOut);
                }
                if s.pool_count == 0 && s.draining_epoch.is_none() && s.epoch == 1 {
                    actions.push(RotationModelAction::AdvanceEmptyEpoch);
                }
            }
        }
        if s.primary_has_getpass {
            actions.push(RotationModelAction::CompleteGetpassOnPrimary);
        }
        if s.draining_has_getpass {
            actions.push(RotationModelAction::CompleteDrainingGetpass);
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        next.steps += 1;
        match action {
            RotationModelAction::OpenGetpassOnPrimary => {
                next.primary_has_getpass = true;
            }
            RotationModelAction::SaturateOrphans75Pct => {
                next.primary_orphans_75pct = true;
            }
            RotationModelAction::SaturateOrphansFully => {
                next.primary_orphans_full = true;
            }
            RotationModelAction::StartScaleOutDial => {
                next.inflight_scale_out_epoch = Some(next.epoch);
                next.scale_out_publication_done = false;
            }
            RotationModelAction::PeerClosesPrimaryDuringScaleOut => {
                next.primary_epoch = None;
                next.primary_has_getpass = false;
                next.primary_orphans_75pct = false;
                next.primary_orphans_full = false;
                next.pool_count -= 1;
                next.scale_out_repopulate_token = true;
            }
            RotationModelAction::AdvanceEmptyEpoch => {
                next.epoch += 1;
                next.scale_out_repopulate_token = false;
            }
            RotationModelAction::DeferSetup => {
                next.deferred_setup = true;
            }
            RotationModelAction::ResumeDeferredSetup => {
                next.deferred_setup = false;
                next.setup_waiter_notified = false;
                next.resumed_setup_waiter = true;
            }
            RotationModelAction::FinishScaleOutGuard => {
                next.inflight_scale_out_epoch = None;
                next.scale_out_repopulate_token = false;
                if next.deferred_setup && !self.buggy_missing_setup_wake {
                    next.setup_waiter_notified = true;
                }
            }
            RotationModelAction::RotatePrimaryOnOrphans => {
                let had_headroom = !next.primary_orphans_full;
                let p_ep = next.primary_epoch.take()?;
                next.pool_count -= 1;
                next.primary_orphans_75pct = false;
                next.primary_orphans_full = false;
                if next.primary_has_getpass {
                    next.primary_has_getpass = false;
                    next.draining_epoch = Some(p_ep);
                    next.draining_has_getpass = true;
                    if next.pool_count == 0 && had_headroom {
                        next.starved_behind_getpass_rotation = true;
                    }
                }
            }
            RotationModelAction::BeginReplacementDialAfterRotation => {
                let preserve_draining =
                    !self.buggy_replacement_advances_draining_epoch && next.draining_has_getpass;
                if !preserve_draining {
                    next.epoch += 1;
                }
                next.replacement_dial_epoch = Some(next.epoch);
            }
            RotationModelAction::DrainingSocketWedgesDuringReplacementDial => {
                let d_ep = next.draining_epoch.take()?;
                next.draining_has_getpass = false;
                let isolated = !self.buggy_draining_wedge_unisolated_during_dial
                    && next.replacement_dial_epoch.is_some();
                if !isolated && d_ep == next.epoch {
                    next.draining_wedge_poisoned_replacement = true;
                }
            }
            RotationModelAction::FinishReplacementDialAfterRotation => {
                let dial_ep = next.replacement_dial_epoch.take()?;
                next.primary_epoch = Some(dial_ep);
                next.pool_count += 1;
            }
            RotationModelAction::PublishInFlightScaleOut => {
                let dial_ep = next.inflight_scale_out_epoch?;
                next.scale_out_publication_done = true;
                let justified = next.pool_count > 0 || next.scale_out_repopulate_token;
                let accept = if self.buggy_publish_scale_out_on_empty_or_stale {
                    next.pool_count < self.max_connections
                } else {
                    dial_ep == next.epoch && justified && next.pool_count < self.max_connections
                };
                if accept {
                    if !justified || dial_ep != next.epoch {
                        next.invalid_scale_out_publication = true;
                    }
                    if next.pool_count == 0 {
                        next.recovered_empty_pool = true;
                        next.primary_epoch = Some(dial_ep);
                        next.scale_out_repopulate_token = false;
                    }
                    next.pool_count += 1;
                }
            }
            RotationModelAction::CompleteGetpassOnPrimary => {
                next.primary_has_getpass = false;
            }
            RotationModelAction::CompleteDrainingGetpass => {
                let d_ep = next.draining_epoch.take()?;
                next.draining_has_getpass = false;
                if d_ep != next.epoch {
                    next.lost_draining_getpass_outcome = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut properties = vec![
            Property::<Self>::always(
                "initial replacement and scale-out setup are serialized",
                |_, s| s.replacement_dial_epoch.is_none() || s.inflight_scale_out_epoch.is_none(),
            ),
            Property::<Self>::always("finished sibling setup wakes its deferred owner", |_, s| {
                s.inflight_scale_out_epoch.is_some() || !s.deferred_setup || s.setup_waiter_notified
            }),
            Property::<Self>::always(
                "last socket with free wire headroom never starves behind GETPASS rotation",
                |_, s| !s.starved_behind_getpass_rotation,
            ),
            Property::<Self>::always(
                "draining GETPASS conversation retains valid epoch across replacement dial",
                |_, s| !s.lost_draining_getpass_outcome,
            ),
            Property::<Self>::always(
                "scale-out publication requires current identity and justified empty-pool recovery",
                |_, s| !s.invalid_scale_out_publication,
            ),
            Property::<Self>::always(
                "dying draining socket never poisons in-flight replacement dial",
                |_, s| !s.draining_wedge_poisoned_replacement,
            ),
        ];
        if self.max_connections >= 2 && !self.buggy_missing_setup_wake {
            properties.push(Property::<Self>::sometimes(
                "witness: deferred owner resumes after correlated empty-pool recovery",
                |_, s| s.recovered_empty_pool && s.resumed_setup_waiter,
            ));
        }
        properties
    }
}

#[test]
fn stateright_proves_rotation_getpass_deferral_draining_epoch_and_scale_out_fencing() {
    for max_connections in [1_u8, 2_u8] {
        let checker = DrainingRotationAndScaleOutModel {
            max_connections,
            buggy_rotate_last_socket_with_getpass: false,
            buggy_replacement_advances_draining_epoch: false,
            buggy_publish_scale_out_on_empty_or_stale: false,
            buggy_draining_wedge_unisolated_during_dial: false,
            buggy_missing_setup_wake: false,
        }
        .checker()
        .spawn_bfs()
        .join();
        checker.assert_properties();
    }

    // Negative mutation A (Round 3 Finding #2): rotating `max_connections = 1` while GETPASS holds permit.
    let buggy_getpass_starve = DrainingRotationAndScaleOutModel {
        max_connections: 1,
        buggy_rotate_last_socket_with_getpass: true,
        buggy_replacement_advances_draining_epoch: false,
        buggy_publish_scale_out_on_empty_or_stale: false,
        buggy_draining_wedge_unisolated_during_dial: false,
        buggy_missing_setup_wake: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_getpass_starve.assert_any_discovery(
        "last socket with free wire headroom never starves behind GETPASS rotation",
    );

    // Negative mutation B (Round 3 Finding #3): replacement `begin_transport()` fences draining GETPASS.
    let buggy_draining_epoch = DrainingRotationAndScaleOutModel {
        max_connections: 2,
        buggy_rotate_last_socket_with_getpass: false,
        buggy_replacement_advances_draining_epoch: true,
        buggy_publish_scale_out_on_empty_or_stale: false,
        buggy_draining_wedge_unisolated_during_dial: false,
        buggy_missing_setup_wake: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_draining_epoch.assert_any_discovery(
        "draining GETPASS conversation retains valid epoch across replacement dial",
    );

    // Negative mutation C: publication accepts an unjustified empty pool or a stale identity.
    let buggy_scale_out_pub = DrainingRotationAndScaleOutModel {
        max_connections: 2,
        buggy_rotate_last_socket_with_getpass: false,
        buggy_replacement_advances_draining_epoch: false,
        buggy_publish_scale_out_on_empty_or_stale: true,
        buggy_draining_wedge_unisolated_during_dial: false,
        buggy_missing_setup_wake: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_scale_out_pub.assert_any_discovery(
        "scale-out publication requires current identity and justified empty-pool recovery",
    );

    // Negative mutation D (Opus Finding #3): dying draining socket poisons in-flight replacement dial!
    let buggy_draining_wedge = DrainingRotationAndScaleOutModel {
        max_connections: 2,
        buggy_rotate_last_socket_with_getpass: false,
        buggy_replacement_advances_draining_epoch: false,
        buggy_publish_scale_out_on_empty_or_stale: false,
        buggy_draining_wedge_unisolated_during_dial: true,
        buggy_missing_setup_wake: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy_draining_wedge
        .assert_any_discovery("dying draining socket never poisons in-flight replacement dial");
    DrainingRotationAndScaleOutModel {
        max_connections: 2,
        buggy_rotate_last_socket_with_getpass: false,
        buggy_replacement_advances_draining_epoch: false,
        buggy_publish_scale_out_on_empty_or_stale: false,
        buggy_draining_wedge_unisolated_during_dial: false,
        buggy_missing_setup_wake: true,
    }
    .checker()
    .spawn_bfs()
    .join()
    .assert_any_discovery("finished sibling setup wakes its deferred owner");
}

// ============================================================================
// Model 6: Multi-Node Same-AZ VIP Latency-Ranked Pool Selection & Scale-In
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct VipSocket {
    /// `None` = newly dialed unprobed VIP socket; `Some(rtt_ms)` = measured backend node EWMA RTT.
    srtt_ms: Option<u8>,
    has_getpass: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct VipPoolState {
    sockets: Vec<VipSocket>,
    last_selected_rtt_ms: Option<u8>,
    selected_slow_while_fast_idle: bool,
    retired_sole_fast_node: bool,
    retired_live_getpass: bool,
    migrated_sole_fast_survivor: bool,
    steps: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum VipPoolAction {
    ScaleOutUnprobed,
    ProbeUnprobedAsFastNode,
    ProbeUnprobedAsSlowNode,
    DispatchSteadyRequest,
    ParkGetpassOnSlowNode,
    FinishGetpassOnSlowNode,
    RunSlowestFirstScaleIn,
}

struct VipLatencyPoolModel {
    buggy_index0_stickiness: bool,
}

impl Model for VipLatencyPoolModel {
    type State = VipPoolState;
    type Action = VipPoolAction;

    fn init_states(&self) -> Vec<Self::State> {
        // Start with initial `slots[0]` hashed onto an overloaded VIP node (`80ms`).
        vec![VipPoolState {
            sockets: vec![VipSocket {
                srtt_ms: Some(80),
                has_getpass: false,
            }],
            last_selected_rtt_ms: None,
            selected_slow_while_fast_idle: false,
            retired_sole_fast_node: false,
            retired_live_getpass: false,
            migrated_sole_fast_survivor: false,
            steps: 0,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.steps >= 6 {
            return;
        }
        if s.sockets.len() < 3 && !s.sockets.iter().any(|c| c.srtt_ms.is_none()) {
            actions.push(VipPoolAction::ScaleOutUnprobed);
        }
        if s.sockets.iter().any(|c| c.srtt_ms.is_none()) {
            actions.push(VipPoolAction::ProbeUnprobedAsFastNode);
            actions.push(VipPoolAction::ProbeUnprobedAsSlowNode);
        }
        if !s.sockets.is_empty() {
            actions.push(VipPoolAction::DispatchSteadyRequest);
        }
        if s.sockets
            .iter()
            .any(|c| c.srtt_ms == Some(80) && !c.has_getpass)
        {
            actions.push(VipPoolAction::ParkGetpassOnSlowNode);
        }
        if s.sockets
            .iter()
            .any(|c| c.srtt_ms == Some(80) && c.has_getpass)
        {
            actions.push(VipPoolAction::FinishGetpassOnSlowNode);
        }
        if s.sockets.len() > 1 {
            actions.push(VipPoolAction::RunSlowestFirstScaleIn);
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        next.steps += 1;
        match action {
            VipPoolAction::ScaleOutUnprobed => {
                next.sockets.push(VipSocket {
                    srtt_ms: None,
                    has_getpass: false,
                });
            }
            VipPoolAction::ProbeUnprobedAsFastNode => {
                if let Some(sock) = next.sockets.iter_mut().find(|c| c.srtt_ms.is_none()) {
                    sock.srtt_ms = Some(2);
                }
            }
            VipPoolAction::ProbeUnprobedAsSlowNode => {
                if let Some(sock) = next.sockets.iter_mut().find(|c| c.srtt_ms.is_none()) {
                    sock.srtt_ms = Some(90);
                }
            }
            VipPoolAction::DispatchSteadyRequest => {
                let has_fast_idle = next.sockets.iter().any(|c| c.srtt_ms == Some(2));
                let chosen = if self.buggy_index0_stickiness {
                    0
                } else if let Some(pos) = next.sockets.iter().position(|c| c.srtt_ms.is_none()) {
                    pos
                } else {
                    next.sockets
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, c)| c.srtt_ms.unwrap_or(u8::MAX))
                        .map(|(i, _)| i)?
                };
                let chosen_rtt = next.sockets[chosen].srtt_ms;
                next.last_selected_rtt_ms = chosen_rtt;
                if has_fast_idle && chosen_rtt.is_some_and(|rtt| rtt > 10) {
                    next.selected_slow_while_fast_idle = true;
                }
            }
            VipPoolAction::ParkGetpassOnSlowNode => {
                if let Some(sock) = next
                    .sockets
                    .iter_mut()
                    .find(|c| c.srtt_ms == Some(80) && !c.has_getpass)
                {
                    sock.has_getpass = true;
                }
            }
            VipPoolAction::FinishGetpassOnSlowNode => {
                if let Some(sock) = next
                    .sockets
                    .iter_mut()
                    .find(|c| c.srtt_ms == Some(80) && c.has_getpass)
                {
                    sock.has_getpass = false;
                }
            }
            VipPoolAction::RunSlowestFirstScaleIn => {
                let had_fast = next.sockets.iter().any(|c| c.srtt_ms == Some(2));
                if !self.buggy_index0_stickiness {
                    next.sockets.sort_by_key(|c| match c.srtt_ms {
                        Some(rtt) => (0_u8, rtt),
                        None => (1_u8, u8::MAX),
                    });
                }
                let mut i = 1;
                while i < next.sockets.len() {
                    if !next.sockets[i].has_getpass {
                        let removed = next.sockets.remove(i);
                        if removed.has_getpass {
                            next.retired_live_getpass = true;
                        }
                    } else {
                        i += 1;
                    }
                }
                if had_fast && !next.sockets.iter().any(|c| c.srtt_ms == Some(2)) {
                    next.retired_sole_fast_node = true;
                }
                if next.sockets.len() == 1 && next.sockets[0].srtt_ms == Some(2) {
                    next.migrated_sole_fast_survivor = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::<Self>::always(
                "steady traffic never picks slow VIP node while fast VIP node is available",
                |_, s| !s.selected_slow_while_fast_idle,
            ),
            Property::<Self>::always(
                "scale-in never retires the sole fast VIP node in favor of a slow node",
                |_, s| !s.retired_sole_fast_node,
            ),
            Property::<Self>::always(
                "scale-in never retires a slow VIP socket holding a live GETPASS session",
                |_, s| !s.retired_live_getpass,
            ),
        ];
        if !self.buggy_index0_stickiness {
            props.push(Property::<Self>::sometimes(
                "witness: pool migrates cleanly onto sole fast VIP node and retires initial slow node",
                |_, s| s.migrated_sole_fast_survivor,
            ));
        }
        props
    }
}

#[test]
fn stateright_proves_vip_latency_ranking_and_slowest_first_scale_in() {
    let checker = VipLatencyPoolModel {
        buggy_index0_stickiness: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    checker.assert_properties();

    // Negative mutation: fixed `slots[0]` preference keeps routing to 80ms node and retires 2ms node!
    let buggy = VipLatencyPoolModel {
        buggy_index0_stickiness: true,
    }
    .checker()
    .spawn_bfs()
    .join();
    buggy.assert_any_discovery(
        "steady traffic never picks slow VIP node while fast VIP node is available",
    );
    buggy.assert_any_discovery(
        "scale-in never retires the sole fast VIP node in favor of a slow node",
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum HandoffPhase {
    LazyFactory,
    FirstWait,
    BetweenStages,
    SetupPermitHeld,
    SetupOwner,
    PhysicalWait,
    PoolWait,
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct HandoffState {
    phase: HandoffPhase,
    queued: bool,
    owner_promoted: bool,
    younger_queued: bool,
    younger_attempted: bool,
    pool_published: bool,
    pool_busy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum HandoffAction {
    ConstructLazyClient,
    FinishPreSessionWait,
    AcquireSetupPermit,
    BecomeSetupOwner,
    YoungerArrives,
    PublishSibling,
    ReleaseUnusedSetupPermit,
    EnterNextWait,
    ReleaseReplyCapacity,
    ClaimPooledSession,
}

struct HandoffModel {
    activate_lazy_factory: bool,
    release_pre_session_reservation: bool,
    promote_before_recheck: bool,
    require_unused_physical_permit: bool,
}

impl Model for HandoffModel {
    type State = HandoffState;
    type Action = HandoffAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            HandoffState {
                phase: HandoffPhase::LazyFactory,
                younger_queued: false,
                younger_attempted: false,
                queued: true,
                owner_promoted: false,
                pool_published: false,
                pool_busy: true,
            },
            HandoffState {
                phase: HandoffPhase::FirstWait,
                younger_queued: false,
                younger_attempted: false,
                queued: true,
                owner_promoted: false,
                pool_published: false,
                pool_busy: true,
            },
            HandoffState {
                phase: HandoffPhase::PhysicalWait,
                younger_queued: false,
                younger_attempted: false,
                queued: true,
                owner_promoted: false,
                pool_published: false,
                pool_busy: false,
            },
        ]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if !s.pool_published && s.phase != HandoffPhase::Done {
            actions.push(HandoffAction::PublishSibling);
        }
        match s.phase {
            HandoffPhase::LazyFactory => actions.push(HandoffAction::ConstructLazyClient),
            HandoffPhase::FirstWait => {
                actions.push(HandoffAction::FinishPreSessionWait);
                actions.push(HandoffAction::AcquireSetupPermit);
            }
            HandoffPhase::BetweenStages => {
                actions.push(HandoffAction::EnterNextWait);
                if !s.owner_promoted {
                    actions.push(HandoffAction::AcquireSetupPermit);
                }
            }
            HandoffPhase::SetupPermitHeld => actions.push(HandoffAction::BecomeSetupOwner),
            HandoffPhase::SetupOwner if !s.younger_attempted => {
                actions.push(HandoffAction::YoungerArrives);
                if s.pool_published {
                    actions.push(HandoffAction::ReleaseUnusedSetupPermit);
                }
            }
            HandoffPhase::SetupOwner if s.pool_published => {
                actions.push(HandoffAction::ReleaseUnusedSetupPermit);
            }
            HandoffPhase::PhysicalWait
                if s.pool_published && !self.require_unused_physical_permit =>
            {
                actions.push(HandoffAction::ClaimPooledSession);
            }
            HandoffPhase::PoolWait if s.pool_published => {
                actions.push(if s.pool_busy {
                    HandoffAction::ReleaseReplyCapacity
                } else {
                    HandoffAction::ClaimPooledSession
                });
            }
            _ => {}
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        match action {
            HandoffAction::ConstructLazyClient => {
                next.phase = HandoffPhase::BetweenStages;
                next.queued = !self.activate_lazy_factory;
            }
            HandoffAction::FinishPreSessionWait => {
                next.phase = HandoffPhase::BetweenStages;
                next.queued = !self.release_pre_session_reservation;
            }
            HandoffAction::BecomeSetupOwner => {
                next.phase = HandoffPhase::SetupOwner;
                next.owner_promoted = true;
                next.queued = !self.promote_before_recheck;
            }
            HandoffAction::YoungerArrives => {
                next.younger_attempted = true;
                next.younger_queued = !s.queued;
            }
            HandoffAction::AcquireSetupPermit => next.phase = HandoffPhase::SetupPermitHeld,
            HandoffAction::PublishSibling => next.pool_published = true,
            HandoffAction::ReleaseUnusedSetupPermit => next.phase = HandoffPhase::BetweenStages,
            HandoffAction::EnterNextWait => {
                next.phase = HandoffPhase::PoolWait;
                next.queued = !s.younger_queued;
            }
            HandoffAction::ReleaseReplyCapacity => next.pool_busy = false,
            HandoffAction::ClaimPooledSession => {
                next.phase = HandoffPhase::Done;
                next.queued = false;
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always(
                "pre-session handoff retains the older reservation",
                |_, s| s.phase != HandoffPhase::BetweenStages || s.owner_promoted || s.queued,
            ),
            Property::<Self>::always("every repeated pool wait consumes queue capacity", |_, s| {
                s.phase != HandoffPhase::PoolWait || s.queued
            }),
            Property::<Self>::always("unused permit cannot displace the older waiter", |_, s| {
                !s.younger_queued
            }),
            Property::<Self>::eventually(
                "published pool can serve a physical-permit waiter",
                |_, s| s.phase == HandoffPhase::Done,
            ),
            Property::<Self>::sometimes("promoted follower reenters a busy pool", |_, s| {
                s.owner_promoted
                    && s.younger_attempted
                    && s.phase == HandoffPhase::PoolWait
                    && s.pool_busy
            }),
        ]
    }
}

#[test]
fn stateright_checks_multistage_admission_and_repopulated_pool_liveness() {
    HandoffModel {
        activate_lazy_factory: false,
        release_pre_session_reservation: false,
        promote_before_recheck: false,
        require_unused_physical_permit: false,
    }
    .checker()
    .spawn_bfs()
    .join()
    .assert_properties();
    for (release, early, require, property) in [
        (true, false, false, "pre-session handoff retains the older reservation"),
        (false, true, false, "unused permit cannot displace the older waiter"),
        (false, false, true, "published pool can serve a physical-permit waiter"),
    ] {
        HandoffModel {
            activate_lazy_factory: false,
            release_pre_session_reservation: release,
            promote_before_recheck: early,
            require_unused_physical_permit: require,
        }
        .checker()
        .spawn_bfs()
        .join()
        .assert_any_discovery(property);
    }
    HandoffModel {
        activate_lazy_factory: true,
        release_pre_session_reservation: false,
        promote_before_recheck: false,
        require_unused_physical_permit: false,
    }
    .checker()
    .spawn_bfs()
    .join()
    .assert_any_discovery("pre-session handoff retains the older reservation");
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StoredPoolState {
    live: u8,
    dead: u8,
    checked: bool,
    dialing: bool,
    repopulation_token: bool,
    published: Option<bool>,
    rejected_eligible: bool,
    unfenced_repopulation: bool,
    dead_at_publication: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoredPoolAction {
    CheckScaleOut,
    FinishPeerClose,
    BeginDial,
    Prune,
    Publish,
}

struct StoredPoolModel {
    count_dead_members: bool,
}

impl Model for StoredPoolModel {
    type State = StoredPoolState;
    type Action = StoredPoolAction;

    fn init_states(&self) -> Vec<Self::State> {
        [1, 2]
            .into_iter()
            .map(|live| StoredPoolState {
                live,
                dead: 0,
                checked: false,
                dialing: false,
                repopulation_token: false,
                published: None,
                rejected_eligible: false,
                unfenced_repopulation: false,
                dead_at_publication: false,
            })
            .collect()
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.published.is_some() {
            return;
        }
        if s.live > 0 {
            actions.push(StoredPoolAction::FinishPeerClose);
            if !s.checked {
                actions.push(StoredPoolAction::CheckScaleOut);
            }
        }
        if s.checked && !s.dialing && s.live < 2 {
            actions.push(StoredPoolAction::BeginDial);
        }
        if s.dead > 0 {
            actions.push(StoredPoolAction::Prune);
        }
        if s.dialing {
            actions.push(StoredPoolAction::Publish);
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = s.clone();
        match action {
            StoredPoolAction::CheckScaleOut => next.checked = true,
            StoredPoolAction::FinishPeerClose => {
                next.live -= 1;
                next.dead += 1;
                next.repopulation_token |= next.dialing;
            }
            StoredPoolAction::BeginDial => next.dialing = true,
            StoredPoolAction::Prune => next.dead = 0,
            StoredPoolAction::Publish => {
                next.dead_at_publication = next.dead > 0;
                if !self.count_dead_members {
                    next.dead = 0;
                }
                let eligible = next.live < 2 && (next.live > 0 || next.repopulation_token);
                let counted = if self.count_dead_members {
                    next.live + next.dead
                } else {
                    next.live
                };
                let accepted = counted < 2 && (counted > 0 || next.repopulation_token);
                next.rejected_eligible = eligible && !accepted;
                next.unfenced_repopulation = accepted && next.live == 0 && !next.repopulation_token;
                next.published = Some(accepted);
                next.dialing = false;
                if accepted {
                    next.live += 1;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("dead slots cannot reject an eligible sibling", |_, s| {
                !s.rejected_eligible
            }),
            Property::<Self>::always("dead slots cannot bypass the repopulation fence", |_, s| {
                !s.unfenced_repopulation
            }),
            Property::<Self>::sometimes(
                "publication observes unpruned peer-close entries",
                |_, s| s.dead_at_publication && s.published == Some(true),
            ),
        ]
    }
}

#[test]
fn stateright_checks_peer_close_pruning_and_sibling_publication_as_separate_steps() {
    StoredPoolModel {
        count_dead_members: false,
    }
    .checker()
    .spawn_bfs()
    .join()
    .assert_properties();
    let broken = StoredPoolModel {
        count_dead_members: true,
    }
    .checker()
    .spawn_bfs()
    .join();
    broken.assert_any_discovery("dead slots cannot reject an eligible sibling");
    broken.assert_any_discovery("dead slots cannot bypass the repopulation fence");
}
