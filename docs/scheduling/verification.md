# Verification of the scheduling design

The correctness of a concurrent scheduler depends on the order in which events occur. A connection may become available while the task waiting for it is being cancelled, or a server may reply after the caller's deadline has expired. In either case, a test that records only the final client result omits part of the behavior under examination. The client can receive the expected timeout while the agent retains a queue place indefinitely. Conversely, a connection that still reports an outstanding packet after a timeout may be correctly retaining a credit for a reply that has yet to arrive.

Verification therefore begins with a property that can be observed at a particular point in the request's lifetime. An ordering property specifies which request may receive the next grant. A resource accounting property specifies when a queue place, connection permit, or reply credit must remain occupied and which event releases it. A progress property specifies the conditions under which waiting work must eventually proceed. The last category requires particular care: a scheduler cannot guarantee that a server will reply, but a test can arrange for capacity to return and determine whether the scheduler makes it available to an eligible request.

The tests use progressively broader models of the environment. Controlled task wakeups make a particular ordering reproducible, while state-machine exploration considers alternative orders that would be difficult to arrange reliably on a running system. Real socket peers and daemon processes add transport buffering, connection negotiation, and configuration changes. Each method exposes a different part of the behavior and places different limits on the conclusions that can be drawn from a successful run.

## A controlled experiment in retry ordering

The [blocked retry example](dispatch.md#head-of-line-blocking-in-the-retry-queue) combines an ordering requirement with a progress requirement. The oldest retry, R1, can use only a busy server. A younger retry, R2, and a new request, N1, can both use a server that is free. If R2 goes first, the scheduler has broken retry order. If nothing happens, it has let a blocked retry stall the independent normal queue. Figure 1 shows how a single experiment can distinguish both defects from the intended behavior.

```mermaid
flowchart TB
    Rule["Oldest retry keeps its place"] --> Step["Block R1, make R2 and N1 ready"]
    Step --> Check["Observe N1 dispatch and R2 remain pending"]
    Check --> Release["Wake R1 and offer another normal request"]
    Release --> Order["Observe R1, then R2, then normal work"]
    Order --> Cleanup["Check queue and active counts after release"]
```

*Figure 1. A useful test deliberately creates the condition that could break the rule. Both progress of normal work and ordering of retries matter.*

The first observation, N1 proceeding while R2 waits, proves only half the rule. The test must also make R1 runnable again and offer another new request. If R1 lost its place when it blocked, or if the scheduler forgot to wake it, the defect would now be visible even though the first observation was correct.

The [dispatcher tests](../../libraries/tacacsrs_networking/src/admission/dispatch.rs) exercise this sequence as well as the case where a capacity check wakes its own task before returning. A separate case places 100,000 younger retries behind a blocked head to check which request the selector nominates. The size of the backlog makes the ordering condition conspicuous, but the test measures neither dispatch latency nor sustainable throughput. The [admission tests](../../libraries/tacacsrs_networking/src/admission.rs) cover the corresponding resource accounting: removing a middle entry must free a place, and an expired head must release its place exactly once even if its task never runs again.

The distinction between **selection** and **commitment** is another test boundary. A probe can discover that a server is busy after winning a chance to check it. With one aggregate token left, a blocked or failed probe must leave the token available for another operation. Separate tests offer a single credit at a time and poll the lowest-weight task first. This arrangement can expose a scheduler that rewards runtime polling order instead of the configured weights.

## Checking progress after a wakeup

An immediate second probe can hide a missing notification. To test the [handoff between direct and routed callers](connections.md#direct-and-routed-callers-sharing-a-pool), retain the exact future returned to the blocked routed caller. Check that it is pending, let the last direct caller reserve a session or cancel its turn, then poll the retained future before sending any reply. The [negotiation test](../../libraries/tacacsrs_networking/src/client/pool_tests/negotiation.rs) checks successful acquisition. The [turn model](../../libraries/tacacsrs_networking/src/scheduler/tests.rs) checks generated histories of completion and cancellation against the remaining direct tickets.

Destination handoff requires a complementary test. Replace the notification several times while a later direct caller competes for the same socket. When the socket becomes available, the earlier routed demand must still be eligible. The [pool handoff tests](../../libraries/tacacsrs_networking/src/client/pool_tests/handoff.rs) also monitor the incumbent connection during rescans. A temporary resume followed by a second pause would leave the same final window, but the resume would wake the incumbent's waiter and expose the interruption.

The [coordination model](../../libraries/tacacsrs_networking/tests/state_machine_model_check/coordination.rs) starts with two routed heads, one direct setup and a retiring connection that occupies the only physical slot. It explores nested waits, cancellations, activation and up to three additional routed arrivals. Deliberately faulty versions release an outer charge, lose a wakeup or allow two routed grants ahead of the direct owner. The model assumes that occupied sockets eventually release their permits and that enabled work runs. It does not establish a wall-clock latency bound.

The [mixed loopback lab](../../libraries/tacacsrs_networking/tests/upstream_archetypes/coordination.rs) exercises the same handoff through actual TCP connections. It replaces a catalog, cancels the winning routed reservation before it sends anything, and checks that the direct exchange completes before the other routed head receives capacity. Run it with `cargo test --locked -p tacacsrs-networking --all-features --test upstream_archetypes mixed_direct_and_routed`. The test runs all three pool policies.

## Checking the two policies independently

The [ranking tests](../../libraries/tacacsrs_networking/src/single_connect/cache/ranking.rs) supply a snapshot of connection loads, available credits and smoothed round-trip times. These tests can change the order of equally loaded slots, abandon a turn before reserving a session or remove a socket between turns. The next successful selection must follow the last committed cursor. No simulated reply timing is needed to test this property.

The [window comparison tests](../../libraries/tacacsrs_networking/src/congestion/tests/comparison.rs) exercise the same credit bounds across all presets. A separate worker simulation lets each controller change the number of requests in flight. A reduction in the window then changes the queue the next group of replies will encounter. Replaying an identical list of timing samples is useful for checking that a refactor preserves decisions, but that replay cannot establish how the decisions affect future traffic.

## Closing the feedback loop

A slow server can add seconds to a login even when the admission queue is empty. Once the writer has claimed a request, the scheduler cannot take it back to give a later login priority. If the server stops reading while its workers are busy, the unread requests can accumulate in transport buffers. An ASCII login encounters this delay twice: once for `START` and again for `CONTINUE`.

The [closed-loop tests](../../libraries/tacacsrs_networking/src/client/pool_tests/closed_loop_model.rs) schedule arrivals independently of replies. The production scheduler decides when and where to send each request. A simulated peer reads from a finite duplex stream only when it has a free worker. Reducing the worker limit lets existing work finish. Pausing reads leaves work already in service running. Each request retains the service delay in effect when the peer read it. The peer can also delay the return path independently. The production reader observes the resulting reply times, which affect future window and connection choices.

The [bounded Stateright model](../../libraries/tacacsrs_networking/src/client/pool_tests/closed_loop_model/bounded.rs) explores two ordinary requests, one pinned continuation, one worker and three reply credits. It allows one window reduction, cancellation of the first request and replacement of a failed connection. A reduction limits future sends without reclaiming an outstanding reply. A separate eligible destination must remain selectable while the primary is blocked. The model permits only finite disruptions and finite competing work. It checks for a stranded waiter or continuation and requires a fresh request to succeed after replacement. It does not promise success on a permanently unavailable connection.

The tests translate two reachable paths into external events for the production client: a stalled primary with a usable alternate, and a cancelled request followed by replacement. They compare the outcomes rather than requiring identical internal steps. The small abstract window cannot exercise the production adaptation algorithms. A separate replay uses a larger window and enough replies for both adaptive policies to reduce it with replies still outstanding. The [test ledger](../../libraries/tacacsrs_networking/src/model_check/wire.rs) checks claims, cancellations, replies and teardown against the outstanding count on each socket. An orphan retains its credit until a reply or teardown. An expired waiter does not count as successful progress.

Proptest varies bursts, service delays, worker counts, propagation, pauses, cancellations and resets. Every history ends with a healthy interval and new arrivals. The same inputs run under passive control with least-outstanding selection, active probing with latency-preferred selection (the default), and fixed control with least-outstanding selection. The first and third profiles isolate the controller choice. Comparing either with the default changes both settings. All profiles preserve the 4:2:1 authentication, authorization and accounting priorities.

Run the correctness checks from the repository root. To reproduce a generated failure, retain the minimized phase list, traffic mix and buffer size from Proptest. A seed also reproduces the generator inputs for the same revision and dependency versions.

```bash
PROPTEST_RNG_SEED=357 PROPTEST_CASES=256 cargo test --locked --release \
  -p tacacsrs-networking --all-features --lib closed_loop_model:: -- --test-threads=1
```

### Measuring a slow primary

The [on-demand comparison](../../libraries/tacacsrs_networking/src/client/pool_tests/closed_loop_model/workloads/measurements.rs) uses three independent destinations with service delays of 15, 20 and 70 ms, four sockets per destination, eight workers per socket and 8 KiB in each stream direction. Demand starts at 130 operations/s for two seconds, then runs at 366/s for three seconds. The slow-primary scenario raises the first destination's service time to 500 ms for eight seconds while demand stays at 366/s. It restores service and continues at 130/s for ten seconds. Other scenarios slow all destinations or raise demand to 512/s and then 1,024/s.

```bash
cargo test --locked --release -p tacacsrs-networking --all-features \
  --lib compare_closed_loop_policies -- --ignored --nocapture
```

The comparison uses deterministic synthetic operation mixes. In accounting, authorization and authentication order, the mixes are 64.79/32.65/2.56%, 3/95/2% and 40/30/30%. A login counts as one arrival and two packets, with no simulated typing delay. These percentages describe the offered workload, not the relative priority of the queues.

The output reports successful operations over arrivals during the disruption and the 99th percentile of successful completion times. Grant delay runs from arrival to the initial grant. Packet counts by destination count peer reads during the disruption. Queue peaks are samples at arrival-clock advances. The window range, peak outstanding replies, claim-to-read delay and service time cover the whole replay. Claim-to-read includes writer scheduling and buffering; it is not a direct measurement of a TCP queue. The backlog tail measures how long pre-recovery work took to finish after service returned. The baseline recovery value is the first two-second window, sampled at one-second offsets, in which completions of new work matched or exceeded arrivals for that operation. `None` means no such window was observed.

These measurements are diagnostic. They use simulated time, a bounded peer and synthetic arrivals. They do not reproduce TCP, TLS, actual server capacity or live latency distributions. Only correctness and progress checks run by default.

## Scope of the verification methods

A *state machine* represents the information needed to decide which actions are possible and how each action changes the system. For example, a minimal queue model might record the order of the waiting entries, the available capacity, and the current owner of a grant. An arrival, a cancellation, or a release then moves the model to another state. Proptest generates sequences of such actions and compares the implementation with a reference model. Stateright explores the states reachable under the rules of a bounded model. A counterexample in either case supplies a sequence of events that can be turned into a focused regression test.

| Method | What it observes | What it cannot establish |
| --- | --- | --- |
| Paused Tokio time and controlled wakeups | Expiry, token replenishment, cancellation, and deliberately ordered interleavings | Operating-system timing or real network latency |
| [Proptest state machines](../../libraries/tacacsrs_networking/tests/proptest_state_machines.rs) | Generated sequences against production queue accounting and weighted selection, compared with a reference model | Every possible history. The budget model terminates refused wire waits; it does not model the complete retry executor. |
| [Stateright models](../../libraries/tacacsrs_networking/tests/state_machine_model_check.rs) | Reachable states of small models for admission, credits, generations, setup, and handoff | Arbitrary pool sizes, all runtime schedules, or the server's internal queues |
| [Production schedule replay](../../libraries/tacacsrs_networking/src/model_check.rs) | Every ordering of a small set of events, plus generated histories that repeat or omit events | Races inside an event, arbitrary task scheduling, or unbounded histories |
| [Loopback peers](../../libraries/tacacsrs_networking/tests/upstream_archetypes.rs) | Real socket traffic against a peer with a controlled behavior | The capacity of a different server implementation |
| [Daemon proving scenarios](../../executables/tacacsrs_agentd/tests/proxy_traffic/proving.rs) | Multiple ingress paths, real process boundaries, fault recovery, and resource convergence | Long-term stability or an exact production workload |

Some models include an intentionally broken transition. For example, permitting a younger request to become the cold setup owner should violate the FIFO property. Finding the counterexample demonstrates that the property can distinguish the two modeled behaviors. It does not show that every implementation detail appears in the model.

The explicit models separate events such as choosing a setup owner, obtaining a physical permit, seeing a sibling fail, and publishing a replacement. Combining these events into a single action would hide races between them. The models still make assumptions: the wire model treats reply delivery as atomic, and progress arguments assume that held resources can eventually be released.

### Checking production transitions

The library tests replay schedules against the networking implementation. For example, the [delivery model](../../libraries/tacacsrs_networking/src/session/manager/tests/delivery_model.rs) separates the writer's claim from write completion and the reader's reply match from delivery to the caller. Cancellation can occur while the writer still holds the packet. At that point the caller can no longer assume that the packet was never sent. A reply matched before the deadline must also remain timely if the caller receives it later.

Stateright enumerates each ordering of the selected events once. Each replay starts from fresh state and ignores events whose prerequisites are absent. Proptest then generates histories that can repeat events, such as several failures separated by reconnect attempts. The tests check observable results against reference decisions or invariants. Each schedule suite also injects a fault into the replay and requires a counterexample. For example, the retry test misclassifies an unknown outcome as a request that was never sent.

The schedules cover delivery and prompt cleanup, setup ownership, admission pacing, ordered retry across catalog replacement, failover outcomes, recovery trials, reconnect delays, aggregate failure evidence, negotiation, connection ranking and congestion windows. The [recovery progress model](../../libraries/tacacsrs_networking/src/routed/progress_model.rs) separately checks that a waiting caller can recover after up to three cancellations, challenges or cold failures. It assumes continued demand, an elapsed recovery interval between attempts and a successful final trial. It checks the circuit notification and connection eligibility directly, without running a network driver.

### Checking transitions across components

The [controlled peer](../../libraries/tacacsrs_networking/src/client/pool_tests/peer.rs) replaces the network dial for one test client. The client still registers the transport, negotiates single-connect mode, schedules sessions and runs its reader and writer. A test can hold the dial open, accept it with a bounded in-memory stream, or refuse it. For example, a one-byte stream lets the peer stop reading after the first byte of a request. The test can then cancel the caller or interrupt the write and check whether the retry policy accepts another attempt.

| Boundary | Events exercised | Expected behavior |
| --- | --- | --- |
| [Setup ownership](../../libraries/tacacsrs_networking/src/client/pool_tests/follower_model.rs) | A follower arrives, the owner cancels, or the transport becomes available before negotiation finishes. | A follower can take over cancelled setup. It cannot start a second dial while the owner holds the only permit. |
| [Pool membership](../../libraries/tacacsrs_networking/src/client/pool_tests/maintenance_model.rs) and [eviction](../../libraries/tacacsrs_networking/src/client/pool_tests/eviction_model.rs) | The cap changes during expansion, the primary fails during publication, or idle time elapses. | Publication respects the current cap. The surviving member remains usable, and the failed member does not inflate the expansion limit. |
| [Destination contention](../../libraries/tacacsrs_networking/src/client/pool_tests/contention_model.rs) and [probe expiry](../../libraries/tacacsrs_networking/src/client/pool_tests/probe_model.rs) | A waiter cancels, a permit returns, or the probe timer expires without a reply. | The next eligible caller can proceed. A preflight timeout before a dial starts does not count as transport failure. |
| [Conversations](../../libraries/tacacsrs_networking/src/client/pool_tests/conversation_model.rs) and [orphan rotation](../../libraries/tacacsrs_networking/src/client/pool_tests/orphan_model.rs) | A prompt receives a continuation or ABORT, or an unanswered request outlives its caller. | The prompt keeps its original socket. A draining socket retains its permit until the transport closes. |
| [Writer](../../libraries/tacacsrs_networking/src/client/pool_tests/pressure_model.rs) and [routed recovery](../../libraries/tacacsrs_networking/src/client/pool_tests/native_model.rs) | A write stalls, a flush fails, or a peer closes after reading a request. | A later request can recover without automatically replaying one that may already have reached the server. |
| [Outcome reporting](../../libraries/tacacsrs_networking/src/routed/client/tests/report_model.rs) and [deadline attribution](../../libraries/tacacsrs_networking/src/routed/client/tests/deadline_model.rs) | A challenge, completed reply, server error, operation failure, transport failure, server deadline or unsent deadline reaches the reporter. | The first terminal report determines the effect on the operation and the shared connection. A delayed setup result cannot penalize a replacement generation. |

The schedules control event order at these boundaries. They do not enumerate every task interleaving inside an event or reproduce TCP buffering, TLS handshakes or operating system scheduling. Use the loopback tests for those transport boundaries. Line and branch coverage can identify paths that a schedule missed, but neither measure counts the legal transitions or proves that the assertions detect every incorrect outcome.

### Distinguishing configuration pressure from a stalled login

The [authentication progress model](../../libraries/tacacsrs_networking/src/client/pool_tests/authentication_model.rs) checks whether a login can finish when two pools share one socket permit. A `GETPASS` prompt on pool A keeps the socket open while the user types. Pool B cannot reuse that socket. If a new `START` waits for B at the front of the authentication queue, the `CONTINUE` that could release A's socket cannot reach the front. Increasing the queue length cannot break this circular wait.

The progress check runs with the default 256 waiting places and with zero, one and two places. It exercises two different routing decisions. After a malformed reply opens A's authentication circuit, a fresh `START` can still use A as a last resort. After a valid `ERROR`, an ordered retry must exclude A. If B cannot dial, that retry must finish route selection promptly so that the original login can continue. The model checks the networking decision and the original session ID. The agent's handling of the saved `ERROR` and its published availability are separate concerns tracked in [#355](https://github.com/AuthScaffold/tacacs-rs/issues/355).

| Condition | Protection and severity |
| --- | --- |
| A queue of zero prohibits waiting, or a queue of one or two places fills during a burst. | **Configuration pressure.** Immediate local rejection is expected when the request cannot proceed. The queue must accept eligible work again when capacity returns. Size the waiting room for expected bursts and caller deadlines. |
| Two incompatible pools share a one-socket limit. | **Configuration constraint.** Enforce the cap and preserve the parked login. If both pools must operate concurrently, configure enough connections for both and check the upstream limit. |
| The peer closes the original socket. | **Transport failure.** End the affected conversation. A continuation cannot move to a different connection. |
| Two admitted requests depend on each other to release the same socket, or a permit remains charged after teardown. | **Critical scheduler defect.** A caller timeout may end the wait, but it does not demonstrate progress. These outcomes fail the model regardless of the configured queue size. |

For the negative check, the test marks the socket as if a forced drain were guaranteed, then leaves it open. This hides the pinned prompt from routing. Stateright must find an ordering that leaves both requests queued with the sole permit held and neither deadline expired. The test repeats the check with an accounting `WATCHDOG` preflight on B, and a direct replay repeats it with two waiting places. With one waiting place, a queued `START` fills the room and the `CONTINUE` receives a local `Full` rejection. The replay counts each rejection, requires every slot to be released and admits a later `CONTINUE` after the `START` leaves. With zero places, the `CONTINUE` dispatches immediately because it does not need to wait. A separate scheduler test checks that each small queue rejects locally and then accepts work again. The controlled peer also rejects any dial that bypasses its queue, so a background `WATCHDOG` or an unexpected member cannot reach a host service.

## Reproducing the experiments

Use a Linux development environment with the workspace prerequisites in the [development guide](../../DEVELOPMENT.md). Run the following commands from the repository root. These tests create local fixtures; they do not need access to a live production TACACS+ service.

```bash
cargo test -p tacacsrs-networking --lib --all-features admission::
cargo test -p tacacsrs-networking --lib --all-features _model::
cargo test -p tacacsrs-networking --all-features \
  --test state_machine_model_check \
  --test proptest_state_machines \
  --test upstream_archetypes
```

Use the first command for queue selection or token charging. The second runs production schedule replay and recovery progress checks. The third runs the integration models and real socket peers. For a failure, retain the minimized action sequence or model trace along with the revision and command. A compilation failure is not evidence that a behavioral assertion caught a defect.

### Who wakes when a connection retires

The [driver tests](../../libraries/tacacsrs_networking/src/connection/multiplexed/tests/fanout.rs) register a notification for each direct turn and wait for the affected drivers to exit. Waiting through route cleanup matters: the original scale-in path signaled only the selected turn at first, then woke the entire queue during cleanup. The tests count full queue walks separately because repeated signals can produce a single executor wake.

Each case runs with 1, 16, 256, 1,024 and 16,384 direct turns. The counts below apply before the selected caller runs again.

| Event | Direct turns signaled | Full queue walks |
| --- | ---: | ---: |
| Scale-in, idle end of stream or orphan rotation with a survivor | 1 | 0 |
| One or two active connections fail in a three-member pool | 1 | 0 |
| All three active connections fail together | All | 1 |
| The pool publishes a single-connect denial | All | 1 |
| The direct scheduler shuts down | All | 1 |

With a survivor, the routed capacity probe also wakes. The selected turn can acquire a session, and only its successor becomes ready at handoff. A separate [client test](../../libraries/tacacsrs_networking/src/client/pool_tests/handoff.rs) blocks 1,024 acquisitions while the surviving socket is busy. Losing two peers produces one executor wake before the caller polls again. Releasing the surviving credit produces a second wake, and handing off the turn produces a third. A caller that polls between events can receive several signals.

The [bounded model](../../libraries/tacacsrs_networking/tests/state_machine_model_check/pool_failure.rs) explores two members in one transport epoch. It checks that no driver broadcasts while a viable sibling remains and that a failure episode causes at most one broadcast. Both checks find counterexamples when the model deliberately broadcasts on every drain or repeats a failure broadcast, respectively. The model covers the specified interleavings; the driver tests exercise the implementation, including three threads that disable all members before any records failure.

### Measuring the cost of a backlog

Use a release build and run the manual measurements serially. Each test exercises depths of 1, 16, 256, 1,024 and 16,384. The output reports elapsed nanoseconds, allocation events and allocated bytes for each measured block.

```bash
cargo test --release --locked -p tacacsrs-networking --lib --all-features backlog_cost -- --ignored --nocapture --test-threads=1
```

The following measurements compare the original implementation at `f43a74b7` with indexed cancellation on the same development host. The original column shows two runs. The revised column shows the median of five runs. Each row measures a whole batch at a depth of 16,384, not a single request.

| Batch | Original elapsed time | Revised elapsed time |
| --- | ---: | ---: |
| Cancel setup followers in reverse order, all deadlines distinct | 156.8–163.6 ms | 1.79 ms |
| Cancel direct turns in reverse order | 83.9–106.5 ms | 1.01 ms |
| Reclaim an expired FIFO prefix during admission | 1.65–1.87 ms | 1.72 ms |

The ordered index trades more expensive registration for cheaper checks and cancellation. Registering 16,384 distinct deadlines took about 2.89 ms in the revised implementation, compared with 0.86–0.99 ms originally. The revised implementation allocates no tree nodes when all followers share a deadline. Unlinking the direct turns with the lock already held took 0.68 ms for the batch; this measures work inside the critical section, not time spent waiting for a contended lock.

Expiry still takes time proportional to the expired prefix. At depth 256 the revised median was about 24 µs. Admission reclaims the whole prefix before applying the queue limit so it cannot refuse a request solely because a cleanup batch stopped early. These synchronous measurements are not a bound on runtime scheduling delay. The automated tests check slot reuse, neighbor visits, wake recipients and deadline attribution separately, without depending on host speed.

The [route benchmark](../../libraries/tacacsrs_networking/src/session/manager/tests/route_cost.rs) prepares packets, reply channels and session IDs before timing the queue operations. The following times are medians of five release runs for each whole batch. Enqueue starts with an empty, unwarmed queue. Withdrawal visits tickets out of order, and the writer pulls a separate batch in FIFO order.

| Entries | Enqueue | Withdraw | Pull and finish writes |
| ---: | ---: | ---: | ---: |
| 1 | 6.4 µs | 1.5 µs | 6.6 µs |
| 16 | 1.2 µs | 1.3 µs | 1.9 µs |
| 256 | 10.6 µs | 12.0 µs | 25.3 µs |
| 1,024 | 40.5 µs | 49.7 µs | 102.1 µs |
| 16,384 | 2.70 ms | 2.05 ms | 2.42 ms |

Withdrawal and pull allocated no memory at any measured depth. Cold enqueue grew the queue storage, with 13 allocations at 16,384 entries. Automated tests require zero allocations for warmed direct turns and route queues at depths 1, 16 and 256. Larger bursts can exceed the notifier cache or the storage retained after a lane drains.

At all five depths, the tests also check that middle cancellations skip the global dispatch lock and leave other heads asleep. Expiring a prefix in either lane signals each expired waiter and the first survivor once. Setup tests cover duplicate and distinct deadlines, expiry during an active poll, and follower cleanup after success, failure, timeout or cancellation.

### Interpreting synthetic peers

The peer fixtures change one important behavior at a time. The following examples explain why apparently similar throughput drops require different remedies.

| Fixture | Controlled condition | Observable question |
| --- | --- | --- |
| Unanswered-request threshold | The synthetic peer closes above 64 unanswered requests. | Does cancellation retain credits rather than creating a second burst? |
| Worker-limited reader | The peer stops reading with eight workers active. | Does the window respond to pressure, and can a continuation progress? |
| Connection cap | The peer rejects a third connection. | Does the pool keep its two usable members and restrict further growth? |
| Mid-flight reset | A productive connection resets, then the listener becomes unavailable. | Can the first replacement proceed promptly while repeated cold failures back off? |
| Mixed operation load | A single class is followed by contention among all three. | Can one operation use idle capacity, and do weights influence service under contention? |
| Heterogeneous backends | Sockets to one address see different latency. | Does ordinary traffic move toward the quicker observed path? |

The first fixture counts work throughout processing, whereas a server that limits completed replies waiting to be written starts counting only after processing finishes. A slow handler increases the number of unanswered requests in the first case and can leave the output queue nearly empty in the second. The [limits of client-side queue estimates](congestion.md#limits-of-client-side-queue-estimates) explain why a threshold from this fixture cannot establish a safe window for another server implementation.

### Daemon behavior during faults and recovery

The following command runs the opt-in cases marked `#[ignore]`. The ordinary workspace run does not run these four extended scenarios.

```bash
cargo test -p tacacsrs-agentd --test proxy_traffic proving:: --all-features -- --ignored --nocapture
```

The first scenario drives the Client API and raw proxy together with zero waiting capacity. It compares unique identifiers seen at both upstreams, checks that successful deliveries are accounted for, and verifies that spillover did not permanently move the preferred routes. Increasing queue capacity during the run exercises policy publication.

The second scenario delays replies beyond the server timeout, then restores service. The third injects disconnects, partial headers, and `ERROR` replies. The fourth changes the server catalog and runtime policy repeatedly during mixed traffic. In each case, inspect the recovery phase as carefully as the fault itself. A daemon that accepts new work but retains an increasing number of abandoned sockets has not recovered fully.

The [process-level tests](../../tests/e2e/README.md) cover additional deployment boundaries, including proxy session limits, stalled logins, service lifecycle, and KubeSONiC routing. The [authentication parser target](../../fuzz/fuzz_targets/fuzz_authentication_parse.rs) and [protocol target](../../fuzz/fuzz_targets/fuzz_protocol_parse.rs) exercise continuation-prefix parsing and partial deobfuscation. These are separate checks from the scheduler models.

## Applying the evidence to a real server

Record the offered rate and the successful completion rate separately. A client that slows down when the server slows down can make an overloaded system appear stable. Preserve the mix of operations, the proportion of interactive logins, burst duration, observed latency distribution, and transport settings. Record whether the test used dedicated connections or negotiated sharing.

Compare the results with the [window estimate](congestion.md#relationship-between-occupancy-and-throughput) and the [operational counters](operations.md#reading-the-diagnostics). If the model predicts more work than the server completes, investigate the assumptions: the pool may have opened fewer sockets, a shared rate may dominate, or service times may rise under load. A latency percentile alone does not reconstruct burst timing or establish a safe server queue depth.

When a review identifies a reproducible counterexample, the [review evidence process](../development/review-feedback.md) explains how to preserve the failing trace and the corrected result against specific revisions.
