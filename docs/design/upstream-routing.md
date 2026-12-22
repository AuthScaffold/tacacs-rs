# Upstream routing, attempts, and warm connections

This page specifies how the agent chooses an upstream TACACS+ server for each request, how one request moves through several attempts, and how the agent keeps, retires, and replaces upstream connections. It is the design reference for the routed client in [`tacacsrs_networking::routed`](../../libraries/tacacsrs_networking/src/routed/mod.rs). Read it before you change failover, recovery, connection caching, or the routing diagnostics. Operators can start with [failover behavior](../agent.md#failover-behavior) and [diagnosing failover and connection reuse](../agent.md#diagnosing-failover-and-connection-reuse), which describe the same behavior from the configuration and diagnostics side. The [routing contracts](../spec/routing-contracts.md) link each guarantee on this page to its source and tests.

## Decision

The agent routes each operation separately. A route can lease a cached client that manages several physical connections. Compatible routes can share that client. Throughout this design, **cached connection** refers to the connector's client handle, and **socket** refers to an individual transport. See the [scheduling overview](../scheduler.md) for the client-facing request flow.

An isolated, validated `ERROR` on a closed circuit excludes that server from the current request. With ordered safe retry, another server can complete the operation and become preferred. A busy pool can also send traffic to a backup, but capacity spillover alone does not establish that the preferred server failed.

The decision supports deployments where a TACACS+ server returns `ERROR` on purpose to send a client to a fallback server, and eventually to local credential validation. Under the earlier design, each such `ERROR` closed the connection and moved the server preference. Many clients that were permitted to use local fallback caused a constant cycle of connection teardown and TLS handshakes, and one account's `ERROR` replies moved traffic away from a server that still served other requests. The current design treats the `ERROR` as a request failure, keeps the connection warm for the next request, and limits endpoint-wide action to evidence that the whole connection is unhealthy.

[RFC 8907 section 4.4](https://www.rfc-editor.org/rfc/rfc8907#section-4.4) requires a client to refuse new sessions and close a single-connect connection after an `ERROR` that a connection issue caused. The status alone does not identify the cause. The agent therefore does not infer a connection problem from one `ERROR` reply. It closes the connection on an observed transport or protocol fault, and it retires the connection when all operation types fail together. Scoping `ERROR` failover to the operation type also stops a systemic problem with one request type from moving the other request types.

## Concepts and vocabulary

The routed client uses a small set of terms consistently in source, logs, and diagnostics. The following definitions apply on this page and in the contracts.

| Term | Meaning |
| --- | --- |
| Endpoint | One configured upstream server with its prepared transport settings. The catalog keeps endpoints in configuration order. |
| Operation | Authentication, authorization, or accounting. Each endpoint declares the operations that it supports. |
| Route | The ordered list of endpoints that support one operation, together with the active position. The active endpoint is the preferred server for that operation. |
| Circuit | The per-endpoint, per-operation state that records whether the operation is on hold on that endpoint and whether a recovery trial runs. |
| Connection generation | A counter that increases each time the endpoint starts a new cached connection. Reports from an older generation cannot change the newer connection. |
| Transport origin | The identity of the physical transport that carried a session, including its shared transport epoch. Reports use the origin to prove which transport failed. |
| Request | One local operation, such as one login, that can make several attempts on different endpoints. |
| Attempt | One try of a request on one endpoint, from binding to its reported outcome. |
| Binding | The lease that an attempt holds on an endpoint's cached connection. A binding keeps the connection from idle eviction. |
| Recovery trial | A real request that tests an endpoint whose circuit is open. Each circuit admits one trial at a time. |
| Aggregate failure | Recent `ERROR` or server-timeout evidence for every supported operation on one connection, with no completed result between those failures. |

## Ownership model

The scheduler has two kinds of ownership. A waiting request holds a place in a queue. A connection holds a physical permit until its transport closes. Cancelling the request can release its place, but cannot release a permit already transferred to a transport. Likewise, a cancelled exchange whose packet the writer has claimed keeps its session identifier and reply credit until a matching reply or disconnect. These distinctions prevent a replacement connection or request from borrowing capacity that is still in use.

The [scheduler synchronization rules](../../libraries/tacacsrs_networking/src/scheduler.rs) describe which locks may nest. Two boundaries matter during recovery. First, the dispatcher releases its state lock before it polls for capacity. Second, a destination handoff releases the budget lock before it asks a member to yield capacity. A member can release its own permit while retiring, so calling it under the budget lock could require that same lock twice.

The [outcome handler](../../libraries/tacacsrs_networking/src/routed/outcome.rs) checks publication, endpoint generation and transport identity before applying a failure. It can detach a connection under those fences, but it closes the detached connection after releasing them. A connector may advance its transport epoch during close. Preference changes follow a different path: they check the published catalog, pin the relevant transport origins in address order, and use atomic generation checks rather than acquiring endpoint state under an origin lock.

The routed client separates immutable configuration, per-endpoint connection state, per-operation routing state, and per-request state. The ownership boundaries decide which lock protects each value and which component can change it. The following diagram shows the owners and the main references between them.

```mermaid
classDiagram
    direction LR
    class RoutedClient {
        connector
        runtime: RoutingRuntime
        request(operation) RoutedRequest
        endpoint_diagnostics()
    }
    class RoutingRuntime {
        published catalogs (weak)
        idle_timeout
        endpoint lifecycles
    }
    class Catalog {
        endpoints: EndpointSlot[]
        routes: OperationRoute[3]
    }
    class OperationRoute {
        indices: ordered endpoints
        active position
        revision
    }
    class EndpointSlot {
        endpoint
        circuits: OperationCircuit[3]
    }
    class TransportPool {
        state: Mutex~EndpointState~
        connect_lock
        generation
        failed_generation
        lifecycle: EndpointLifecycle
    }
    class EndpointState {
        connection: CachedConnection
        bindings
        unused_since
        eviction_epoch
        last_retirement
        health: EndpointHealth
    }
    class EndpointHealth {
        reconnect_after
        refresh_required / next_refresh
        failure evidence per operation
        last completed result
    }
    class OperationCircuit {
        revision
        opened_at
        recovery_trial_active
    }
    class EndpointLifecycle {
        setup tasks
        eviction task
        draining connections
        retirement cutoff
    }
    class RoutedRequest {
        route_revision
        attempted endpoints
        rejected endpoints
        operation_health
    }
    class BoundEndpoint {
        connection
        attempt origin
        recovery permit
        report fence
    }
    RoutedClient --> Catalog
    RoutedClient --> RoutingRuntime
    Catalog --> OperationRoute
    Catalog --> EndpointSlot
    EndpointSlot --> TransportPool
    TransportPool --> EndpointState
    EndpointState --> EndpointHealth
    EndpointSlot --> OperationCircuit
    TransportPool --> EndpointLifecycle
    RoutedRequest --> RoutedClient
    RoutedRequest --> BoundEndpoint : one per attempt
    BoundEndpoint --> OutcomeReporter
    OutcomeReporter --> EndpointSlot : generation fence
    OutcomeReporter --> NativeAttempt : native connector
    NativeAttempt --> DispatchGrant : consumes once
```

[`RoutedClient`](../../libraries/tacacsrs_networking/src/routed/client.rs) owns one `Catalog` and shares one `RoutingRuntime` across reloads. The catalog holds one [`EndpointSlot`](../../libraries/tacacsrs_networking/src/routed/endpoint.rs) for each configured endpoint and one route for each operation. `RoutingRuntime` owns the live idle timeout and tracks published catalogs through weak references, so publication history never keeps an obsolete catalog alive or creates an ownership cycle. Only the exact current published catalog can commit a request's provisional rejections into shared circuits or promote an ordinary fallback preference; staged candidates created by `with_endpoints` carry no publication authority before publication. When a candidate is created or published, preference inheritance selects the first eligible endpoint with a closed circuit and falls back to the previous active endpoint's position only when every eligible circuit is open. Immediate and deferred failures, along with recovery completions, reconcile every live published catalog that retains the same `EndpointSlot` by identity, including older draining catalogs within their retirement grace period after a newer reload removes the endpoint. Idle eviction checks the newest live published catalog that retains the slot.

The fork at `EndpointSlot` in the diagram is important. Each slot has an [`OperationCircuit`](../../libraries/tacacsrs_networking/src/routed/circuit.rs) for each operation, but several slots can refer to the same `TransportPool`. The pool owns the cached client, connection generation, bindings, idle timestamps, and [`EndpointHealth`](../../libraries/tacacsrs_networking/src/routed/health.rs) evidence. Its `connect_lock` serializes client creation. The atomic `generation` and `failed_generation` values let route commits check freshness without taking the state lock; writes hold that lock.

[`EndpointLifecycle`](../../libraries/tacacsrs_networking/src/routed/lifecycle.rs) owns the background work for one endpoint: connection setup tasks, the idle-eviction task, detached connections that are draining, and the retirement cutoff that a reload or shutdown sets. Separating this work from the routing state means that a slow connector cannot hold the state lock, and closing the lifecycle reliably stops every task that the endpoint started.

[`RoutedRequest`](../../libraries/tacacsrs_networking/src/routed/request.rs) holds the state of one request across its attempts. The request records its route revision, the endpoints it attempted, and the closed-circuit endpoints that returned provisional `ERROR` replies. Each [`BoundEndpoint`](../../libraries/tacacsrs_networking/src/routed/binding.rs) holds a connection lease and stores its [routing outcome reporter](../../libraries/tacacsrs_networking/src/routed/outcome.rs) inline. An immediate `FailureObservation` borrows the `BoundEndpoint`, so the observation cannot outlive the connection lease. The reporter holds the transport observation, attempt circuit revision, and optional `RecoveryPermit`, releases trial admission on intermediate challenges without changing the attempt revision, and claims at most one terminal result before updating endpoint, circuit, and route state.

The [`EndpointConnector`](../../libraries/tacacsrs_networking/src/routed/connector.rs) trait is the seam between routing and transports. The native connector opens TACACS+ clients. The agent supplies its own connector so that it can add admission, statistics, and revocation. The connector reports the transport origin of each attempt and the shared transport epoch of a cached connection, and it closes and retires connections that routing detaches.

## How a request makes attempts

When a request binds, it captures two independent facts: whether the dispatcher is probing capacity and whether the caller holds an admission permit. The first determines who waits for a busy endpoint. The second supplies the caller deadline and tells the native client to reserve capacity before returning the binding. A direct caller can hold a permit, and the dispatcher can run a probe without one.

The [native attempt](../../libraries/tacacsrs_networking/src/routed/attempt.rs) distinguishes direct acquisition from a reserved grant. A typed exchange or raw conversation consumes the grant before activation can suspend. A second use of that attempt fails locally, even if the first activation expired. A permitted retry needs a new binding and competes for capacity again. Dropping an unused attempt releases its grant.

The binding captures the initiating admission slot once. Its capacity waits, spill accounting and caller-owned setup continue to use that slot even inside another admission scope. A pool-owned factory runs without a caller slot because the pool can finish setup after the request leaves. The scoped activation callback remains available to custom connectors when they obtain physical capacity.

The retry policy determines whether another attempt is permitted, and the routed client determines which endpoint receives the next attempt. The following sequence shows a typed Client API request under ordered safe retry in which the preferred server A returns `ERROR` and the backup server B completes the request.

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Client API request
    participant Retry as run_with_failover
    participant Queue as DispatchScheduler
    participant Request as RoutedRequest
    participant A as Endpoint A (preferred)
    participant B as Endpoint B
    Caller->>Retry: FailoverPlan (budget = eligible servers)
    Retry->>Queue: Normal FIFO head
    Queue->>Request: Probe for first grant
    Request->>A: select, lease warm connection
    A-->>Request: BoundEndpoint (origin A, generation 7)
    Request->>A: exchange within server and caller deadlines
    A-->>Request: validated ERROR
    Request->>Request: note_server_error: mark A rejected, record evidence
    Note over A: connection stays cached, route still prefers A
    Retry->>Retry: retry_after(ServerError) and can_retry
    Retry->>Queue: Join authorization retry FIFO
    Queue->>Request: Probe for another grant
    Request->>B: select (A excluded), lease or connect
    B-->>Request: BoundEndpoint (origin B)
    Request->>B: exchange
    B-->>Request: PASS, FAIL, or another completed result
    Request->>Request: note_success: complete_request
    Note over Request: route moves to B for this operation only, A's circuit opens and A waits for a recovery trial
    Retry-->>Caller: Accepted(result from B)
```

The agent's typed path is [`RoutedAttempt::attempt`](../../libraries/tacacsrs_agent/src/services/client_api/upstream_bridge/routed.rs), which [`run_with_failover`](../../libraries/tacacsrs_networking/src/retry/executor.rs) calls once per attempt. The raw proxy follows the same model for the first packet of a downstream session in [`session.rs`](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/session.rs) and [`conversation.rs`](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/conversation.rs). After an authentication challenge, the proxy session stays on the endpoint that sent the challenge, and later continuations do not start new attempts.

Each attempt passes through the same steps:

1. **Bind.** The agent's [dispatcher](../../libraries/tacacsrs_networking/src/admission/dispatch.rs) polls [`RoutedRequest::bind`](../../libraries/tacacsrs_networking/src/routed/request.rs) for the selected queue head. A busy endpoint is skipped for this scan. A grant records the endpoint for this request and transfers the reservation to the attempt. The first successful grant spends both rate tokens.
2. **Start the attempt.** The connector's `start_attempt` creates the attempt's transport observation. The observation later proves which physical transport carried the session, and records whether the attempt was still opening that transport. A native client can open its TCP or TLS transport lazily inside the exchange, so the observation's phase is the only reliable record of setup progress.
3. **Exchange.** [`run_exchange_deadlines`](../../libraries/tacacsrs_networking/src/routed/binding.rs) gives the exchange the earlier of the caller and server deadlines. The server deadline takes precedence when the deadlines are equal. The transport observation records both setup completion timestamps and whether the attempt reached `TransportPhase::Session`. If the server deadline expires before TCP or TLS setup finishes, the failure is an endpoint-wide connection setup failure. If TCP or TLS setup finishes before the server deadline, timeout policy depends on the phase rather than when the poll published its result: an attempt that expired before acquiring a session opens only that operation's circuit without recording aggregate `server-timeout` evidence, whereas an attempt in `TransportPhase::Session` records a session timeout that can contribute aggregate `server-timeout` evidence on a confirmed shared transport. When a request stops waiting while a transport poll is still running, the deferred callback captures explicit failure-policy facts, a weak reference to the `EndpointSlot`, and an optional weak reference to the originating request scoped to its exact captured catalog, settling through the slot's weak `RoutingRuntime` reference across all live published catalogs that still retain the slot. A waiter deadline after the owner abandoned the dial does not count as setup expiry, and setup publishes any definitive failure or authoritative expiry before releasing the pending dial slot.
4. **Report.** The attempt calls `report_outcome` for a validated challenge, server `ERROR`, completed result, or operation-level validation failure. `run_exchange_deadlines` reports other failures from the exchange's `ExchangeFailure` classification. The outcome reporter applies the effects, including deferred setup timeout settlement. A challenge can release trial admission without claiming the terminal result. Once a terminal report is claimed, later reports from that binding have no effect.
5. **Decide.** The retry executor asks [`FailoverPlan::retry_after`](../../libraries/tacacsrs_networking/src/retry/plan.rs) whether the disposition permits another attempt, and asks the request whether an untried eligible endpoint remains.

The retry plan permits rescheduling after proven non-delivery (`NotSent`) under either strategy. After a validated `ERROR` (`ServerError`), `deferred-failover` returns the reply immediately. With `ordered-safe-retry`, the executor keeps the latest validated `ERROR` while trying alternatives. If none can receive the request, it returns that reply. An unknown outcome (`OutcomeUnknown`), such as a lost reply after transmission, stops the request because a replay can duplicate accounting records or affect lockout state. A correctly framed reply that fails validation (`TransmissionState::InvalidReply`) proves delivery but not the result, so the retry plan treats it as an unknown outcome and never sends the request again.

## Endpoint selection

`scan_endpoints` in [`client.rs`](../../libraries/tacacsrs_networking/src/routed/client.rs) makes up to three passes over the operation's route. Every pass excludes endpoints already attempted by this request. The passes balance three goals: return to a recovered preferred server soon, keep traffic on healthy servers, and still give the client a usable reply when every server is unhealthy.

Each pass checks the operation's circuit before probing capacity. A transport failure, a refusal under reconnect policy, and a successful grant enter the request's exclusion history. Temporary lack of capacity does not. A busy candidate contributes a notification to the current scan. If no grant is available, `bind_attempt` can wait for any of those notifications and start a new scan within the caller's budget. When admission forbids waiting, the capacity request fails locally instead.

```mermaid
flowchart TD
    start(["bind_attempt(operation)"]) --> p1
    subgraph p1["Pass 1: scheduled recovery"]
        r1["Check circuit state in configuration order<br/>(in memory, no network I/O)"] --> r2{"Circuit open and<br/>recovery interval elapsed?"}
        r2 -- "yes" --> r3{"Trial available?"}
    end
    r3 -- "yes" --> acquire
    r2 -- "no, next endpoint" --> r1
    r3 -- "no, trial active" --> r1
    p1 -- "no candidate" --> p2
    subgraph p2["Pass 2: available"]
        a1["Start at active position, wrap around"] --> a2{"Circuit closed?"}
    end
    a2 -- "yes" --> acquire
    a2 -- "no, next endpoint" --> a1
    p2 -- "healthy pools busy" --> change
    p2 -- "no healthy route remains" --> p3
    subgraph p3["Pass 3: last resort"]
        l1["Start at active position, wrap around"] --> l2{"Open circuit with<br/>trial available?"}
    end
    l2 -- "yes" --> acquire
    l2 -- "no, trial active" --> l1
    p3 -- "no candidate" --> capacity{"Busy pool found?"}
    capacity -- "yes" --> change["Wait if allowed for any pool to change"] --> start
    capacity -- "no" --> wait{"Untried endpoint with<br/>an active trial?"}
    wait -- "yes" --> park["Wait for the trial to finish<br/>or the endpoint to close"] --> start
    wait -- "no" --> none(["No endpoint: request fails"])
    acquire["Probe an eligible endpoint"] --> result{"Acquire result"}
    result -- "grant" --> claim{"Ordinary route or<br/>trial claim succeeds?"}
    claim -- "yes" --> bound(["Record attempt and return binding"])
    claim -- "no" --> next
    result -- "busy" --> busy["Register capacity notification"] --> next
    result -- "backoff or cooldown" --> skip["Skip this endpoint"]
    result -- "connect error" --> fail["note_connect_failure:<br/>open circuits, start backoff"]
    skip --> next["Continue the current pass"]
    fail --> next
```

**Pass 1, scheduled recovery,** visits endpoints in configuration order, starting at position 0. It selects an endpoint whose circuit for the operation has been open for at least `failover-recovery-interval-seconds` and whose trial admission it wins. The interval is a per-circuit timer, not a global schedule. Each operation on each endpoint has its own open time, and each circuit admits one trial at a time. Because a failed trial restarts the interval, an unhealthy server receives at most about one scheduled trial per operation per interval. Recovery uses real requests, and it runs before the healthy pass so that a recovered earlier server can return to preference.

**Pass 2, available,** starts at the active position, wraps around the route, and accepts only endpoints whose circuit for this operation is closed. A circuit is closed when the operation has no unresolved timeout, transport failure, or connection failure on that endpoint, and no `ERROR` from that endpoint that another server later beat with a completion. In steady state, this pass selects the preferred server.

**Pass 3, last resort,** runs only when the earlier passes did not bind the request and no healthy eligible pool remains. A capacity wait registered during pass 2 keeps the request in the global queue if waiting is allowed. A busy trial in pass 1 alone does not prevent last resort. Pass 3 starts at the active position and considers untried endpoints with open circuits. It uses the same trial admission as scheduled recovery with a zero interval, so it skips the recovery wait but still admits only one trial per circuit.

Last resort overrides the circuit and nothing else. It has these permissions and limits:

- It can choose an endpoint whose circuit is open, before that circuit's recovery interval has elapsed.
- It can reuse the endpoint's cached connection, including a `warm-idle` connection, when the connector has not recorded a failure for that connection's transport.
- It can open a new connection only when the endpoint allows one. Reconnect backoff after a connection or transport failure refuses the new connection. Refresh cooldown after a failed aggregate-failure replacement also refuses it. In both cases, the endpoint is skipped.
- It cannot choose an endpoint already examined in this scan. A busy endpoint can participate in a later scan if the request has not used it.
- It cannot claim a circuit whose trial is active. If that trial belongs to another request, this request can wait for the trial, as the next paragraph describes.

For both recovery passes, the agent checks trial eligibility before probing the pool and claims the trial against the observed circuit revision once it has capacity. A busy probe leaves the revision unchanged, allowing a login already waiting at a prompt to complete its recovery trial. A successful new claim supersedes that login's authority to update the circuit. The debug message `Using open-circuit server as last resort` records consideration of the endpoint before acquisition. It does not establish that the agent sent a packet.

If every pass fails and one or more untried endpoints have a trial in progress, the request waits for any of those trials to end or an endpoint to close. The request then selects again within its original deadline. Shutdown wakes waiting requests. An endpoint that reaches its retirement cutoff no longer counts as a candidate for replay.

### Cost of a recovery trial

Pass 1 walks the route in configuration order, but the walk only reads circuit state in memory. Pass 1 binds the request to the first endpoint that is due for recovery, wins the trial, and provides a connection. A request is not limited to one trial, however. Each due endpoint can add a trial in two ways:

- **Within one binding:** if the trial endpoint fails during connection setup, pass 1 continues and can claim the next due endpoint.
- **Across bindings:** if the exchange ends with a validated `ERROR` or proven non-delivery and the retry plan allows another attempt, the next binding runs pass 1 again and can claim another due endpoint.

The agent budgets one attempt per eligible endpoint and one additional opportunity per single-connect endpoint for proven non-delivery after a shared socket failure. Each trial carries the real user request. The caller's deadline bounds the whole request, including every binding and attempt, and each attempt is also capped at the server's `timeout`.

The first cost is connection setup. If a trial endpoint has no warm connection, the request opens one, and the server `timeout` bounds the TCP connect and the TLS handshake together. A failed connection sends nothing, so selection continues. Every further due endpoint that also fails to connect adds another connection timeout before the request reaches a healthy server, unless the caller's deadline expires first.

The second cost is the exchange, and the outcome decides what the user sees:

- **Proven non-delivery.** Under either strategy, the next scheduled binding can claim another due endpoint before the request reaches a healthy server.
- **Validated `ERROR`.** Ordered safe retry permits another eligible server. Deferred failover returns the trial's reply.
- **Unknown outcome.** A timeout after transmission, a connection reset, or a protocol fault leaves the outcome unknown. The retry plan does not replay authentication, authorization, or accounting after an unknown outcome, because a replay can duplicate accounting records or affect lockout state. The user's request fails after waiting up to the server `timeout`.

While a server stays unhealthy, these costs repeat about once per operation per recovery interval, and they stop when the trial succeeds or the server is removed from the configuration. The design accepts this cost because server churn is expected to be uncommon, and real-request trials need no extra probe traffic or configuration. Operators who see random delays during server churn can increase `failover-recovery-interval-seconds` to make trials less frequent.

A probe-based alternative is deferred until the cost proves to be a problem in practice. In that design, the upstream watchdog or a side-effect-free synthetic request would run recovery trials and close circuits, so user requests would not act as trials. The retry plan never replays an unknown outcome, so that design would need its own probe schedule rather than a replay. Consider this change if users report request delays that correlate with `recovery-trial-in-progress` or with the "recovery connection to ... failed" warning.

### Acquiring a connection

[`EndpointSlot::acquire`](../../libraries/tacacsrs_networking/src/routed/endpoint.rs) distinguishes a ready client, a busy factory, an unavailable endpoint, and a failed acquisition. A lease checks the cached client's transport failure marker, increments the binding count, and cancels idle eviction. If the factory lock is held, an agent probe registers for publication and moves on. Direct clients can instead wait for the lock within their deadlines.

Before it opens a new connection, the slot asks `EndpointHealth::begin_connect` for permission. The health state refuses the attempt during reconnect backoff after an actual connection failure, and during refresh cooldown after an aggregate-failure replacement. A refused attempt is a skip, not a failure, so it does not extend the backoff. An allowed attempt increments the generation and clears the previous generation's failure evidence.

The agent polls a cold factory once. If it needs asynchronous work, such as WATCHDOG preflight, the pool registers a task with its lifecycle and returns a capacity notification. The pool publishes success or records a generation-fenced establishment failure independently of the initiating request. The owner releases the lock before waking observers. A request can use an alternative during setup without aborting the original factory. If setup finishes without a binding and no route prefers the pool, the configured idle timeout starts at publication.

The agent's [six FIFO heads](../scheduling/dispatch.md) compete for session or setup grants. Probing a busy pool does not reserve a new waiting place on that server. A ready native client can supply a reserved session, a setup owner with a physical socket permit, or a dedicated grant.

Pool membership and transport-origin validity have separate lifetimes. A replacement dial preserves the epoch of viable pooled sockets, live draining conversations, and a claimed incoming sibling. The epoch check and socket publication share the epoch lock, so publication cannot insert an obsolete origin after a competing dial advances the epoch. A fixed exchange can unseal its observation for a same-endpoint retry only after a proven `NotSent` result; the replacement session then supplies the origin used for outcome reporting. Unknown outcomes and invalid replies do not permit this rebinding.

Unanswered orphan requests retain their wire credits until their replies arrive or the socket closes. Silence does not terminate a live login prompt while orphaned requests leave new-session capacity available. Orphan teardown becomes eligible when no live conversations remain or the orphans exhaust that capacity; stalled writes have a separate bounded timeout. Removing the last live session or publishing a sibling wakes pending graceful rotation. Rotation rechecks membership under the pool write lock before disabling admission, so concurrent rotations retain one usable socket while live conversations and wire headroom remain. An ordered orphan index tracks the oldest orphan without scanning unrelated session routes on each reply.

The networking regression suite exercises these production transitions, including the orphan index through state-machine property tests. The explicit-state models check their stated bounded abstractions and include negative mutations. Those results do not establish correctness for every possible runtime interleaving.

When a lone pooled socket reaches the orphan-rotation threshold, new arrivals request a sibling even below the normal load threshold. The current socket retains prompt conversations and remaining wire headroom until that sibling is published. This avoids withdrawing the last usable member based only on a snapshot of unused connection permits. If the configured cap prevents a sibling, the remaining headroom stays usable; a completed conversation or exhausted orphan capacity can still make retirement eligible.

### Client wire window and server queues

`max-in-flight-per-connection` is a client policy for unanswered requests, including orphans. Its default of 56 reserves 48 new-session credits and 8 continuation credits. A delivered challenge releases its request credit, so a conversation waiting for downstream password input can remain open without consuming the wire window. The default is conservative and configurable; it is not a measured server capacity.

In [tac_plus-ng revision `5f77f05`](https://github.com/MarcJHuber/event-driven-servers/blob/5f77f05eb38f92d163e8b45b656939105ff4de2e/tac_plus-ng/packet.c#L900-L951), `MAXIMUM_QUEUED_PACKETS = 64` limits each connection's output queue and delayed-reply queue separately. The output count decreases when a packet is written to the socket. It does not count all active authentication sessions or all requests still being processed. A burst larger than 64 can succeed when replies drain concurrently, and parked `GETPASS` conversations can coexist with further traffic. Successful bursts do not demonstrate that more than 64 replies occupied either server queue simultaneously.

The unanswered-request-limit peers in `upstream_archetypes.rs` are deliberately synthetic fault-injection scenarios. They count work from request receipt through reply transmission, including simulated processing delays. `WireCreditModel` checks client credit conservation under an atomic-reply abstraction; it does not model tac_plus-ng's output buffering. Separate regression coverage keeps 80 prompt conversations open on one connection, sends accounting traffic, and resumes every conversation.

## Outcome classification

Each attempt outcome has a defined effect on the request, the operation's route, and the endpoint's connection. The following table is the core of the routing policy. Reading the table row by row explains most routing behavior that operators observe.

| Attempt outcome | Request effect | Route and circuit effect | Connection effect |
| --- | --- | --- | --- |
| Completed result (`PASS`, `FAIL`, accounting success, or another non-`ERROR` reply) | Request ends with the result. | Commits this endpoint as preferred for the operation when required. Closes a recovery trial's circuit. Opens circuits of rejected endpoints whose transports are still current. | Clears aggregate evidence and records the last completed operation. |
| Validated `ERROR` reply | Endpoint is excluded. The request continues if the plan and route allow it. | On a closed circuit, no immediate change occurs; if another endpoint completes the same request on the current published catalog, the rejecting endpoint's circuit opens at that commit. On an active or challenge-released recovery trial, the reply immediately reopens the circuit and restarts the recovery interval within the generation and origin fence. | Stays cached. Adds `server-error` evidence for the operation. |
| Server timeout on an established session (`TransportPhase::Session`) | Outcome is unknown. The request stops. | Opens the operation's circuit and advances affected routes. | Stays cached. Adds `server-timeout` evidence on a confirmed shared transport. |
| Server timeout after timely setup but before packet submission | The initial request is unsent even if the session was already reserved. | Opens only the affected operation's circuit and advances affected routes, whether setup completion published before or after the deadline. | Adds no aggregate `server-timeout` evidence. A connection still negotiating can close when the reservation is released. |
| Invalid reply (a reply with a matching header whose body fails [message validation](../agent.md#message-validation), such as a bad length, an unknown status, a challenge in a single-exchange session, or invalid text or argument syntax on the typed path) | Outcome is unknown. The request stops without a replay. | Opens only this operation's circuit and advances its route, so later requests use the next server. | A shared connection stays cached, and a dedicated connection closes. Adds no aggregate evidence. Increments the operation's `invalid-replies` statistic. |
| Isolated socket failure with a viable sibling | Proven unsent work may continue. Unknown outcomes stop. | A member failure alone does not displace the pool. | Remove the failed socket and keep viable siblings. |
| Failure of the usable transport generation | Proven unsent work may continue. Unknown outcomes stop. | Opens the circuits of supported operations across the shared pool and advances affected routes. | Detach and drain. Apply the cold reconnect policy. |
| Connection setup failure | Endpoint is skipped, and selection continues. | Opens the endpoint's circuits. | Starts reconnect backoff. |
| Server timeout during lazy TCP or TLS setup | Nothing was sent, so the request can continue. | Opens the endpoint's circuits, the same as a connection setup failure. | Detached. Starts reconnect backoff. |
| Caller deadline or cancellation | Request ends. | No change. | No change. |
| Local rejection before transmission | Request ends with a local `ERROR`. | No change. | No change. |
| Clean idle closure by the peer | No request is affected. | No change. | Reconnects on demand without backoff. |

The table separates request failure from endpoint health. An `ERROR` reply proves only that the server did not complete this request, so it fails the request on that endpoint and leaves the route unchanged. When all attempted servers return `ERROR`, no completion occurs, and every route and circuit keeps its previous state. A completion on another server shows that an alternative works, so the commit opens the rejecting server's circuit and moves the route. A server timeout or transport failure can change routing immediately. WATCHDOG accounting outcomes neither add nor clear aggregate evidence. A valid readiness probe reply proves only connectivity and leaves recovery and preference unchanged; probe timeouts and transport failures still follow the normal circuit rules.

Preference moves toward a fallback only through completion on the current published catalog. [`complete_request`](../../libraries/tacacsrs_networking/src/routed/outcome.rs) skips origin-set allocation and idle scans when a closed-circuit primary request completes with no provisional rejections and the route position is already preferred. When route state can change, `complete_request` commits provisional rejections only if the captured catalog is still the exact current published catalog and the request's route revision and rejection count are unchanged, while recovery completions reconcile every live published catalog that retains the endpoint slot according to each catalog's own order. After releasing the publication lock, `complete_request` reconciles idle retention only for endpoints that actually lost preference.

## Circuit and recovery state

Each operation on each endpoint has one circuit. The circuit decides which selection pass can choose the endpoint. A circuit has three practical states, and every transition increments the circuit revision so that delayed reports cannot act on a newer state.

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> Open: timeout, operation failure,<br/>transport or connect failure,<br/>or rejected before a completion
    Open --> Trial: interval elapsed (pass 1)<br/>or last resort (pass 3)
    Trial --> Closed: completed result
    Trial --> Open: ERROR, timeout, or failure<br/>(interval restarts)
    Trial --> Open: permit dropped<br/>(trial released, interval kept)
    Open --> Open: new failure<br/>(interval restarts)
```

A closed circuit is eligible for the available pass. An open circuit is on hold: only scheduled recovery or last resort can choose it, and diagnostics report its remaining wait as `recovery-eligible-in-milliseconds`. Each attempt captures one circuit revision, and an open-circuit attempt holds one `RecoveryPermit` at that revision across both active admission and challenge release. Releasing admission on an intermediate challenge clears `recovery_trial_active` without advancing the circuit revision, so the pinned conversation retains the same revision until a newer trial or circuit transition supersedes it. A completed result closes the circuit, while [`open_if_unchanged`](../../libraries/tacacsrs_networking/src/routed/circuit.rs) is the single revision-fenced transition that opens a circuit or restarts `opened_at` after a trial `ERROR`, timeout, or operation failure within the endpoint-generation and transport-origin fence. If the permit drops without a consumed outcome, including after a cancelled attempt or a fenced stale report, `Drop` releases any active trial admission without restarting the recovery interval.

## Connection cache lifecycle

The cache state describes the lifetime of a client, not the number of sockets in its pool. Compatible endpoint slots can share a cached client. The following diagram shows how a change of preference or the release of the last binding can start the idle timer. The separate [socket scale-in policy](../scheduling/connections.md#growing-contracting-and-replacing-the-pool) can retire an extra socket without evicting that client.

```mermaid
stateDiagram-v2
    state "warm-idle" as warm_idle
    [*] --> absent
    absent --> preferred: connect for an operation<br/>that prefers this endpoint
    absent --> bound: connect for a fallback<br/>or recovery attempt
    preferred --> warm_idle: no operation prefers it<br/>and no binding holds it
    bound --> warm_idle: last binding released<br/>and not preferred
    bound --> preferred: completion moves a route here
    warm_idle --> bound: new attempt leases it<br/>(eviction cancelled)
    warm_idle --> preferred: route moves here
    warm_idle --> absent: idle-expiry
    preferred --> draining: transport-failure,<br/>aggregate-failure,<br/>configuration-removed
    bound --> draining: transport-failure,<br/>aggregate-failure,<br/>configuration-removed
    warm_idle --> draining: configuration-removed
    draining --> absent: sessions finish<br/>or cutoff expires
```

The states have these meanings:

- **`absent`:** The endpoint has no cached connection and no bindings. The next attempt opens a connection if reconnect backoff and refresh cooldown allow it.
- **`preferred`:** At least one operation prefers this endpoint. The connection stays cached even when it carries no traffic.
- **`bound`:** No operation prefers the endpoint, but at least one attempt holds a binding, typically a fallback or recovery request.
- **`warm-idle`:** No operation prefers the endpoint and no binding holds it. The idle timer runs, and diagnostics report `idle-evict-in-milliseconds`.
- **`draining`:** The connection is retired or detached, or a retirement cutoff is pending. Existing sessions can finish, but the connection admits no new sessions.

[`schedule_unused`](../../libraries/tacacsrs_networking/src/routed/endpoint.rs) maintains the idle timer. It cancels eviction when the endpoint has no connection, when any route prefers the endpoint, or when a binding exists. Otherwise, it starts retention from `unused_since`. The eviction task sleeps until `unused_since` plus `upstream-connection-idle-timeout-seconds`. Before it detaches the connection with the `idle-expiry` reason, it checks again that the unused instant, eviction epoch, generation, binding count, and routes have not changed. Releasing the last binding schedules retention without waiting for another request. A live change of the idle timeout reschedules every endpoint from its original unused instant, so a policy update neither extends nor restarts a timer that has already run.

Retirement is permanent for the retired connection. A retired connection rejects new sessions, including sessions from requests that captured the connection before retirement. [`retire_detached`](../../libraries/tacacsrs_networking/src/routed/lifecycle.rs) asks the connector to stop accepting new sessions and lets existing sessions finish. If the connector does not start retirement within one second, the lifecycle forces closure. A configuration reload sets a retirement cutoff on changed or removed endpoints, and the cutoff closes any connection that is still draining at that deadline.

## Aggregate failure and refresh cooldown

A plain `ERROR` reply does not retire a connection, but a connection on which every operation fails is probably unhealthy even when TCP and TLS still work. The agent therefore retires a shared connection when it sees aggregate failure: every supported operation on the connection has recent `server-error` or `server-timeout` evidence, and no completed result arrived between those failures. At least two supported operations must fail, so an endpoint that supports only one operation cannot trigger aggregate retirement. Operations that the connection has not carried do not count as failed.

[`EndpointHealth`](../../libraries/tacacsrs_networking/src/routed/health.rs) scopes evidence to one connection generation and one shared transport epoch. Evidence expires after the recovery interval. A completed result, including a normal denial, clears all evidence. The following timeline shows a connection that reaches aggregate failure, receives one immediate replacement, and then waits for cooldown when the replacement also fails.

```mermaid
sequenceDiagram
    autonumber
    participant Req as Requests
    participant Slot as Endpoint A
    participant Health as EndpointHealth
    Req->>Slot: authentication ERROR (generation 7)
    Slot->>Health: evidence {authentication}
    Req->>Slot: authorization ERROR (generation 7)
    Slot->>Health: evidence {authentication, authorization}
    Req->>Slot: accounting timeout (generation 7)
    Slot->>Health: every supported operation failed
    Health-->>Slot: aggregate failure, refresh_required
    Slot->>Slot: detach generation 7 (aggregate-failure), open circuits
    Note over Slot: generation 7 drains, routes move to alternatives
    Req->>Slot: later request (last resort or recovery)
    Slot->>Health: begin_connect: allowed once, next_refresh = now + interval
    Slot->>Slot: connect generation 8
    Req->>Slot: generation 8 also fails for every operation
    Slot->>Slot: detach generation 8 (aggregate-failure)
    Req->>Slot: request before next_refresh
    Slot->>Health: begin_connect: refused (refresh-cooldown)
    Note over Slot: endpoint skipped until the cooldown ends
```

The refresh cooldown bounds connection churn when a server returns `ERROR` for everything. After aggregate retirement, the endpoint allows one immediate replacement connection. That replacement sets `next_refresh` to the current time plus the recovery interval. If the replacement also reaches aggregate failure, it drains, and the endpoint refuses new connections until `next_refresh`. Requests during the cooldown skip the endpoint and do not extend the cooldown. An actual connection failure uses the separate reconnect backoff, which `connection-backoff` reports in diagnostics.

### Last resort and timer policy

Last resort does not guarantee a connection. Last resort answers only whether the request may use an endpoint whose circuit is open. Whether the request then gets a connection is a separate decision that the endpoint makes for every pass. If the endpoint has a usable cached connection, the request reuses it, and the cold reconnect timers do not apply. If the endpoint has no usable connection, the endpoint opens a new one only when neither reconnect backoff nor refresh cooldown is active. Otherwise, the endpoint is skipped for this request, and the skip neither shortens nor extends the timer.

The timer values share a configured interval, but each timer tracks a different kind of evidence or work. `failover-recovery-interval-seconds` defaults to 30 seconds. `upstream-connection-idle-timeout-seconds` defaults to 60 seconds and can be set to zero.

| Timer | Setting and start condition | What it delays or expires | Reset or release condition | Diagnostic fields |
| --- | --- | --- | --- | --- |
| Operation circuit recovery interval | `failover-recovery-interval-seconds`; starts when an operation circuit opens and restarts after another failure on that circuit. | Scheduled recovery in pass 1 waits for the interval. Last resort in pass 3 can try an open circuit before the interval elapses, if no trial is already active. | A completed result closes the circuit. A failed trial restarts the interval. Dropping a trial permit releases the trial without restarting the interval. | `recovery-eligible-in-milliseconds`, `recovery-trial-in-progress` |
| Cold reconnect backoff | A productive transport can get an immediate replacement. Unproductive failures back off from 250 ms, doubling up to `failover-recovery-interval-seconds`. | A request cannot open a cold connection before eligibility returns. | A skipped request does not extend the delay. A completion on a stable connection can clear the failure streak. | `cold-reconnect-blocked-by` = `connection-backoff`, `reconnect-eligible-in-milliseconds` |
| Aggregate refresh cooldown | `failover-recovery-interval-seconds`; the first new connection after aggregate retirement is allowed immediately and schedules the next refresh deadline. | If that replacement also reaches aggregate failure, further cold connections wait until the scheduled deadline. Last resort cannot bypass the wait. | When the deadline passes, a later allowed connection schedules the next deadline. Requests skipped during cooldown do not extend it. | `refresh-required`, `cold-reconnect-blocked-by` = `refresh-cooldown`, `replacement-eligible-in-milliseconds` |
| Failure evidence lifetime | `failover-recovery-interval-seconds`; each operation's failure evidence starts at that failure. | Evidence older than the interval no longer contributes to aggregate failure. This timer does not block a request. | A new failure replaces that operation's evidence. A completed result clears all evidence for the connection generation. | `recent-failure-age-milliseconds`, `failure-evidence-expires-in-milliseconds` |
| Warm idle retention | `upstream-connection-idle-timeout-seconds`; starts when no operation prefers the endpoint and no binding holds its connection. | Retires the unused connection when the timeout expires; it does not delay a request or a cold connection. | Reuse cancels eviction. A new idle period starts when the connection becomes unused again. | `idle-evict-in-milliseconds`, `cache-state` |

This timeline shows why a last-resort request can select an open circuit and still skip its server. The first replacement after aggregate retirement can connect immediately. If that replacement also fails across all supported operations, the endpoint waits for the refresh deadline before opening another connection.

```mermaid
sequenceDiagram
    autonumber
    participant Req as Request
    participant Route as Route selection
    participant Circuit as Operation circuit
    participant Slot as Endpoint slot
    Note over Route,Circuit: No untried endpoint has a closed circuit
    Req->>Route: Request needs a server
    Route->>Circuit: Pass 3 claims open circuit<br/>with zero recovery interval
    Circuit-->>Route: Trial permit
    Route->>Slot: Acquire endpoint
    Note over Slot: No cached connection. The first replacement is allowed
    Slot->>Slot: Connect generation 8<br/>set refresh deadline = now + interval
    Slot-->>Req: Run request on generation 8
    Note over Slot: Aggregate failure retires generation 8
    Req->>Route: Later request before refresh deadline
    Route->>Circuit: Last-resort trial is eligible
    Circuit-->>Route: Trial permit
    Route->>Slot: Acquire endpoint, cold reconnect required
    Slot-->>Route: Skip: refresh cooldown
    Route->>Circuit: Release permit without restarting interval
    Note over Route,Slot: Request can try another endpoint. This endpoint is not reconnected
    Req->>Route: Request after refresh deadline
    Route->>Circuit: Pass 3 claims the open circuit
    Route->>Slot: Acquire endpoint
    Slot->>Slot: Connect next generation
```

For an incident, first check whether the endpoint has a warm connection. If `cache-state` is `warm-idle`, `bound`, or `preferred`, the cold reconnect countdown does not explain why a usable cached connection was skipped. If the cache is `absent`, check `cold-reconnect-blocked-by` and `reconnect-eligible-in-milliseconds`. Then check the operation's `recovery-trial-in-progress`, because an active trial temporarily prevents a parallel last-resort attempt. The last-resort debug message confirms only that the request claimed an open circuit. The message is logged before acquisition, so a following "Deferring the shared reconnect" message means backoff or cooldown skipped the endpoint. If no last-resort message appears, the request might have found an available endpoint, already attempted the endpoint, or found a trial in progress.

## Fencing stale reports

Requests run concurrently and can report long after the state they observed has changed. A late timeout from an old connection must not retire its replacement, and a late success from a stale trial must not promote a circuit that has reopened. The routed client fences every report with the identities that the attempt captured when it bound.

```mermaid
flowchart LR
    report["Attempt outcome report"] --> once{"First report<br/>from this binding?"}
    once -- "no" --> ignore["Ignore"]
    once -- "yes" --> gen{"Endpoint generation<br/>still current?"}
    gen -- "no" --> ignore
    gen -- "yes" --> origin{"Transport origin<br/>matches the current<br/>transport?"}
    origin -- "no or unknown" --> ignore
    origin -- "yes" --> rev{"Circuit and route<br/>revisions unchanged?"}
    rev -- "no" --> partial["Completion: commit nothing<br/>Failure: keep evidence and<br/>connection effects, skip<br/>the circuit change"]
    rev -- "yes" --> apply["Apply route, circuit,<br/>evidence, and connection effects"]
```

The fences use these identities:

- **Report fence:** Each `BoundEndpoint` claims at most one terminal report, while intermediate challenges only release active trial admission. Later terminal reports, including the automatic report from a dropped `FailureObservation`, have no effect, and an ignored pre-session deadline leaves any active trial permit intact for normal drop cleanup.
- **Connection generation:** [`EndpointSlot::invalidate_failure`](../../libraries/tacacsrs_networking/src/routed/outcome.rs) and `complete_request` act only when the endpoint's generation still matches the attempt's generation. When the endpoint detaches a failed generation, it records that generation in `failed_generation`. Later reports and completions from that generation are then stale, even before a replacement connection exists, and no separate trial-failure transition can bypass the generation check. The connector's `close` call separately stops the detached connection from admitting new sessions.
- **Transport origin:** A [`TransportObservation`](../../libraries/tacacsrs_networking/src/transport_observation.rs) proves which physical transport carried the attempt and whether the attempt reached `TransportPhase::Session`. A session or trial failure applies only when its origin is the current transport. A setup failure applies only when no connection is cached. A cached failure applies only when its recorded source matches. A report without an observed origin is ignored.
- **Failure publication:** The connection driver records a transport failure on its client before it disables new sessions or wakes the sessions that waited on it. Any caller that observes the failure therefore also observes the marker. A client starts a replacement transport only through a check that holds the epoch lock, and that check refuses while the current transport has a recorded failure. Without both rules, a caller that saw the failure first could start a replacement, advance the epoch, and make the real failure look stale, so the endpoint would reconnect without failover or backoff.
- **Catalog authority and revisions:** Circuit transitions and route commits compare the revision that the attempt observed with the current revision within the same owner, never comparing route revisions across different catalogs. Closing a recovery trial returns the exact closed circuit revision, and each affected route rechecks both the endpoint generation and that closed revision under its route lock before applying provisional rejections or promoting the endpoint. Only the exact current published catalog can commit provisional request rejections into shared circuits. A stale failure on a current connection can still record connection evidence or detach a failed generation, but it cannot reopen a circuit whose revision has changed, and a fenced or ignored report releases any active trial admission on drop without restarting `opened_at`.

Outcome transitions pin the publication `RwLock` first, then acquire either `EndpointSlot` state followed by the transport origin for failures, or the transport origin trackers in address order followed by route and request state for completions. Neither `finish_failure` nor `schedule_unused` runs until the publication read guard has been dropped, so settlement never re-enters `publication`. The module documentation in [`outcome.rs`](../../libraries/tacacsrs_networking/src/routed/outcome.rs) records this lock order.

## Diagnostics

The routing diagnostics expose the state on this page without changing it. [`RoutedClient::endpoint_diagnostics`](../../libraries/tacacsrs_networking/src/routed/diagnostics.rs) samples each endpoint in catalog order. It never connects, claims a trial, renews a timer, or changes readiness. Countdown values use the monotonic clock and round up, and diagnostics omit fields that do not apply. The agent publishes the snapshot under `connection-policy` in `tacacsrs-agent-health statistics`. The [health client README](../../executables/tacacsrs_agent_health/README.md#understanding-connection-and-recovery-policy) defines each field.

| Question | Diagnostic field |
| --- | --- |
| Which server does an operation use? | Operation `preferred` |
| Why does an operation avoid a connected server? | Operation `on-hold`, `recovery-eligible-in-milliseconds`, and `recovery-trial-in-progress` |
| What evidence has an operation produced? | Operation `recent-failure`, `recent-failure-age-milliseconds`, and `failure-evidence-expires-in-milliseconds` |
| Is the connection kept, used, idle, or draining? | `cache-state`, `bindings`, and `idle-evict-in-milliseconds` |
| Why is the endpoint not reconnecting? | `cold-reconnect-allowed`, `cold-reconnect-blocked-by`, and `reconnect-eligible-in-milliseconds` |
| Did aggregate failure retire the connection? | `refresh-required`, `replacement-eligible-in-milliseconds`, `last-retirement-reason`, and `last-retired-generation` |
| Is the endpoint serving successfully? | `last-completed-operation` and `last-completed-result-age-milliseconds` |

## Invariants

The following invariants hold for every change to the routed client. The [routed client tests](../../libraries/tacacsrs_networking/src/routed/client/tests.rs) and [upstream manager tests](../../libraries/tacacsrs_agent/src/upstream/manager/tests.rs) check them, and the [routing contracts](../spec/routing-contracts.md) list the evidence.

1. A busy probe does not consume an attempt. A detached setup cancelled before transmission can rebind. A shared socket failure with proven non-delivery can release its endpoint exclusion once for scheduled retry. A server that returned `ERROR` remains excluded for that request.
2. A completed alternative can commit provisional rejections. Capacity spillover and an isolated closed-circuit `ERROR` do not by themselves commit a fallback preference.
3. An operation's route and circuits do not change because of another operation's `ERROR` replies or timeouts. Only transport failure and aggregate failure affect every operation on an endpoint.
4. Each pool has at most one cached client. Compatible entries can share that client and its independently negotiated sockets.
5. Requests during reconnect backoff or refresh cooldown skip the endpoint and do not extend the wait.
6. Each circuit admits at most one recovery or last-resort trial at a time.
7. A report affects only the connection generation and transport origin that the attempt captured.
8. A retired connection never admits a new session.
9. An unused connection stays cached for at most the idle timeout. A preferred or bound connection is never evicted for idleness.
10. Reading diagnostics never changes routing, timers, trials, connections, or readiness.

## Extending the routed client

Keep new behavior inside the owner that already holds the related state. Route and circuit changes belong in [`outcome.rs`](../../libraries/tacacsrs_networking/src/routed/outcome.rs) and [`circuit.rs`](../../libraries/tacacsrs_networking/src/routed/circuit.rs). Connection ownership, leases, and eviction belong in [`endpoint.rs`](../../libraries/tacacsrs_networking/src/routed/endpoint.rs). Evidence and reconnect timing belong in [`health.rs`](../../libraries/tacacsrs_networking/src/routed/health.rs). Background tasks belong in [`lifecycle.rs`](../../libraries/tacacsrs_networking/src/routed/lifecycle.rs). If a change adds a new outcome kind, add a row to the outcome classification table, a fence for stale reports, a diagnostic field when operators need to see the result, and a contract with tests.

A custom [`EndpointConnector`](../../libraries/tacacsrs_networking/src/routed/connector.rs) must support the fencing model. Its `start_attempt` must return an [`EndpointAttempt`](../../libraries/tacacsrs_networking/src/routed/attempt.rs) whose transport origin identifies the physical transport that carried the session. Its `transport_failure_origin` must report a failure only for the transport that failed. Its `shared_transport_epoch` must change when a new physical transport replaces a shared one. Its `close` must stop new sessions immediately, and its `retire` must let existing sessions finish. A connector that reports an origin it cannot prove causes routing to ignore the report rather than act on the wrong connection.
