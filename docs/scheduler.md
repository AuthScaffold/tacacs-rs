# Upstream scheduling and congestion control

The upstream scheduler tries to complete client requests within their deadlines while keeping local waiting work, open pooled connections, and unanswered requests under control. It can use spare capacity, open another connection during a burst, prefer a faster connection, and reduce outstanding work when latency suggests congestion.

This chapter explains those decisions from a request's point of view. You do not need prior knowledge of scheduling algorithms. If you are investigating an incident, start with [reading the diagnostics](#reading-the-diagnostics), then use the [troubleshooting table](#troubleshooting).

The complete admission path described here belongs to `tacacsrs-agentd`: its Client API and raw TACACS+ proxy share operation budgets and packet rate limiters. The networking library supplies connection selection, wire scheduling, and congestion control. A direct library client or `tacon` in direct mode uses the networking layer without automatically receiving the agent's admission and rate policies.

Authentication checks identity, authorization checks permission, and accounting records activity. These operations travel over a Transmission Control Protocol (TCP) connection, optionally protected by Transport Layer Security (TLS). References to the **wire** below mean this upstream transport, as distinct from work still waiting locally.

## The mental model

Think of three separate decisions: **may this request wait, which connection can serve it, and may its next packet be written now?** Different resources answer each question.

| Term | Meaning | When the resource is released |
| --- | --- | --- |
| Admission queue slot | Room for a request waiting on rate pacing, setup, routing recovery, or upstream capacity | The request progresses, is rejected, expires, or is cancelled |
| Rate token | Permission to pass a configured packet-rate limiter | Tokens replenish with time; a fast reply does not replenish them |
| Pool connection permit | Permission to establish and retain one physical single-connect pool socket | The transport closes, including after draining |
| Reply credit | Room for one request whose reply has not arrived | A valid matching reply arrives, or the socket closes |
| Conversation | One TACACS+ session ID, possibly spanning several authentication packets | The conversation finishes or is abandoned |
| Congestion window, or CWND | The current allowance for new-session outstanding work on one pooled connection | This is an adjustable limit, rather than a resource held by one caller |

A conversation and an outstanding request are particularly easy to confuse. After the server sends `GETPASS`, the login conversation remains open while the user enters a password. The reply credit used by the preceding request has already been released. The next `CONTINUE` needs a new credit on the same connection.

### A request's path

Each operation has two first-in, first-out (FIFO) queues: one for new requests and one for safe retries. The Client API and the raw proxy share these six queues. A single scheduler pulls work from them when a server can accept it. If a server disconnects, waiting requests stay in place. Only work already assigned to a connection needs a delivery decision.

```mermaid
flowchart TD
    Client["Client API and raw proxy"] --> Auth["Authentication: normal"]
    Client --> Author["Authorization: normal"]
    Client --> Acct["Accounting: normal"]
    Retry["Safe retry"] --> RA["Authentication: retry"]
    Retry --> RZ["Authorization: retry"]
    Retry --> RC["Accounting: retry"]
    Auth --> A["Authentication candidate"]
    RA --> A
    Author --> Z["Authorization candidate"]
    RZ --> Z
    Acct --> C1["Accounting candidate"]
    RC --> C1
    A --> Scheduler["Weighted scheduler"]
    Z --> Scheduler
    C1 --> Scheduler
    Rates["Operation and aggregate tokens"] --> Scheduler
    Scheduler --> Preferred["Preferred server"]
    Scheduler -->|Preferred pool busy| Backup["Next eligible server"]
    Preferred --> A["Connection 1"]
    Preferred --> B["Connection 2"]
    Backup --> C["Connection 1"]
    A --> Reply["Validate reply"]
    B --> Reply
    C --> Reply
    Reply -. "Credit available" .-> Scheduler
    Reply --> Result["Return result or continue on the same connection"]
```

The writer pulls a packet only when its lane is eligible. It does not write an unlimited backlog into TCP or TLS buffers and then discover that the server cannot keep up. A reply wakes eligible waiting work; tasks sleep on notifications or timers while nothing can progress.

## Admission: keeping waiting work bounded

Authentication, authorization, and accounting each have a `max-queued-requests` budget, shared by IPC and proxy traffic. The default is 256 waiting requests per operation, shared between its normal and retry queues. This bounds requests waiting inside the agent; it does not reserve 256 requests of service capacity on the server.

With a positive limit, each initial request takes a queue place on arrival. If all places are occupied, the agent rejects the request immediately. This includes requests the proxy has accepted but whose tasks have not started yet. For example, with a limit of two, the first two arrivals own both places even if the runtime polls the second task first.

The scheduler checks the first live request in each queue. A ready retry takes precedence over new work of the same operation. If the retry cannot proceed, the scheduler considers the normal queue head instead. The scheduler never rotates a blocked request to the back or searches for a younger request that fits. Starting a transport connection or reserving a session changes the waiting charge from `queued` to `active` and wakes the next arrival.

For example, suppose the first authorization retry can use only server B, which is busy. The second retry could use server C, but must wait behind the first. A new authorization request can use C immediately. This deliberate head-of-line blocking keeps the selection work independent of queue depth.

Each request keeps its original end-to-end deadline across retries. The scheduler discards expired entries as they reach the front. Cancelling a request releases its place immediately without searching the queue. If no server supports the operation or all remaining servers are unavailable, for example during reconnect backoff, the agent can fail immediately instead of waiting for the deadline. A busy pool or a connection still being established can become ready, so those requests may wait.

The agent checks eligible servers in preference order. If a pool has no free reply credits or is negotiating single-connect, the agent checks the next server immediately, even when the global queue has space. A busy server remains eligible for later requests. Using a backup for capacity does not by itself change the preferred server.

If all eligible pools are busy, the request keeps its place in the global operation queue. The next capacity change wakes the queue head to check the servers again in preference order. For example, if the backup replies while the primary is still busy, the backup can take the next request. The agent does not have to move a backlog from one server to another.

With `max-queued-requests = 0`, a request needs an immediate dispatch turn. It can start a connection if it obtains a setup permit, or use an alternate if the preferred pool is busy. Selecting an alternate before transmission is not a replay, so this also works with deferred failover. If the turn, the rate allowance, or all eligible pools require a wait, the agent returns overload. A pool that has started a preflight can still finish it for the next request.

Packet rate and concurrency are independent controls. A token bucket allows a burst of up to one second's configured rate, then paces further admissions. The default per-operation rates are 128 packets/s for authentication, 256 for authorization, and 512 for accounting; the shared upstream rate is 512 packets/s. Passing one limiter does not bypass the other. If the next tokens cannot arrive before the deadline, the agent rejects the request as overloaded (`ADMISSION_RATE_LIMITED`). This early rejection does not increment `wait-expiries`. An actual deadline expiry reports `REQUEST_DEADLINE_ELAPSED`.

The scheduler checks the operation and aggregate buckets before it looks for a connection. It charges both buckets together when it obtains a session, reserves a pooled socket for setup, or selects dedicated setup. A check that finds all pools busy consumes neither token. Other operations can use the available allowance immediately. A later transport failure does not refund the charge.

Local rate pacing uses the captured caller deadline. It does not use the preferred server's connection timeout: an initial request has not selected a server yet, and an interactive continuation may be pinned to another server. Once rate pacing completes, its stage deadline no longer contributes to wait-expiry diagnostics.

For example, if local pacing consumes 26 seconds of a 30-second request budget, the caller has four seconds left. A server configured for five seconds still has its own five-second timeout. The caller stops waiting after four seconds, but that expiry does not open the server's circuit. The same rule applies after pacing an interactive continuation.

Before binding, an endpoint may need a configured accounting WATCHDOG preflight. The pool owns that setup and publishes the result even if the initiating request uses a backup or is cancelled. Other requests can check another eligible server while setup runs. Waiting for an available pool consumes the caller's time, and the pool's preflight has its own connection timeout.

After binding, connection setup, writer delays, and the reply share one best-effort timeout. If setup takes 4.6 seconds of a five-second timeout, the reply has about 0.4 seconds left. Sending does not restart the timer. If the caller's deadline expires first during the attempt, look for `ingress.deadline.elapsed` and `ingress.deadline.summary`. These events identify the selected server without reporting a server failure or successful failover. They do not establish whether the request reached the server.

These limiters pace agent request admissions and continuation turns. An admitted request can make an internal safe retry without a new admission, and connection setup can generate preflight traffic. Treat the configured rates as admission controls, not a strict count of every packet written during retries, handshakes, or probes.

Increasing queue capacity can absorb a short burst. It cannot increase server throughput. Under sustained overload, a larger queue often means clients wait longer before failing.

### Sharing turns fairly

The agent uses **smooth weighted round-robin** to choose among authentication, authorization, and accounting with default weights `4:2:1`. Every initial request takes a turn, even when a warm socket has free capacity. If the selected request needs to wait, the scheduler can immediately try another operation. It advances the weights only when it grants capacity.

For example, suppose authentication and authorization share server A, while accounting can also use server B. When A has no free credits, the scheduler can dispatch accounting to B. Authentication and authorization keep their relative positions in the weighted rotation while they wait. Otherwise, each accounting dispatch could restart the rotation and leave authorization waiting indefinitely.

The agent reserves a session on a ready connection or obtains a setup permit for a new pooled connection. The pool manages the dial and single-connect negotiation. A request that finds negotiation in progress can use another server. The scheduler does not wait for a network reply before considering other work.

Direct library clients have no agent scheduler. They use a local weighted queue when competing for a pooled connection. An agent request with a grant uses its reserved session or socket directly, without joining that queue.

If all three lanes remain busy, those weights aim to give authentication four selection opportunities for every two authorization opportunities and one accounting opportunity. The scheduler distributes the opportunities rather than sending four authentication requests as a mandatory batch. If only accounting has work, accounting can use all available opportunities: it is not restricted to one seventh of the capacity.

Weights control selection opportunities, not guaranteed completion rates or response times. A safe retry joins the tail of its operation's retry queue, competes for another weighted dispatch opportunity, and keeps the original rate charge. A pinned authentication continuation uses its existing connection and observes both rate limits without joining either queue. This lets a login finish even when new requests are waiting for capacity.

## Single-connect and dedicated mode

With single-connect enabled, the first request on a connection negotiates whether multiple TACACS+ sessions may share it. Other callers wait for the initial capability decision. Every additional pooled socket negotiates its own first request and reply.

The default `tacacsrs:max-connections = 4` bounds pooled sockets. The agent shares one budget across single-connect entries with the same configured host, port, and local binding constraints, using the lowest configured limit among those entries. A dedicated-only entry neither limits a pool nor reports its usage. Renaming an entry preserves that budget; changing its destination or routing context selects a different budget. DNS case differences are ignored, while absolute and search-relative names remain distinct because a resolver can append a search suffix to a relative name. DNS aliases are not resolved to discover whether they reach the same server.

The routing context consists of the requested source address or interface, egress interface, and VRF. Strict and best-effort failure policies share a budget when those constraints match. A best-effort connection that relaxes an unavailable constraint retains its original configured budget; the agent does not infer a new destination identity from the fallback route.

Configuration entries must have unique names, but they may share an address and port. Entries for the same address through different routing constraints have separate budgets.

### When two routes share a destination

The agent compares the materialized server settings, including credentials, transport, binding policy, timeout, and window settings. If only the name, eligible operations, or destination cap differ, the routes can share one pool. Each route keeps its own operation circuits, including across a cap-only reload. A transport failure affects every route on that pool. Aggregate failure checks consider all operations served by the pool, even if different names serve different operations. When inspecting statistics, do not add together rows with the same counter epoch: they describe the same activity.

When creating the pooled client, the agent checks whether any compatible entry supports accounting before deciding whether to run a configured WATCHDOG preflight. A reload does not repeat connection preflight on an already established client. New sockets record the first configured name of the pool at dial time. Existing sockets keep their original name for the whole connection so an operator can match establishment and closure events after a rename.

```mermaid
flowchart TD
    A[Authentication route] --> P[Shared connection pool]
    B[Accounting route] --> P
    C[Route with different credentials] --> Q[Separate connection pool]
    P --> D[Destination socket permits]
    Q --> D
    D --> S1[Socket 1: independent window]
    D --> S2[Socket 2: independent window]
```

For example, with a cap of one, accounting can use a compatible connection while a login waits at a password prompt. A name-only reload can reuse that connection too. A route with different credentials cannot use it. When that route needs a permit, the coordinator first looks for an idle socket. If all eligible sockets are busy, it can pause new sessions on one confirmed socket and let existing exchanges finish. A paused socket reports an effective window of zero and is excluded from ranking. If a different socket becomes idle first, the coordinator can retire that socket instead. The permit becomes available only when the transport releases it.

If the waiting request is cancelled, expires, or finds that its own pool has recovered, the coordinator lifts the pause and releases the request's position in the destination queue. Waiting for a window on a recovered pool does not reserve the next socket for that pool.

If requests expire during this handoff, check for parked prompts and entries with incompatible settings before raising the cap. A long-lived prompt can keep the only socket occupied. The agent cannot move the prompt to a different server or exceed the limit. It keeps the remaining window available to compatible traffic while the prompt waits for input, even if another pool repeatedly asks for a socket. When a paused socket receives a challenge, the coordinator checks other sockets. When the prompt ends, the coordinator can try that socket again even if other exchanges remain active.

Establishing and draining pool sockets retain permits, so removing a socket from the selectable pool does not immediately make its permit reusable. This accounting continues across reloads and overlapping generations. Each connection still has its own in-flight window and latency controller. Two connections with 48 ordinary request credits each provide up to 96 ordinary credits in total; throughput still depends on latency, upstream capacity, and the agent's shared rate limits.

Sharing this socket budget does not merge connection owners or credentials. Separate entries can compete for the same socket capacity. Use one entry for compatible operation types when separate connection policies are not needed.

If single-connect is disabled or the server declines it, dedicated mode opens a connection for each conversation when the caller is ready. Dedicated requests do not wait behind the single-connect pool's four-connection cap. Agent rate limits, deadlines, local ingress limits, and operating-system resources still apply. A dedicated login waiting for a password retains its socket until that conversation finishes or expires.

The first negotiating socket releases its pooled permit as soon as a validated reply declines single-connect. The socket stays open for its initiating conversation, but a new client generation can use the released pooled capacity to negotiate independently. Closing that dedicated socket later does not release the permit a second time.

A socket opened directly in dedicated mode does not negotiate single-connect. Its negotiated `single-connect` diagnostic remains absent, rather than reporting that the server declined a capability the client never requested.

These are different resource profiles. A low pooled connection count is normal for single-connect; more than four dedicated sockets is also normal. Always check `configured-single-connect` and each connection's negotiated `single-connect` before diagnosing a connection-count problem.

## Reply credits and authentication progress

With the default per-connection hard limit of 56, ordinary new-session work has a maximum window of 48, leaving 8 credits of headroom for pinned authentication continuations. Adaptive control can reduce the ordinary window further. Other configured limits reserve a proportionally bounded continuation allowance.

A continuation is **pinned** because its server-side conversation state belongs to the connection that carried the initial request.

```mermaid
flowchart LR
    Start["New-session packet"] --> Initial["Initial lane"]
    Continue["Pinned CONTINUE"] --> Express["Express lane"]
    Abort["ABORT"] --> Express
    Express -- "Examined first" --> Driver["Connection writer"]
    Initial -- "When new-session window allows" --> Driver
    Driver --> Socket["TCP or TLS socket"]
```

The express lane lets `CONTINUE` use the reserved headroom even while new requests are waiting. It still needs space below the total unanswered-request limit. An `ABORT` expects no reply and consumes no reply credit. Separate internal queues let the writer select an eligible `ABORT` without scanning the blocked continuation backlog on each wakeup. Eligible express packets retain their arrival order, and blocked continuations keep their order when capacity returns. Express scheduling cannot interrupt a frame already being written or guarantee that a server will read the socket.

Pinned continuation turns bypass the initial-request queue-cap check, but ordinary `CONTINUE` packets still pass packet rate limits. A validated `ABORT` bypasses rate admission so it can cancel upstream work promptly. Packet and body-size validation, session limits, and bounded writes still apply. The proxy never sends a reply to a validated `ABORT`, including when local validation rejects its body size or the upstream write fails. The conversation stays on its original connection; it cannot move to another backend halfway through a login.

An ABORT for an unknown or already-expired session is discarded before new-request admission and does not create a second logical request. On a live prompt the proxy verifies the expected sequence before granting the no-reply exception. A wrong-sequence continuation with the ABORT bit set fails validation and receives a local ERROR when sequence space permits. A valid ABORT clears the pending reply before admission or writing, so a later error cannot generate a fallback reply.

Oversized frames are rejected before admission, routing, or upstream scheduling. For a possible authentication continuation, the proxy reads and, if necessary, deobfuscates only its five-byte fixed prefix to distinguish ABORT from an ordinary continuation. A declared body longer than 131,075 bytes cannot be a valid continuation because its two variable-length fields each have a 16-bit length; the proxy rejects that header without waiting for a prefix. It sends ERROR for other oversized requests when session ownership permits a reply, but sends no reply for ABORT. The remaining body stays unread and the connection closes. Prefix inspection uses the existing frame-read deadline.

The size limit still applies to ABORT. An oversized ABORT is not forwarded, so the upstream server may retain its own session until expiry. The rejection rollup counts the size violation, while the local request counter records cancellation of the live login. These measurements describe different events.

After an oversized header, the proxy stops reading new requests and ends parked prompts because it cannot reach the next frame safely. It keeps writing sibling replies while inspecting the prefix. Even if the prefix is incomplete, other accepted exchanges can finish within their existing deadlines before the connection closes. If a challenge is still queued when input stops, the writer sends a local ERROR instead of asking for input it cannot read. The replacement uses the challenge's validated even sequence number and a fixed ASCII message. The proxy releases the conversation without generating an upstream ABORT. A failed downstream write can still prevent delivery. For other framing errors, the proxy cancels unclaimed exchanges and lets an already started reply finish within its deadline.

### One login, multiple uses of a credit

In this sequence, the prompt wait occupies neither an unanswered-request credit nor an active upstream turn.

```mermaid
sequenceDiagram
    participant U as User or downstream client
    participant A as Agent
    participant S as Upstream server
    U->>A: Authentication START
    Note over A: Claim one reply credit
    A->>S: START
    S-->>A: GETPASS
    Note over A: Release the reply credit
    A-->>U: Password prompt
    Note over U,A: Conversation stays open while input is awaited
    U->>A: CONTINUE
    Note over A: Pass rate limits and claim a continuation credit
    A->>S: CONTINUE on the same connection
    S-->>A: PASS or FAIL
    Note over A: Release credit and complete conversation
    A-->>U: Result
```

This is why 80 parked upstream login conversations can coexist with accounting traffic even when the wire window is smaller than 80. Separately, the agent's downstream proxy defaults to at most 64 sessions on each downstream connection through `max-proxy-sessions-per-connection`. That downstream admission policy is not an upstream server limit.

### The client window is not a server queue measurement

The client counts requests awaiting replies. A server can have separate work queues, delayed replies, output buffers, and conversations waiting for client input. The client cannot read those counts from ordinary TACACS+ replies.

For example, the investigated tac_plus-ng revision limits queued output and delayed replies to 64 packets per queue. That does not imply a universal limit of 64 open sessions or client requests in flight. See [client wire windows and server queues](design/upstream-routing.md#client-wire-window-and-server-queues) for the source reference and the limits of the synthetic tests.

## How the window adapts to latency

A fixed window already provides useful behavior: claim a credit for a request and release the credit on its reply. The harder question is how large that window should be.

For a steady workload, a useful approximation is:

```text
required outstanding requests = target requests/second × average request/reply time in seconds
```

For example, a target of 1,000 requests/s needs about 10 outstanding requests at 10 ms latency, but about 100 at 100 ms latency. Conversely, 48 new-session credits at 100 ms give an idealized ceiling near 480 requests/s on one connection. These examples assume the server can sustain that throughput; rate limits, processing limits, jitter, and failures can lower it.

High latency by itself is not a reason to reduce concurrency. A longer network path may need more outstanding requests to keep throughput up. When the server is saturated, however, additional requests can increase waiting without increasing completions. The adaptive controller tries to distinguish these cases using observed response timing and completions.

### What the controller measures

**Round-trip time (RTT)** here is measured from the writer's request-dispatch timestamp until a matching reply is processed. It includes local write delay, network travel, upstream processing, and reply handling. It is not a measurement of network propagation alone.

Each pooled connection tracks a **smoothed RTT**, an exponentially weighted moving average (EWMA), for connection ranking. Ordinary updates give the latest sample one eighth of the weight. Adaptive control also keeps a low-occupancy baseline estimate and groups replies into cohorts before changing the window. Validated late replies from orphaned requests still update the connection's latency ranking.

The adaptive controller starts at the configured new-session ceiling, normally 48. It can grow toward that ceiling when the window is used without significant latency inflation. When response times grow relative to its baseline, it estimates useful concurrency from completion rate and baseline latency, then reduces the window gradually. The ordinary minimum is four credits, or the configured new-session ceiling if that ceiling is smaller.

```mermaid
flowchart TD
    Reply["Matching reply arrives"] --> Sample["Update timing and completion observations"]
    Sample --> Probe{"Baseline sampling needed?"}
    Probe -- "Yes" --> Drain["Temporarily reduce new-session window"]
    Drain --> Restore["Measure qualifying replies or reach probe deadline"]
    Restore --> Window["Restore saved window"]
    Probe -- "No" --> Cohort["Evaluate a cohort of replies"]
    Cohort --> Trend{"Latency inflated above baseline?"}
    Trend -- "No, and window is used" --> Grow["Grow toward configured ceiling"]
    Trend -- "Yes" --> Reduce["Adjust toward estimated useful concurrency"]
    Reduce --> Recheck["Recheck latency after reducing concurrency"]
    Recheck --> Window
    Grow --> Window
```

Latency thresholds are heuristics, not proof of server saturation. The controller tolerates small changes using both an absolute noise allowance and a relative comparison. It also checks whether latency remains elevated after a significant window reduction; a sufficiently uniform, persistent increase can justify updating the baseline instead of repeatedly shrinking the window.

### Why the window sometimes falls to two

Sustained load can prevent the client from observing a relatively uncongested response. After roughly 10 seconds without a qualifying low-occupancy sample, the controller can enter `ProbeRtt`: it temporarily limits new-session wire dispatch to two credits and seeks samples sent with at most two requests outstanding.

The probe lasts up to three times the estimated baseline, bounded to 50–250 ms. It ends after enough qualifying samples or when the deadline expires; the writer can observe that deadline even without a new reply and wake a capacity waiter when the window recovers. The controller restores the saved window afterward, and also restores it if the connection becomes idle during a probe. New session admission uses the reduced window. Pool packing alone uses the saved window during this short interval so the probe does not look like a reason to open more sockets.

**A smaller window does not revoke an existing reservation.** Suppose two packets are awaiting replies and a third request has already reserved a session. If the window drops to two before the third packet is written, the writer holds that packet until a reply frees capacity or the window grows. The third request remains `active`, counts against the socket's committed load, and keeps its original deadline. It does not rejoin the ingress queue or spill solely because the window shrank. A fourth request without a reservation must use the smaller window and the normal queue or spillover rules. This distinction also applies with `max-queued-requests = 0`.

This measurement interval can delay initial requests or cause local queue rejection even when the upstream server is healthy. That is a tradeoff of adaptive probing, not evidence of upstream failure. A bounded queue can absorb some of the interval; it cannot guarantee admission during every burst. Use fixed mode when comparing this latency cost with the benefit of adaptation. Admitting extra sessions into an uncounted writer queue would defeat the admission limit.

This is **BBR-inspired application-level probing**, not a full implementation of BBR, the TCP congestion-control algorithm. TCP still has its own congestion control underneath the TACACS+ scheduler. A probe may fail to obtain useful low-occupancy samples, and increased RTT can have causes other than queueing on this socket.

Probe timing and comparison factors are implementation details. They are not separate configuration fields that an operator needs to tune.

### Fixed mode

`tacacsrs:congestion-control = "fixed"` keeps the ordinary request window at its configured ceiling and disables adaptive window reductions and `ProbeRtt`. It retains reply-credit accounting, continuation headroom, connection pooling, latency-based connection selection, and failure handling.

Fixed mode is useful as a controlled comparison when investigating whether adaptive tuning improves a workload. It is not an override for the configured hard limit, and it does not disable the agent's rate limits.

## Choosing connections behind a VIP

A configured upstream address may be a virtual IP address (VIP) for several backend servers. A new connection may reach a different backend, but the load balancer can also choose the same backend again. The scheduler ranks connections by observed behavior; it does not discover backend identities or assume one connection per node.

A **sibling connection** is another pooled socket to the same configured upstream endpoint. Adding a sibling changes the connection pool; selecting a different configured endpoint is a routing or failover decision.

An unmeasured sibling accepts one discovery session. While that session is negotiating single-connect, the socket cannot admit further sessions. A slow backend therefore cannot receive a batch of new sessions based on an assumed RTT before its first validated reply supplies a timing sample.

After single-connect is available, the pool selects an eligible connection as follows:

1. Give a newly opened, unused socket a real request so it can negotiate capability and obtain its first timing sample.
2. Prefer low-latency sockets with room below their packing threshold.
3. For overflow, compare `smoothed RTT × (current load + 1)` among sockets with available capacity. A lower score suggests a shorter wait.

The **fast band** includes measured RTTs up to `1.25 × the lowest measured RTT + 2 ms`. The packing threshold is approximately 75% of the usable new-session window. Current load includes unanswered live requests and locally committed work; a prompt waiting for downstream input does not contribute new-request load.

```mermaid
flowchart LR
    Requests["New requests"] --> Pool["One configured VIP pool"]
    Pool -- "Prefer while capacity remains" --> Fast["Connection B: lower measured RTT"]
    Pool -- "Use when its delay score is competitive" --> Slow["Connection A: higher measured RTT"]
    Pool -- "Discover under pressure, within cap" --> New["New connection C"]
    Slow -. "Retire when idle and safe" .-> Close["Close socket"]
```

The pool can request another socket when fast-band connections reach their packing threshold. A lone congestion-clamped socket under load, or a lone socket with substantial orphan pressure, can also trigger scale-out. One pooled setup runs at a time per client, shared by initial, replacement, and scale-out attempts. If the old socket fails while a sibling is being prepared, callers wait for that existing attempt instead of starting a competing replacement. Connection permits and cooldowns still restrict growth. A new connection uses real traffic for discovery, rather than sending a separate synthetic latency probe.

A socket whose orphaned requests exhaust its usable window cannot count as spare capacity and prevent scale-out. A temporary latency probe is different: its reduced window can suppress unnecessary growth while the socket measures response time.

During scale-in, a periodic check retains the fastest measured viable connection and retires slower or extra sockets that have been idle for at least 15 seconds. Once started by scale-out, the maintenance task remains active until client shutdown, including intervals when only one socket remains. This avoids losing maintenance when a new sibling appears during a pruning pass. Checks run approximately every five seconds, so closure is not promised at exactly 15 seconds. A live conversation, active write, or unanswered request prevents idle scale-in.

Connection RTT reflects the work carried on that socket as well as the backend. Authentication dependencies and deliberate server delays can affect it. The implementation has selective outlier handling, but ranking remains an estimate; a slower sample is not proof that a particular backend is unhealthy.

## Timeouts, cancellation, and orphaned requests

Before transmission, cancellation can remove a queued packet without leaving work at the server. After the writer has started an exchange, the client may no longer know whether the server processed it. Dropping the caller cannot recall that request.

An **orphan** is an unanswered transmitted request whose caller has gone away. The connection retains its reply credit and session ID until a matching late reply arrives or the connection closes. This prevents a second wave of requests from reusing credits still occupied by the first wave.

Orphans count against the adaptive window and connection-ranking load as well as the configured hard limit. For example, if the adaptive window is eight and all eight requests become orphans, cancellation does not admit eight more requests. New initial packets wait for replies or another usable connection. The same accounting applies during the two-request latency probe; a smaller target does not cancel requests that are already on the wire.

```mermaid
stateDiagram-v2
    [*] --> Queued
    Queued --> Unsent: Cancel or expire before writer claims packet
    Queued --> AwaitingReply: Writer claims credit
    AwaitingReply --> Replied: Matching reply
    AwaitingReply --> Orphan: Caller cancels or expires
    Orphan --> Released: Late reply
    Orphan --> Released: Socket closes
    AwaitingReply --> Released: Socket closes; outcome may be unknown
    Unsent --> [*]
    Replied --> [*]
    Released --> [*]
```

The claim happens before the asynchronous write, so an unknown outcome is conservative: it does not certify that the server received the request. It means the client lacks sufficient evidence to replay it safely.

### Rotation and stalled transports

Once orphans consume at least 75% of the configured new-session window and have aged for at least one second, the connection can become eligible for graceful rotation. Rotation removes it from new-session selection while allowing live conversations to drain.

The last usable socket keeps its live conversations and remaining wire headroom until a sibling is actually published. New arrivals request a sibling under orphan pressure even below the normal packing threshold. Concurrent rotations recheck membership under the pool lock so they cannot each remove what they thought was a non-final usable socket.

Silence with a small number of orphans does not by itself terminate a live password prompt. A separate orphan timeout becomes eligible when no live conversations remain or orphans exhaust new-session capacity. If that timeout expires, the connection closes and any remaining conversations fail. A stalled write has its own timeout. Look for `write-error` and a send timeout when the client cannot finish writing, and `no-response` when the client is waiting for a reply.

These timeout durations are derived from twice the prepared endpoint connection timeout, bounded to 2–30 seconds; when no connection timeout is supplied, the fallback is 15 seconds. They are implementation values, not an additional configurable prompt deadline.

### What may be retried

| Outcome | Meaning | Retry behavior |
| --- | --- | --- |
| Local queue full | The agent has no room for the required wait | Reject before rate admission, or try another eligible server for already admitted, unsent work |
| Proven `NotSent` | No request transmission occurred | A safe retry may use a healthy sibling or another endpoint, subject to the retry path and remaining deadline |
| Valid server `ERROR` | The server reported that it could not complete the operation | The configured failover strategy decides whether to try another endpoint |
| `OutcomeUnknown` or invalid upstream reply | The server may have acted on the request | Do not replay automatically |
| Valid `FAIL` or another policy denial | The server made a policy decision | Return the denial; investigate policy rather than scheduler capacity |

Do not manually replay accounting or authentication requests with unknown outcomes solely because the agent timed out. Check upstream audit or transaction evidence first; repetition can duplicate accounting records or affect authentication lockout state.

If a server returns a validated `ERROR` and a later attempt cannot obtain capacity before sending, the caller receives the saved server reply. The refused wait still contributes to `wire-wait-refusals`, but it does not turn the original operation into a local queue rejection or a `NotSent` result.

## Connection failures and recovery

Pool growth and endpoint recovery use different backoffs. A failed extra connection need not invalidate healthy siblings. Rejected scale-out dials, early failures of new sockets, and abrupt incumbent losses correlated with scale-out can reduce the effective scale-out connection allowance for about 30 seconds. This is a connection-cap heuristic, not proof that the server or VIP has a particular connection limit. Clean idle EOF alone does not trigger that clamp.

After a clamp expires, a later failure computes a new allowance from current evidence instead of extending the expired lower limit. Failure attribution is also separate from clamp maintenance: if the last usable socket fails while a sibling dial is pending, a subsequent failure of that dial records an endpoint transport failure even if the maintenance task already processed the clamp signal.

The clamp counts surviving sockets across the whole destination budget, including other entries and draining generations. A socket whose failure is correlated with growth still occupies its physical permit until close, but no longer counts as surviving capacity. This lets an already connected replacement enter the pool without treating the failed socket's eventual closure as permission for another dial.

If the ceiling is three and a different socket closes normally, the pool can grow from two sockets back to three without waiting for expiry. It cannot add a fourth during that cooldown. Dial completion rechecks deferred failures even when TCP setup succeeds but publication is refused, or the candidate dies during publication.

At the connection cap, scale-out checks return without allocating a new transport origin or waking a capacity waiter. Releasing a setup lease wakes a deferred setup owner only when one registered that wait. Scale-out and maintenance tasks register under the same closed-state lock used by shutdown, and their handles remain owned until joins complete, including when a join is cancelled and retried.

The pool registers a connection before starting its driver. The first validated reply determines whether other sessions can use the connection. If the first exchange fails or the caller cancels it, the pool still owns driver cleanup and collects the result. Shutdown includes these negotiating connections even if they never became selectable.

A connected sibling awaiting its discovery reply remains a candidate for the next request. A failure on another socket still fails that socket's affected requests and records their connection errors; it does not establish that every backend behind the VIP is unavailable. Pool isolation suppresses endpoint-wide failure action while such alternatives remain. If an unused sibling closes before carrying a request, subsequent real setup or request outcomes determine availability. This preserves failure identity without treating an untested alternative as proof of either success or failure.

If the usable transport generation fails, routed recovery controls replacement. A previously productive connection can receive an immediate replacement opportunity under the stability policy. Unproductive failures or repeated rapid failures back off from 250 ms exponentially, capped by the configured recovery interval. The one-second stability check uses established-transport age, so time spent in a slow handshake does not count as a stable connection.

| Mechanism | What waits | What to inspect |
| --- | --- | --- |
| Rate pacing | Admission through a token bucket | Operation rates, aggregate rate, `queued`, `wait-expiries` |
| Pool scale-out cooldown | Additional pooled connection attempts | `configured-max-connections`, `scale-out-max-connections`, recent connection losses |
| Cold reconnect backoff | Replacement of a failed endpoint owner | `connection-policy.cold-reconnect-blocked-by`, `reconnect-eligible-in-milliseconds` |
| Operation recovery trial | A real request testing an operation's held circuit | `routing[].on-hold`, `recovery-trial-in-progress` |
| Prompt idle timeout | Downstream authentication input | `authentication/prompt-idle-timeout-seconds` |

A valid request-level `ERROR` does not inherently close every connection. Operation-specific failures and aggregate endpoint evidence have separate rules. Read [failover behavior](agent.md#failover-behavior) and the [routing design](design/upstream-routing.md) before treating every scheduler timeout as a server-wide outage.

An authoritative server deadline can expire while a request waits for a pool window or a setup turn, before a specific transport is assigned. A request can also expire after session creation while its packet is still queued for the writer. If the writer has not claimed that packet, withdrawing it proves it was never sent. Both cases can open the affected operation's circuit with `capacity_timeout` for the recovery interval. They do not count as missing replies or aggregate transport failure evidence. A failed recovery trial restarts its cooldown. An assigned transport that stalls during setup has a separate `setup_timeout` path. Background scale-out has no caller deadline: its configured setup timeout is recorded as a server timeout.

## Configuration and reloads

The following are the principal controls. Defaults apply when the relevant configuration field is omitted. Keep per-server settings in the server's configuration source and admission settings in runtime policy; not every source profile exposes every option through a command-line flag.

| Setting | Default | Scope and purpose |
| --- | --- | --- |
| `tacacsrs:max-connections` | 4 | Per-server single-connect pool, including establishing and draining pool sockets |
| `tacacsrs:max-in-flight-per-connection` | 56 | Hard unanswered-request limit per pooled socket; configurable from 1 through 255 |
| `tacacsrs:congestion-control` | `adaptive` | Adaptive or fixed ordinary request window |
| `weight` | Authentication 4, authorization 2, accounting 1 | Relative shares of contended selection opportunities |
| `max-queued-requests` | 256 per operation | Shared waiting capacity across the agent's client-facing services |
| `max-packets-per-second` | Authentication 128, authorization 256, accounting 512 | Per-operation packet pacing |
| `max-upstream-packets-per-second` | 512 | Aggregate agent packet pacing |
| `request-timeout-seconds` | 30 per operation | Captured active request budget, including admission and retries |
| `authentication/prompt-idle-timeout-seconds` | 120 | Downstream wait for one authentication continuation |

For a controlled fixed-window comparison, change the field within an existing RFC 7951 server entry:

```json
{
  "tacacsrs:congestion-control": "fixed"
}
```

This is an entry fragment, not a complete configuration document. Preserve the server's other fields and use the source's supported reload mechanism. The [configuration chapter](configuration.md#request-admission-and-rate-limits) covers the enclosing resources and source mappings.

Runtime policy updates retain shared admission budgets, rate limiters, and weights. Reducing a queue limit preserves existing waiters and rejects additional queued work until occupancy falls. Physical pool permits remain attached to old draining sockets during replacement, so a new generation cannot assume those sockets are already closed. Reducing a committed pool cap can leave a temporary count above the new cap while old work drains; it does not retroactively remove live sockets.

A retry or reload does not renew a request's deadline. A shorter server deadline can end one attempt while caller budget remains for safe failover. In the raw proxy, prompt idle time is bounded separately and pauses the captured active execution budget until the next continuation turn.

## Reading the diagnostics

Start with a read-only snapshot. Replace `primary` with the configured server name and adjust `--endpoint` if the Client API socket uses a different path.

```bash
tacacsrs-agent-health --endpoint /run/tacacs/tacacs.sock statistics --server primary
tacacsrs-agent-health --endpoint /run/tacacs/tacacs.sock statistics --server primary --format json
```

These queries do not send upstream requests, start recovery trials, or extend timers. A server filter leaves the shared local-ingress admission rows visible. The [operational statistics guide](agent.md#operational-statistics) explains the optional statistics file and counter lifetimes.

Read changes over time rather than one isolated counter value. Record the runtime generation, counter epoch or discontinuity time, and snapshot time with each sample. Endpoint replacement can reset per-endpoint counters while manager-lifetime admission totals remain.

Connection and wire gauges describe the reported counter epoch. The shared pooled-socket usage also includes other entries and draining generations. If the current epoch shows no connected sockets but `pooled-connections-in-use` is at `shared-max-connections`, existing owners still hold the capacity. A temporary scale-out clamp is a separate ceiling: initial and replacement setup use the shared cap so an empty pool does not wait through that cooldown.

Per-server operation `requests` counts initial packets when the writer starts a transport write. A queued packet withdrawn before that boundary does not count, so an unsent handoff to a sibling does not add a second request. A write can still fail. Compare this counter with completed messages and logical ingress totals rather than treating it as proof of delivery.

| Field or group | How to interpret it |
| --- | --- |
| `tacacsrs:local-ingress.admission[].queued` | Requests charged to the operation's waiting budget |
| Admission `active` | Optimistic reservations and active work, including setup; it is not a count of packets at the server |
| `queue-full-rejections` | Local queue-cap rejections. A refused wait followed by an alternate binding failure does not also count as a queue rejection. |
| `capacity-spillovers` | Requests that selected an alternate for setup or dispatch because another pool was busy. Each request counts at most once, even if a later attempt fails. |
| `wire-wait-refusals` | Requests that could not wait for upstream capacity. A refusal remains visible even if an alternate succeeds or fails to connect. |
| `rate-limit-rejections` | Initial requests or continuations rejected because tokens could not arrive in time. Unlike `wait-expiries`, these decisions occur before the deadline. |
| `wait-expiries` | Admission or wire waits that expired; a ticket records expiry once even across retry stages |
| `connecting`, `connected` | Transport establishment and open-connection gauges for this counter epoch |
| `expected-replies` | Unanswered requests for this counter epoch; inspect its connection rows for detail |
| `connection[].wire-in-flight` | Unanswered requests on that pooled socket, including orphans |
| `connection[].orphaned-in-flight` | The orphan subset; do not add it to `wire-in-flight` again |
| `connection[].effective-window` | Current initial-request window. Zero means a destination handoff pause. Fixed and adaptive windows are always positive; an absent value means no confirmed pooled window. Orphans consume headroom. |
| `configured-max-connections` | This entry's configured pooled-socket limit |
| `shared-max-connections` | Lowest configured limit shared by entries for this destination and routing context |
| `scale-out-max-connections` | Additional-socket ceiling after any temporary rejection clamp; it can be below existing usage |
| `pooled-connections-in-use` | Socket permits held across entries and generations, including establishing and draining sockets |
| `configured-max-in-flight-per-connection`, `configured-congestion-control` | Applied wire policy and adaptive/fixed mode |
| `last-disconnect-reason`, timeout and I/O counters | Evidence of peer closure, malformed packets, silence, or transport errors |
| `connection-policy`, `routing` | Generation, reconnect eligibility, retirement causes, operation preference and circuit recovery |

Connection details are bounded; `connections-omitted` reports omitted rows. Admission, routing, and connection snapshots are not one globally atomic transaction. Brief apparent inconsistencies need another sample before they establish a defect.

The RFC 7951 JSON format encodes 64-bit counters and gauges as strings. Convert those values to numbers when calculating rates or differences in a script.

Smoothed RTT and the controller's full baseline/probe state are not currently exported in these statistics. Do not interpret missing values as zero latency. Measure client request/reply latency with a controlled workload and correlate it with server timing when investigating tuning. Server handler time alone excludes parts of the client's observed delay, while TCP connection lifetime can include many exchanges and idle waits.

## Troubleshooting

During an incident, first identify whether the request waited locally, reached a transport, or received a server decision. Preserve error delivery classification and recent snapshots before changing policy. Check process health and configuration validity before interpreting an old statistics file as current.

```mermaid
flowchart TD
    Problem["Request slow or failed"] --> Reply{"Valid server reply?"}
    Reply -- "FAIL or denial" --> Policy["Check server policy"]
    Reply -- "ERROR" --> Server["Check server operation logs and retry policy"]
    Reply -- "No" --> Local{"Local admission rejection?"}
    Local -- "Yes" --> Budget["Inspect rates, queue growth, and deadlines"]
    Local -- "No" --> Delivery{"Proven NotSent?"}
    Delivery -- "Yes" --> Setup["Inspect setup, pool capacity, and reconnect eligibility"]
    Delivery -- "No or unknown" --> Unknown["Do not replay blindly; inspect transport and upstream evidence"]
```

Use the symptom table to narrow the cause. A symptom can have more than one explanation; the confirmation step matters.

| Symptom | Likely explanation and confirmation | Action |
| --- | --- | --- |
| Queue rejections rise during bursts | The operation's waiting budget is full; compare offered traffic, rates, queue occupancy and completions | Reduce burst sources or retry amplification. Increase queue capacity only if the added wait fits deadlines and memory limits |
| Requests wait while wire occupancy is low | Rate pacing, shared setup, a recovery trial, or a draining connection can block progress before transmission | Check rates, `connecting`, mode, recovery-trial state and reconnect blockers before raising the wire limit |
| Wire occupancy stays near the configured ceiling, throughput is flat, RTT is high | The window may be too small for the path, or the server may be saturated | Compare completion rate and total latency at controlled window sizes; retain increases only if useful throughput improves |
| A positive `effective-window` shrinks repeatedly | Adaptive control observes latency inflation | Compare server processing, network RTT and a fixed-mode baseline. For zero, check competing pools at the same destination instead. |
| A window briefly reaches two | A `ProbeRtt` interval can be normal | Observe whether the window recovers. Persistent low values under sustained demand need investigation, including orphan headroom and sample timing |
| Many password prompts remain open but accounting succeeds | Parked conversations have released their reply credits | No corrective action is needed solely because the conversation count exceeds the wire window |
| `orphaned-in-flight` rises | Callers expire or cancel after dispatch while replies remain outstanding | Check end-to-end timeout budgets, server dependencies and transport loss. Do not recycle credits or replay unknown outcomes to force progress |
| The pool opens and closes extra sockets | Load-driven scale-out and idle scale-in may be normal | Correlate with workload. Frequent mid-flight losses around new dials require checking VIP policy and server connection limits |
| Effective connection allowance falls below the configured cap | A scale-out failure or correlated socket loss triggered a cooldown | Check peer connection limits and reset timing; allow cooldown to expire rather than repeatedly increasing the configured cap |
| No new connection appears after a failure | Cold reconnect backoff, refresh cooldown, or an active recovery trial may apply | Inspect the named blocker and remaining delay. Fix DNS, routing, TLS or server availability as indicated |
| A login cannot continue after a connection reset | Authentication state was pinned to the lost connection | Return the failure and start a new login when appropriate; do not move the old `CONTINUE` to a different server |
| Dedicated mode has more sockets than `max-connections` | Dedicated conversations bypass the pooled cap | Inspect rate limits, prompt lifetimes, ingress limits and host file-descriptor capacity |
| One operation fails while others remain healthy | Operation-level policy, dependencies or circuit evidence can differ | Inspect the affected operation's counters and server logs before declaring the entire VIP unavailable |

For a systemd deployment, inspect the existing service logs without enabling packet-level tracing first:

```bash
journalctl -u tacacsrs-agentd.service --since "10 minutes ago" -o cat
```

Other hosts should use their configured stderr log collector. Correlate structured `server`, `conn.id`, `event`, and `code` fields with statistics. Failure summaries aggregate repeated errors, so a low log-line count does not imply a low request-failure count. See [errors and debug](errors.md#structured-json-logging-and-verbosity) for log filtering and fault meanings. Do not include credentials or full authentication payloads in incident reports.

## Tuning without hiding the problem

Use a representative, isolated workload before changing production concurrency. More queued or outstanding work is useful only when it increases successful completions within the client's deadline.

1. Record applied settings, connection mode, offered request rate, completed requests/s, total client latency percentiles, rejections, timeouts, orphans, and connection churn.
2. Separate local queue time from upstream request/reply time where your test harness can measure both. Keep network RTT separate from server-handler delay in simulations.
3. Compare adaptive and fixed mode with identical rate limits, hard windows, connection caps, request mixes, and deadlines. Include bursts and sustained load.
4. Change one capacity control at a time. If a larger window improves throughput without unacceptable latency or failures, it may be useful. If throughput stays flat while waits and timeouts grow, retain the smaller allowance.
5. Exercise failure recovery as well as healthy throughput: delayed replies, cancellation, stopped readers, connection rejection, resets, held prompts, and reloads with draining work.
6. Verify the applied diagnostics after publishing a change. Keep the prior configuration available and restore it if client outcomes worsen.

Production timing distributions are useful inputs, but percentile summaries do not uniquely reconstruct a latency distribution or its burst correlations. A server-side latency-versus-completed-throughput curve also does not measure reply-queue occupancy or prove a maximum sustainable offered load. Treat synthetic scenarios as explicit hypotheses and compare their results with actual client measurements.

## Implementation and regression map

These source areas own the decisions described in this guide. They are useful starting points for debugging or changing the scheduler; runtime code and tests remain the source of truth when this explanation becomes outdated.

| Area | Implementation |
| --- | --- |
| Shared agent admission and rate pacing | [Agent admission](../libraries/tacacsrs_agent/src/upstream/admission.rs), [queue budgets and rate limiter](../libraries/tacacsrs_networking/src/admission.rs) |
| Weighted turns and physical pool permits | [Scheduler](../libraries/tacacsrs_networking/src/scheduler.rs) |
| Session and connection selection | [Client selection](../libraries/tacacsrs_networking/src/client/selection.rs), [pool cache](../libraries/tacacsrs_networking/src/single_connect/cache.rs) |
| Wire credits, express traffic and orphan lifecycle | [Session manager](../libraries/tacacsrs_networking/src/session/manager.rs), [connection writer](../libraries/tacacsrs_networking/src/connection/multiplexed/write_loop.rs) |
| Adaptive window and RTT observations | [Congestion controller](../libraries/tacacsrs_networking/src/congestion.rs) |
| Routing evidence and reconnect backoff | [Outcome handling](../libraries/tacacsrs_networking/src/routed/outcome.rs), [endpoint health](../libraries/tacacsrs_networking/src/routed/health.rs) |

The verification layers answer different questions. Stateright explores bounded state-machine abstractions, including negative mutations. Property tests exercise production state transitions and accounting invariants. Synthetic peers test specific server behaviors. None of these proves an actual server's queue capacity or guarantees that adaptive mode is optimal for a deployment.

Run the focused networking suites during development:

```bash
cargo test -p tacacsrs-networking --test state_machine_model_check --test proptest_state_machines --test upstream_archetypes --all-features
```

The daemon also has an on-demand proving suite for mixed IPC/proxy traffic, reloads, delayed orphan waves, and transport faults:

```bash
cargo test -p tacacsrs-agentd --test proxy_traffic proving:: --all-features -- --ignored --nocapture
```

These commands run local test fixtures. They do not require exercising a live production TACACS+ server. See [development](development/index.md) for broader build and test instructions.
