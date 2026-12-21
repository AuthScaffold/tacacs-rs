# Failures, retries, and recovery

Recovery from an upstream failure involves two decisions with different scopes. The first concerns the request in progress: whether another attempt can complete it safely. The second concerns the route: whether subsequent requests should continue to use the same connection, another connection to the same server, or a different server. The evidence needed for one decision can be insufficient for the other. A connection reset establishes that the socket is no longer usable, but it gives no indication of which requests the server processed before the reset.

The distinction is particularly important for accounting. If the server records an event and the connection fails before the reply reaches the agent, the client observes the same absence of a reply as it would if the connection had failed before the event reached the server. Repeating the request would recover the missing record in the latter case and duplicate it in the former. The availability of a backup improves the prospects for subsequent records without resolving the uncertainty surrounding the first.

Both failover strategies permit the scheduler to reassign an initial request when the agent can establish that transmission never occurred. The strategies differ in their treatment of a validated TACACS+ `ERROR`, which reports that the server could not complete the operation. The default `ordered-safe-retry` strategy permits another eligible server to evaluate the request, whereas `deferred-failover` returns the reply immediately. A denial establishes that the server reached a decision and ends the request under either strategy. Once an authentication challenge has established a conversation, subsequent packets depend on state held by the original server and cannot be transferred elsewhere.

## Delivery evidence at the writer boundary

Consider three accounting records at different stages of a burst when connection A1 resets. X is still waiting in the agent's first-in, first-out queue. Y already has a session on A1, although its packet may still be in the writer's queue. The writer has taken Z, and the agent is waiting for its reply. Figure 1 follows all three under the default `ordered-safe-retry` policy, which allows another attempt when the agent has sufficient evidence that doing so is safe.

```mermaid
flowchart TB
    Reset["A1 resets"] --> X["X: waiting globally"]
    Reset --> Y["Y: packet still removable"]
    Reset --> Z["Z: writer may have sent bytes"]
    X --> Select["Check eligible pools"]
    Y --> Proof{"Withdrawal confirmed?"}
    Proof -->|Yes| Retry["Retry FIFO within the original deadline"]
    Proof -->|No| Unknown["Outcome unknown: stop"]
    Z --> Unknown
    Retry --> Select
```

*Figure 1. The same reset leaves X unassigned, may make Y retriable, and leaves Z uncertain. A socket error alone cannot distinguish these cases.*

X needs no recovery because it never belonged to A1. For Y, reserving a session on A1 gives the agent a transport identity before it submits a packet. If the deadline expires at this point, the request is still unsent. Once the packet enters the writer's queue, the decisive event is whether the agent can withdraw it before the writer claims it. Seeing Y in a queue a moment before the reset would be insufficient evidence, since the writer could have taken it in the intervening time. A successful withdrawal establishes `NotSent`; losing that race puts Y in the same position as Z.

The same distinction applies when the proxy has just established a new connection. TCP and TLS setup can finish before the server deadline even though the deadline expires between opening the conversation and submitting its first packet. The server has received no TACACS+ request in this interval. The agent records the server timeout against the affected operation without adding evidence of a missing reply. If the caller still has time remaining, the scheduler can assign the unsent request to another eligible server. An earlier caller deadline ends the request without penalizing the server.

If A1 closes before transmission, Y joins the tail of the accounting retry FIFO with its original rate charge and remaining caller budget. A surviving connection A2 can receive Y only after the scheduler grants another weighted turn. If A2 is full, the same selection can use B. Each pooled endpoint can become eligible again once after such a loss. This bounds repeated connection failures while preserving the opportunity to use a healthy sibling in a deployment with a single configured server.

An additional connection can fail on its first exchange, before its first reply confirms single-connect support. The pool already knows which endpoint owns that socket. If the writer rejects the discovery packet before transmission, the agent can therefore reschedule it on the surviving pool members. Once the writer has started the packet, loss of the first reply carries the same uncertainty as loss of any later reply.

The writer claims a credit before starting the asynchronous write, so crossing that boundary leaves open the possibility that the server received the packet. If the caller cancels while the socket remains open, the reader may eventually match a late reply to the [orphaned request](conversations.md#what-cancellation-can-and-cannot-undo). Once the socket closes even that possibility disappears. The table below places these cases alongside the stronger evidence the server can provide by returning a valid reply.

| Observed outcome | What the agent can do |
| --- | --- |
| Local rejection before dispatch | Return a local failure. Changing servers cannot fix an invalid request or a full global queue. |
| Proven `NotSent` | Reschedule an eligible initial request under either strategy while the deadline and attempt budget permit. |
| Validated TACACS+ `ERROR` | Return the reply under deferred failover. Ordered safe retry can save it and try an untried server. |
| Normal decision, including a denial | Return the decision. A denial is a completed exchange. |
| Invalid reply or `OutcomeUnknown` | Stop. The server might have acted on the request. |
| Failure after an authentication challenge | End the pinned conversation. Do not send its continuation to another server. |

The Client API can report delivery facts in a structured `ServiceError`. A raw proxy client can receive a generic local `ERROR` instead. Do not infer `NotSent` from that text. For uncertain accounting records, compare the upstream audit trail with the original transaction before deciding whether another submission is appropriate.

## Capacity spillover and safe retry

A request can reach server B by two paths when A is preferred. If A has no credit, the scheduler checks B before committing an attempt to A. A remains eligible if the scheduler must check capacity again. If A accepts the packet and returns `ERROR`, the agent has used one attempt and has a valid reply describing its outcome. A subsequent grant must respect the request's attempt history, even if A has since become available. The distinction explains why both failover strategies permit capacity spillover, although only ordered safe retry allows the second path.

Figure 2 follows the second path for an authorization request. The agent preserves A's reply while the request competes for another grant. The evidential value of that reply depends on what happens at B: it remains the most recent server result if B never receives the packet, but it establishes nothing about the outcome of a packet that B may have processed.

```mermaid
sequenceDiagram
    participant Q as Authorization queues
    participant S as Scheduler
    participant A as Server A
    participant B as Server B
    Q->>S: New command check
    S->>A: First attempt
    A-->>S: Valid ERROR
    S->>Q: Retain reply and join retry FIFO
    Q->>S: Oldest ready retry
    S->>B: Same logical request, new session
    alt B returns a decision
        B-->>S: Permit or deny
        Note over S,B: Return B's decision and update authorization preference
    else B cannot receive the request
        Note over S,B: If no other attempt can send, return A's ERROR
    else B may have acted but no usable reply arrives
        Note over S,B: Stop with an unknown outcome
    end
```

*Figure 2. A saved reply remains useful only while later attempts are known not to have sent the request. An uncertain later delivery supersedes that evidence.*

The retry FIFO shares the operation's waiting budget. A retry keeps its original rate charge and caller deadline but needs another weighted turn. When an alternate refuses a wait and the saved reply determines the final result, `wire-wait-refusals` can increase without a terminal `queue-full-rejections` increment. If every attempted server returns a valid `ERROR`, the caller receives the last one.

The agent budgets one attempt per eligible endpoint and one additional opportunity per single-connect endpoint for a proven-unsent packet on a failed shared connection. The additional budget does not make a server that returned `ERROR` eligible again. Neither strategy permits replay after uncertain delivery. External programs may have their own retry behavior; the agent cannot guarantee exactly-once accounting across independent submissions.

## Operation-specific routing and recovery trials

A server may use separate services to verify credentials, evaluate command authorization, and store accounting records. A failure in one of these services can leave the other two fully operational. To preserve that independence, the agent maintains a preferred position in each operation's ordered route and a *circuit* for each operation at each endpoint. A closed circuit admits ordinary traffic. An open circuit temporarily removes that endpoint from ordinary selection for the affected operation while retaining a means of testing its recovery.

The routed client first checks for a due recovery trial in configured order. It then tries closed circuits from the preferred position, wrapping around the list. If a healthy pool is busy, the scheduler checks the other eligible healthy pools before waiting for capacity. A request that cannot wait receives a local refusal. Saturation alone does not justify sending traffic back to a failed server before its recovery interval expires.

Only when no eligible healthy route remains can the agent try the remaining open circuits as a last resort. A scheduled trial and a last-resort attempt share one trial permit per operation and endpoint. Last resort cannot override a ban on creating a cold connection.

An isolated `ERROR` on a closed circuit is provisional. For example, if A returns `ERROR` for a command authorization request and B returns a denial, B has demonstrated that it can evaluate the request. The route can promote B for authorization and hold A out of ordinary selection for that operation. If every server returns `ERROR`, no alternative has demonstrated that it can complete the operation. An `ERROR` during a recovery trial restarts the circuit's recovery interval.

The agent uses real requests for recovery. The first valid challenge in a multi-turn login releases the trial permit so that human input cannot monopolize recovery. A later terminal result can complete the trial only if a newer transition has not changed the circuit. A periodic readiness WATCHDOG has a different purpose: a valid reply demonstrates reachability without promoting the server or clearing operation failure evidence.

### Transport failures and aggregate evidence

An abrupt failure on one socket ends the exchanges on that socket. A viable sibling can keep the pool available. If a sibling dial is still running, the cache retains the evidence needed to decide what happened when that dial completes. The disappearance of the last usable transport is different: an endpoint-wide failure can open circuits and advance routes for all supported operations, including aliases that share the pool.

A correctly framed reply with an invalid body ends that request without replay and can move the affected operation. A header that violates the outstanding exchange can instead invalidate the shared stream. The distinction matters because the reader still knows where the next packet begins after a body validation error.

A transport can remain connected while every operation using it fails. The agent therefore combines recent server `ERROR` replies and qualifying session timeouts observed on the same confirmed transport generation and epoch. Retirement under this rule requires evidence for every supported operation and at least two distinct operations. The set of supported operations includes all compatible configuration entries that share the pool. An ordinary completed decision, including a denial, clears the accumulated evidence. Periodic readiness `WATCHDOG` exchanges establish reachability and neither add nor clear this evidence.

For example, on a pool supporting all three operations, repeated authentication and authorization errors leave the aggregate condition unsatisfied while accounting remains unobserved. An accounting success clears the earlier evidence. A subsequent accounting failure therefore cannot combine with those earlier errors to retire the transport. This ordering prevents isolated failures separated by successful work from accumulating indefinitely into a pool-wide failure.

## Attribution of caller and server timeouts

The caller and the selected server have different time budgets because the agent can spend part of a request's lifetime waiting for local resources before selecting a server. The caller's active budget starts before admission, defaults to 30 seconds, and is capped by credential validity. Waiting for a dispatch turn or a rate allowance consumes that budget. Once the agent binds an attempt to a server, connection setup, delays at the writer, and the reply share a single best-effort server timeout. The earlier deadline stops the attempt. If the deadlines coincide, the agent attributes the expiry to the server.

The stage at which a server timeout occurs determines the scope of the resulting failure. An incomplete transport setup can prevent all operations from reaching the endpoint, whereas a delay obtaining a session can affect one operation without producing any unanswered packet. Figure 3 separates these cases before considering whether the server failed to answer a transmitted request.

```mermaid
flowchart TD
    E["Attempt reaches a deadline"] --> C{"Caller expired first?"}
    C -->|Yes| Local["End caller wait without blaming the server"]
    C -->|No| Setup{"Transport setup still incomplete?"}
    Setup -->|Yes| Transport["transport_failure: endpoint failure"]
    Setup -->|No| Sent{"Waiting for shared capacity or proven withdrawal?"}
    Sent -->|Yes| Capacity["capacity_timeout: operation evidence only"]
    Sent -->|No| Session{"Session submitted?"}
    Session -->|No| Operation["setup_timeout: operation evidence only"]
    Session -->|Yes| Reply["server_timeout: delivery may be unknown"]
```

*Figure 3. The first comparison identifies whose budget expired. The second and third locate the work when the server budget ran out.*

For example, if local pacing consumes 26 seconds of a 30-second caller budget, only four seconds remain when the agent binds the attempt. With a configured server timeout of five seconds, the caller's deadline arrives one second before the server's. The agent ends the wait without opening the server's circuit. Conversely, if the caller has ample time remaining and TLS setup takes 4.6 seconds of the five-second server budget, only about 0.4 seconds remain for the write and reply. Sending the packet does not restart the timer.

Before binding, a global queue wait uses the caller budget. If the server deadline expires while TCP or TLS setup is still incomplete, the circuit opens with reason `transport_failure`. This failure can affect every operation on the pool. If the transport connected in time but the operation timed out during subsequent setup, the reason is `setup_timeout` for that operation.

Waiting for shared capacity or withdrawing a packet before transmission can produce `capacity_timeout` without adding aggregate missing-reply evidence. A submitted request with no reply can contribute `server_timeout` evidence. A caller deadline by itself never proves the packet was unsent.

## Four clocks that can delay recovery

Pool growth and endpoint recovery use different backoffs. For example, the agent can replace a previously productive connection immediately even while a temporary growth limit prevents the pool from adding another socket. The default 30-second operation recovery interval does not impose a 30-second delay on every reconnect.

| Mechanism | Trigger and scope | How work resumes |
| --- | --- | --- |
| Circuit recovery | A held operation on one endpoint | A real request can claim a scheduled trial after `failover-recovery-interval-seconds`. Last resort can try sooner. |
| Cold reconnect backoff | Failure to establish or retain a usable transport | Once the delay expires, a later request can try a new connection. A skipped request does not extend the delay. |
| Refresh cooldown | Repeated retirement after aggregate operation failure | One immediate replacement is allowed. If it also fails across operations, another replacement waits for the refresh deadline. |
| Pool growth restriction | A failed expansion or a loss correlated with expansion | Additional sockets respect a temporary ceiling. A pool can refill below that ceiling; an empty pool uses the shared hard cap. |

Cold backoff starts at 250 ms for an unproductive failure, then doubles to 500 ms, one second, and so on, up to the configured recovery interval. A previously productive connection without a recent failure streak can receive an immediate replacement opportunity. The immediate opportunity starts a streak, so a rapid repeat failure can incur 500 ms rather than 250 ms. Completing work on a connection that has been established for at least one second can reset the streak. Time spent in the handshake does not count as established time.

Expiry makes a connection **eligible**. It does not schedule a background reconnect. A healthy backup may still take traffic first. Normal peer closure of an idle connection does not start failure backoff, and reading the statistics does not advance any of these clocks.

## Ordering of failure reports across connection generations

The agent captures a routing catalog when a request starts. A connection generation identifies the cached owner, a transport origin identifies the physical work behind an attempt, and circuit and route revisions identify the decisions the attempt observed. Together these checks prevent a late timeout from retiring a replacement and a late recovery success from promoting a circuit that has already reopened.

For example, suppose A1 fails, a new generation establishes A2, and the task that was using A1 reports its failure late. The old caller still gets its own outcome, but its report cannot invalidate A2. For the lock ordering and exact checks, see [fencing stale reports](../design/upstream-routing.md#fencing-stale-reports), [outcome handling](../../libraries/tacacsrs_networking/src/routed/outcome.rs), and [endpoint health](../../libraries/tacacsrs_networking/src/routed/health.rs). For an operational incident, continue with [diagnosis and tuning](operations.md).
