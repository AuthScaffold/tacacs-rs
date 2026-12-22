# Admission, fairness, and strict FIFO retries

When requests arrive faster than the agent can dispatch them, the difference accumulates as waiting work. The duration of the excess matters as much as its magnitude. If an operation receives 300 requests per second and can dispatch 200 per second, a burst lasting half a second adds about 50 waiting requests. Once arrivals fall to 150 per second, the same dispatch capacity can clear that backlog in approximately one second. These estimates assume constant rates over each interval and no cancellations, retries, or expiries. If arrivals remain at 300 per second, any finite queue eventually fills.

The agent bounds this accumulation separately for authentication, authorization, and accounting. Each operation has a `max-queued-requests` budget of 256 waiting requests by default, shared by the Client API and the raw TACACS+ proxy. A burst of accounting records can therefore exhaust the waiting places for accounting while leaving room for new authorization checks. Once the agent accepts those checks, however, the two operations may need the same connections and draw from the same aggregate rate allowance. Admission determines how much work the agent can retain; scheduling determines how the admitted operations share the resources needed to proceed.

Arrival order alone would be sufficient to select the next request if all requests could use the same resources. TACACS+ deployments often assign different roles to different servers, and even requests of the same operation can have different eligible destinations after a failure. A single ordered queue would force an accounting record to wait behind a login whenever the authentication server was busy, even if an accounting server was idle. Searching the backlog for the first request that could use the idle server would make each decision progressively more expensive as the backlog grew. The agent instead groups requests by operation and retry status, preserving order within each group and limiting the number of entries involved in a dispatch decision.

## Selecting from six FIFO queues

Each queue uses first-in, first-out (FIFO) order. Initial requests enter the normal queue on arrival. A *dispatch grant* reserves capacity for one attempt. If the attempt fails and the [retry policy](recovery.md) permits another attempt, the request joins the tail of the retry queue for the same operation. Retry order therefore depends on when requests joined the retry queue, which can differ from their original arrival order. Figure 1 shows how the scheduler reduces the six queue heads to at most one candidate per operation.

![Three pairs of retry and normal FIFO heads nominate one candidate per operation. Authentication and accounting offer retries, while authorization offers a new request because its retry is blocked.](../_static/scheduling/six-heads.svg)

*Figure 1. Six queue heads nominate at most three operations. One operation receives the next opportunity to claim capacity.*

The scheduler checks the first live request in each queue. A ready retry takes precedence over new work of the same operation. In Figure 1, authentication and accounting each offer a retry. The authorization retry cannot proceed, so the scheduler considers the normal authorization queue head instead. The three candidates then compete by operation weight. Retry priority within accounting does not give accounting priority over authentication or authorization.

A capacity notification wakes a waiting request to check the available servers again. It does not reserve a session. If the connection closes before the request can reserve capacity, the scheduler can immediately try another operation. It advances the weights only when it grants capacity.

## Head-of-line blocking in the retry queue

The remaining differences in eligibility within a queue are most apparent during failover. Figure 2 shows two authorization retries for a route containing servers A, B, and C. The older request, R1, has already tried A and C. Its only remaining choice is B, which currently has no capacity. R2 has tried only A and could use C immediately if it were at the front of the queue. A new authorization request, N1, can also use C and occupies the first place in the independent normal queue.

```mermaid
flowchart LR
    R2["R2: B or C"] -->|Behind| R1["R1: B only"]
    R1 -. "No credit" .-> B["B: full"]
    N2["N2"] -->|Behind| N1["N1: new request"]
    N1 -->|Can dispatch| C["C: available"]
```

*Figure 2. R2 could use C, but only R1 can represent the retry queue. The normal head N1 can use C if the earlier choices on its route have no capacity.*

The delay imposed on R2 by R1 is called *head-of-line blocking*. The cost of preserving FIFO order is that C could remain idle if N1 and all other eligible work were absent. Moving R1 to the back could improve utilization in that particular case, but it would also allow younger retries to overtake R1 each time B was busy. If all retries required B, a complete rotation would examine the entire queue without dispatching a single request. The scheduler therefore retains R1 at the front until it obtains a grant or leaves the queue. In the meantime, N1 can use C without disturbing the order of either retry.

The limit of six applies to live request candidates, not to every operation the runtime performs. Selecting a server can examine several configured endpoints, and a pool can compare several connections. Removing a run of expired entries also takes work proportional to the number removed. Each such entry leaves once. Increasing the live queue depth does not increase the number of candidates compared for the next weighted decision.

## Weighted allocation of dispatch opportunities

Once each operation has nominated a request, the scheduler divides opportunities among the eligible operations using *smooth weighted round-robin*. The weights describe relative shares of a resource that becomes available one grant at a time. Assigning the first four grants to authentication, the next two to authorization, and the seventh to accounting would produce the default proportions over seven grants. On a saturated connection, however, each grant may have to wait for a preceding reply. Grouping the grants into consecutive batches would concentrate the waiting time for the other operations at the beginning of each rotation.

The smooth algorithm spreads the grants by maintaining a score for each operation. On each selection it adds the operation's weight to its score if the operation is eligible. It then selects the highest score and subtracts the sum of all eligible weights from that operation's score. The subtraction accounts for the opportunity the operation has just received. An eligible operation that has waited through several grants accumulates a higher score and becomes more likely to receive the next grant. These changes become permanent only when the selected request obtains capacity.

Starting with all scores at zero, the following example assumes every operation stays eligible and every selected request gets capacity. The scores shown are the values **after** the grant.

| Grant | Selected operation | Authentication | Authorization | Accounting |
| ---: | --- | ---: | ---: | ---: |
| 1 | Authentication | −3 | 2 | 1 |
| 2 | Authorization | 1 | −3 | 2 |
| 3 | Authentication | −2 | −1 | 3 |
| 4 | Accounting | 2 | 1 | −3 |
| 5 | Authentication | −1 | 3 | −2 |
| 6 | Authorization | 3 | −2 | −1 |
| 7 | Authentication | 0 | 0 | 0 |

After the first grant, authentication has a score of −3 (`4 − 7`). On the second turn its score rises to one, while authorization reaches four and receives the grant. By the seventh grant all three scores have returned to zero. Authentication received four grants distributed across the rotation rather than four consecutive grants.

Weights control selection opportunities, not guaranteed completion rates or response times. If only accounting has work, accounting can use all available opportunities. This property is called *work conservation*.

An empty operation loses its accumulated score. A nonempty operation that is temporarily blocked keeps its score without earning more. Suppose authentication and authorization share a saturated server while accounting uses another server. If every accounting grant erased the other two scores, authentication could win every time their server returned a credit. Retaining the scores lets authorization receive its share across those interruptions.

## Admission and the rate decision

With a positive limit, each initial request takes a queue place on arrival. If all places are occupied, the agent rejects the request immediately. This includes requests the proxy has accepted but whose tasks have not started yet. For example, with a limit of two, the first two arrivals own both places even if the runtime polls the second task first. Dispatch releases the waiting place. If a safe retry later needs to wait, it must obtain a place under the current limit.

Packet rate and concurrency are independent controls. A token bucket allows a burst of up to one second's configured rate, then paces further admissions. The default per-operation rates are 128 packets/s for authentication, 256 for authorization, and 512 for accounting; the shared upstream rate is 512 packets/s. Passing one limiter does not bypass the other. If the next tokens cannot arrive before the deadline, the agent rejects the request as overloaded (`ADMISSION_RATE_LIMITED`). This early rejection does not increment `wait-expiries`. An actual deadline expiry reports `REQUEST_DEADLINE_ELAPSED`.

```mermaid
flowchart TD
    H["Live head"] --> Paid{"Already charged?"}
    Paid -->|Yes| Select["Compete for a weighted turn"]
    Paid -->|No| Rate{"Both tokens available?"}
    Rate -->|Yes| Select
    Rate -->|No| Time{"Can wait within budget?"}
    Time -->|Yes| Sleep["Wait for time or a policy change"]
    Time -->|No| Reject["Return a local error"]
    Sleep --> H
    Select --> Pinned{"Existing ASCII session?"}
    Pinned -->|No| Probe["Poll the route for a grant"]
    Pinned -->|Yes| Commit
    Probe -->|Busy| Park["Wait for capacity if allowed"]
    Park --> H
    Probe -->|Granted| Commit["Advance weights and charge any unpaid tokens"]
    Commit --> Release["Release the FIFO head"]
```

*Figure 3. Checking the buckets does not spend their tokens. The successful grant is the point at which the scheduler accounts for work.*

Figure 3 places the rate check and the charge on opposite sides of the capacity decision. This ordering matters when the aggregate bucket has only one token left. If an accounting request were to take that token before checking a busy pool, an authentication request could be delayed even though its own server was ready. The scheduler therefore charges both buckets together when it reserves a session, secures a pooled socket permit for setup, or selects dedicated setup. A pending capacity check leaves the token available to another operation. Once the grant succeeds, a later transport failure does not refund the charge.

A safe retry competes for another weighted turn because it requires another allocation of capacity. The retry retains its original rate charge because it belongs to the same admitted request. Consequently, the number of initial packets written upstream during a period of repeated failures can exceed the number of new requests that passed the rate limiters. Connection preflight can also generate upstream traffic. The configured admission rates alone are insufficient to predict the packet count during recovery.

Direct library clients have no agent scheduler. They use a local weighted queue when competing for a pooled connection. An agent request with a grant uses its reserved session or socket directly, without joining that queue.

### Admission of ASCII authentication continuations

An ordinary ASCII `CONTINUE` answers a challenge in an existing session. It joins the normal authentication FIFO behind earlier arrivals and requires a new weighted turn and one token from each rate bucket. A retry of an initial packet, by comparison, retains the charge for the original attempt. The distinction follows from the protocol: a continuation begins another exchange within the login, while a retry repeats an exchange that the previous server could not complete.

Figure 3 shows where the two dispatch paths diverge. A new login needs a session or a setup grant before it can leave the FIFO. A continuation already has a session, so the scheduler grants its turn without probing any pool or waiting for a reply credit. The grant releases the FIFO head. The proxy then submits the packet to the [writer on the original connection](conversations.md#credit-lifetime-during-authentication), where it may wait for a credit while the scheduler considers the next login.

Head-of-line blocking can therefore occur in one direction. An earlier login waiting for capacity on every eligible server can delay a continuation, even if its original connection has room. Once the continuation has received its turn, a stalled writer cannot hold the global FIFO head. Both waits count against the deadline that started when the continuation arrived. A full queue or an expired deadline can end the login; neither permits the proxy to transfer the response to another connection. A valid `ABORT` ends the conversation without requesting a reply and bypasses admission.

## Waiting, expiry, and cancellation

When an eligible connection is busy, another reply may make the request dispatchable. The scheduler can check other servers now, then wait on capacity notifications if necessary. When there is no eligible server, or all remaining servers are unavailable in reconnect backoff, another queue place cannot resolve the problem. The agent checks eligibility before reserving a place and again before binding. A known failure can therefore return immediately instead of consuming the default 30-second request budget.

Setting `max-queued-requests` to zero removes the option to wait. A ready request can still obtain a grant, including a permit to start a connection. If the dispatcher cannot grant a turn immediately, the rate allowance is unavailable, or every eligible pool requires a wait, the agent returns overload. A preflight already running in a pool can still complete for subsequent clients.

Each entry has a stable slot number and links to its neighbors. When a caller cancels, the scheduler uses that number to unlink the entry and release its capacity immediately. A waiting request checks the earlier of its own deadline and its immediate predecessor's deadline. This lets it reclaim an expired reservation even if the preceding task never ran. If cancellation moves that check earlier, only the affected successor needs to wake. Expiry never lets a request pass a live predecessor, and a retry never receives a fresh caller deadline.

### Overlapping waits on one request

A request can be waiting for capacity when a new scan encounters a second reason to wait. For example, a library caller can hold a place in the operation queue while another task finishes setting up a backup endpoint. The backup may have a shorter connection deadline than the caller. If that deadline expires, the caller can still use the original endpoint.

The admission slot owns one charge. Each stage holds a guard with its own deadline and the identifier of the current waiting period, called the *epoch*. An expired inner stage records a wait expiry once for the request. While another guard still needs the charge, the inner stage cannot remove the request from the FIFO or let a later arrival take its place.

```mermaid
sequenceDiagram
    participant R as Request
    participant Q as Admission slot
    participant B as Backup setup
    R->>Q: Wait for capacity (one charge)
    R->>B: Wait for setup under a shorter deadline
    B-->>R: Setup deadline expires
    Note over Q: Outer wait retains the same FIFO place
    R->>Q: Activate on the original endpoint
    Note over Q: End the waiting epoch
    R->>Q: Begin an eligible retry (new epoch)
    Note over Q: An old guard cannot release the new charge
```

Dropping the final guard normally ends the wait. A successful pre-session handoff instead retains the charge until the next stage activates or releases it. The caller deadline and queue closure still apply to the whole request. The agent's dispatcher probes a contended setup lock without awaiting it, so the nested setup example applies to a caller using the library's waiting path.

## Implementation and ownership

The [dispatcher](../../libraries/tacacsrs_networking/src/admission/dispatch.rs) implements the FIFO links, readiness, rate accounting, and weighted turns. The [operation budget](../../libraries/tacacsrs_networking/src/admission.rs) owns waiting charges and expiry accounting. Both paths meet in the [agent admission registry](../../libraries/tacacsrs_agent/src/upstream/admission.rs). To follow a winning turn to a physical socket, continue with [connection selection](connections.md).

### Work that depends on queue depth

Ordinary scheduling decisions should examine eligible heads and the resources they can use. A request farther back in a queue should not make every earlier decision more expensive. This rule also applies to cancellation: if each of *n* callers must search the remaining queue to withdraw, a timeout burst can require work proportional to *n*².

| Operation | Work as the backlog grows |
| --- | --- |
| Choose a dispatch candidate | Inspect at most six FIFO heads and three operation weights, apart from expired entries. |
| Cancel a direct turn or queued packet | Look up its slot and unlink at most two neighbors. |
| Check a shared dial for expiry | Compare the owner, any expiry retained during a transport poll, and the earliest follower deadline. |
| Register or remove a follower deadline | At most logarithmic in the number of distinct deadlines. Equal deadlines share a count. |
| Reclaim an expired prefix | Remove each expired entry once, then signal the first surviving head. |
| Close a scheduler | Notify every affected waiter. |

Direct turns and outbound packets use the same [indexed FIFO](../../libraries/tacacsrs_networking/src/indexed_fifo.rs). Each ticket identifies a slot and a sequence number. When the queue reuses a slot, an old ticket cannot remove its new occupant. The outbound route stores the ticket alongside the packet, so cancellation needs no second hash table. Admission keeps its own index because several owners can retire the same head. It checks the identity of the shared head before unlinking it.

The storage can grow during a burst. Insertion has constant amortized cost, and an empty lane releases its storage if capacity exceeded 1,024 entries. Each direct scheduler retains at most 256 reusable notification objects. These are memory retention thresholds, not admission limits.

For a positive waiting limit, the admission queue can reuse the request slot and its initial FIFO head after the permit is released. Both must be exclusively owned. A retained probe waker or outstanding wait guard prevents reuse, so a late notification cannot wake a different request. A warmed, uncontended admission can reuse both allocations; a burst can still require new storage.

An ordinary middle cancellation does not wake unrelated dispatch heads. When a pool member retires, the selected direct turn and routed probes can reconsider capacity. The driver completes its own outstanding requests and drains its routes without walking the direct queue. Selecting among eligible servers and ranking connections depend on the route and pool sizes, independently of the number of queued requests.

The pool decides whether a failed connection affects all direct callers. Concurrent drivers can each observe that no usable member remains. Only the first driver to record the pool failure for the current transport epoch broadcasts, after releasing the membership and epoch locks. A single-connect denial also affects every caller once the pool publishes the decision to use dedicated connections. A member's local negotiation result alone cannot trigger that broadcast. See [Who wakes when a connection retires](verification.md#who-wakes-when-a-connection-retires) for the tested cases.
