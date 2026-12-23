# Upstream scheduling and congestion control

The upstream scheduler in `tacacsrs-agentd` distributes authentication, authorization, and accounting requests among the available TACACS+ servers. Its objective is to complete as much of the offered work as possible within the clients' deadlines while bounding the amount of work waiting in the agent and the number of unanswered requests on each shared connection. These limits serve different purposes. Local waiting capacity allows the agent to absorb a temporary excess of arrivals over completions. Limiting outstanding requests preserves the agent's ability to direct subsequent work to another connection as conditions change.

The distinction arises from the way a client communicates with an upstream server. TACACS+ exchanges travel over a Transmission Control Protocol (TCP) connection, optionally protected by Transport Layer Security (TLS). A successful write can leave data buffered locally while the server is still processing earlier requests. Even after the server has received the data, the client generally cannot determine how much of the request has been processed until the reply arrives. If a connection fails during this interval, the agent may be unable to repeat the request safely. An accounting record, for example, may already have been committed to an audit log. The point at which the agent assigns work to a connection consequently affects both throughput and the scope for recovery after a failure.

The agent retains waiting requests in queues shared across servers and assigns a request when an eligible server can accept work or begin connection setup. A connection that answers promptly releases capacity frequently and can take further requests. As replies slow, the same limit on outstanding work allows fewer new requests to start per second. The agent can use other connections in the pool, open an additional connection within the destination's socket budget, or select another eligible server. On each shared connection, an adaptive controller also examines whether increasing the number of outstanding requests continues to improve the rate of completion.

The complete admission path belongs to `tacacsrs-agentd`. Its Client API and raw TACACS+ proxy share the queues, scheduling weights, and packet rate allowances. The networking library supplies connection selection, packet scheduling, and congestion control. A direct library client or `tacon` in direct mode uses the networking layer without automatically receiving the agent's admission and rate policies. Throughout this series, *wire* refers to the upstream transport, and *downstream* refers to the client side of the agent.

```{toctree}
:hidden:
:maxdepth: 1

scheduling/dispatch
scheduling/connections
scheduling/conversations
scheduling/congestion
scheduling/performance
scheduling/recovery
scheduling/operations
scheduling/verification
```

## Requests, sessions, and packet exchanges

The three TACACS+ operations differ in the relationship between a client request and the packets needed to complete it. Authorization checks whether an action is permitted, and accounting records an activity. Each normally requires one request and one reply per attempt. Authentication establishes an identity and can involve a sequence of challenges and responses. The initial request, a password prompt, the response to that prompt, and the final decision all belong to the same authentication *session*. The session identifier relates the packets to one another, while the sequence number identifies their order within the conversation.

The distinction between a session and an exchange becomes important as soon as several sessions share a connection. After a server returns a password prompt, it has answered the initial authentication packet. The session remains open, but the next packet is due from the user. Charging the connection for an unanswered packet throughout that interval would make its apparent load depend on how quickly users enter passwords. The agent instead retains the session on its original connection and releases the capacity occupied by the completed exchange. Another session can use that capacity while the login is waiting for input.

## Dispatch across operations and servers

The agent maintains two first-in, first-out (FIFO) queues for each operation: a normal queue and a queue for safe retries. New requests enter the normal queue, as do responses to authentication challenges. Each response competes for a turn alongside new logins while retaining its original session and connection. Separate operation queues allow accounting to proceed when, for example, the only available server supports accounting but cannot authenticate users. Separating retries within an operation also allows a new request to use a server that an earlier attempt has already excluded. The [dispatch algorithm](scheduling/dispatch.md) considers only the first live entry in each queue, giving a ready retry precedence over normal work of the same operation.

The scheduler uses *smooth weighted round-robin* to divide dispatch opportunities among the eligible operations. The default weights are `4:2:1` for authentication, authorization, and accounting. If all three remain eligible, a complete rotation distributes four grants to authentication, two to authorization, and one to accounting. An operation that has no work leaves the available turns to the others. The weights consequently determine how the operations share capacity during contention without reserving idle capacity during periods of uneven demand.

Figure 1 shows the path from local interprocess communication (IPC) and the raw proxy to two servers that support all three operations. In this example, the agent prefers server A and can also use server B.

```mermaid
flowchart TB
    IPC["Client API over local IPC"] --> Q
    Proxy["Raw TACACS+ proxy"] --> Q
    Q["Shared queues: normal and retry for each operation"] --> S["Weighted scheduler"]
    Rate["Operation and aggregate rate limits"] --> S
    S --> A["Server A: preferred"]
    S --> B["Server B: alternative"]
    A --> A1["Connection A1"]
    A --> A2["Connection A2"]
    B --> B1["Connection B1"]
    A1 --> R["Match each reply to its session"]
    A2 --> R
    B1 --> R
    R -. "Capacity becomes available" .-> S
    R --> C["Return the result to the originating client"]
```

*Figure 1. A burst enters one scheduling domain through two interfaces. The solid arrows trace requests and replies. The dashed arrow shows how a reply makes room for more work.*

Connections A1 and A2 belong to the same pool. The pool can reserve a session on either connection without changing the preferred server. If the pool cannot accept more work, the scheduler checks B immediately, even when the global queue has space. Using B for spare capacity does not by itself change the preferred server.

The return path in Figure 1 has two effects. The reader matches a reply to the session that originated the request so that the agent can deliver the result to the correct client. The same match releases a *reply credit*, the unit in which the connection accounts for outstanding packets. The dashed arrow represents the resulting capacity notification. A waiting request can now check the available pools, even if the agent is still delivering the preceding reply downstream. The notification conveys no exclusive claim on the connection; the scheduler must still reserve capacity for the next attempt.

## Admission, rate, and concurrency limits

The [ownership and synchronization model](design/upstream-routing.md#ownership-model) describes the lifetime of each reservation during cancellation, replacement and shutdown. In particular, returning an operation's queue place does not imply that the upstream transport has released its credits.

Three decisions determine how far a request can progress: whether it may wait, which connection can serve it, and whether the writer can send its next packet. Each decision depends on resources with different lifetimes.

| Resource | Question it answers | What makes room again? |
| --- | --- | --- |
| Queue place | May this operation wait in the agent? | Dispatch, cancellation, rejection, or expiry |
| Rate token | May the agent admit this work at the configured rate? | Elapsed time replenishes the allowance |
| Pooled socket permit | May the pool establish another connection to this destination? | A transport releases its permit, or the configured budget increases |
| Reply credit | May this connection send another packet that expects a reply? | A matching reply returns a credit; closing the connection ends its outstanding exchanges |

The distinction between rate and concurrency is apparent from their units. A rate allowance specifies how many admissions the agent can sustain per second, whereas a credit limit specifies how many exchanges can overlap. When replies take longer, a steady admission rate requires more credits because each request occupies its credit for longer. Time replenishes the rate allowance independently of whether any server has replied. A request can therefore have both of its required rate tokens available and still have to wait for a connection.

The *congestion window* sets the outstanding count at which the writer stops sending initial packets on a pooled connection. For example, sustaining 256 authorization checks per second at a mean exchange time of 10 ms requires about 2.6 outstanding checks on average. At 200 ms, the same rate requires about 51. A window of 48 leaves ample room in the first case but cannot sustain the second workload on one connection. Increasing queue capacity would allow more clients to wait while leaving the completion rate unchanged. The [analysis of latency and throughput](scheduling/congestion.md) derives this relationship and explains how the controller estimates a suitable window from the replies it receives.

## Connection selection and window sizing

Each server has two independent settings. `tacacsrs:connection-selection` tells the pool which eligible connection should receive the next session. `tacacsrs:congestion-control` tells each socket how many requests it can leave unanswered. The first decision compares sockets at one instant. The second uses the history of a single socket, which may reach a different backend from its siblings.

| Setting | Value | Behavior |
| --- | --- | --- |
| Connection selection | `latency-preferred` (default) | Favors faster sockets with packing headroom |
| Connection selection | `least-outstanding` | Chooses the smallest committed load and rotates ties |
| Congestion control | `active-probing` (default) | Compares reply timing with a low-load baseline and can briefly restrict new traffic to refresh it |
| Congestion control | `passive` | Uses observed delivery and delay without forcing low-load intervals |
| Congestion control | `fixed` | Keeps the configured ordinary ceiling |

Suppose connections A1 and A2 have committed loads of 12 and 4. A1 has the shorter round-trip time and both sockets are below their packing thresholds. The latency policy can prefer A1 while the least-outstanding policy prefers A2. If A2's window falls to four, neither policy can reserve another ordinary request there until a credit returns or the window grows. The window limits the choices available to the selector. The selector cannot grant extra credits.

The [pool options](../libraries/tacacsrs_networking/src/pool.rs) allow all six combinations. The [selector](../libraries/tacacsrs_networking/src/single_connect/cache/ranking.rs) orders snapshots without owning the sockets. The pool rechecks the chosen connection and advances the tie-break cursor only after a successful reservation. The [window controller](../libraries/tacacsrs_networking/src/congestion.rs) receives timing and completion counts when the reader matches a reply on that socket. It cannot open a socket, select a different server or reorder the global queues.

To isolate ranking, compare `latency-preferred` with `least-outstanding` while keeping the same window policy. To isolate window sizing, keep the same ranking and vary congestion control. The [performance case study](scheduling/performance.md) compares the resulting traffic distributions and waiting times.

## Capacity spillover during a burst

The agent checks eligible servers in preference order. For example, if A1 has no spare credits and A2 is still negotiating whether it can carry concurrent sessions, the agent can dispatch an accounting record to B1. This use of an alternative server for **capacity spillover** does not count as a failed attempt on A.

If all eligible pools are busy, the record keeps its place in the global accounting queue. The next capacity change wakes the queue head to check the servers again in preference order. Figure 2 shows the resulting dispatch order when B replies first and A becomes available shortly afterwards.

```mermaid
sequenceDiagram
    participant Q as Global accounting queue
    participant S as Scheduler
    participant A as Server A
    participant B as Server B
    Q->>S: Offer oldest record
    Note over S,B: Neither pool has room
    B-->>S: An earlier reply frees a credit
    S->>B: Dispatch oldest record
    Q->>S: Offer next record
    A-->>S: A connection becomes ready
    S->>A: Dispatch next record
    B-->>S: Reply for the first record
```

*Figure 2. A backup accepts one record while the preferred server is full. The next record can use A before the first record finishes on B.*

FIFO ordering applies to dispatch within each queue. The servers execute independently, so A can complete the second record before B completes the first. Neither reply order nor the order of entries in the two audit logs necessarily reflects dispatch order.

### Cold-start spillover

The agent normally opens upstream connections on demand. With no upstream traffic or watchdog probes, a newly started agent can report all configured servers with zero open connections. When a burst arrives, the first request can start setting up a socket to the preferred server. Until setup completes and the first reply confirms single-connect, that socket cannot accept another session. If the preferred server has no other usable socket, the scheduler can open a connection to the next eligible server for another request.

A first burst can therefore leave connections open to several servers even though the preferred server never reached its configured in-flight limit. Setup temporarily made capacity unavailable; it did not count as a failure or change the preferred server. Later requests can use the preferred server as soon as it has capacity, even while the backup connections remain open.

### Single-connect and dedicated mode

The diagram assumes that a server agreed to share a connection. TACACS+ calls this **single-connect**. Each socket negotiates the capability on its first exchange. When a server declines, the initiating conversation can finish on that socket, and the client can open dedicated connections for subsequent conversations.

Dedicated operation changes the resource calculation. The shared pool cap does not restrict dedicated sockets. A dedicated login can therefore keep a file descriptor open during a long prompt even though it has no outstanding reply. [Connections, destinations, and pool growth](scheduling/connections.md) explains what to count in each mode.

## Delivery and recovery after a connection failure

If A1 resets while 100 records are waiting in the accounting queue, all 100 remain available for selection. For records already assigned to A1, the retry decision depends on how far each packet progressed before the reset.

If the writer can prove that a record never left its local queue, either strategy permits the agent to return the record to the accounting retry FIFO. The scheduler can select a surviving connection on A or an eligible server such as B. If the write started and the reply disappeared, the server might already have recorded the event. The agent reports an uncertain outcome rather than sending a possible duplicate. A validated TACACS+ `ERROR` is different again: the server explicitly reported that it could not complete the operation. The configured strategy determines whether to try another server after that reply.

The scope of the failure also determines which resources remain available. If A2 has completed negotiation and is still usable, later requests can continue to use A even though the agent cannot safely repeat a particular record sent on A1. If the pool loses its last usable transport, the agent may need to direct several operations to B while A recovers. The [failure and recovery chapter](scheduling/recovery.md) describes how the agent combines evidence from individual exchanges and connections when making these routing decisions.

## Reading the diagnostics

The statistics reflect the same division of responsibility as the scheduler. The local `queued` gauge counts requests holding waiting places, whereas `wire-in-flight` counts packets awaiting replies on a connection. If repeated observations show a growing queue and little wire activity, the operation's rate allowance or the availability of eligible servers may be limiting dispatch. If the connection remains full while completions decline, the duration of the outstanding exchanges becomes more significant. Neither observation alone reveals the length of a queue inside the server. The [operations guide](scheduling/operations.md#reading-the-diagnostics) explains how to compare these gauges with changes in cumulative counters over the same interval.

## Troubleshooting

If a request failed, first establish whether the agent rejected it locally, received a server decision, or lost the reply. Do not replay a request with an unknown outcome solely because the client timed out. The [diagnostic decision tree](scheduling/operations.md#troubleshooting) connects these observations to the next check and the safest corrective action.

## How to read the series

The articles below follow the decisions in Figure 1. Each can also be read independently. The examples use illustrative numbers unless they identify a configuration default or a test fixture. They are not performance measurements from a production server.

| Subject | Chapter |
| --- | --- |
| Queue order, eligibility, and weighted service | [Admission, fairness, and strict FIFO retries](scheduling/dispatch.md) |
| Socket selection and shared destination limits | [Connections, destinations, and pool growth](scheduling/connections.md) |
| Session state, continuations, and cancellation | [Wire credits and interactive authentication](scheduling/conversations.md) |
| Concurrency estimates and feedback control | [Latency, throughput, and the adaptive window](scheduling/congestion.md) |
| Measured queueing delay, read pauses and regional traffic | [Where requests wait under load](scheduling/performance.md) |
| Delivery evidence and routing decisions | [Failures, retries, and recovery](scheduling/recovery.md) |
| Policy settings and operational evidence | [Configuration, diagnosis, and tuning](scheduling/operations.md) |
| Model assumptions and experimental coverage | [Verification of the scheduling design](scheduling/verification.md) |
