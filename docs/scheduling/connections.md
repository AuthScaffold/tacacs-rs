# Connections, destinations, and pool growth

Connection reuse reduces the frequency with which a TACACS+ client must establish TCP connections and, where TLS is enabled, negotiate transport security. Its effect on throughput depends on how the server distributes work. A server that processes exchanges concurrently on one connection may be able to serve the entire workload on that socket. A server that stops reading a connection while a fixed number of requests are active can leave additional processing capacity available to other connections. Both behaviors are compatible with a successful negotiation of TACACS+ single-connect, which establishes that sessions can share a connection without specifying how the server schedules them.

Opening additional connections can improve throughput in the second case, provided the server has spare capacity and permits the additional sockets. Some servers instead reject connections above a configured limit or close an established connection to admit a new one. In the latter case an attempt to expand the pool can interrupt work that was already progressing. Because the server does not advertise these limits during single-connect negotiation, the agent combines a configured limit on physical sockets with a policy that adjusts pool growth in response to observed connection failures.

The agent applies the two controls at different levels. A *pool* owns the connections that share a compatible transport configuration and ranks them using their individual loads and reply times. A *destination budget* limits pooled sockets for the active configuration of a network destination, even when several pools use different credentials to reach it. The default `tacacsrs:max-connections` is four. Within that budget, establishing and draining sockets retain permits until they close.

## Endpoint configuration and single-connect negotiation

An **endpoint** describes a configured server, including its address, credentials, transport settings, and supported operations. The agent normally opens connections on demand, so an endpoint can appear in a statistics report before the agent has contacted the server. Compatible endpoints can share a **pool**, the set of connections available for their requests.

With single-connect enabled, the pool reserves a socket permit before starting connection setup. The first request and reply negotiate whether multiple TACACS+ sessions may share the connection. Each additional pooled socket negotiates independently, as shown in Figure 1.

```mermaid
flowchart TD
    A["Endpoint selected"] --> B{"Single-connect requested?"}
    B -->|No| D["Open a dedicated connection"]
    B -->|Yes| C{"Eligible pooled session available?"}
    C -->|Yes| R["Reserve a session on that socket"]
    C -->|No| P{"Can this pool start setup?"}
    P -->|No| W["Check an alternative or wait globally"]
    P -->|Yes| S["Reserve permit and establish transport"]
    S --> N["First exchange negotiates sharing"]
    N -->|Flag echoed| H["Publish reusable socket"]
    N -->|Flag absent| F["Release pool permit and finish this conversation"]
    F --> D2["Later conversations use dedicated sockets"]
```

*Figure 1. Pool creation and session creation are separate events. A socket can exist before it is safe to share.*

While the first reply is outstanding, the scheduler can check another eligible connection or server. If the reply confirms single-connect, other sessions can use the socket. For example, accounting can progress on the same connection while the first login waits at a password prompt.

If the initiating client leaves during the first write, the writer finishes the frame within its existing write timeout. Once the last session and the write have both ended, the agent closes a socket whose negotiation is still unresolved. The next request can negotiate on a fresh socket without waiting for the abandoned request's reply. Local cancellation alone does not count as a transport failure. The agent sends no additional accounting record to complete negotiation, and closing the socket does not establish whether the server processed the original request.

If the first validated reply declines single-connect, the socket releases its pooled permit immediately but stays open for the initiating conversation. Subsequent dedicated connections do not count against the pool cap. Agent rate limits, deadlines, local ingress limits, and operating-system resources still apply. A dedicated login waiting for a password retains its socket until the conversation finishes or expires.

With `connect-preflight` set to `accounting-watchdog`, a client that supports accounting sends a WATCHDOG record during initialization. Either a valid accounting success or a valid accounting `ERROR` proves the peer replied. This exchange can negotiate single-connect before user traffic arrives. The pool checks accounting support across compatible routes, so the operation that happened to arrive first does not decide whether preflight runs.

## Ownership of connection setup

An incoming request can create demand for a pooled connection without being the first request to use it. This occurs when several requests arrive before the preferred client has completed initialization. Allowing each request to start its own initialization would duplicate setup work. Requiring every request to wait for the original caller would make the time required to reach a backup depend on the responsiveness of the preferred server. The pool instead serializes its own setup while allowing different pools to initialize concurrently.

When client creation cannot finish immediately, the pool assumes responsibility for the pending task. Its lifetime is independent of the caller's remaining execution budget. In Figure 2 the scheduler obtains a session on server B while the preferred server A completes its preflight. The only packet sent to A during initialization is the preflight record, so the client request can complete on B without any ambiguity about whether A has already processed it.

```mermaid
sequenceDiagram
    participant S as Global scheduler
    participant A as Pool A
    participant B as Pool B
    S->>A: Check preferred route
    A-->>S: Preflight pending
    S->>B: Check alternative
    B-->>S: Session reserved
    S->>B: Send the client request
    B-->>S: Return the reply
    Note over A: Preflight completes independently
    A-->>S: Publish capacity and wake waiters
    S->>A: Check A for a later request
```

*Figure 2. The original request completes on B while A finishes preparing its client. The request is not sent again when A becomes ready.*

The completion signal is sent after the setup owner releases its lock. Woken requests can therefore check the published result immediately. If setup fails, the pool records the failure against its generation and applies the [reconnection policy](recovery.md#four-clocks-that-can-delay-recovery). A late result cannot replace a newer client.

### Direct and routed callers sharing a pool

The pooled path applies when a client uses single-connect. For a diagnostic request, [`tacon --dedicated`](../tacon.md#connection-behavior-direct-mode-only) opens a separate connection to the selected server. That path bypasses turn selection, pool ranking, and the shared socket budget. It does not use the agent's dispatcher.

Both paths use the same [session and setup decisions](../../libraries/tacacsrs_networking/src/client/selection.rs). After a scan finds no usable member, the setup owner checks negotiation and pool membership again. A sibling might have restored the pool during the scan. In that case a direct caller can resume selection, while a routed caller can consider another endpoint. Only a caller that still needs a new connection competes for a physical socket.

A direct caller holds a local turn while it waits. A routed request remains at the head of its operation queue and subscribes to changes in the pools it can use. The difference matters even when the pool has free credits. Suppose a connection has eight credits and a direct caller holds the only local turn. A routed probe must defer to that caller. Once the direct caller reserves one session, seven credits remain. Waiting for the first reply would leave all seven unused if no other event woke the probe.

The [turn scheduler](../../libraries/tacacsrs_networking/src/scheduler.rs) selects a successor while holding its lock and sends the notification after releasing it. If another direct ticket is eligible, that ticket receives the turn. Otherwise, the routed probes can compete again. Cancelling the selected ticket follows the same handoff rule without spending its scheduling weight.

### When another caller can follow setup

A routed grant reserves the right to establish a connection. The grant can expire or be dropped before the caller starts a dial. Publishing a pending connection at reservation time would give followers an attempt to wait for even though the owner might never start it.

The [setup lease](../../libraries/tacacsrs_networking/src/client/selection.rs) publishes progress when the routed caller activates the grant. A direct setup owner can publish earlier because it already owns the attempt while waiting for a physical permit. In both paths the lease associates one setup owner with one progress record. Direct followers can observe that record, while routed probes remain free to check other endpoints.

| Event | Follower behavior |
| --- | --- |
| Routed grant reserved but unused | Wait for a change or try another eligible pool. No transport origin exists yet. |
| Dial starts | A direct follower can observe the owner's transport origin and wait for the result. |
| Owner cancels during a transport poll | The old progress record stays published until the poll settles. A new owner cannot replace it early. |
| Setup releases ownership | The pool wakes eligible callers after it releases the setup lock. Each caller checks capacity again. |

Each follower can bring a different server deadline. The [setup owner](../../libraries/tacacsrs_networking/src/transport_observation/setup.rs) keeps the earliest deadline and its count directly in the setup state. Later deadlines occupy an ordered index. If three callers share the earliest deadline, cancellation of one leaves the other two protected. Removing the last one promotes the next group. The transport can therefore check for expiry on every poll without scanning the followers.

If the owner leaves while a transport poll is running, the poll retains the setup slot until it publishes its result. The [transport generation](../../libraries/tacacsrs_networking/src/transport_observation/epoch.rs) retains the completion time so routing can distinguish a late connection from a timely connection whose result was published late. The [exchange observation](../../libraries/tacacsrs_networking/src/transport_observation.rs) tracks submission separately. Releasing a setup slot cannot turn an uncertain delivery into a safe retry.

An expiry observed during a running transport poll remains relevant even after the follower leaves. The owner retains the earliest such expiry until it can compare it with completion and abandonment times. Once a terminal result is published, withdrawing a follower no longer requires the lifecycle and setup locks.

## Destination identity and pool compatibility

Separate configuration entries can identify the same network destination. For example, a deployment may give authentication and accounting different server names to maintain independent routing preferences. Counting four connections independently for each name could then open eight sockets to a destination that accepts only four. The agent groups entries by destination and uses the lowest configured limit in the group. Within that group, only entries with compatible transport settings can share established sockets. Figure 3 illustrates the two levels of grouping with three entries and two client identities.

```mermaid
flowchart TB
    A["Login route: cap 4"] --> P["Pool P: compatible settings"]
    B["Audit route: cap 3"] --> P
    C["Other identity: cap 2"] --> Q["Pool Q: different credentials"]
    P --> D["One destination budget: 2 permits"]
    Q --> D
    D --> S1["Socket 1: independent window"]
    D --> S2["Socket 2: independent window"]
```

*Figure 3. Three logical entries share the lowest cap, two. Two entries can also share their physical connections; the third needs a different pool.*

The destination key contains the configured host, port, requested source address or source interface, egress interface, and virtual routing and forwarding instance (VRF). IP addresses use canonical form. DNS names ignore case, but an absolute name ending in a dot remains distinct from a search-relative name. The agent does not resolve aliases to decide whether two names denote the same machine.

Strict and best-effort binding policies share a socket budget if the requested constraints match. A best-effort connection that relaxes a constraint keeps the original budget. Different routing constraints create different budgets even when the address and port match.

Transport reuse has stricter requirements. The agent compares the materialized transport settings, including credentials, server identity checks, binding policy, timeout, wire limit, and congestion mode. The logical name, supported operations, and configured socket cap may differ. Compatible entries keep their own operation circuits while sharing a transport pool and its counter epoch. A dedicated-only entry neither lowers the shared cap nor consumes pooled permits.

Removal applies to the logical route even when another entry retains the pool. For example, if a reload removes an accounting alias but keeps an authentication alias, an earlier request can still select the accounting route during its grace period. At the cutoff, a waiting request must reconsider its alternatives. Authentication can continue on the existing connection. Reintroducing the accounting alias does not reopen the retired route for old requests.

### Permit handoff between pools

Suppose the cap is one and Pool P holds the socket. If the audit route uses P, it can send accounting traffic on that socket while a login waits at a password prompt. If the audit route requires Q, it cannot borrow P's authenticated transport. The coordinator first looks for an idle socket to retire. If all suitable sockets are busy, it can temporarily pause new sessions on a confirmed socket and let its current exchanges finish.

A pause appears as an `effective-window` of zero. A live prompt still needs its connection, so the coordinator protects the prompt and reconsiders other sockets. A different socket may become idle first. A permit changes hands only after its owner releases it.

Authentication has an additional constraint. If sockets with parked prompts occupy the entire destination budget, waiting for a permit can also block the `CONTINUE` that would release it. The scheduler skips that dial for the current scan and tries the remaining routes, including a last-resort trial on an existing connection. This rule also applies when a `WATCHDOG` preflight needs the socket. If no route can serve the request and no other capacity wait remains, the new login fails locally. The pinned conversation keeps its original connection and its place in the authentication FIFO.

When a transport or aggregate failure forces the agent to replace a connection generation, the old generation has one second to drain before forced cleanup. In this case a new login can wait for the socket permit because cleanup does not depend on the user answering a prompt. A prompt still open at forced cleanup fails on its original connection. The agent does not replay it on a replacement socket.

The global scheduler represents all requests waiting for the same destination with one handoff. For example, if both authentication and accounting need a socket in Q, cancelling the accounting request leaves P draining for authentication. If the last waiter leaves before retirement, the coordinator lifts the pause and P can accept new sessions again. The requests retain their places in their respective operation queues throughout the handoff.

The [binding loop](../../libraries/tacacsrs_networking/src/routed/client.rs) replaces its notification subscriptions after each scan. It retains destination demand across those scans for as long as the destination still needs a socket. Consider two destinations, A and B. A signal from B can prompt a new scan even when B has no capacity by the time the request runs. Releasing A's demand at that point would let a later caller take its place and could interrupt a drain already in progress.

```mermaid
sequenceDiagram
    participant R as Routed request
    participant A as Destination A
    participant B as Destination B
    R->>A: Register demand after a scan finds no grant
    Note over A: An existing connection starts draining
    B-->>R: Capacity changed
    R->>B: Check again
    B-->>R: Still busy
    R->>A: Renew notification, retain demand
    Note over A: The same drain continues
    A-->>R: Socket released
    R->>A: Claim the permit and release demand
```

If B grants a session instead, the binding releases its demand on A. A deadline, cancellation, or a scan that no longer needs a socket on A also releases that demand. The physical permit stays with the connection until the transport releases it.

### Fairness when several routed heads overlap

The destination budget gives each direct setup owner its own entry. Routed heads share a single entry so the destination does not duplicate the dispatcher's operation queues. If one routed head arrives before another leaves, that shared entry could remain at the front indefinitely. The budget therefore moves it behind the registered direct owners after it wins a physical permit.

| Event | Destination order, first to last |
| --- | --- |
| Routed request A needs a socket | Routed |
| Direct setup D registers | Routed, D |
| Routed request B joins A | Routed, D |
| A wins a permit | D, Routed |
| A cancels before activation | D, Routed |
| D takes the returned permit and releases its demand | Routed |

This rule bounds overtaking in **physical grants**, not elapsed time. A registered direct owner can have at most one successful routed grant ahead of it, plus any older direct owners. The rule does not force an active connection to close, guarantee a response from a server, or change the operation weights. Failed probes and rescans leave the order unchanged.

## Connection ranking behind a load balancer

A virtual IP address (VIP) can represent several backend machines. The load balancer may direct successive connections to machines with different processing times, or it may direct both connections to the same machine. A single average for the configured address would obscure any persistent difference between the two connections. The pool therefore measures each socket separately. This allows it to favor the faster observed path without identifying the backend or assuming that a new socket provides independent processing capacity.

For each candidate, the pool counts unanswered packets, initial packets queued for the writer, and reserved sessions that have not submitted their first packet. These are distinct stages of committed work. An unanswered packet whose caller has gone away still counts. A prompt waiting for a person's response does not. The pool excludes paused sockets and cannot reserve beyond a socket's current window.

With `least-outstanding`, the pool chooses the eligible socket with the smallest committed load. The next tie starts at the slot after the last successful reservation and wraps around the pool. For example, with loads of 3, 2 and 3, the second socket receives the next request. If all three then have a load of 3, the third socket receives the following request. A failed reservation does not advance the rotation. Reply times can influence the [window on each socket](congestion.md), but they do not rank eligible sockets.

With `latency-preferred`, the pool first gives an unused, unmeasured sibling a discovery request. That socket negotiates its own single-connect capability. Among measured sockets, the pool favors low-latency connections below their packing threshold. The fast group extends to `1.25 × minimum smoothed round-trip time + 2 ms`. A socket's packing threshold is three quarters of its scheduling window, rounded down, with a minimum of one.

Once the fast sockets reach their packing thresholds, the pool compares the remaining candidates using a *delay score*. Let *R* be a socket's smoothed round-trip time in milliseconds and *L* its current load in exchanges. The score for assigning the next exchange is *R* × (*L* + 1). The additional unit includes the proposed assignment and ensures that an idle connection still has a score proportional to its latency. Although the score has units of time, exchanges on a shared socket can overlap, so it cannot predict the completion time of an individual request.

The following example assumes that both sockets have already supplied timing samples, have an ordinary window of 48, and remain available for selection. Each therefore has a packing threshold of 36.

| Socket | Smoothed time | Committed load | Delay score |
| --- | ---: | ---: | ---: |
| A1 | 10 ms | 36 | 370 ms |
| A2 | 20 ms | 3 | 80 ms |

The fast group ends at 14.5 ms, so the pool prefers A1 while its load is below 36. At 36, A1 still has twelve ordinary credits available, but the pool now compares both delay scores. A2 has the lower score and receives the next request. The packing threshold changes the ranking without reducing A1's window.

## Growing, contracting, and replacing the pool

The pool can grow when the fast sockets reach their packing threshold, when the sole socket is congestion-limited under load, or when unanswered abandoned requests threaten progress. In `least-outstanding` mode, the packing test includes all eligible sockets regardless of latency. The connection cap is a maximum, so a lightly loaded pool may use just one connection. Growth also depends on available permits, existing setup work, and the temporary growth ceiling. A newly negotiating socket can suppress another expansion for up to two seconds. Discovery uses a real exchange rather than a separate synthetic latency test.

Some peers reject a new connection or evict an old one when a client exceeds a limit. The client treats a failed expansion, an abrupt early close before the new socket receives any reply, or a correlated loss of an existing socket as evidence to restrict further growth. For example, the cache checks for abrupt incumbent loss during a sibling dial or within 500 ms of publication. These signals are heuristics; they do not establish the peer's actual policy.

For approximately 30 seconds, the pool can reduce its **scale-out ceiling** to the surviving capacity. If that ceiling is three and a normal close leaves two sockets, the pool can refill to three. It cannot add a fourth until the restriction lifts. A failed socket awaiting physical close still consumes a hard permit, but it does not inflate the estimate of surviving capacity. Initial and replacement setup use the shared physical cap so an empty pool need not wait for this growth timer.

Scale-in follows a different clock. After expansion, a maintenance task checks about every five seconds. It keeps the fastest viable socket and can retire other sockets after at least 15 idle seconds. A live session, an active write, or an unanswered request prevents idle retirement. The task remains available when only one member remains, ready for a later expansion.

## Reload and shutdown

### Allow for overlap during configuration changes

The agent applies the lowest cap across matching entries. A rename or cap change can preserve a compatible pool. Reducing a cap does not revoke existing permits. If a reload removes a transport pool or takes away its authentication role, the agent gives the affected destination a new budget and retires its previous pools together. Other destinations retain their pools. An authentication prompt can then finish on the old socket while the next login starts on a new socket, even with a cap of one.

Size each upstream server for the number of sockets that can reach it, including retiring connections. For example, two round-robin destinations can both land on the same backend. With a cap of four each, that backend could receive eight pooled connections from one agent, or sixteen while both destinations replace a full set of pools. Allow additional capacity for other agents, dedicated sessions and overlapping reloads. If the server rejects new connections or evicts existing ones, new logins can stall or an existing prompt can fail. Check the backend's connection limit and placement before raising the agent's cap.

The pool registers connection drivers before it makes them available for selection. If the first reply never arrives or the initiating client disappears, the owner still has a handle for cleanup. Shutdown closes admission, stops new setup, and joins owned work within the shutdown deadline. Connections that never finished negotiating still need cleanup.

For implementation details, compare [destination identity and pool compatibility](../../libraries/tacacsrs_agent/src/upstream/manager/prepared_server.rs), [pool grants](../../libraries/tacacsrs_networking/src/client/selection.rs), [socket budgets and handoff](../../libraries/tacacsrs_networking/src/scheduler/socket_budget.rs), and [connection ranking](../../libraries/tacacsrs_networking/src/single_connect/cache/ranking.rs). The next article examines [what one reserved session can send](conversations.md).
