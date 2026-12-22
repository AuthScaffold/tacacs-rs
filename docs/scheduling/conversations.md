# Wire credits and interactive authentication

An interactive TACACS+ authentication session consists of a sequence of exchanges in which the client and server alternate responsibility for sending the next packet. The client initiates the session with `START`. The server may return a final decision immediately, or it may request additional information, such as a username or password. Each challenge completes the exchange that produced it, even though the server still needs further input to reach an authentication decision. The client supplies that input in a `CONTINUE` packet belonging to the same session.

The duration of a login consequently includes intervals in which the server has no request to process. These intervals can dominate the lifetime of the session, particularly when a user must respond to several prompts. If the connection limited concurrency by counting every open session, a group of users waiting at password prompts could occupy the entire allowance while the server was available to process other work. Counting only the clients currently waiting for a result introduces the opposite error. A client can time out after transmission while the server continues to process its request.

The connection therefore maintains two related forms of state. The *session identifier* associates successive packets with the same conversation. A *wire credit* accounts for a packet that the writer has claimed and for which the server owes a reply. A login waiting for input retains the identifier and releases the credit. An abandoned request that may have reached the server retains both until a matching reply arrives or the connection closes. These lifetimes determine when the agent can safely reuse capacity on a shared connection.

## Multiplexing and packet eligibility

Once a server agrees to share a TCP or TLS connection, the proxy can interleave packets from several TACACS+ sessions on that connection. This is called *multiplexing*. Because two downstream clients might choose the same session identifier, the proxy assigns an upstream identifier to each conversation and restores the client's original identifier on the way back. Within a session, only one request can be outstanding at a time. The reader can therefore check the reply header against a single expected exchange and hand the packet to the waiting task, freeing the reader to handle other sessions even if the downstream client is slow.

The order in which the writer sends packets matters because initial requests and continuations have different routing constraints. A new request waiting in the agent may still use another server. Once a server has issued a challenge, only the original conversation can accept the response. If initial packets were allowed to occupy every credit on that connection, an existing login could have to wait for an unrelated request to finish before submitting its next answer. The writer reserves part of the connection's hard limit for continuations by applying a lower *ordinary window* to initial packets. Figure 1 shows how this distinction affects packet selection.

```mermaid
flowchart TB
    I["Initial packet for a reserved session"] --> G{"Below ordinary window?"}
    C["Pinned CONTINUE"] --> H{"Below hard limit?"}
    A["Validated ABORT"] --> W["Writer selects the oldest eligible packet"]
    H -->|Yes| W
    G -->|Yes| W
    W --> P["Write one complete packet"]
    P --> R{"Reply expected?"}
    R -->|Yes| M["Match reply and release credit"]
    R -->|No| D["Finish after the write"]
```

*Figure 1. The connection writer decides when an assigned packet can go onto the wire. These queues contain work already assigned to a session, not a second server backlog for initial request selection.*

Both eligibility checks in Figure 1 use the same count of outstanding packets. An initial packet requires that count to be below the ordinary window, whereas a `CONTINUE` that expects a reply can proceed up to the hard limit. A valid `ABORT` ends the conversation without requesting a reply and therefore needs no credit. The writer compares the arrival order of eligible packets on this socket. A continuation cannot overtake an earlier initial packet while both have credit. Once the ordinary window fills, a continuation can use the remaining headroom. An abort remains eligible even at the hard limit.

### Calculating continuation headroom

Let *H* denote the hard limit in packets, configured by `tacacsrs:max-in-flight-per-connection`. With only one credit, the connection must use it for both initial packets and continuations at different times. For larger limits, the writer reserves one seventh of *H*, rounded down, with a minimum of one credit and a maximum of eight. The maximum ordinary window is the difference between the hard limit and this allowance. The following values illustrate how the calculation preserves at least one ordinary credit even on a connection with a small limit.

| Hard limit | Continuation headroom | Maximum ordinary window |
| ---: | ---: | ---: |
| 1 | 0 | 1 |
| 4 | 1 | 3 |
| 14 | 2 | 12 |
| 56 | 8 | 48 |
| 100 | 8 | 92 |

At the default hard limit of 56, the writer stops starting new sessions when the outstanding count reaches 48. Up to eight more continuations can then be outstanding. This headroom does not divide the connection into two independent sets of credits. For example, 45 initial packets and three continuations already account for 48 unanswered packets, so the writer must wait for a reply before sending another initial packet. The [adaptive controller](congestion.md) can lower the ordinary window further while preserving the hard limit.

## Credit lifetime during authentication

The raw proxy forwards an interactive ASCII login as a sequence of TACACS+ exchanges. The upstream server issues the challenge and interprets the response. The proxy preserves that conversation across `GETUSER`, `GETPASS`, and `GETDATA` challenges; it does not collect the answers locally and submit a separate PAP request. Figure 2 traces a login that requires one password prompt. The accounting exchange interleaved between `GETPASS` and `CONTINUE` has its own session identifier and sequence, so it can complete without advancing the login.

```mermaid
sequenceDiagram
    participant U as Downstream client
    participant P as Raw proxy
    participant A as Connection A1
    U->>P: START, sequence 1
    P->>A: START, one credit
    A-->>P: GETPASS, sequence 2
    Note over P,A: Release credit and keep conversation
    P-->>U: Prompt for password
    Note over U,P: Prompt idle timer runs
    P->>A: Accounting on another session
    A-->>P: Accounting reply
    U->>P: CONTINUE, sequence 3
    Note over P: Wait in authentication FIFO
    Note over P: Grant turn and release FIFO head
    Note over P,A: Wait for A1 writer and credit if needed
    P->>A: CONTINUE, same upstream session
    A-->>P: PASS or FAIL, sequence 4
    P-->>U: Final decision
```

*Figure 2. Accounting uses the shared connection while the login waits for input. The login's continuation must return to A1 because the server holds conversation state there.*

The proxy opens the next client turn after writing the prompt. While the prompt is open, the login retains a downstream session and its upstream connection affinity, but it holds neither an active upstream turn nor a reply credit. The prompt idle limit defaults to 120 seconds per challenge. A prompt keeps the downstream connection active without extending the lifetime of the captured credentials.

When the read loop receives a `CONTINUE`, it records the arrival time before waking the session task. The continuation gets the full captured request timeout from that instant, capped by credential expiry. The proxy validates the session and sequence number before admission. The [normal authentication queue](dispatch.md#admission-of-ascii-authentication-continuations) determines when the continuation receives a grant. The pinned server's exchange timeout starts after the grant. A subsequent login can receive a grant on A2 while the continuation waits for a credit on A1.

When the writer sends the continuation, it uses the upstream session identifier assigned to the original `START` and the next sequence number, 3 in Figure 2. If A1 fails, even another socket to the same server cannot resume the conversation. The proxy ends the login without replaying the answer. This restriction applies even if the writer can establish that it never transmitted the continuation.

The [parked-login fixture](../../libraries/tacacsrs_networking/tests/upstream_archetypes.rs) holds 80 prompts on one upstream connection while accounting progresses. The raw proxy separately defaults to 64 sessions on **one downstream connection**. The two numbers describe different sides of the agent.

## What cancellation can and cannot undo

The writer's claim is a boundary for replay safety. The writer checks the exchange deadline under the same lock that grants a wire credit. If the deadline has passed, the writer skips the packet even if the caller has not yet processed its timeout. During connection teardown, the session manager retains the identities of unsent tickets so a concurrent cancellation can still establish non-delivery before the close notification arrives. After a claim, a cancelled caller cannot know how much the peer received. The connection must still be able to recognize a late reply.

```mermaid
stateDiagram-v2
    [*] --> Reserved
    Reserved --> Withdrawn: Cancel before writer claim
    Reserved --> Withdrawn: Deadline reached before writer claim
    Reserved --> Outstanding: Writer claims a credit
    Outstanding --> Matched: Reply arrives
    Outstanding --> Orphan: Caller stops waiting
    Orphan --> Discarded: Matching late reply
    Orphan --> Closed: Transport closes
    Outstanding --> Closed: Transport closes
    Withdrawn --> [*]
    Matched --> [*]
    Discarded --> [*]
    Closed --> [*]
```

*Figure 3. A caller can finish before its packet does. The orphan state retains the session identifier and credit until the connection can account for the packet.*

An **orphan** is an unanswered request whose caller has gone away after the writer claimed the packet. The connection retains its reply credit and session ID until a matching late reply arrives or the connection closes. This prevents new requests from reusing occupied credits or receiving a late reply intended for another session.

The connection close log counts a request as active until the client observes cancellation or timeout. Once the client marks the request as orphaned, it still contributes to `pending_replies` but no longer contributes to `active_sessions`. A slow reply alone does not make the request an orphan.

Orphans count against the adaptive window and connection-ranking load as well as the configured hard limit. For example, if the adaptive window is eight and all eight requests become orphans, cancellation does not admit eight more requests. New initial packets wait for replies or another usable connection. A matching late reply still contributes to the connection's latency estimate.

When orphans occupy at least three quarters of the ordinary scheduling window and the oldest has waited at least one second, the pool can consider graceful rotation. The threshold follows sustained changes in the adaptive window. During a temporary latency probe, the pool uses the saved window so the probe itself cannot trigger rotation. If the last socket still has live sessions and some ordinary headroom, it retains that socket while seeking a replacement. The pool checks membership again before removing a socket so that two simultaneous rotations cannot each assume the other socket will remain.

An independent silence timer becomes relevant if orphans remain and either no live sessions remain or orphans exhaust the ordinary scheduling window. The timer starts from the later of the oldest orphan's timestamp and the last reply. The timeout is twice the endpoint connection timeout, bounded to 2–30 seconds, or 15 seconds when the endpoint has no timeout. A write that cannot finish has a separate stall timer. A stalled write and an unanswered packet call for different [diagnostic checks](operations.md#troubleshooting).

## Client-initiated termination

A valid `ABORT` is a continuation with the abort flag. The server does not owe a reply. The proxy bypasses packet-rate admission, and the upstream writer needs no reply credit. The proxy still checks framing, size, session ownership, and the expected turn. A completed write ends the local abort operation; the caller need not wait for dedicated socket shutdown.

Once the shared writer accepts an `ABORT`, the caller's deadline limits how long the caller waits for confirmation. The writer can still send the queued packet after that deadline to release the session on the server. If the original connection closes first, the writer discards the packet. The proxy never sends it on a replacement connection.

An abort for a session that is already gone does not start another login. On a live session, setting an abort bit on an invalid sequence does not make it a valid abort. The proxy can return a local `ERROR` when the protocol still permits a reply. Once it accepts a valid abort, it suppresses fallback replies even if writing upstream subsequently fails.

## Why an oversized frame ends a downstream connection

The 12-byte TACACS+ header declares the size of the body. If that size exceeds the frame allocation limit, reading the whole body would defeat the limit. Skipping the body and treating the next bytes as a header would lose framing. The proxy therefore stops accepting new frames on that connection.

A possible authentication continuation needs one extra check: the proxy must know whether a reply is permitted. It reads at most the five-byte fixed prefix under the original frame deadline, deobfuscates that prefix when required, and verifies the two lengths and flags. Two 16-bit lengths plus five bytes permit at most 131,075 bytes. A larger declaration rules out a valid continuation without a prefix read.

For an oversized abort, the proxy neither forwards the packet nor sends a reply. The upstream session may persist until the peer expires it. For other oversized requests, the proxy can send a local `ERROR` if it owns the turn and has sequence space. An operation-specific size rejection of a fully read frame does not by itself cause this loss of framing.

The writer remains available during prefix inspection. The proxy cancels the offending task, ends parked prompts, and allows already accepted sibling exchanges to finish within their deadlines. If a queued challenge would ask for input the agent can no longer read, the writer substitutes a local `ERROR`. The proxy does not invent an upstream abort. A downstream write failure can still prevent delivery.

The implementation spans the [session manager](../../libraries/tacacsrs_networking/src/session/manager.rs), [multiplexed writer](../../libraries/tacacsrs_networking/src/connection/multiplexed/write_loop.rs), [continuation codec](../../libraries/tacacsrs_protocol/src/authentication/continue_packet.rs), and [raw proxy bridge](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/mod.rs). For the distinction between a safe retry and an uncertain outcome, see [failures and recovery](recovery.md).
