# tacacsrs-networking

`tacacsrs-networking` owns TACACS+ transport establishment, adaptive
single-connection reuse, packet framing, multiplexing, sequencing, response
routing, and connection recovery.

## Two Client Lanes

Most TACACS+ operations are one request followed by one reply. Accounting,
authorization, and PAP authentication use the fixed exchange lane:

```rust,ignore
let reply = client.execute(&exchange).await?;
```

An exchange constructor validates and serializes its body before execution.
The executor borrows its immutable body and parses the typed reply.
Networking owns the random session ID, request/reply sequence numbers
`1/2`, header validation, transport selection, and cleanup.

Transparent proxying and genuinely interactive authentication use a mutable
conversation:

```rust,ignore
let mut conversation = client.open_conversation().await?;
let reply = conversation.round_trip(request).await?;
```

`round_trip` enforces one outstanding packet, one session ID and packet type,
and odd/even sequence progression. RFC 8907 sequence numbers never wrap. A
conversation must restart with a new session ID after exhaustion.

ASCII authentication is intentionally absent from the typed fixed API. The raw
conversation and agent proxy retain wire-compatible GETUSER, GETPASS, GETDATA,
RESTART, and terminal reply handling.

## Shared Connection Runtime

One owned driver polls the reader and writer futures for each confirmed single-connect stream.
The writer consumes a bounded outbound queue because bytes on one TCP/TLS stream
must be serialized. The reader can receive server replies in any cross-session
order and routes each packet by its TACACS+ session ID.

Fixed exchanges register a direct one-shot route:

```text
execute(&exchange)
  -> reserve random nonzero session ID
  -> registry[session ID] = expected header + one-shot sender
  -> bounded outbound queue
  -> server reply arrives in any session order
  -> reader validates type/version/sequence
  -> one-shot receiver wakes the matching operation
  -> completion removes the route and releases the ID
```

Conversations keep a route across turns and arm a one-shot slot only while waiting for a reply.

The reader ignores unknown or late replies after cancellation. A metadata
mismatch on an active route is a protocol violation and closes the shared
connection. Reader or writer failure stops admission and closes all routes so
every waiter observes connection failure. Networking serializes shared
connection recovery to avoid simultaneous reconnect probes.

The driver records a terminal failure and stops accepting sessions before it closes the outbound queue or wakes reply waiters. A request that the writer queue did not accept returns `PacketNotSent`. If the queue accepted the request and the connection failed before a valid reply, the outcome remains unknown. The writer does not drain queued packets after a terminal failure.

An authentication abort has no server reply. The conversation keeps its session open until the writer confirms the abort write, so a graceful close cannot overtake the abort. Ordinary packets do not wait for a separate write acknowledgment.

The single-connect flag negotiates connection reuse only in the first request
and first reply. Later packets can omit the flag. They do not change the
negotiated state.

A TACACS+ `ERROR` status completes one protocol session. Networking does not
interpret that status as a request to drain or close the shared connection.
Higher-level routing code can classify an explicit `ERROR` as safe to replay on
another server. That replay does not change this connection-level behavior.
RFC 8907 defines no general in-band signal that asks a client to stop creating
sessions on an established single-connect connection. To retire a connection,
the server must close its transport. Closing an idle transport does not interrupt
a TACACS+ session. Closing a transport with active sessions gives those sessions
an unknown outcome.

A server can enforce a local drain. It can return `ERROR` for new sessions,
finish sessions that are already active, and then close the transport. The
`ERROR` does not tell the client to stop creating sessions. The server must
continue to reject new sessions until it closes the transport.

Cancellation after outbound enqueue has an indeterminate distributed outcome:
the server can process the request before the cancellation reaches it.
Networking does not automatically replay an in-flight accounting,
authorization, or authentication operation.

## Dedicated Fallback

When single-connect is enabled, the first session opens a negotiating `MultiplexedConnection` and sets `TAC_PLUS_SINGLE_CONNECT_FLAG` on its first packet while concurrent callers wait for the first validated reply. If the server echoes `TAC_PLUS_SINGLE_CONNECT_FLAG` in that reply, the client publishes that `MultiplexedConnection` into the shared cache immediately, and waiting callers multiplex onto the same stream without opening extra connections.

When single-connect is disabled in configuration or omitted from the server's first reply, operations use dedicated TCP/TLS streams with the same exchange descriptor and response validation. After the server declines single-connect on the first reply, waiting and later callers open dedicated streams while the initial session finishes on the negotiating connection.

## Certificate Revocation

The `revocation` module defines the contract between the TLS handshake and a host-owned revocation verifier. Networking does not fetch, cache, or interpret revocation evidence. A host implements `RevocationVerifier` and attaches it with `PreparedEndpoint::with_revocation_verifier` or `NativeConnector::with_revocation_verifier`. The [`tacacsrs-revocation`](../tacacsrs_revocation/README.md) crate provides `CrlVerifier`, a CRL implementation. `RevocationSettings` carries the policy: `RevocationEnforcement`, the `DistributionPointPattern` allowlist, the prefetch `DistributionPointUrl` list, and the fetch limits. `RevocationNetwork` gives the verifier the local binding and connection guard of the server.

After OpenSSL verifies the server certificate path, peer identity, and trust, the handshake asks the verifier for a `RevocationDecision` about the `VerifiedPath`. When the verifier needs evidence, the handshake pauses with OpenSSL `SSL_set_retry_verify` before the client sends its certificate. The verifier then obtains evidence off the async worker, within the connection timeout. The handshake resumes on the same socket. A second `NeedEvidence` decision rejects the server.

Revocation is checked only when a connection is established. No code in this crate closes an established connection because evidence expires, a refresh fails, or the policy changes. Exact pinned end-entity trust skips the check and increments `revocation-pinned-skips`. Certificate verification disabled for development also skips the check. TCP and PSK endpoints ignore the verifier.

## Packet Ownership

`PacketReader::new` and `PacketWriter::new` accept `Option<SecretBytes>` instead of raw key vectors.
Dedicated connections, shared connections, and promotion copies retain protected key owners until those owners drop.
Each `SecretBytes` owner redacts its `Debug` output and zeroizes its key allocation on drop.

With a configured key, the reader rejects `TAC_PLUS_UNENCRYPTED_FLAG` before reading the body, and the connection runtime closes the rejected connection. This policy applies to every packet on dedicated and shared connections. Without a key, the reader leaves bodies unchanged, including normal unobfuscated TACACS+ over TLS.

Networking exposes packet bodies as byte slices and formats them as redacted metadata.
`Packet::drop` zeroizes the owned body. This does not guarantee that every temporary serialization buffer is zeroized.
The writer serializes the 12-byte header and body into one contiguous buffer and writes the complete frame.

TACACS+ shared-secret obfuscation is not confidentiality. PAP is allowed over
the operator-configured transport for interoperability. Prefer TACACS+ over TLS
1.3 for production deployments.

## Preparation Payload

`PreparationPayloadLedger` provides checked reservation and release without a configuration schema or async runtime.
`PreparationPayload` shares the reservations for one endpoint. Byte owners release temporary reservations only after their buffers drop.
Native TLS preparation can accept this owner through `prepare_with_payload`. The ordinary `prepare` methods are unmanaged entry points.
They use the same implementation without a candidate limit. They are not a global resource guarantee.

The payload measure includes Rust strings, keys, callback DER, and temporary metadata and comparison buffers.
It excludes native object internals, fixed-layout and collection metadata, allocator slack, connection execution, and process RSS.
Known byte copies require reservation before allocation. Opaque native encodings pass a handoff check before retention or another copy.
Client-chain deduplication stores accounted DER owners in a `BTreeSet` to avoid quadratic comparisons.
All live DER buffers retain their reservations until the set drops, including rejection paths.
The caller must retain its registered work lease through blocking execution and queued results.
The agent owns this scheduling contract. Networking does not create a preparation executor.

## Baseline

The ignored `routing_burst_baseline` tests compare registry mechanics without
network latency. On the Windows debug build used during this redesign, 512
reverse-order exchanges measured approximately:

| Route | Exchanges/s |
|---|---:|
| Conversation channel | 56,173 |
| Direct fixed one-shot | 89,899 |

This is about a 60% routing-throughput increase in that non-CI diagnostic run.
The values are informational rather than stable performance thresholds.

Run both baselines with:

```bash
cargo test -p tacacsrs-networking routing_burst_baseline --lib -- --ignored --nocapture
```