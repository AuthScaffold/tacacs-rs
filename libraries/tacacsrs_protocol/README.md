# tacacsrs-protocol

Pure TACACS+ wire types, logical operations, exchange descriptions, and conversation validation.
This package does not open sockets or depend on Tokio, OpenSSL, YANG, protobuf, or an agent process.

## Layering

The crate stacks three transport-independent layers:

1. **Wire bodies** — the `accounting`, `authentication`, and `authorization`
   message families encode and decode RFC 8907 request and reply octets through
   the `body::TacacsBodyTrait` seam.
2. **Exchanges** — `exchange` pairs one request body with its single reply and
   describes the transfer without performing I/O.
3. **Logical operations** — `operations` expresses caller intent in
   transport-independent types. An operation converts to an exchange, and a
   response type decodes a validated reply with `from_reply`.

A completed exchange yields a response type, which can still report a denial, a protocol `ERROR`, or an unsupported referral. An execution failure yields a `failure::ServiceError` with structured failure facts, not response fields. `operations::OperationOutcome` distinguishes acceptance, policy denial, protocol error, and unsupported terminal behavior without changing routing or retry policy. `AuthorizationResponseStatus::unchanged_execution` turns an authorization reply into an execute-or-deny decision for hosts that cannot apply response attributes.

## Ownership

| Module | Contract |
| --- | --- |
| `header`, `packet`, message families | Wire encoding and complete-buffer parsing |
| `body` | The `TacacsBodyTrait` wire-serialization seam for message bodies |
| `exchange` | Fixed accounting, PAP, and authorization exchanges without I/O |
| `conversation` | Session identity, request/reply sequencing, and exhaustion |
| `proxy_session` | Zero-allocation proxy framing, fixed protocol-field validation, and continuation state |
| `operations` | Shared logical requests, responses, wire conversion, and unchanged-command authorization decisions |
| `failure` | Failure facts and the structured `ServiceError` for failed operations |
| `privilege` | Privilege levels limited to 0 through 15 |

The networking package executes exchanges and owns connection lifetimes.
The local IPC package owns protobuf conversion through `From` and `TryFrom`.
Neither adapter defines a second logical operation model.

## Wire text encoding

The typed message codecs accept only printable US-ASCII (`0x20` through `0x7E`) in text fields. Encoding and decoding reject invalid text without replacing characters. [RFC 8907, Treatment of Text Strings](https://www.rfc-editor.org/rfc/rfc8907.html#section-3.7) defines the encoding rules for each kind of field and refers to [RFC 20, Control Characters](https://www.rfc-editor.org/rfc/rfc20.html#section-5.2) for the excluded characters.

The same text check applies to usernames in authentication `START`, authorization `REQUEST`, accounting `REQUEST`, and authentication `CONTINUE` answers to `GETUSER`. The codecs preserve case and all spaces, including leading, trailing, and repeated spaces. A field containing only spaces remains distinct from an empty field. This implementation uses printable US-ASCII for compatibility with ASCII-only servers and does not implement the [RFC 8265 UsernameCasePreserved profile](https://www.rfc-editor.org/rfc/rfc8265.html#section-3.4) specified by RFC 8907.

Authentication data can carry binary bytes, such as CHAP challenges. The codecs preserve those bytes and apply the text rule when the protocol defines the data as text: the password in a PAP `START`, the reason in a `CONTINUE` with the abort flag set, and the diagnostic message in an `ERROR` reply.

The raw proxy uses a separate framing reader over borrowed byte slices. It validates fixed protocol fields, declared lengths, argument counts, and conversation state, but treats all variable-length field contents as opaque. It preserves empty arguments, control characters, invalid UTF-8, and nonstandard argument syntax without decoding or rewriting them. This compatibility policy leaves content interpretation to the peers; it does not certify their contents as RFC-conforming text. Typed operation and codec validation remains unchanged.

## Build an operation

```rust
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_protocol::operations::{AuthorizationAuthenticationContext, AuthorizationOperation};

let operation = AuthorizationOperation::builder(
    "admin", 15, AuthorizationAuthenticationContext::TacacsPap,
)
.port("tty0")
.remote_address("192.0.2.1")
.service("shell")
.command("show")
.command_args(["interfaces", "brief"])
.build()?;

let exchange = operation.exchange()?;
assert!(!exchange.request_body().as_bytes().is_empty());
# Ok::<(), anyhow::Error>(())
```

The same operation can be sent through the direct client or the local IPC client.
`PrivilegeLevel` rejects values outside the protocol range before an operation reaches either transport.
Authorization arguments retain order, duplicate names, and mandatory/optional separators.

All three exchange constructors are fallible. They prepare one immutable body before network execution or admission.
Each exchange retains protected unobfuscated bytes and their checked wire length, not mutable input fields.
The executor borrows this body for each eligible attempt. Packet ownership copies do not serialize the input again.
`PreparedBody::encode` checks codec output and length. Concrete exchanges also validate their operation-specific inputs.
Prepared bodies redact `Debug` output. This does not guarantee that every temporary codec allocation is zeroized.

## Host authorization

`AuthorizationResponseStatus::unchanged_execution` interprets replies for hosts that cannot apply response attributes.
It rejects malformed arguments, mandatory changes, and non-pass statuses.
It never turns a server denial into an unavailable-service outcome.
This is not an attribute-application engine for hosts that can rewrite commands.

## Validation

```bash
cargo test -p tacacsrs-protocol
cargo tree -p tacacsrs-protocol --edges normal
```

The tests cover pure protocol behavior without a running agent or an asynchronous runtime.
Configuration remains authoritative in the YANG configuration package and is outside this crate's responsibilities.