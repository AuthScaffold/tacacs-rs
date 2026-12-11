# Standards

This chapter lists the standards that TACACS-rs implements and states how far each implementation goes. Each section describes the supported parts of a standard, the places where the project deviates from the standard or extends it, and the parts that the project does not implement. The chapter ends with a summary table. If a feature is absent from this chapter, assume that the project does not support it. The [Configuration](configuration.md), [Agent](agent.md), and [YANG](yang.md) chapters contain the operational detail behind each statement.

## TACACS+ (RFC 8907)

RFC 8907 defines the TACACS+ packet format and the authentication, authorization, and accounting exchanges. The [tacacsrs-protocol](../libraries/tacacsrs_protocol/README.md) crate owns the wire bodies and exchange rules, and [tacacsrs-networking](../libraries/tacacsrs_networking) owns connections, sessions, and single-connect negotiation. The client side of the protocol is implemented. The project does not contain a TACACS+ server.

The packet layer encodes and decodes the 12-byte header with major version `0xc`, minor versions 0 and 1, the three packet types, the session ID, the sequence number, and the `TAC_PLUS_UNENCRYPTED_FLAG` (`0x01`) and `TAC_PLUS_SINGLE_CONNECT_FLAG` (`0x04`) flags. Conversations validate sequence numbers and session IDs. The body length field allows up to 2^32 − 1 bytes in RFC 8907. The standalone codec accepts at most 65,536 bytes. In the agent, the runtime policy `max-packet-body-length` sets the frame limit (default 65,536 bytes), and each operation's `max-body-length` limits requests further (default 4,096 bytes for authentication and 16,384 bytes for authorization and accounting). See [runtime policy](agent.md#runtime-policy).

Body obfuscation uses the MD5 pad from RFC 8907 when a shared secret is configured. Upstream readers and the downstream proxy reject headers carrying `TAC_PLUS_UNENCRYPTED_FLAG` when their respective shared secret is configured, and close the connection before reading the body. This policy applies to every packet, including authentication continuations. This obfuscation is not encryption. If no shared secret is configured, packets carry the unencrypted flag. Normal TACACS+ over TLS remains unobfuscated; a legacy TLS configuration that explicitly adds a shared secret still requires body obfuscation. Plain TCP without a shared secret requires the `allow-plain-tcp-without-shared-secret` validation relaxation.

Support for each part of the protocol is as follows:

- **Authentication**: the typed client API implements PAP login, which uses minor version 1 and a single START and terminal REPLY exchange. A nonterminal reply to a PAP START is rejected. Interactive ASCII login is available only through the [raw TACACS+ proxy](agent.md#raw-tacacs-proxy), which forwards bodies unchanged and continues `GETDATA`, `GETUSER`, and `GETPASS` exchanges. The codec can encode and decode the CHAP, MS-CHAP, and MS-CHAPv2 authentication types and the `CHPASS` and `SENDAUTH` actions, but the client API does not offer these as operations.
- **Authorization**: the typed client API sends authorization requests with arguments and an authentication context of ASCII, PAP, or unauthenticated. The `tacacsrs-bash-plugin` uses authorization for SONiC command checks.
- **Accounting**: the typed client API sends records with the `START`, `STOP`, and `WATCHDOG` flags. The agent also sends `WATCHDOG` records for the `accounting-watchdog` connect preflight and for the optional upstream watchdog. See [startup warm-up](agent.md#startup-warm-up).
- **Single-connect**: the client negotiates single-connect mode from the first reply on a new connection, then multiplexes sessions onto that connection or falls back to dedicated connections. The raw proxy negotiates single-connect with its downstream clients on its own. See [connection reuse](agent.md#connection-reuse).
- **FOLLOW and RESTART**: RFC 8907 deprecates `FOLLOW` and recommends that a client treat it as a failure. The typed client API reports `FOLLOW` as a failure. The raw proxy forwards `FOLLOW` and `RESTART` replies to the downstream client unchanged and completes the session.

The project deviates from RFC 8907 in how it reacts to an `ERROR` status on a single-connect connection. RFC 8907 Section 4.4 tells a client to stop using a single-connect connection after an error. The agent applies this rule to the operation type that received the error, and it keeps the connection open for the other operation types. The [failover strategies](agent.md#failover-strategies) section explains this choice. The agent also cannot distinguish an `ERROR` that RFC 8907 Section 3.6 defines for an unsupported option from other `ERROR` replies.

The raw proxy preserves variable-length field contents without enforcing the RFC's text-encoding or AV-pair syntax rules. It accepts empty argument entries and arbitrary string bytes for interoperability, while retaining framing, fixed protocol-field, and conversation checks. Typed message codecs and operations continue to validate printable US-ASCII and argument syntax. The proxy does not repair malformed lengths or add encoding support to either peer. See [message validation](agent.md#message-validation).

## TACACS+ over TLS 1.3 (RFC 9887)

RFC 9887 runs TACACS+ inside TLS 1.3 and replaces body obfuscation with TLS. The transport uses OpenSSL and accepts TLS 1.3 only. If an input adapter omits a port, TLS servers use port 300 from RFC 9887 and plain TCP servers use port 49. TLS connections send packets with the unencrypted flag. Strict validation rejects a server that combines TLS with a shared secret unless you set the `allow-tls-with-shared-secret` relaxation.

The transport supports these TLS credential modes:

- Server certificate authentication with CA trust anchors or pinned end-entity certificates. See [certificate trust](configuration.md#certificate-trust).
- Mutual TLS with a client certificate, its private key, and optional intermediate certificates.
- External pre-shared keys (EPSK) from RFC 8446, with `psk_dhe_ke` key exchange over the groups that the `tacacsrs:psk-dhe-ke-groups` augmentation selects, or PSK-only key exchange when that list is empty. The EPSK hash is `sha-256` (default) or `sha-384`. Keys must contain at least 128 bits, as RFC 9257 Section 6 requires. See [TACACS+/TLS PSK-DHE augmentation](configuration.md#tacacstls-psk-dhe-augmentation).

Peer identity checks match DNS or IP address subject alternative names, following RFC 9887 Section 3.4.2 and RFC 9525, without a fallback to the certificate common name. See [certificate peer identity](configuration.md#certificate-peer-identity). The `--insecure-disable-certificate-verification` development flag turns off certificate verification and logs a warning that server impersonation is possible.

The project does not claim full RFC 9887 conformance. Raw public keys are not supported. The EPSK importer fields from RFC 9258 (`context`, `target-protocol`, and `target-kdf`) are rejected during validation. A server entry that combines PSK with certificate trust bags is rejected.

## X.509 certificates and CRLs (RFC 5280)

OpenSSL verifies the server certificate path during each TLS handshake. After that step, the [tacacsrs-revocation](../libraries/tacacsrs_revocation/README.md) crate checks revocation with certificate revocation lists (CRLs) from RFC 5280. The [certificate revocation](configuration.md#certificate-revocation) section describes the configuration.

The CRL support covers these points:

- The verifier fetches CRLs only from `http://` CRL distribution points that match an allowlist. It ignores LDAP distribution points and does not follow redirects.
- Delta CRLs from the Freshest CRL extension are supported. DER and PEM CRL encodings are accepted.
- Indirect CRLs and CRLs with unsupported critical entry extensions are rejected.
- The enforcement modes are `disabled`, `hard-fail`, `soft-fail`, and `warn-only`.
- The verifier caches CRLs on disk and refreshes them in the background.
- Revocation is checked only during a handshake. An established connection stays open when a later CRL revokes its certificate.
- Servers that use a pinned end-entity certificate skip the revocation check. Plain TCP and PSK servers are not affected.

OCSP is not supported, neither stapled nor fetched.

## YANG configuration and RFC 7951 JSON

All configuration uses one YANG model encoded as JSON according to RFC 7951. The [tacacsrs-config](../libraries/tacacsrs_config/README.md) crate generates its Rust types from `ietf-system-tacacs-plus` revision `2026-03-31` (RFC 9950), which augments `ietf-system` (RFC 7317). The JSON document root is `ietf-system-tacacs-plus:tacacs-plus`. The [YANG](yang.md) chapter describes parsing and code generation.

The generated model enables a fixed set of YANG features, which [feature-flags.ini](../libraries/tacacsrs_config/yang/feature-flags.ini) records. Enabled features include credential references, cleartext private and symmetric keys from `ietf-crypto-types` (RFC 9640), central and inline keystore and truststore references (including the certificate-with-key reference from RFC 9642), TLS 1.3, and the client EPSK identity and EPSK server authentication features from `ietf-tls-client` (RFC 9645). Encrypted and hidden keys, certificate signing request generation, certificate expiration notifications, TLS hello parameters, and raw public keys are disabled.

The project extends the standard model with its own module, `tacacsrs` (namespace `urn:authscaffold:tacacs-rs:yang:tacacsrs`, prefix `trs`, revision `2026-12-10`). The module adds these nodes:

- Per-server `egress-interface` and `binding-policy` leaves for local binding. See [local TCP binding](configuration.md#local-tcp-binding).
- The `psk-dhe-ke-groups` leaf-list for TLS 1.3 PSK-DHE.
- An `intermediate-certificate` list for client certificate chains.
- A `certificate-revocation` container.
- Operational diagnostics and statistics, including `connection-successes`, `counter-epoch`, `runtime-generation`, and `local-ingress`.
- The `local-services` and `runtime-policy` containers under `system`. See [runtime policy](configuration.md#runtime-policy).

The `source-interface` leaf follows the RFC 9950 semantics and does not force egress through that interface. Use `egress-interface` when you need that restriction.

## Local IPC API (gRPC and Protocol Buffers)

Local clients reach the agent through gRPC over a Unix domain socket. The contract lives in [the protobuf files](../libraries/tacacsrs_ipc/proto) under package `tacacsrs.agent.v1`. The `TacacsAgent` service offers `AuthenticatePap`, `Accounting`, and `Authorization`. The `Diagnostics` service offers `Statistics`, which returns YANG JSON, and the `AgentHealth` service offers `Details`. The v1 contract makes no compatibility promise across versions. Messages are limited to 128 KiB. Clients reject `UNSPECIFIED` enumeration values. See [local IPC API](agent.md#local-ipc-api).

The same socket serves the standard gRPC health checking protocol, `grpc.health.v1.Health`. The agent publishes the `Startup`, `Liveness`, and `Readiness` names under `tacacsrs.agent.health.v1`, the empty service name, and `tacacsrs.agent.v1.TacacsAgent`. See [health and probes](agent.md#health-and-probes).

## systemd service notifications

The agent reports its state to systemd with the service notification protocol. The `--host-integration` option selects `auto`, `systemd`, or `none`. In `auto` mode the agent notifies systemd when `NOTIFY_SOCKET` is set. In `systemd` mode a missing prerequisite is fatal. The agent runs the `systemd-notify` helper with `--pid=parent` and sends `READY=1` once after its listeners bind, a `STATUS=` text for each state change, and `STOPPING=1` during shutdown. Units therefore use `Type=notify` with `NotifyAccess=all`. The agent does not send watchdog keep-alive messages and does not support socket activation. See [host integration](agent.md#host-integration).

## Summary

The following table summarizes the scope of each standard.

| Standard | Scope | Notes |
| --- | --- | --- |
| RFC 8907 TACACS+ | Client: packet codec, PAP authentication, authorization, accounting, single-connect, MD5 obfuscation | ASCII login only through the raw proxy. CHAP, MS-CHAP, `CHPASS`, and `SENDAUTH` are codec-only. `ERROR` handling on single-connect is scoped per operation type. |
| RFC 9887 TACACS+ over TLS 1.3 | TLS 1.3 client with certificates, mTLS, and EPSK | Full conformance unclaimed. No raw public keys. No RFC 9258 PSK importer. |
| RFC 8446, RFC 9257 | TLS 1.3 external PSK with PSK-DHE or PSK-only | Minimum 128-bit keys. `sha-256` or `sha-384`. |
| RFC 5280 | Certificate path validation through OpenSSL, CRL revocation checks | HTTP CRL distribution points only. Delta CRLs supported. No OCSP. No indirect CRLs. |
| RFC 9950, RFC 7317, RFC 7951 | YANG model and JSON encoding for all configuration | Fixed feature set, extended by the `tacacsrs` module. |
| RFC 9640, RFC 9642, RFC 9645 | Crypto types, keystore references, and TLS client groupings used by RFC 9950 | Cleartext keys only. Truststore and keystore references stay opaque until resolution. |
| gRPC health checking | `grpc.health.v1.Health` on the IPC socket | Startup, liveness, and readiness names. |
| Protocol Buffers IPC | `tacacsrs.agent.v1` services over a Unix socket | No cross-version compatibility promise. |
| systemd notifications | `READY=1`, `STATUS=`, and `STOPPING=1` through `systemd-notify` | No watchdog keep-alive. No socket activation. |
