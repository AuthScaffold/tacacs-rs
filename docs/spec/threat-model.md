# KubeSONiC threat model

This threat model identifies the assets and assumptions for the [review architecture](architecture.md). The [as-built contracts](contracts.md) describe narrower claims supported by source and tests.

## System Overview Summary

SONiC PAM, auditd, and native Bash clients send classic TACACS+ over local TCP with one session per connection. The KubeSONiC raw proxy opens TLS 1.3 sessions to one of three priority-ordered upstreams. The peers authenticate the agent's mounted client certificate. The agent verifies each upstream identity and negotiates TACACS+ single-connection mode independently of the downstream connection mode. Local Redis supplies the upstream addresses and order; only startup environment inputs configure the daemon's policy and mount paths.

## Deployment Intent

Intent: PRODUCTION

This model applies to the security infrastructure that serves real access decisions and accounting. The [isolated three-peer test](../../tests/e2e/README.md#kubesonic-three-upstream-deployment-check) uses test-only credentials and stands in for native clients and servers. It does not carry production traffic.

## High-Risk Assets & Criticality

Availability Tier: CRITICAL

The review should assess whether the configured deployment preserves these requirements:

- Authentication results and command authorization decisions reach the correct caller and cannot be substituted across users, sessions, or requests.
- Hosts execute commands only under their documented authorization and fallback policy. Distinguish an explicit denial from an unavailable service.
- Passwords, shared secrets, PSK values, and private keys remain protected across input, conversion, transport, logs, diagnostics, and cleanup.
- Accounting records retain their operation identity and reported outcome. Define acceptable retry and duplicate-record behavior before interpreting an ambiguous upstream failure.
- Configuration and credential changes take effect according to the source and publication contracts. A stale completion must not silently replace a newer accepted configuration.
- Load, malformed input, slow peers, source outages, and shutdown do not bypass admission or leave unbounded work.

These are intended requirements for review. Their inclusion does not establish that the current implementation meets them.

## Threat Actors & Vectors

| Actor or input | Working assumption and review consequence |
|---|---|
| Configuration and credential administrators | Authorized writers choose endpoints, trust material, and runtime policy. Treat them as part of the deployment's trusted computing base. Still validate malformed data, unavailable providers, stale updates, and compromised dependencies. |
| Local users and processes | Local origin alone does not grant authority to assert another identity or invoke privileged operations. Determine which users can reach each listener and what authority that access conveys. |
| Legacy proxy clients | Clients supply TACACS+ packets and session metadata. Check framing, sequencing, resource use, and downstream access independently of upstream TLS. |
| Redis and credential mount writers | ConfigDB controls which upstreams the agent tries. The deployment controls which peers the mounted trust authorizes. Protect both writer paths. Retain the distinct assumptions about integrity of rows, trust roots, and key mounts. |
| Network intermediaries | Assume an attacker can observe or disrupt unprotected network traffic. Evaluate TLS modes separately from plain TCP and TACACS+ body obfuscation. |
| Upstream servers | Even an authenticated server can return malformed, oversized, delayed, or semantically unexpected replies. Peer authentication does not make reply handling safe by itself. |
| Filesystem writers | The Unix socket helper assumes a trusted parent directory and cooperating instances. Confirm ownership and write permissions before relying on its lock and cleanup behavior. |
| Operators reading logs or diagnostics | They may need runtime state without needing raw credentials or complete sensitive request payloads. Validate what each exposed surface reveals. |

This initial model does not claim containment after compromise of the host administrator, kernel, or process memory. Credential exposure through normal operation, incorrect permissions, or untrusted inputs remains in scope.

## Trust Boundaries

### Local requests to the agent

The [client API adapter](../../libraries/tacacsrs_agent/src/components/client_api.rs) forwards domain operations, while the [IPC listener](../../libraries/tacacsrs_ipc/src/server/listener.rs) serves AAA and health-related routes on one Unix socket. Authorization requests include caller-supplied user, remote-address, privilege, and authentication-context fields in [`AuthorizationOperation`](../../libraries/tacacsrs_protocol/src/operations/authorization.rs).

Determine how the deployment binds those assertions to an authorized caller. Check the effective socket mode, parent-directory permissions, and container or namespace boundaries. Evaluate diagnostic access independently of the need to submit AAA requests. A loopback address or local socket is a location, not a complete caller-identity policy.

The KubeSONiC raw TCP proxy uses unobfuscated TACACS+ on the local hop. The deployment owner confirmed that the native clients support this mode. Verify the effective configuration and confirm which processes can reach the listener before rollout. Upstream mTLS does not protect the local hop.

### Raw packets and upstream replies

Use the [raw proxy contracts](proxy-contracts.md) to trace framing, conversation identity, admission, and cleanup. Check where each path applies [conversation validation](contracts.md#ctr-004-conversations-preserve-order-and-identity) and which failure paths change an operation's route or close a shared connection.

The raw proxy intentionally does not enforce ASCII, UTF-8, or AV-pair content rules on variable-length fields. Deployed clients and servers can exchange non-RFC content, and rejecting that content at an intermediate proxy can interrupt authentication, command authorization, or accounting. Policing peer content is outside this proxy's responsibility. Reviews should preserve this interoperability decision while checking exact lengths and counts, fixed protocol fields, session identity, turn-taking, admission, and resource limits. Typed operations still validate content they interpret. Logs and diagnostic consumers must not treat opaque bytes as safe text or expose credentials.

Use the [accounting retry contract](contracts.md#ctr-009-an-uncertain-accounting-outcome-stops-proxy-retry) to distinguish an uncertain delivery from an explicit server response. If the deployed audit dispatcher lists more than one destination, it can send a new request for the same record after a missing reply or error. Confirm the configured destinations and the upstream handling of duplicate records. The proxy's retry behavior does not establish at-most-once delivery across client submissions.

### Upstream transport and credential use

The [certificate TLS builder](../../libraries/tacacsrs_networking/src/transport/tls/config_builder.rs) restricts the protocol to TLS 1.3 and selects peer verification unless explicitly disabled. [`connect_tls`](../../libraries/tacacsrs_networking/src/transport/tls/mod.rs) configures peer DNS/IP checks and handles the injected revocation check during the handshake. These observations cover that certificate-based path; PSK and plain TCP require separate analysis.

Confirm the actual deployment's trust store, peer identity, development overrides, revocation enforcement, and credential source. Follow failures through connection setup and retry. Review credential rotation and revocation timing for already-established connections instead of assuming a new configuration immediately reauthenticates them.

### Configuration and publication

Follow complete [`ConfigChange`](../../libraries/tacacsrs_config/src/source.rs) snapshots from their source through preparation, credential resolution, and publication. Exercise invalid input, loss of a source, rapid successive updates, and delayed preparation. Record whether the runtime retains an earlier configuration, becomes unready, retries, or terminates under each condition; do not generalize one source mode's behavior to every mode.

### Command mediation

Native SONiC Bash enforcement happens in the deployed Bash client, outside the proxy. The lab checks the wire distinction between authorization success, denial, and server error. It does not establish how the shell, PAM, or auditd handles those outcomes. The workspace's [IPC Bash plugin](../../libraries/tacacsrs_bash_plugin/src/authorization.rs) is a different integration and is outside this deployment path.

### Secrets, filesystem ownership, and availability

[`SecretBytes`](../../libraries/tacacsrs_secrets/src/lib.rs) provides explicit secret access and can transfer ownership into an unprotected vector. Inspect the complete lifetime across generated protobuf messages, OpenSSL inputs, command arguments, error strings, and diagnostics. Wrapper redaction does not prove that every copy is protected.

The [Unix socket helper](../../libraries/tacacsrs_unix_socket/src/listener.rs) documents its trusted-parent assumption and best-effort identity checks. Test the deployment's permissions rather than interpreting its advisory lock as protection against a hostile directory writer.

For raw-proxy availability, start at the [proxy listener](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/listener/mod.rs) and follow connection limits into the agent's admission, deadlines, upstream recovery, and shutdown. Keep client login and audit dispatch behavior fixed when measuring traffic during an upstream outage. A fixed workload with synthetic clients can verify isolation and recovery; sizing requires representative login bursts, command authorization, and audit backlog.

## Evidence and reporting

A useful result identifies the affected revision, entry point, trust boundary, and code or runtime evidence. Keep assumptions explicit. Separate test gaps from confirmed behavior, including the native clients' local policy and the level of sustained traffic the deployment needs to support.

Do not treat an omitted threat, a passing unit test, or a clean Mantis report as evidence that the whole deployment is secure. Expand this model when a new integration or deployment changes who can supply inputs or observe outputs.
