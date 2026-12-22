# Review architecture

This page maps the KubeSONiC production path and identifies other TACACS-rs components for later review. The [overview](../overview.md) and [crate guide](../crates.md) describe the rest of the workspace.

## System purpose and request paths

TACACS-rs sends authentication, authorization, and accounting requests to upstream TACACS+ servers. The local agent combines upstream connection management with client-facing listeners. Review both the direct-client path and the agent path: they share protocol types but have different configuration, admission, and process boundaries.

```mermaid
flowchart LR
    cli["tacon"] --> ipc["Local client API"]
    plugin["Workspace Bash IPC plugin"] --> ipc
    legacy["Native SONiC PAM, auditd, and Bash"] -- "Dedicated TCP sessions" --> proxy["Raw TACACS+ proxy"]
    ipc --> agent["Agent runtime"]
    proxy --> agent
    sources["YANG file / SONiC / KubeSONiC"] --> agent
    credentials["Credential providers"] --> agent
    agent --> networking["Networking and upstream execution"]
    cli -- "Direct mode" --> networking
    networking --> servers["Upstream TACACS+ servers"]
```

The diagram separates the two agent listeners. Upstream TLS protects the connection from the agent to each server. Each local listener has its own access boundary.

### Direct CLI path

[`build_backend`](../../executables/tacon/src/main.rs) selects the agent service when `--service-endpoint` is supplied on Linux. Otherwise it resolves the requested server and creates a direct connection. [`direct_options`](../../executables/tacon/src/main.rs) selects required certificate verification unless the explicit development override disables it. A review of the agent alone does not cover this direct path.

### Agent client API

The IPC server converts protobuf requests into shared protocol-domain operations. [`AgentClientApiHandler`](../../libraries/tacacsrs_agent/src/components/client_api.rs) delegates PAP authentication, accounting, and authorization to `ClientApiHandle`. The agent then owns request execution through its runtime and upstream services.

[`serve_unix_with_services`](../../libraries/tacacsrs_ipc/src/server/listener.rs) binds the Unix socket and configures connection, HTTP/2 stream, and message limits. Standard health and optional diagnostics routes share that listener. Review socket access together with the authority conveyed by the requests and the information available from the diagnostic routes.

### Raw proxy path

[`add_tacacs_proxy`](../../libraries/tacacsrs_agent/src/components/tacacs_proxy.rs) registers a listener that follows the active local-service configuration. Downstream transport settings are represented by [`ProxyTransportSettings`](../../libraries/tacacsrs_agent/src/upstream/proxy_transport.rs). They are distinct from the upstream transport settings. Review this path separately from typed IPC because its inputs are TACACS+ packets and conversations rather than protobuf operations.

In the KubeSONiC deployment, PAM, auditd, and the native SONiC Bash client use the unobfuscated raw TCP listener. The [connection handler](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/mod.rs) selects downstream single-connect or dedicated mode from the first request. The [session bridge](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/session.rs) maps each downstream session to an upstream conversation. The proxy closes a dedicated socket when the session finishes. Several dedicated sessions can share one negotiated upstream connection. The [proxy contracts](proxy-contracts.md) describe the decisions from listener bind through reply and retirement.

The deployment uses three priority-ordered mTLS servers and sets `TACACSD_POLICY_TACACS_PROXY_FAILOVER_STRATEGY=ordered-safe-retry`. This setting selects the raw proxy's first-request policy; the product default and Client API policy remain separate. The [routed client](../../libraries/tacacsrs_networking/src/routed/client.rs) tracks each operation's route independently. A server `ERROR` affects that operation, while the loss of a shared connection affects all sessions using it. See [failover behavior](../agent.md#failover-behavior) and the [accounting contract](contracts.md#ctr-009-an-uncertain-accounting-outcome-stops-proxy-retry).

### Shared scheduling boundary

The two ingress paths share the [agent admission registry](../../libraries/tacacsrs_agent/src/upstream/admission.rs). Each operation has a bounded waiting budget for normal and retry work. The [dispatcher](../../libraries/tacacsrs_networking/src/admission/dispatch.rs) considers the heads of these six FIFOs, while [routing](../../libraries/tacacsrs_networking/src/routed/client.rs) checks eligible pools in preference order. A capacity notification does not transfer ownership of a session. The scheduler must obtain a grant before it commits a turn.

The [session manager](../../libraries/tacacsrs_networking/src/session/manager.rs) owns unanswered packet credits. An interactive prompt releases the credit while preserving the session. An abandoned packet can retain a credit even after its caller exits. The [scheduling series](../scheduler.md) traces the resulting differences between local admission, connection occupancy, and delivery evidence.

## Configuration and runtime ownership

The daemon's [`registered_sources`](../../executables/tacacsrs_agentd/src/source_registry.rs) macro registers the inline, file, SONiC, and KubeSONiC profiles. [`select_registered`](../../executables/tacacsrs_agentd/src/profiles/mod.rs) selects one profile and configures [`HostApplicationBuilder`](../../libraries/tacacsrs_agent/src/host/mod.rs), whose `build` method validates the `ServiceCollection` and constructs the runtime, listeners, and hosted services.

[`ConfigDatastore`](../../libraries/tacacsrs_config/src/source.rs) supplies canonical TACACS+ configuration. Each `ConfigChange` carries a complete snapshot, with a delta describing changes. Optional local-service and runtime-policy values identify additional settings the source owns. Credential resolution and prepared networking endpoints are separate stages; do not treat a prepared endpoint or a cached credential as the authoritative configuration.

The [KubeSONiC datastore](../../libraries/tacacsrs_kubesonic/src/datastore.rs) maps ConfigDB rows to ordered TLS servers. Each server carries typed references to [mounted credentials](../../libraries/tacacsrs_kubesonic/src/credentials.rs). The [supervisor](../../libraries/tacacsrs_agent/src/runtime/config_supervisor/observation.rs) admits a source revision, filters self-targets, then passes the candidate to the [materialization coordinator](../../libraries/tacacsrs_agent/src/runtime/materialization_coordinator.rs). The coordinator prepares derived servers and checks the revision again before publication. The runtime keeps the previous catalog on a rejected update until the applicable validity or staleness budget expires.

Certificate, configuration, and routing transitions can overlap. The [publication code](../../libraries/tacacsrs_agent/src/upstream/manager/publication.rs) installs the prepared catalog and its validity under the snapshot lock and retires replaced endpoints. [Health](../../libraries/tacacsrs_agent/src/runtime/health.rs) distinguishes a bound listener from ready configuration. Without an upstream watchdog, readiness does not establish a successful connection to a peer.

## Implementation map

| Owner | Review responsibility and starting point |
|---|---|
| Protocol | Wire codecs, immutable request bodies, response interpretation, and conversation identity. Start at [`PreparedBody`](../../libraries/tacacsrs_protocol/src/exchange.rs), [`ConversationState`](../../libraries/tacacsrs_protocol/src/conversation.rs), and [`unchanged_execution`](../../libraries/tacacsrs_protocol/src/operations/enforcement.rs). |
| Networking | Prepared transports, sessions, connections, deadlines, retry, and routed endpoints. Start at the [crate facade](../../libraries/tacacsrs_networking/src/lib.rs). |
| TLS | Certificate-based TLS configuration and handshake verification. Inspect [`TlsConfigurationBuilder::build`](../../libraries/tacacsrs_networking/src/transport/tls/config_builder.rs) and [`connect_tls`](../../libraries/tacacsrs_networking/src/transport/tls/mod.rs); inspect the separate [PSK implementation](../../libraries/tacacsrs_networking/src/transport/tls_psk/) for PSK deployments. |
| Agent | Configuration supervision, request handling, upstream execution, listeners, and shutdown. Start at the [host](../../libraries/tacacsrs_agent/src/host/mod.rs) and [runtime](../../libraries/tacacsrs_agent/src/runtime/). |
| IPC | Protobuf schema, conversion, listener limits, health, and diagnostics. Start at the [schema](../../libraries/tacacsrs_ipc/proto/) and [server](../../libraries/tacacsrs_ipc/src/server/). |
| Unix socket ownership | Binding, cooperating-instance locks, and cleanup under a trusted-parent-directory assumption. Inspect [`prepare_unix_listener`](../../libraries/tacacsrs_unix_socket/src/listener.rs). |
| Secrets | Redacted wrappers, explicit access, and allocation ownership. Inspect [`SecretBytes` and `SecretString`](../../libraries/tacacsrs_secrets/src/lib.rs), then follow values across conversion and logging boundaries. |
| Bash plugin | Host command mediation and C ABI handling. Start at [`authorize_command`](../../libraries/tacacsrs_bash_plugin/src/authorization.rs), then inspect the [FFI adapter](../../libraries/tacacsrs_bash_plugin/src/ffi.rs). |

## Deployment scope and exclusions

The [workspace manifest](../../Cargo.toml) distinguishes the default core from experimental and test-only members. Start with the default core. If the deployment uses the experimental session wrapper or IPC emulator, explicitly add those components and their trust assumptions to the review.

The workspace map identifies follow-up areas. It does not record coverage of every crate, build script, or platform. Build scripts, CI workflows, FFI, and test fixtures can affect conclusions and should remain available as context.

The review must record the active configuration source, enabled listeners, socket permissions and parent-directory ownership, upstream transport and verification settings, credential provenance, and the host's fallback policy when authorization is unavailable. These are deployment inputs; a source snapshot alone cannot establish their production values.
