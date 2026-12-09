# tacacsrs-agent

Reusable building blocks for the central TACACS+ client service for local IPC consumers such as TACON.

The crate owns configuration supervision, published routing generations, health, admission, shutdown, and the raw TACACS+ proxy. It also owns the component host and the standard host components. Networking owns upstream execution and conservative failover. The protocol crate owns transport-independent operations. The client API component serves the client API with the server transport from [`tacacsrs-ipc`](../tacacsrs_ipc/), which owns the protobuf contract. The runtime modules do not use the IPC bindings. Only the client API component uses them.

## Component host

The `host` module builds and runs an agent runtime from selectable components. A host process selects its components and calls `host::run_until`. The host code does not name a concrete source, credential provider, listener, or hosted service. To add a part, add a component. The executable gives settings to the components and selects them. It does not need to supply its own components.

### Bootstrap flow

`host::bootstrap` uses these steps:

1. Each component prepares in order with `prepare_all`. Preparation can do I/O. If shutdown is requested, `run_until` drops the bootstrap future.
2. `declare` adds the host inputs, roles, and deferred values to a `Composition`. Then each component registers.
3. `Composition::validate` checks the complete graph before any component is constructed.
4. `PreparedHost::prepare` reads the inputs and calls `AgentRuntime::prepare`.
5. The host supplies the deferred values and runs each `StartupCheck` in registration order.
6. The host constructs the enabled listeners and the hosted services. Then it drops the graph.

No listener binds and no hosted service starts before bootstrap is complete. `PreparedHost::run_until` then gives the listeners and services to `AgentRuntime::run_until`. The runtime starts them together with the configuration supervisor. It does not wait for the first configuration. The run stops when the stop future completes or a component stops the `ApplicationLifetime`. If the runtime stops without an error, the host returns the first `stop_with_error` error.

### Inputs

The components must supply exactly one value of each input type:

| Input | Usual supplier |
| --- | --- |
| `SourceDatastore` | The source component |
| `CredentialProvider` | The source component |
| `LocalServices` | The source component |
| `PolicyInput` | The host process |
| `CertificateVerification` | The host process |

A component shares an input with `Composition::shared`. `tacacsrs_composition::Value` shares one value that needs no preparation.

`UpstreamRevocation` is an optional input. It holds a certificate revocation verifier and the sender of its `RevocationSettings` watch channel. A host registers it with `composition.shared(Arc::new(UpstreamRevocation::new(verifier, sender)))`. Without this input, the host uses `UpstreamRevocation::without_verifier()`. The agent sends the revocation settings of each accepted configuration change through the channel. A settings change affects only new connections and retires no connection or server. While the active enforcement is not `disabled` and no verifier is present, the agent refuses new certificate TLS connections. `tacacsrs-agentd` supplies the CRL verifier of [`tacacsrs-revocation`](../tacacsrs_revocation/README.md).

### Roles

A component adds role members with `Composition::member`. Each member type has a unique `Named::NAME`.

- `dyn StartupCheck` checks the prepared host before any listener binds. A failed check stops startup.
- `dyn ListenerFactory` creates one runtime listener. A factory can return `None` when it has no listener to supply. The standard listeners always exist and follow the active local services.
- `dyn HostedService` runs until shutdown. Use `Composition::hosted_service`.

The following component adds a hosted service:

```rust,ignore
struct AuditComponent;

impl Component for AuditComponent {
    fn name(&self) -> &'static str {
        AuditService::NAME
    }

    fn register(self: Box<Self>, composition: &mut Composition) -> anyhow::Result<()> {
        composition.hosted_service(<AuditService as dill::Component>::builder())
    }
}
```

`AuditService` can inject the deferred values of the host, for example `Arc<DiagnosticsHandle>`.

### Deferred values

A component can inject these values. The host supplies them after it prepares the runtime:

- `DiagnosticsHandle` reads operational statistics.
- `RuntimeHealth` reads the runtime health snapshots.
- `ClientApiAccess` gives the active local services and the request handle.
- `TacacsProxyAccess` gives the TACACS+ proxy listener.
- `UpstreamProbe` sends one accounting `WATCHDOG` record and publishes the result to runtime health.
- `LocalServicesView` gives the active local services. Each change of the local services is visible to each clone.
- `RuntimePolicyView` gives the accepted runtime policy as validated values. Each applied policy change is visible to each clone.
- `ApplicationReadiness` is a health check that is healthy when the agent is ready.
- `ApplicationLifetime` stops the application. `stop` gives a successful exit. `stop_with_error` gives a failed exit with the first recorded error.

A value that injects a deferred value is constructed only after the host supplies it. If an input injects a deferred value, startup fails with an error that names the value. Only `ApplicationLifetime` gives a component the authority to stop the application. A stop request starts the same graceful shutdown as the stop signal of the host. Hosted services observe shutdown only through `ShutdownSignal`.

## Standard components

The `components` module contains the components that do not depend on a source provider. Each constructor takes plain settings values. No component reads the command line or the environment. Provider crates such as [`tacacsrs-sonic`](../tacacsrs_sonic/README.md) and [`tacacsrs-kubesonic`](../tacacsrs_kubesonic/README.md) supply their own source components.

| Component | Function |
| --- | --- |
| `DatastoreSourceComponent` | Shares a configuration datastore, an empty credential provider, and the local services. `LocalServicesInput` gives the local services as a fixed value, a YANG file, or a `LocalServicesPatch` on the defaults. Preparation does not read the datastore. The runtime applies the proxy loop and credential policy to each configuration candidate. |
| `ClientApiComponent` | Serves the local client API over IPC while the active local services enable it. The socket moves when the local services change its path. |
| `TacacsProxyComponent` | Serves the TACACS+ proxy listener while the active local services enable it. If the source gives the proxy endpoint later, the listener reports `Pending` until the endpoint is known. |
| `StatisticsComponent` | Writes operational statistics to a JSON file once each second. |
| `SystemdComponent` | Sends readiness, status, and watchdog notifications to systemd. `SystemdMode::Auto` registers nothing without `NOTIFY_SOCKET`. `SystemdMode::Required` stops startup without it. |
| `UpstreamWatchdogComponent` | Sends periodic upstream accounting probes. |
| `InvalidSourceShutdownComponent` | Stops the application when the source configuration cannot become valid. |

### Upstream watchdog

`UpstreamWatchdogComponent` is an optional component. Its `ArmUpstreamWatchdog` startup check arms the probe before the listeners bind, so readiness waits for the first probe. The hosted service calls `UpstreamProbe` after each new server set and then once in each interval. The probes run in sequence and cannot overlap.

The watchdog acts as an in-process client. Each tick submits one accounting `WATCHDOG` record through `ClientApiHandle`. The watchdog uses accounting admission, deadlines, server selection, and networking recovery. The first valid reply ends the probe and proves connectivity, regardless of its status. If no accounting server is eligible, the probe fails. A failed probe withdraws readiness until a later probe succeeds. A probe failure never stops the service.

### Invalid source shutdown

`InvalidSourceShutdownComponent` is an optional component. Its hosted service waits for `DegradationReason::SourceConfigurationInvalid`. Then it calls `ApplicationLifetime::stop_with_error`. The host drains the runtime and returns the error. Without this component, the process stays alive and reports that it is not ready.

### Host example

The following host runs a source component and two standard components until the process receives a stop signal:

```rust,ignore
use tacacsrs_agent::components::{SystemdComponent, SystemdMode, UpstreamWatchdogComponent};
use tacacsrs_agent::PolicyInput;
use tacacsrs_composition::{Component, Value};
use tacacsrs_networking::CertificateVerification;

let components: Vec<Box<dyn Component>> = vec![
    Box::new(Value::new("Runtime policy", PolicyInput::Canonical(policy))),
    Box::new(Value::new("Certificate verification", CertificateVerification::Required)),
    Box::new(tacacsrs_sonic::SonicSource::new(connection)),
    Box::new(SystemdComponent::new(SystemdMode::Auto)),
    Box::new(UpstreamWatchdogComponent::new(watchdog_interval)?),
];
tacacsrs_agent::host::run_until(components, stop_signal()).await?;
```

## Embedding

For component-based hosting, use the `host` module. The rest of this section describes the direct runtime API under the host.

`AgentRuntime` owns source-driven construction, configuration and policy supervision, and shutdown. Providers supply a [`SourceBundle`](../tacacsrs_provider/README.md). The host supplies background services through the [`HostedService`](../tacacsrs_lifecycle/README.md) contract and transport adapters through `RuntimeListenerService`.

`AgentRuntime::prepare` validates canonical local services, loads the initial policy, and validates the provider settings. It starts no hosted services and binds no listeners. Its cancellable future owns local resources. `run_until` starts the configuration supervisor, the hosted services, and the listeners together. An unavailable source is never fatal. Runtime health reports it, and the supervisor retries with backoff. A request before the first configuration receives a retryable unavailable error. A source without change notifications cannot correct a rejected configuration. For this source, the supervisor adds the final `DegradationReason::SourceConfigurationInvalid` and stops its retries. A credential resolver failure still retries. The agent does not stop itself. A host component can stop the application when this reason appears.

`TacacsClientService::upstream_probe` returns an `UpstreamProbe`. `UpstreamProbe::arm` adds `DegradationReason::UpstreamWatchdogPending`, so readiness waits for the first probe result. Each new server set adds the pending reason again. The probe uses the normal client API accounting path. Capacity pressure or cancellation produces an inconclusive result and leaves health unchanged. A result for an old server set has no effect.

A final accounting reply counts as probe success. Normal retry can discard an intermediate `ERROR`, so that reply does not override a later failed attempt. No eligible accounting server produces probe failure. A failed probe adds `DegradationReason::UpstreamWatchdogFailed` and withdraws readiness until a later probe succeeds. `RuntimeHealthSnapshot::is_listening` reports a live process with bound listeners, without a configuration requirement.

```rust,no_run
use std::sync::Arc;
use tacacsrs_agent::{AgentRuntime, PolicyInput, RuntimeInputs};
use tacacsrs_config::source::StaticDatastore;
use tacacsrs_config::tacacsrs::LocalServices;
use tacacsrs_config::TacacsPlus;
use tacacsrs_networking::CertificateVerification;
use tacacsrs_provider::{CredentialProvider, SourceBundle};

async fn run(source: TacacsPlus, stop: tokio_util::sync::CancellationToken) -> anyhow::Result<()> {
    let runtime = AgentRuntime::prepare(RuntimeInputs {
        source: SourceBundle {
            datastore: Arc::new(StaticDatastore::new(source)),
            credentials: CredentialProvider::none(),
            local_services: LocalServices {
                client_api_enabled: false,
                tacacs_proxy_enabled: true,
                tacacs_proxy_endpoint: Some("127.0.0.1:9049".to_owned()),
                ..Default::default()
            },
        },
        policy: PolicyInput::Canonical(Default::default()),
        certificate_verification: CertificateVerification::Required,
        revocation: tacacsrs_agent::UpstreamRevocation::default(),
    }).await?;
    runtime.run_until(stop.cancelled(), Vec::new(), Vec::new()).await
}
```

The agent runs each hosted service as a named background task. Each service gets a `ShutdownSignal`, which observes shutdown but cannot request it. A service that returns `Ok` before shutdown completed its work, and the application continues. An error or a panic stops the application. A long-lived service that cannot recover must return an error or call `ApplicationLifetime::stop_with_error`. Listeners follow the same rule: an early `Ok` is complete work, and an error or a panic stops the runtime. A service that needs agent health gets the read-only `RuntimeHealth` view or the `AgentReadinessCheck` health check from its host.

The first shutdown caller captures overall and request deadlines from one instant and the active policy. Request drain can finish earlier but cannot extend the overall deadline. The host never drops domain cleanup at the service deadline. It aborts remaining services, joins them, and awaits the domain's forced listener and upstream cleanup. Cleanup errors retain useful context.

Observation implementations keep their documented cancellation contracts. Dropping an observation cancels its workers but does not necessarily join them. Blocking native work cannot be forcibly interrupted.

### Low-level service API

`TacacsClientService::new` validates startup controls and creates an empty runtime.
`ServiceConfig` contains no upstream source. The canonical `ConfigDatastore` owns that source.
Create one `ConfigSupervisor` per service. Retain it from initialization through shutdown.
Do not create another supervisor for each update. That discards source history and preparation ownership.
The agent exposes no unmanaged construction or server-update mode.

Give the supervisor the health publisher of the service.
Take `ServiceConfig::validation_options` from the datastore.
Give `NoopTacacsPlusFilter::new` the `LocalServices` value of the service.
`NoopTacacsPlusFilter` derives an unobfuscated downstream proxy policy, which replaces a configured proxy secret at publication.

Server updates use the retained datastore observation and supervisor.
`apply_policy_candidate` is the only public policy-update method. It accepts canonical YANG policy, not prepared values.
`PolicySupervisor` uses that same method for an independent policy observation.
A datastore change can also carry a runtime policy. Both paths use the same policy revision fence and publish through `RuntimePolicyView`. The most recent applied policy wins. Configure one owner for the runtime policy.
Server updates preserve applied policy. Policy updates preserve the server catalog, counter epochs, and materialization metadata.

The public construction and update surface changed as follows:

| Before | After |
| --- | --- |
| `new(ServiceConfig, health)` immediately prepares supplied servers | `new(ServiceConfig, health)` starts empty; the supervisor prepares the source |
| `waiting_for_configuration(ServiceConfig, health)` | Removed |
| `ServiceConfig::tacacs_plus` | Removed; supply the canonical source through a datastore |
| `reload_tacacs_plus` | Removed; update the observed source |
| `reload_tacacs_plus_with_proxy_downstream_obfuscation` | Removed; the host filter derives proxy policy within supervised preparation |
| `reload_materialized_servers_with_proxy_downstream_obfuscation` | Removed; materialization and publication remain private |
| `reload_runtime_policy` | Removed; submit canonical policy to `apply_policy_candidate` |
| `apply_policy_candidate` | Retained; admission fences validation and publication |

No compatibility aliases remain. Diagnostic handles, domain operations, listener settings, `serve_until`, and `close_and_join` remain public.
The low-level host owns signals, listener adapters, and task supervision. A stopped runtime cannot restart. Prefer `AgentRuntime` when the host needs the complete source lifecycle. Use a continuously observed datastore for live server updates. `StaticDatastore` supplies one immutable baseline.

## Design goals

- Expose domain operations independently of the local RPC transport.
- Keep upstream TACACS+ connections persistent and reusable across IPC requests.
- Support ordered failover independently for each TACACS+ operation.
- Accept host-composed listeners without moving routing or materialization into the host.
- Make the same architecture documentation visible in both rustdoc and GitHub.

## Module hierarchy

```text
tacacsrs_agent
├── components       - standard host components
├── config           - public runtime configuration
│   └── policy       - failover strategies and operation limits
├── host             - component bootstrap, roles, and deferred values
├── runtime          - TacacsClientService lifecycle, hot reload, and drains
├── services         - internal service boundaries
│   ├── client_api   - transport-independent operation ingress
│   │   ├── handle   - concrete public operation handle for host adapters
│   │   └── upstream_bridge
│   │                - client API operation/protocol mapping and failover bridge
│   └── tacacs_proxy - raw TACACS+ proxy service
│       ├── service   - TacacsProxyService runtime dependency owner
│       ├── listener  - endpoint dispatch, accept loop, and shutdown drain
│       │   ├── tcp   - loopback TCP binding
│       │   └── unix  - Unix socket binding and cleanup
│       └── upstream_bridge
│           ├── conversation
│           │          - managed conversations and dual-deadline exchange execution
│           ├── packet_io
│           │          - downstream/upstream TACACS+ packet read/write helpers
│           ├── session
│           │          - initial packet execution, prompt-idle window, and conversation pinning
│           ├── session_mapping
│           │          - TACACS+ session-id rewriting and cleartext flag normalization
│           └── error - downstream/upstream connection error boundary
├── upstream         - TACACS+ upstream service boundary
│   ├── router       - per-service facade over the upstream manager
│   ├── admission    - shared operation-size and concurrency admission
│   ├── attempt      - transmission-aware request failures
│   ├── proxy_transport
│   │                - downstream settings published with the server set
│   ├── manager      - source snapshots, policy publication, and health
│   │   ├── publication - commits one generation with generation-scoped availability
│   │   ├── binding  - networking bindings paired with source metadata
│   │   ├── server_set
│   │   │            - generic request snapshots and networking catalog handles
│   │   └── prepared_server
│   │                - source metadata and prepared endpoint identity
│   ├── connection   - agent exchange interface
│   └── network      - production TCP/TLS upstream connector
└── test_support     - fake upstream fixtures for tests
```

## Failover ownership

The [daemon failover guide](../../docs/agent.md#failover-behavior) explains which sessions move to a backup and which reply the proxy sends to the client.

`config::RuntimePolicy` projects canonical service policy into a `FailoverPlan` attempt budget.
`tacacsrs_networking::retry` applies the conservative replay rules and owns the retry loop.
The networking `routed` module owns endpoint catalogs, operation identities, circuits, reconnect serialization, and lifecycle state. It keeps one shared connection per server for all operations and per-operation circuits and routes.
The agent does not keep duplicate routing or retry state.

Each ingress path implements `FailoverAttempt` and returns one `Attempt` value for each try.
The networking executor decides whether another attempt is permitted. Unknown outcomes are never replayed automatically.

One networking bind can try several connections before it selects a server. A captured `RoutedRequest` retains exclusions across every attempt, including recovery and last-resort selection. The retry executor checks remaining candidates before discarding a validated `ERROR`. A completed alternative result commits that operation's preference; an all-error request does not commit a fallback preference. Request-owned route advances are tracked separately from competing updates, and stale recovery completions cannot promote an open circuit.

Last resort can reuse a warm connection despite an operation hold, but it shares trial admission with scheduled recovery and respects endpoint-wide cold reconnect backoff. Waiters retain their original request deadline and wake on closure. Fresh failures across every supported operation type, with at least two types and no intervening completed result, retire the transport generation. The recovery interval bounds both evidence freshness and error-driven replacement frequency. Completed results clear the evidence; unobserved types, optional probe rejections, caller expiry, cancellation, and local validation do not contribute. A later request can make one immediate replacement trial when no healthy alternative remains. A failed connection attempt then starts shared backoff that last resort cannot bypass.

Bindings report validated `ERROR` through `note_server_error`, completed execution through `note_success`, authentication challenges through `note_intermediate_reply`, and correctly framed replies that fail validation through `reject_reply`. `reject_reply` notes the operation failure, records the `invalid-replies` statistic, and ends the upstream conversation. Deadline-aware I/O observations report genuine server timeouts and unexpected transport failures. Transport failures affect every supported operation sharing the failed connection. Networking applies routing, recovery, and cache lifetime. The proxy conversation adapter owns those observations and the effective upstream I/O deadline. Downstream forwarding owns reply handling and conversation pinning.

The downstream writer opens the next client turn only after it writes a full authentication prompt. If a reply expires before any bytes are written, the session can queue one local `ERROR` with a separate write deadline when sequence space and queue capacity allow. Other sessions can continue on the connection. If a partial write expires, the writer closes the connection to protect the frame boundary.

Both local services default to `ordered-safe-retry`. The explicit `deferred-failover` option permits one attempt and returns `ERROR` without promoting an untried alternative. `upstream-connection-idle-timeout-seconds` retains unbound connections that no operation prefers for 60 seconds by default. Zero evicts unused connections immediately. Policy-only publication updates pending idle deadlines without replacing the catalog; removal and shutdown cutoffs take precedence.

Services reach routing and admission through `upstream::OperationRouter`. The
router binds one `PolicyService` identity at construction. A service therefore
cannot read another service's state, cannot change the runtime configuration,
and does not pass a service identity on each call.

`OperationRouter::capture_request` captures one runtime snapshot, operation, retry plan, and absolute deadline.
`RequestRouting` owns the resulting `RoutingLease`. The lease reserves and admits work from those captured inputs.
The request retains the manager for binding and generation-aware availability publication, not for admission or outcomes.
`BoundServer` records success and failure through its networking binding. Typed attempts and raw conversations do not retain a router for outcomes.

```text
OperationRouter -- service identity --> RequestRouting
                 |-- RoutingLease: snapshot, plan, deadline, admission
                 `-- manager: bind + availability publication
                    |
                    v
                  BoundServer
                    |
                    v
                networking BoundEndpoint: fenced outcomes
```

Networking retains the generation-fenced failure guard and bounded cleanup owner after request expiry.
Cleanup does not renew the request deadline or permit replay. Downstream continuation waits do not arm an upstream failure guard.

## Connector Composition

`TacacsClientService` is the public, nongeneric service facade.
It contains `ServiceRuntime<NetworkUpstreamConnector>`, whose connector returns the concrete `TacacsUpstreamConnection` type.
Snapshots, request routers, both ingress services, listeners, and exchange adapters remain generic over the connector internally.
This keeps the async `Send` proof in generic implementations and avoids the specialized erased shape described in the architecture investigation.

Production and fake factories implement networking's `EndpointConnector` contract.
The former agent `UpstreamConnector` trait is removed; that name now identifies a test-only trait-object alias.
The erased `ServiceConnector` adapter also compiles only in tests. No dynamic connector or dynamic connection is stored on the production routing path.
The agent exchange interface remains because it owns protocol-to-service error conversion and operation-specific diagnostics.

## Generation Readiness

`RuntimeHealthSnapshot::runtime_generation()` identifies the currently published routing and policy snapshot.
`RuntimeGeneration` values are scoped to one runtime instance. They are not source or credential revisions.
Catalog replacement, applied-configuration status, eligible-server count, and availability reset now commit under the same publication lock.
Health readers cannot observe a partially updated publication. Policy-only updates advance the runtime generation without resetting availability or replacing global admission.
An unchanged catalog reload preserves observed upstream availability. A rejected replacement leaves the published generation and applied-health metadata unchanged.
Publication fences each prepared candidate against its captured catalog identity.
A concurrent catalog or proxy-policy replacement rejects a stale candidate before publication.

Materialized updates also commit the coordinator's active-server set and active source generation inside the runtime publication boundary.
Cancellation before publication leaves the prior runtime and active material unchanged.
Cancellation during later connection retirement retains matching runtime, health, and coordinator state.
The coordinator releases its state lock at commit, before asynchronous retirement. Canonical source snapshots and credential references remain unchanged.

`RuntimeHealthSnapshot::materialization_revision()` reports the applied `SourceRevision` and `CredentialRevision` for coordinated materialization.
The source counter advances at admission before asynchronous host filtering, including repeated candidates and source rejection notifications.
The credential counter advances independently when an invalidation schedules materialization.
These counters belong to one controller instance. They are not content hashes, provider versions, or globally comparable identifiers.
Policy-only updates preserve the applied pair. Every public server update uses coordinated materialization.

Successful materialization clears credential-resolution failure in the publication commit.
Failure reporting checks the attempt revision under the coordinator lock, so an old result cannot change health for newer work.
If a newer credential invalidation supersedes incomplete work, it refreshes all dependencies before targeted selection resumes.

`runtime::ConfigSupervisor` owns source recovery, credential notifications, and materialization coordination.
The host supplies a `ConfigDatastore`, service, health publisher, and `TacacsPlusFilter`.
`NoopTacacsPlusFilter` preserves every upstream. Host-specific filters can derive a working candidate without changing the retained authoritative snapshot.

All supervised sources use the same coordinator, including inline configuration without a credential resolver.
An older filter result cannot replace a newer admitted source or update its health. Source recovery commits with the accepted runtime generation.
A pending or rejected source cannot trigger credential refresh against an older filtered candidate.
Credential invalidations during filtering are retained in the revision used for the eventual prepared candidate.
During source unavailability, credential refresh can use retained configuration without marking the source current.
Source observation continues while one owned candidate future filters, resolves, or publishes.
A newer source event cancels and replaces that future, so disconnection and rejection remain observable.

`ConfigSupervisor` enforces canonical `source-stale-timeout-seconds`, which defaults to 300 seconds and rejects zero.
Its owned monitor captures the applied budget when it first observes a stale published source.
Repeated failures, credential refreshes, and policy updates do not renew that interval.
Health records the source revision that last established a current runtime.
Credential publication during a source outage preserves that recovery identity, even when it applies a different source revision.
At expiry, a generation-checked transaction withdraws upstreams and marks `SourceExpired`. Readiness stops while liveness and source observation continue.
Removed endpoints receive an immediate retirement cutoff. A valid source publication can restore service without replacing shared admission or restarting the process.
Credential refresh cannot revive an expired unavailable source.

`credential-stale-timeout-seconds` independently limits stale referenced credentials and defaults to 300 seconds, with a minimum of one second.
Relevant invalidation marks material stale before resolution starts. Notification loss also starts grace when the applied catalog uses credential references.
Inline-only catalogs do not expire because an unused credential watcher is unavailable.
At expiry, the runtime withdraws the entire catalog and reports `CredentialsExpired`, while source observation and liveness remain active.
An attempt started before expiry cannot revive the old material. Complete revalidation can restore service without changing canonical source references.
Repeated failures and policy changes do not renew grace. Source and credential expiry remain independently enforced after either withdraws the catalog.
Provider validity remains a separate limit. CRL checks apply only to new connections and never close an established connection.
Authentication certificate dates apply to each new TLS connection.
Established connections and catalogs continue after those certificate dates expire.

Use `with_credential_resolver` and `with_credential_changes` to configure credential providers.
Notifications require a resolver. Provider configuration is checked before source I/O.
`initialize_until(stop)` optionally prepares the initial configuration before listeners start.
`run_until(stop)` consumes the supervisor and runs both source and credential supervision, without repeating successful initialization.
The stop future belongs to the host. The supervisor installs no process signal handlers.

Cancellation drops pending load, filter, resolution, and publication futures. It preserves the last successfully published configuration.
The runtime uses `ConfigDatastore::observe()` for both initial configuration and later changes.
Successful initialization retains the same session. Interrupted initialization starts a fresh session before retry or serving.
File observations own their watcher and coalesce invalidations without a detached reload worker.
All retained configuration sources implement owned observation. The transitional adapter and datastore subscription method are removed.
Source, credential, and policy decisions use revision checks and the shared generation/health publication boundary.

`TacacsClientService::apply_policy_candidate` accepts a borrowed canonical policy, or `None` for a rejected source observation.
It assigns `PolicyRevision` before validation or publication waits. The canonical value remains unchanged.
This method returns `PolicyUpdate`: `Applied(revision)`, `Rejected(revision)`, or `Superseded`.
Runtime closure remains an error. A superseded candidate cannot change policy, global admission, or health.

`RuntimeHealthSnapshot::applied_policy_revision()` records the last committed policy update, or `None` before the first update.
Policy, runtime generation, shared admission limits, and rejection recovery commit together without an asynchronous wait.
Rejected or cancelled candidates preserve the applied policy revision and generation. Revision numbers can therefore have gaps.
Server updates preserve the policy revision. Policy updates preserve materialization revisions, applied source status, and upstream availability.
`PolicySupervisor::new(observation, service)` no longer accepts a separate health publisher or writes health after publication.

## Candidate Preparation

Canonical `runtime-policy/candidate-preparation` controls supervised startup, source reloads, and credential refreshes.
Generated defaults supply 30 seconds, 256 resolver slots, and 67108864 decoded payload bytes.
`config::RuntimeCandidateLimits` is a derived value, not another configuration resource.
An absent container stays absent in the canonical source.

The supervisor captures policy and one admission instant before filtering or waiting for preparation capacity.
One absolute deadline covers cooperative filtering, provider calls, and publication-lock waits through commit.
Success, retries within the attempt, and looser policy do not renew it.
The final fence uses the tighter captured and applied limits before retirement cutoffs or publication change.
Retirement after commit has a separate cleanup budget. Its completion cannot turn a committed update into candidate rejection.

Each coordinator admits one preparation scope, including cancelled registered provider work.
Its three existing loops retain at most three unexpanded records and three waiter futures in total.
Source observations replace their pending record. Credential events coalesce to full refresh when necessary.
No notification spawns a preparation task. Revision checks follow capacity acquisition and each provider handoff.

One publication owner carries model payload, prepared server references, and commit captures through service and catalog waits.
Cancellation disposes all those owners before it releases the preparation lease.
Successful atomic publication releases the lease before asynchronous retirement. Payload shared with the committed active catalog needs no additional ownership charge.

The decoded payload charge is `L + E`.
`L` includes every logical destination, repeated bundle installations, retained servers during partial refresh, and the downstream proxy secret.
`E` includes additional owned configuration payload, retained filtered projections, and newly prepared Rust payload.
Prepared payload includes DNS address text, routed names, peer identity, SNI, packet keys, PSK callback identity and keys, and group text.
It also includes trust callback DER and certificate comparison buffers.
Reused prepared endpoints contribute their retained payload to `L`. Reuse does not remove a destination from the candidate charge.
Known copies are reserved before cloning. Moves transfer charges, and shared allocation owners add no duplicate allocation charge.
All selected plans pass request admission before the first provider call, in canonical server and plan order.
Repeated references count separately. Each provider return passes byte admission before result buffering or the next call.
Resolver slots are not HTTP URL requests. Provider response and fan-out limits remain independent.

The raw datastore snapshot, opaque producer internals, existing active and retiring catalogs, allocator overhead, and RSS are outside this measure.
An opaque result can already own a large allocation at handoff. Rejection prevents retention and further candidate copies, not that earlier allocation.
Native allocator internals are excluded, but Rust payload owned by a native callback is included.
The high-water check includes these conservative reservations. It measures admitted payload, not process memory.

### Rust Payload Owners

All byte totals use checked `u64` arithmetic. String costs use their UTF-8 byte lengths, without allocator capacity or terminators.
The following costs describe supervised preparation, not unmanaged direct helpers.

| Owner | Candidate charge and allocation boundary |
| --- | --- |
| Materialized configuration | `L` counts each destination's secret, key, certificate, intermediate, and trust bytes. Partial refresh includes unchanged destinations. |
| Proxy policy | `L` includes its downstream secret. Policy clones share the secret allocation. |
| Filtered projection and provider staging | `E` includes retained decoded copies. Known copies reserve before cloning; unknown producer results pass admission at handoff. |
| Prepared address and names | `E` reserves DNS address bytes, one routed name, and one lifecycle name before construction. IP addresses use fixed-layout storage. |
| Packet obfuscation key | `E` reserves the copied key length before constructing `SecretBytes`. The source key remains in `L`. |
| PSK context | `E` reserves callback identity bytes, callback key bytes, optional SNI bytes, and the colon-separated native group string before allocation. |
| Certificate TLS context | `E` reserves peer identity and optional SNI. Private keys and decoded certificates live in native objects; their canonical DER remains in `L`. |
| Trust callbacks | Accounted DER owners reserve each authority and exact-peer certificate length before copying. Callback captures retain those owners. |
| Certificate comparisons | Temporary reservations cover DER round trips, explicit public-key comparisons, and all simultaneously retained chain deduplication buffers. Verified input lengths supply the forecasts. |
| Reused prepared endpoints | Their retained byte cost contributes to the new candidate's `L`. Endpoint identities, contexts, callback DER, and keys share existing allocations rather than creating another `E` copy. |
| Native input, partial output, and queued result | One worker moves or shares these owners. It retains the shared ledger and registered work lease until input, result, and callback payload disposal. |
| Committed historical endpoints | History shares endpoint and source owners until networking reports completed retirement. The next publication prunes completed entries. This ownership belongs to the committed catalog, not unpublished candidate work. |

Temporary byte buffers drop before their reservation guards. Endpoint and native callback owners share one `PreparationPayload` owner.
Lifecycle names retain that same accounting owner through their disposal.
Discarding the final unpublished catalog unregisters its idle, unshared lifecycle entries before candidate capacity returns.
The final shared owner releases retained reservations. Temporary release reduces live bytes but never reduces the candidate high-water mark.
Known conservative forecasts can reject a candidate before its eventual retained size reaches the limit.
Collection headers, fixed-layout metadata, reference counts, native allocator internals, connection execution, raw ingestion, opaque SDK internals, filter DNS, and RSS remain excluded.
Rust bytes inside native callback captures are not excluded. Secret owners retain their existing redaction and disposal behavior; this accounting adds no universal zeroization claim.

Native preparation runs outside coordinator state, service publication, catalog reload, and snapshot-write locks.
One registered blocking worker owns its input, partial output, and queued result before its work lease.
The worker shares the ledger without retaining `Preparation`. Cancellation therefore seals registration promptly.
Client catalog setup also runs before publication locks. The coordinator stages a complete catalog from an immutable applied snapshot.
Final publication retains the existing coordinator, service, catalog, snapshot, and health lock order.
These short commit waits are not lock-free.

The final fence checks source and credential revisions, source expiry, closure, both validity clocks, current limits, and catalog identity.
A changed committed catalog rejects a prepared reuse hint. It cannot revive an earlier identity or counter epoch.
An unchanged catalog can reuse an established connection after its authentication certificate expires.
Provider validity still restricts publication. Its earlier monotonic cutoff cannot renew through wall-clock changes.
All fallible checks precede retirement cutoffs, snapshot replacement, health, and coordinator bookkeeping.
The commit does not await. Later retirement cannot undo it.

Providers receive one `WorkScope`. They must register owned work before queueing it and retain the lease through unconsumed results.
Cancellation seals the scope and drops cooperative work. Registered blocking work keeps capacity until its last lease drops.
Permanently stuck registered work keeps the slot. Expiry and host stop do not wait for that slot or for provider quiet.
Native OpenSSL and OS calls cannot be forcibly cancelled. A permanently stuck worker can prevent Tokio runtime or process exit.
Service withdrawal and cooperative host-stop completion do not promise termination of that native worker.
Unobservable OS, SDK, and filter DNS internals are not a hard-cancellation guarantee.
Direct configuration helpers do not acquire this supervisor-owned budget. The public agent API does not expose unmanaged reloads.

`ServiceConfig::validation_options` carries the schema policy selected by the configuration source.
Supervised preparation applies the shared configuration checks with that policy.
The daemon obtains the policy from `ConfigDatastore::validation_options`, including explicit migration relaxations.

The service prepares native transport contexts before publishing changed server slots.
Invalid DER material or a short PSK rejects the candidate before it can replace the active routing snapshot.
Failure preserves the old routes, proxy policy, cached connections, and applied health state.
An empty replacement remains valid for a runtime that waits for new configuration.

Each server slot retains one prepared endpoint for its lifetime.
Connectors receive clones of that endpoint for operation-specific clients and reconnects. They do not interpret YANG or parse credentials.
An unchanged server reuses its existing slot and native contexts.
Changed credential material creates a new slot while bound requests retain the previous generation.

## Tower Boundary

The upstream failover plan is domain code. It interprets TACACS+ `ERROR`
responses, uncertain accounting outcomes, and authentication session pinning.
Tower retry and balancing layers do not model these rules directly.

Tower can wrap the local gRPC transport, but it does not own upstream routing.
The runtime uses one shared failover plan for typed IPC operations and proxy
initial packets. Networking admission pools enforce shared operation capacity.

## Architecture overview

```text
┌──────────────────┐
│ Local Consumer   │
│ such as TACON    │
└──────┬───────────┘
       │ protobuf request / response
       v
┌──────────────────┐
│ ServiceClient    │
│ (client crate)   │
└──────┬───────────┘
       │ gRPC over Unix socket
       v
┌──────────────────────────────┐
│ TacacsClientService          │
│ - service orchestration      │
│ - hot reload                 │
│ - local shutdown tracking    │
└──────┬───────────────────────┘
  │ starts client API service
       v
┌──────────────────────────────┐
│ services::client_api         │
│ - gRPC transport             │
│ - typed operation execution  │
│ - ServiceError mapping       │
└──────┬───────────────────────┘
  │ binds requests
  v
┌──────────────────────────────┐
│ UpstreamManager              │
│ - catalog/policy publication │
│ - generation-aware health    │
│ - captured request binding   │
└──────┬───────────────────────┘
       │ creates / reuses sessions
       v
┌──────────────────────────────┐
│ UpstreamConnection           │
│ - persistent TACACS+ socket  │
│ - accounting transaction API │
└──────┬───────────────────────┘
       │ TACACS+ protocol (RFC 8907)
       v
┌──────────────────────────────┐
│ TACACS+ Server(s)            │
└──────────────────────────────┘
```

The client API gRPC service accepts only Unix domain socket endpoints.
The raw TACACS+ proxy is a sibling runtime service with its own endpoint policy.
When `EnabledServices` includes the proxy service, `TacacsClientService` starts
`services::tacacs_proxy`. When it includes both services, the proxy runs
alongside `services::client_api`. The proxy can bind either a Unix domain
socket or loopback TCP endpoint. The proxy uses its own
`upstream_bridge` because it forwards packet sessions rather than typed RPC
operations.

## Request activity diagram

The runtime uses unary accounting and authorization RPCs over the local IPC
endpoint.

```text
Client
  |
  v
connect to IPC endpoint
  |
  v
send Accounting RPC
  |
  v
local IPC listener accepts client
  |
  v
GrpcService decodes the request
  |
  v
client_api::upstream_bridge maps the typed operation
  |
  v
RequestRouting binds its captured catalog through the manager
  |
  +--> no responsive server
  |      |
  |      v
  |   return ServiceError (Unavailable, Routing, NotSent)
  |
  v
reuse or establish upstream connection
  |
  v
create upstream session
  |
  v
send TACACS+ accounting request
  |
  +--> upstream error
  |      |
  |      v
  |   BoundServer records the generation-fenced failure
  |   networking retires the failed connection and advances the operation cursor
  |   return ServiceError with the original delivery facts
  |
  v
map reply to the operation-specific response
  |
  v
return protobuf response envelope
```

## Failover state chart

IPC and proxy requests share one preference for each operation. A validated `ERROR` permits a safe attempt on another server without changing preference. Completed execution on an alternative commits that operation's preference and starts recovery scheduling for earlier rejected servers. If every attempt returns `ERROR`, preference stays unchanged. A timeout affects its operation; an unexpected shared transport fault affects every supported operation on the endpoint. Caller cancellation and clean idle peer closure do not penalize the server.

When no healthy alternative is available, a fresh request can use an open-circuit server without waiting for recovery. No request revisits an endpoint it already attempted. A reusable connection enters idle retention only when no operation prefers its endpoint and no binding holds it. Reuse cancels expiry; removal and shutdown retain their independent cutoffs.

```text
preferred operation server
        |
        | validated ERROR
        v
try an untried eligible server
        |
        +-- every attempt returns ERROR --> return error; retain preference
        |
        +-- completed result --> commit operation preference
        |
        | recovery interval expires
        v
one real recovery trial
        |
        +-- success --> restore higher-priority route
        |
        +-- ERROR or failure --> retain alternative and recovery schedule
```

## Listener lifecycle and shutdown

The listener follows this startup sequence:

```text
1. create the parent directory if it does not exist
2. inspect the socket path if it already exists
3. if the path accepts connections → fail (another instance is running)
4. if the path is stale → remove and bind a new socket
5. apply the configured socket mode
6. begin serving IPC clients
```

All hosts use `serve_until(stop_future)`. The former signal-owning `serve()` method is removed.
The library installs no process signal handlers. The daemon registers SIGINT and SIGTERM before asynchronous bootstrap and supplies the stop future.
A stop future that is already ready prevents listener binding and closes the runtime without touching the configured socket path.
Shutdown changes health to `Draining`, closes admission and upstream connection creation, and stops listeners from accepting new work.
Listener and upstream drain use the smaller of the maximum current operation budget and canonical `shutdown-timeout-seconds`.
The shutdown policy defaults to 30 seconds and rejects zero. It does not change request deadlines or endpoint retirement during reload.
Embedding hosts can read the applied budget through `TacacsClientService::shutdown_timeout()` and capture a deadline when cleanup begins.
At expiry, remaining listener tasks are cancelled and joined, and upstream sockets are forced closed.
Owned Unix socket paths are removed before successful shutdown publishes `Stopped`.
A listener failure cancels its siblings and uses the same cleanup path.

### Live local services

A source can give new `tacacsrs:local-services` values in `ConfigChange::local_services`. The configuration supervisor applies the local services overlays and prepares the value with each candidate. An invalid value rejects the candidate, and the active listeners stay. A change without local services keeps the active value. The runtime publishes the new local services after the server set, through `LocalServicesView`.

### Configuration views

Each live configuration section has a `ConfigView<T>`. A view gives the value that the runtime accepted, and never a rejected value. `current()` returns the accepted value. `subscribe()` returns a `tokio::sync::watch` receiver that waits for the next accepted value. The host registers each view in the dependency container, so a component takes the view as a dependency.

| View | Section | Value |
| --- | --- | --- |
| `LocalServicesView` | `tacacsrs:local-services` | `ActiveLocalServices`: the canonical value after the overlays, and the prepared bind targets. |
| `RuntimePolicyView` | `tacacsrs:runtime-policy` | `RuntimePolicy`: the validated policy with durations and failover strategies. |

A source can give a new `tacacsrs:runtime-policy` value in `ConfigChange::runtime_policy`. The configuration supervisor validates the value with the candidate. An invalid value rejects the whole candidate, and the active policy stays. A change without a runtime policy keeps the active policy. The runtime applies the new policy after the server set and before the local services.

A component that needs a section takes its view and builds its own prepared values from the accepted value. Request deadlines, failover, the shutdown budget, and the credential and source timers already read the active policy at the time of use.

Each standard listener runs a reconciler for its service. The reconciler selects one of three states: disabled, pending an endpoint, or ready with a bind target. For a new target, the reconciler binds the new instance first. Then it stops the old instance, which drains its own connections. If the two targets use the same socket, the reconciler stops the old instance first. A bind failure keeps the old instance. The reconciler tries again after 1 s, with a delay that doubles up to 30 s. An error from a bound instance stops the runtime.

The proxy loop guard receives the new proxy target before the listeners do. During a move, the guard blocks upstream connections to each bound proxy endpoint.

The host makes sure at bootstrap that each enabled service has one listener component. If a later value enables a service and no component supplies its listener, the service does not bind.

Reload schedules removed endpoints for terminal retirement under one cutoff derived from the maximum operation budget at preparation start.
Captured requests can still use their old endpoints before that cutoff; the retirement owner then cancels setup, closes sockets, and joins drivers.
Unchanged endpoint identities retain their caches. A later reload cannot extend an earlier retirement cutoff.
Terminal shutdown also reaches retired endpoints retained by old requests. A stopped service rejects reload and cannot be served again.

Cancelling the serving future schedules immediate upstream cleanup and drops listener-owned transport guards.
Use `close_and_join(deadline)` to confirm upstream cleanup after cancellation or when the service has not started listeners.
For an active listener run, request shutdown through the future passed to `serve_until` and await that run's result.

The daemon captures one absolute deadline across service drain, configuration supervision, and host-task cleanup.
At expiry it drops the service future, aborts and joins pending hosted-service tasks, and reports failed shutdown without hiding the original failure.
This bounds graceful asynchronous waits. Arbitrary non-yielding Rust code or an already-started blocking filesystem operation is not preemptible by a future timeout.

The same typed watch-backed snapshot drives startup, liveness, readiness, datastore freshness, upstream availability, standard gRPC health, host integration, and operator status. It contains only typed flags and counts. Configuration values, server identities, credential references, and raw errors stay outside the shared state.

The client API component also serves this snapshot as detailed health. It adds the `AgentHealth.Details` route from [`proto/tacacsrs_agent_health.proto`](../tacacsrs_ipc/proto/tacacsrs_agent_health.proto) to the client API socket. The reply gives the lifecycle, the probe results, the datastore and listener states, the upstream availability, the watchdog state, the degradation reasons, and the revisions. Each mapping uses an exhaustive match. A new runtime state does not compile until the proto has a value for it. The reply also has a `components` list. The handler fills it from the `HealthRegistry` of the composition. That registry runs every member of every health group, including the `component` group. A component adds a check with `health_member` at registration, and the check then shows in the reply without a change to the handler.

## Configuration details

### Local listener endpoints

`ServiceConfig::local_services` (`tacacsrs:local-services`) configures listener endpoints rather than a single endpoint field:

- `client-api-endpoint` must be an absolute Linux Unix domain socket path of at most 107 bytes, defaulting to `/run/tacacs/tacacs.sock`. The client API rejects TCP endpoints and empty strings.
- `tacacs-proxy-endpoint` accepts either an absolute Unix domain socket path or a TCP `SocketAddr` when the proxy is enabled.
- Empty strings, lexical endpoint collisions, and listener paths that target a protected operational statistics file fail validation before binding.

### Upstream connection establishment

Startup binds listeners without running a connection warm-up pass across configured TACACS+ servers. Upstream connections open on demand when client requests arrive, or when the optional `UpstreamWatchdogComponent` sends an accounting `WATCHDOG` probe. When `connect-preflight` is `accounting-watchdog`, opening a connection to an accounting-capable server also runs an accounting `WATCHDOG` preflight probe before caching the client.

Per-server reconnect attempts are serialized inside `UpstreamManager`. When concurrent requests target the same TACACS+ server, they share one in-flight connection attempt instead of opening duplicate TCP or TLS handshakes. If that attempt succeeds, waiting callers reuse the cached client; if it fails, they fail over according to the active failover policy.

### Client API request handling

Each accepted Unix domain socket connection serves HTTP/2 gRPC streams bounded by `max-connections`, `max-client-api-streams`, and `connection-lifetime-seconds`, allowing `tacacsrs_ipc::ServiceClient` to reuse one connection across multiple unary RPCs:

1. Decode one protobuf PAP authentication, authorization, or accounting request on an HTTP/2 stream.
2. Map the typed operation through `services::client_api::upstream_bridge`.
3. Select the upstream server for that request through `UpstreamManager`.
4. Encode one protobuf reply envelope.

## Protocol source of truth

The protocol and IPC crates own separate contracts:

- Keep transport-independent domain operations in the protocol crate's
  [`operations`](../tacacsrs_protocol/src/operations.rs) module.
- Define the IPC wire contract in the IPC crate's
  [`proto/tacacsrs_agent.proto`](../tacacsrs_ipc/proto/tacacsrs_agent.proto).
- Generate the Rust gRPC/protobuf bindings at build time in the IPC crate.
- Keep domain-to-protobuf conversions and their focused tests in the IPC crate.

Core routing and supervision use the protocol crate's domain operations, while `ClientApiComponent` adapts them to the IPC crate's server handler. The checked-in `.proto` defines the local IPC wire contract, and the build step generates Rust transport bindings from that contract.

There is no compatibility promise for this IPC protocol today. When the contract changes, the `.proto`, generated transport bindings, and domain-type conversions must change together in the same patch.
