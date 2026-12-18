# Rust crate guide

This chapter is for developers who embed TACACS-rs libraries in their own Rust programs or extend the agent. It explains the role of each workspace crate, how the crates depend on each other, and which traits and types you implement or use to add a configuration source, a component, a transport, a revocation verifier, or a credential provider. It also shows how to build the API documentation and which test support exists.

All workspace crates are internal. They are not published to crates.io, so you consume them as path or Git dependencies on a pinned release tag. Internal APIs can change between releases when a change improves correctness or maintainability. Each crate has a README that describes its API in more detail, and `cargo doc` renders the full API reference.

## Crate dependencies

The workspace separates the wire protocol, networking, configuration, IPC, and runtime concerns into small crates. Lower crates know nothing about the crates above them, so you can use the protocol or networking crates without the agent. The following graph shows the direct (non-development) dependencies between workspace crates, as declared in each `Cargo.toml`. An arrow points from a crate to a crate that it uses. To keep the graph readable, it omits the edges to `tacacsrs-secrets`, which `tacacsrs-protocol`, `tacacsrs-networking`, `tacacsrs-credential-resolution`, `tacacsrs-config`, `tacacsrs-ipc`, `tacacsrs-kubesonic`, `tacacsrs-agent`, `tacacsrs-testkit`, `tacon`, and `tacacsrs-agentd` use directly.

```mermaid
flowchart TD
    subgraph executables[Executables]
        tacon
        agentd[tacacsrs-agentd]
        health[tacacsrs-agent-health]
        emulatord[tacacsrs-agent-ipc-emulatord]
        wrapper[session-wrapper]
    end
    subgraph integration[Agent and integrations]
        agent[tacacsrs-agent]
        sonic[tacacsrs-sonic]
        kubesonic[tacacsrs-kubesonic]
        bash[tacacsrs-bash-plugin]
        emulator[tacacsrs-agent-ipc-emulator]
        revocation[tacacsrs-revocation]
    end
    subgraph foundation[Foundation]
        provider[tacacsrs-provider]
        config[tacacsrs-config]
        creds[tacacsrs-credential-resolution]
        ipc[tacacsrs-ipc]
        unix[tacacsrs-unix-socket]
        networking[tacacsrs-networking]
        protocol[tacacsrs-protocol]
        composition[tacacsrs-composition]
        lifecycle[tacacsrs-lifecycle]
    end

    tacon --> config & ipc & networking & protocol & revocation
    agentd --> agent & sonic & kubesonic & revocation & composition & config & lifecycle & networking
    health --> ipc
    emulatord --> emulator & ipc
    wrapper --> ipc & protocol

    agent --> provider & config & creds & ipc & unix & networking & protocol & composition & lifecycle
    sonic --> provider & config & creds & composition
    kubesonic --> provider & config & creds & composition & lifecycle
    bash --> ipc & protocol
    emulator --> ipc & protocol
    revocation --> networking

    provider --> config & creds
    config --> networking & protocol & creds
    ipc --> protocol & unix
    networking --> protocol
    composition --> lifecycle
```

The test-only `tacacsrs-testkit` crate depends on `tacacsrs-config`, `tacacsrs-networking`, and `tacacsrs-protocol`, and appears only in development dependencies. Some dependencies are platform-specific. `tacon` uses `tacacsrs-ipc` only on Linux, and `session-wrapper` uses its dependencies only on Linux GNU x86_64. The architecture check in `.github/steps/check-architecture` enforces the allowed dependency boundaries in CI.

## Crate reference

The following tables list each crate, its role, and the types that you meet first. Read the linked README before you use a crate. The README states the crate's invariants, which the tables do not repeat.

### Libraries

| Crate | Role | Key types |
| --- | --- | --- |
| [`tacacsrs-protocol`](../libraries/tacacsrs_protocol/README.md) | RFC 8907 wire bodies, logical operations, failure facts, and exchange descriptions. Has no networking, TLS, YANG, or protobuf dependency. | `TacacsBodyTrait`, `PacketTrait`, `FixedExchange`, `ServiceError` |
| `tacacsrs-secrets` | Secret ownership with redacted formatting and zeroization on drop. | `SecretBytes`, `SecretString` |
| `tacacsrs-networking` | Prepared endpoints and transports, [weighted dispatch](scheduling/dispatch.md), connection pools, adaptive windows, sessions, routing, and safe retry. Defines the revocation contract that the TLS handshake calls. | `PreparedEndpoint`, `admission::DispatchScheduler`, `TacacsClient`, `ClientConversation`, `routed::RoutedClient`, `EndpointConnector`, `RevocationVerifier` |
| [`tacacsrs-config`](../libraries/tacacsrs_config/README.md) | Generated RFC 7951 YANG JSON types for `ietf-system-tacacs-plus`, builders, validation, server enumeration, and the configuration source contract. | `TacacsPlus`, `TacacsPlusBuilder`, `ValidationOptions`, `source::ConfigDatastore`, `source::StaticDatastore`, `source::CliFileDatastore` |
| [`tacacsrs-credential-resolution`](../libraries/tacacsrs_credential_resolution/README.md) | Provider-neutral credential requests, resolver contracts, and secret-safe resolved material. | `CredentialResolver`, `CredentialChangeSource`, `CredentialRequest`, `ResolvedCredential`, `FakeCredentialResolver` |
| [`tacacsrs-provider`](../libraries/tacacsrs_provider/README.md) | Source contracts that the agent runtime consumes. | `SourceBundle`, `CredentialProvider` |
| [`tacacsrs-lifecycle`](../libraries/tacacsrs_lifecycle/README.md) | Hosted service, shutdown, application lifetime, and tagged health check contracts. Has no workspace dependencies. | `HostedService`, `ShutdownSignal`, `ApplicationLifetime`, `ApplicationReadiness`, `HealthRegistry` |
| [`tacacsrs-composition`](../libraries/tacacsrs_composition/README.md) | `ServiceCollection` and build-validated `ServiceProvider` over Dill. | `ServiceCollection`, `ServiceProvider` |
| [`tacacsrs-unix-socket`](../libraries/tacacsrs_unix_socket/README.md) | Unix socket binding in a trusted directory, advisory locks, and owned-path cleanup. | `prepare_unix_listener`, `UnixSocketCleanupGuard` |
| [`tacacsrs-ipc`](../libraries/tacacsrs_ipc/README.md) | Generated protobuf bindings, the bounded gRPC server over Unix sockets, health, and the reusable client. | `ServiceClient`, `IpcEndpoint`, `HealthClient`, `DiagnosticsClient`, `ListenerServices` |
| [`tacacsrs-agent`](../libraries/tacacsrs_agent/README.md) | Source supervision, revision-fenced publication, health, domain operation ingress, the raw proxy, shutdown, `HostApplicationBuilder`, and standard service registrations. | `AgentRuntime`, `HostApplicationBuilder`, `AgentHost`, `TacacsClientService`, `RuntimeHealth`, `UpstreamRevocation`, registration helpers in `components` |
| [`tacacsrs-revocation`](../libraries/tacacsrs_revocation/README.md) | CRL implementation of the networking revocation contract. Fetches and caches CRLs from allowed HTTP distribution points. | `CrlVerifier`, `CrlVerifierCounters` |
| [`tacacsrs-sonic`](../libraries/tacacsrs_sonic/README.md) | SONiC ConfigDB `TACPLUS` and `TACPLUS_SERVER` mapping, loading, and watching. | `SonicSource`, `SonicConfigDb`, `SonicCredentialResolver`, `map_sonic_tables_to_tacacs_plus` |
| [`tacacsrs-kubesonic`](../libraries/tacacsrs_kubesonic/README.md) | KubeSONiC `TACACSD_` environment variables, Redis server rows, and mounted credentials. | `add_kubesonic`, `KubeSonicConfigDb`, `MountedCredentials`, `LoopbackRegistrar` |
| [`tacacsrs-bash-plugin`](../libraries/tacacsrs_bash_plugin/README.md) | SONiC Bash `execve` plugin shared library that authorizes commands through the agent. | `plugin_init`, `plugin_uninit`, `on_shell_execve` |
| [`tacacsrs-agent-ipc-emulator`](../libraries/tacacsrs_agent_ipc_emulator/README.md) | Experimental OPA/Rego-driven IPC emulator for integration tests. | `IpcEmulator`, `EmulatorPolicy`, `MockControllerClient` |
| [`tacacsrs-testkit`](../libraries/tacacsrs_testkit/README.md) | Test PKI and CRL generation, TLS 1.3 PSK server callbacks, and scripted upstream fault injection. Forbidden in production crates. | `pki`, `psk_peer`, `upstream` modules |

`tacacsrs-secrets` and `tacacsrs-networking` have no README. Read their crate documentation with `cargo doc`.

### Executables

| Crate | Role | Documentation |
| --- | --- | --- |
| [`tacon`](../executables/tacon/README.md) | CLI client for direct and agent IPC modes, batch execution, accounting, authorization, and PAP authentication. | [tacon chapter](tacon.md) |
| [`tacacsrs-agentd`](../executables/tacacsrs_agentd/README.md) | Local agent daemon. Its profiles convert arguments to component settings and run them with `tacacsrs_agent::host`. | [Agent chapter](agent.md) |
| [`tacacsrs-agent-health`](../executables/tacacsrs_agent_health/README.md) | Health probe and statistics reader for the client API socket. | [Health and probes](agent.md#health-and-probes) |
| `tacacsrs-agent-ipc-emulatord` | Experimental process wrapper for the IPC emulator. | [Emulator README](../libraries/tacacsrs_agent_ipc_emulator/README.md) |
| [`session-wrapper`](../executables/session_wrapper/README.md) | Experimental Linux x86_64 login session wrapper. | [Session wrapper chapter](session-wrapper.md) |

## Extension points

The agent is assembled from components, and the lower crates expose traits at the boundaries where a deployment differs. This section lists those boundaries, the trait or type that defines each one, and where to read more. Prefer a new component over a change to the host code: `tacacsrs-agentd` only converts arguments to component settings, and the host does not name concrete sources, listeners, or services.

### Configuration source

A configuration source supplies canonical `TacacsPlus` snapshots to the runtime by implementing `tacacsrs_config::source::ConfigDatastore`. Its `observe` method opens an observation session returning `ConfigObservation` for baseline and live updates, and `behavior` returns a `SourceBehavior` describing how the runtime supervises retries and staleness. `StaticDatastore` and `CliFileDatastore` are the built-in backends. Package the datastore, `CredentialProvider`, and bootstrap `LocalServices` in a `tacacsrs_provider::SourceBundle` and register it on `HostApplicationBuilder` (`DatastoreSourceConfig` in `tacacsrs_agent::components`, `tacacsrs_sonic::SonicSource::register`, and `tacacsrs_kubesonic::add_kubesonic` show complete examples). Read the [provider README](../libraries/tacacsrs_provider/README.md) and [agent inputs](../libraries/tacacsrs_agent/README.md#inputs).

### Service registration and hosted services

An extension registers singletons, `ListenerFactory` implementations, health checks, or background `HostedService` implementations on `tacacsrs_composition::ServiceCollection` (exposed by `HostApplicationBuilder::services`). Services use `#[dill::component]` constructor injection to receive runtime handles such as `RuntimeHealth`, `DiagnosticsHandle`, `HealthRegistry`, or `ApplicationLifetime`, and `ServiceCollection::build` validates all dependencies and cycles before construction. The [host application builder section of the agent README](../libraries/tacacsrs_agent/README.md#host-application-builder) and the [composition README](../libraries/tacacsrs_composition/README.md) describe the registration and validation flow.

### Transport

Transports live inside `tacacsrs-networking`. The `Transport` trait is crate-private, so a new transport kind (alongside TCP, TLS, and TLS-PSK) is a change to `tacacsrs-networking` itself, together with its preparation in `PreparedEndpoint`. Outside the crate, the public seam is `routed::EndpointConnector`, which `RoutedClient` uses to establish and retire shared endpoint connections, and `ConnectionGuard`, which checks a connected socket before any TLS or TACACS+ bytes. Read the `tacacsrs_networking` crate documentation for these contracts.

### Revocation verifier

The TLS handshake calls a `tacacsrs_networking::RevocationVerifier` after OpenSSL verifies the server certificate path. `decide` must return promptly from in-memory state, and `obtain` can fetch evidence after the handshake pauses. A host registers its verifier through `tacacsrs_agent::UpstreamRevocation`. Without one, the agent refuses new certificate TLS connections while revocation enforcement is active. `tacacsrs_revocation::CrlVerifier` is the CRL implementation that `tacacsrs-agentd` and `tacon` direct mode use. Read the [revocation README](../libraries/tacacsrs_revocation/README.md) and [certificate revocation](configuration.md#certificate-revocation).

### Credential provider

A credential provider resolves the central credential references in a configuration into key and certificate material. Implement `tacacsrs_credential_resolution::CredentialResolver` and, if the provider can report changes, `CredentialChangeSource`. Pair them in a `tacacsrs_provider::CredentialProvider` and supply that value from the source component. `FakeCredentialResolver` helps in tests, and `tacacsrs_sonic::SonicCredentialResolver` is a production example. Read the [credential resolution README](../libraries/tacacsrs_credential_resolution/README.md).

## Building the API documentation

`cargo doc` renders the rustdoc for every crate, including private items, which document the internal seams. Run the same command as CI from the repository root:

```bash
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --document-private-items
```

In PowerShell, set `$env:RUSTDOCFLAGS="-D warnings"` first. Cargo writes the HTML to `target/doc/`. Open `target/doc/tacacsrs_agent/index.html` to start with the agent crate. The `-D warnings` setting turns documentation warnings, such as broken intra-doc links, into errors.

## Test support

The workspace provides test support at several levels. Choose the lowest level that can observe the behavior you test:

- `tacacsrs-networking` contains `MockTransport` and `MockTransportCoordinator` for its own unit tests. Both types are crate-private, so use them for tests inside the networking crate.
- `tacacsrs-agent` contains a `test_support` module with fake upstream connectors (`FakeConnector`, `FakeConnection`), test client API listeners, and request builders. The module is compiled only for the crate's own tests.
- [`tacacsrs-testkit`](../libraries/tacacsrs_testkit/README.md) provides shared fixtures for cross-crate tests: a test PKI with CRL signing in `pki`, an OpenSSL TLS 1.3 PSK server in `psk_peer`, and a scripted plain-TCP and TLS TACACS+ upstream with fault injection in `upstream`. Add it only as a development dependency.
- `tests/e2e` is a `pytest` suite that runs the compiled `tacacsrs-agentd`, `tacacsrs-agent-health`, and `tacon` binaries as processes with Redis, OpenSSL, Unix sockets, signals, and systemd notification helpers. Run it with `python3 -m pytest -v tests/e2e`. Its [README](../tests/e2e/README.md) describes the scenarios.

For interoperability with an independent TACACS+ server, read the [independent server tests](development/tacplus-interop.md).
