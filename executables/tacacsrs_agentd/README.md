# tacacsrs-agentd

`tacacsrs-agentd` is the central TACACS+ service daemon. It maintains upstream TACACS+ connections and exposes a local IPC endpoint for clients such as `tacon`.

For full deployment and failover guidance, see the [agent daemon chapter](../../docs/agent.md).

## KubeSONiC containers

Use `tacacsrs-agentd --kubesonic` for the environment-only KubeSONiC profile. It reads existing `TACPLUS_SERVER` rows without requiring `TACPLUS_AGENT` or `TACPLUS_SERVER_TLS`. All supported runtime controls use grouped `TACACSD_` variables. Server and credential updates use native supervision without child-process restarts.

The profile defaults to both local services, mounted kubelet identity, explicit mounted CA trust, and disabled loopback registration. See the [KubeSONiC guide](../../libraries/tacacsrs_kubesonic/README.md) for the full input inventory, clear-list policy, registration ownership, and migration rules.

## Source registration and host builder

The [source registry](src/source_registry.rs) lists the inline CLI, YANG file, SONiC, and KubeSONiC profiles, supplying source selectors, profile parsers, and CLI arguments for the generated man page. Each profile parses its startup controls before Tokio starts without performing I/O and returns a `SelectedProfile` containing process controls and a configured [`HostApplicationBuilder`](../../libraries/tacacsrs_agent/README.md#host-application-builder).

`SelectedProfile::new` configures the builder and its [`ServiceCollection`](../../libraries/tacacsrs_composition/README.md):

1. The selected profile registers its `SourceBundle` (via `DatastoreSourceConfig` for inline and YANG file modes, `SonicSource::register` for SONiC, or `tacacsrs_kubesonic::add_kubesonic` for KubeSONiC).
2. The profile configures the bootstrap `PolicyInput` and `CertificateVerification` mode on `HostApplicationBuilder`.
3. The daemon registers its standard listeners and background services: `add_client_api`, `add_tacacs_proxy`, `add_invalid_source_shutdown`, optional systemd integration (`with_systemd`), CRL revocation (`revocation::add_crl_revocation`), optional statistics publication (`add_statistics_file`), and optional upstream watchdog probes (`add_upstream_watchdog`).

To add a configuration source:

1. Implement a `SourceBundle` registration helper in a provider crate, or reuse `DatastoreSourceConfig`.
2. Add a profile module under [profiles](src/profiles/) that configures `HostApplicationBuilder` and returns `SelectedProfile`.
3. Add its selector, CLI arguments, and module name to [source_registry.rs](src/source_registry.rs).

Keep vendor parsing and I/O in the provider crate and keep CLI argument handling in the profile module. Datastore observation owns baseline loading, notifications, and background workers: observation starts before the baseline read, cancelling an observation poll preserves pending work, and dropping the session stops notification delivery and cancels its workers. Credential providers use their independent change-source contract so credential refresh does not depend on ConfigDB changes.

## Registered runtime services

`SelectedProfile::new` wires the daemon's host-wide services onto `HostApplicationBuilder`:

- `with_systemd` configures systemd notifications (`--host-integration auto` selects `SystemdMode::Auto`, `systemd` selects `SystemdMode::Required`, and `none` skips registration).
- `add_statistics_file` prepares the canonical statistics file when `--statistics-file` is set and protects that path from listener sockets.
- `add_client_api` and `add_tacacs_proxy` register the local client API and raw TACACS+ proxy listener factories, which bind whenever the active local services enable them.
- `add_upstream_watchdog` arms readiness gating and schedules periodic accounting `WATCHDOG` probes when an interval is configured.
- `add_invalid_source_shutdown` stops the daemon with an error when the runtime reports `SourceConfigurationInvalid`.
- `revocation::add_crl_revocation` creates the CRL verifier from [`tacacsrs-revocation`](../../libraries/tacacsrs_revocation/README.md), registers `UpstreamRevocation`, and runs the `"CRL revocation refresh"` hosted service.

The inline and file profiles convert listener arguments into a `LocalServicesPatch` for `DatastoreSourceConfig`. The SONiC profile reads `TACPLUS_AGENT|global` for the proxy and Client API settings. The packaged service leaves listener selection to Redis. Vendors can add approved directories for explicit mTLS files with the repeatable `--sonic-credential-root` option. See [SONiC TLS credentials](../../docs/sonic.md#tls-credentials-and-transport-selection).

All hosted services share one captured shutdown budget with domain drain. Each service finishes its cleanup before returning after shutdown; at the deadline, the agent aborts and joins pending services and completes forced listener and upstream cleanup.

## Health and Host Integration

When the Client API is enabled, its existing endpoint also serves standard `grpc.health.v1.Health` names for startup, liveness, readiness, the overall empty name, and `tacacsrs.agent.v1.TacacsAgent`. Use the separate `tacacsrs-agent-health` executable:

```bash
tacacsrs-agent-health \
    --endpoint /run/tacacs/tacacs.sock \
    --check readiness \
    --timeout-seconds 2
```

Outside KubeSONiC mode, use `--host-integration none` in containers. KubeSONiC defaults `TACACSD_PROCESS_HOST_INTEGRATION` to `none`. `auto` selects systemd only when `NOTIFY_SOCKET` is present. Explicit `systemd` requires the notification socket and helper, sends `READY=1` once after the enabled listeners bind, and sends `STOPPING=1` before listener drain. `READY=1` does not wait for configuration or upstream health. The systemd status text reports them.

The daemon supervises SONiC ConfigDB startup and notification subscriptions. In SONiC mode, the Client API listener binds immediately at startup, while the TACACS+ proxy listener stays pending until ConfigDB supplies `TACPLUS_AGENT|global`. The daemon retries unavailable configuration with capped backoff, applies valid snapshots without a restart, and retains the last-known-good configuration after invalid reloads or subscription outages.

The process registers SIGINT and SIGTERM once, before asynchronous bootstrap.
Either signal cancels startup or requests listener drain through the signal-free agent API.
An unavailable bootstrap dependency does not prevent signal handling. Requested shutdown exits successfully after cleanup.
Unexpected host or configuration task exit is fatal, but the daemon still requests service drain and joins its other tasks.

Startup uses the agent-owned `AgentRuntime`, constructing the service and retaining one `ConfigSupervisor` for the initial configuration and all subsequent server updates. The listeners, hosted services, and configuration supervisor start together. An unavailable source does not stop the daemon: the daemon binds its listeners, reports that it is not ready, and retries the source with capped backoff, returning retryable unavailable errors to requests arriving before the first configuration. Bootstrap resolves only CLI arguments and local-service settings without reading the configuration datastore. If the runtime rejects an immutable static configuration, the `InvalidSourceShutdown` hosted service stops the daemon with an error.

Because a static source has no change notifications, a rejected static configuration cannot recover on its own. The runtime sets the final `SourceConfigurationInvalid` degradation reason and stops retrying, and the `InvalidSourceShutdown` service calls `ApplicationLifetime::stop_with_error` so the daemon drains its listeners and exits with a failure status. Credential resolver failures remain recoverable and do not trigger this exit, and dynamic sources such as SONiC ConfigDB continue retrying.

Runtime health reports this state. The gRPC health service, the `tacacsrs-agent-health` probe, and the systemd status show it. The host or the orchestrator decides what to do when the daemon stays not ready, for example restart the daemon.

## Upstream Watchdog

The upstream watchdog is optional and is disabled by default. Use `--upstream-watchdog-interval-seconds SECONDS` to enable it. In KubeSONiC mode, use `TACACSD_PROCESS_UPSTREAM_WATCHDOG_INTERVAL_SECONDS` instead of that flag.

The watchdog submits an RFC 8907 accounting `WATCHDOG` operation after each new server set and once per interval. It shares accounting admission, the caller deadline, and the Client API retry policy. The first valid reply, including `ERROR`, proves reachability without changing preference or recovery. A result from an obsolete server set cannot change current health.

Readiness waits for a successful probe of each new server set. A policy-only reload does not start a new server set. Local admission pressure or cancellation can leave the result inconclusive. A failed probe adds `UpstreamWatchdogFailed` and withdraws readiness until a later probe succeeds. See [upstream scheduling](../../docs/scheduler.md) for the difference between this readiness check and connection preflight.

Watchdog records count in the accounting statistics of each server. A strict server can reject a `WATCHDOG` record that has no earlier `START` record. This rejection does not withdraw readiness. If the active server set has no accounting server, the watchdog sends nothing.

The independent `PolicySupervisor` submits canonical policy through `apply_policy_candidate`. Configuration supervision runs in the agent. Host integration, statistics export, and profile services run as separately named hosted services. Agentd retains process controls, signal handling, and component selection. The [agent embedding guide](../../libraries/tacacsrs_agent/README.md#embedding) documents the runtime contract.

Inline and file modes accept `--runtime-policy <FILE>` for live failover strategies and request limits. SONiC reads [runtime policy in CONFIG_DB](../../docs/sonic.md#runtime-policy-in-config-db). The daemon keeps the last-known-good policy after an invalid update. KubeSONiC uses the startup `TACACSD_POLICY_` inputs instead.

Set `shutdown-timeout-seconds` in that canonical policy resource to bound graceful service cleanup. Its default is 30 seconds; zero is invalid.
The daemon captures the applied value once when cleanup begins. Later policy updates do not renew the deadline.
At expiry it cancels pending work and exits with an error. An earlier failure remains the primary reported error.
Systemd notifications use owned asynchronous child processes, so a stalled helper is terminated when teardown aborts its task.

## Operational Statistics

Outside KubeSONiC mode, use `--statistics-file FILE` for private, atomically replaced read-only YANG statistics once per second. In KubeSONiC mode, use `TACACSD_PROCESS_STATISTICS_FILE` instead of that flag.

The report identifies the runtime generation and each counter epoch. It never includes credentials or command data. Unchanged endpoints retain counters across reloads. Replacements start a new counter lifetime. The last report remains after shutdown.

Before you use the last report as current data, verify process health. See [operational statistics](../../docs/agent.md#operational-statistics) for counter semantics and failure behavior.

## Optional Profiling

Tokio Console profiling requires the `console` feature and `RUSTFLAGS="--cfg tokio_unstable"` when building Tokio and the daemon.
Without that instrumentation cfg, a `console` build reports that profiling is disabled and uses normal logging instead of panicking.

## Runtime Service Modes

In inline and YANG file modes, use `--service-mode client-api`, `--service-mode tacacs-proxy`, or `--service-mode both` to choose which local runtime services the daemon hosts. If you omit `--service-mode`, the daemon runs `client-api` by default and runs `both` when you supply `--proxy-endpoint`. Proxy modes require `--proxy-endpoint` or a `--local-services` file. SONiC mode rejects `--service-mode`, `--proxy-endpoint`, and `--proxy-credential-source` because `TACPLUS_AGENT|global` in ConfigDB controls the local services and proxy endpoint.

When the raw TACACS+ proxy listens on a TCP endpoint, do not configure that same endpoint as an upstream TACACS+ server. That configuration sends client traffic back into the proxy and can create a packet storm. To prevent this loop, the daemon removes non-TLS upstream entries whose address and port parse or resolve to the local TCP proxy endpoint, including loopback IPv4, loopback IPv6, and hostnames such as `localhost`. If a TLS upstream entry resolves to the local proxy endpoint, the daemon rejects the configuration candidate.

Downstream TACACS+ proxy obfuscation follows the configured `proxy-credential-source` policy in `prepare_proxy_policy`. In inline and YANG file CLI modes, the default credential source is `unobfuscated`, so local proxy clients must send unobfuscated TACACS+ packets unless you configure another credential source. Supplying `--proxy-shared-secret` with `--proxy-endpoint` selects `inline` mode and requires local proxy clients to obfuscate packets with that non-empty secret.

Selecting `--proxy-credential-source local-proxy-row` in inline or file mode takes the downstream shared secret from the highest-priority upstream row that matches the numeric TCP proxy endpoint before self-loop removal, including secrets inherited from global configuration. If no matching local proxy row exists, or if that highest-priority matching row has no non-empty shared secret, the daemon rejects the configuration candidate. In SONiC mode, set `proxy_credential_source` in `TACPLUS_AGENT|global` to `none` (default) or `global` to use the global passkey.

## TLS Client Certificates and Keys

When the upstream TACACS+ server requires the daemon to present a TLS client identity, use `--client-certificate` and `--client-key` with `--use-tls`.

KubeSONiC uses `TACACSD_TLS_CLIENT_CERTIFICATE` and `TACACSD_TLS_CLIENT_KEY` instead of these flags. Its key path defaults to the certificate path.

- Provide both flags together.
- Both files can be PEM or DER. The daemon detects PEM input and converts it to DER before it builds the runtime connection configuration.
- Windows "export with private key" workflows commonly produce PKCS#12 (`.pfx` / `.p12`) bundles. These flags do not accept that container format. Provide PEM or DER certificate and private-key material instead.
- This PEM-or-DER behavior applies only to the CLI flags. If upstream TLS material comes from `--config`, the YANG-backed `tacacsrs-config` path remains DER-only.

## Certificate Revocation

The global `tacacsrs:certificate-revocation` YANG container enables CRL checks for certificate TLS servers. The daemon has no command-line flags for revocation. In KubeSONiC mode, the `TACACSD_REVOCATION_` environment variables set the same container. Enforcement is `disabled` by default.

The daemon checks revocation only when it establishes a new connection. It never closes an established connection because a CRL expires, a refresh fails, or a refreshed CRL lists the server. See [certificate revocation](../../docs/agent.md#certificate-revocation) for the enforcement modes and statistics, and the [configuration chapter](../../docs/configuration.md#certificate-revocation) for the leaves.

## TLS 1.3 PSK

Use `--psk-identity` and `--psk-key` with `--use-tls` to configure TLS 1.3 PSK upstream connections. The default key-exchange mode is PSK-DHE with the preferred group order `secp384r1,secp256r1`.

Use `--psk-key-exchange-groups` to constrain the PSK-DHE groups offered in ClientHello. Supplying groups implies PSK-DHE mode. If a peer cannot negotiate PSK-DHE, use `--psk-key-exchange psk-only` for interoperability. PSK-only mode cannot be combined with `--psk-key-exchange-groups`.

### Example

```bash
tacacsrs-agentd \
    --server-addr tacacs1.example.com:449 \
    --server-addr tacacs2.example.com:449 \
    --use-tls \
    --client-certificate /etc/tacacs/client.crt.pem \
    --client-key /etc/tacacs/client.key.pem \
    --listen-endpoint /run/tacacs/tacacs.sock
```

The daemon also supports DER files:

```bash
tacacsrs-agentd \
    --server-addr tacacs1.example.com:449 \
    --server-addr tacacs2.example.com:449 \
    --use-tls \
    --client-certificate /etc/tacacs/client.crt.der \
    --client-key /etc/tacacs/client.key.der \
    --listen-endpoint /run/tacacs/tacacs.sock
```

TLS PSK-DHE uses the default group order unless you constrain the groups:

```bash
tacacsrs-agentd \
    --server-addr tacacs1.example.com:449 \
    --server-addr tacacs2.example.com:449 \
    --use-tls \
    --psk-identity client@example.com \
    --psk-key "$TACACS_TLS_PSK" \
    --psk-key-exchange-groups secp384r1,secp256r1 \
    --listen-endpoint /run/tacacs/tacacs.sock
```

For PSK-only interoperability mode:

```bash
tacacsrs-agentd \
    --server-addr legacy-tacacs.example.com:449 \
    --use-tls \
    --psk-identity client@example.com \
    --psk-key "$TACACS_TLS_PSK" \
    --psk-key-exchange psk-only \
    --listen-endpoint /run/tacacs/tacacs.sock
```
