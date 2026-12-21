# Agent daemon

`tacacsrs-agentd` is a long-running daemon. It maintains persistent TACACS+ connections to one or more upstream servers and exposes a local IPC interface for clients like [tacon](tacon.md). It handles connection pooling, session multiplexing, and ordered failover automatically.

For a step-by-step explanation of admission queues, reply credits, adaptive windows, and connection selection, read [upstream scheduling and congestion control](scheduler.md). That guide includes worked examples and scheduler-specific troubleshooting.

## Architecture

This section describes the parts of the agent and how a request moves through them. It explains where configuration comes from, how the agent publishes it, how clients reach the agent, and how the agent reaches upstream servers. The later sections of this page describe each part in detail.

The agent has two client-facing interfaces and one upstream interface. Local clients that use the agent's gRPC protocol connect to the Client API on a Unix domain socket. Clients that already speak TACACS+, such as `pam_tacplus` and `audisp-tacplus`, connect to the optional raw TACACS+ proxy. Exactly one configuration source supplies the upstream server list. The agent sends every operation to an ordered list of upstream TACACS+ servers over TCP or TLS 1.3.

```mermaid
flowchart LR
    subgraph local["Local clients"]
        tacon["tacon"]
        bash["Bash plugin"]
        wrapper["session-wrapper"]
        grpc["Other gRPC clients"]
    end
    subgraph legacy["Legacy TACACS+ clients"]
        pam["pam_tacplus"]
        audisp["audisp-tacplus"]
    end
    subgraph sources["Configuration sources (one per process)"]
        file["YANG JSON file"]
        inline["Inline CLI servers"]
        sonic["SONiC ConfigDB"]
        kube["KubeSONiC"]
    end
    subgraph agent["tacacsrs-agentd"]
        api["Client API<br/>gRPC over Unix socket"]
        proxy["Raw TACACS+ proxy"]
        supervisor["Source supervision"]
        publish["Revision-fenced publication"]
        routed["Routed client<br/>failover per operation"]
    end
    upstream[("Ordered upstream<br/>TACACS+ servers")]
    local --> api
    legacy --> proxy
    sources --> supervisor --> publish --> routed
    api --> routed
    proxy --> routed
    routed -->|"TCP or TLS 1.3"| upstream
```

**Source supervision.** The selected source loads a candidate configuration, and the runtime validates it before it applies it. If a candidate is rejected or the source is unavailable, the agent keeps its last known good configuration and retries with backoff. An unavailable source at startup is not fatal: the agent binds its listeners, reports that it is not ready, and keeps retrying. File sources watch their files for changes, and the SONiC and KubeSONiC sources react to change notifications. For the single exception, a rejected static configuration, see [host integration](#host-integration).

**Publication.** The runtime publishes each accepted candidate in a fixed order: first the upstream server set, then the [runtime policy](#runtime-policy), then the local services. The runtime generation, the upstream catalog, and health change together at one publication boundary. Revision checks reject a stale candidate before publication, so an old result cannot replace newer state. If any part of a candidate is invalid, the runtime rejects the whole candidate and the active configuration stays. Each listener follows the published local services. For a new endpoint, the listener binds the new socket before it stops the old one, and a failed bind keeps the old listener and retries.

**Routed client and failover.** Authentication, authorization, and accounting each have a route through the configured servers and a circuit on each eligible server. The shared scheduler selects work, and the route supplies eligible destinations. Several sessions can use each confirmed socket in a [connection pool](#connection-reuse). For route selection, recovery trials, and failover strategies, see [failover behavior](#failover-behavior).

**Health.** The source, the listeners, and the upstream watchdog feed one runtime health state. The agent publishes that state to the gRPC health service, to systemd, and to the logs. For the health names and the probe tool, see [health and probes](#health-and-probes) and [host integration](#host-integration).

**Hosted services and dependency injection.** The daemon configures its configuration source, listeners, health checks, and background services on `HostApplicationBuilder` and `ServiceCollection`, validating all dependencies on build before starting any work. For the builder contract and standard registrations, see [host builder and service registration](#host-builder-and-service-registration).

**Shutdown.** On shutdown, the agent reports `NOT_SERVING`, closes admission, stops its listeners, and drains active work within a bounded deadline. For the deadlines and cleanup rules, see [retirement and shutdown](#retirement-and-shutdown).

## Quick start

```bash
tacacsrs-agentd \
    --server-addr tacacs1.example.com:49 \
    --server-addr tacacs2.example.com:49 \
    --listen-endpoint /run/tacacs/tacacs.sock \
    --proxy-endpoint /run/tacacs/tacacs-proxy.sock \
    --shared-secret "shared_secret"
```

Then from any client on the same host:

```bash
tacon --service-endpoint /run/tacacs/tacacs.sock \
    accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
    "show version"
```

## Command-line options

### Configuration source (one required)

Exactly one configuration source selector (`--server-addr`, `--config`, `--sonic`, or `--kubesonic`) is required.

| Flag | Description |
|------|-------------|
| `--server-addr <ADDR>` | TACACS+ server address (repeatable, ordered by preference). The first entry is the preferred server. |
| `--config <FILE>` | Load upstream server definitions from a YANG JSON configuration file |
| `--sonic` | Load TACACS+ upstream servers and local forwarder configuration from SONiC ConfigDB |
| `--sonic-redis-url <URL>` | Override the SONiC ConfigDB Redis URL (requires `--sonic`; default `unix:///var/run/redis/redis.sock?db=4`) |
| `--sonic-redis-db <INDEX>` | Override the SONiC ConfigDB database index (requires `--sonic`; default `4`) |
| `--kubesonic` | Load KubeSONiC ConfigDB server rows and `TACACSD_` environment inputs (exclusive; cannot be combined with other CLI flags) |

### IPC listener

| Flag | Default | Description |
|------|---------|-------------|
| `--local-services <FILE>` | none | Startup YANG listener resource, exclusive with listener flags and SONiC mode |
| `--listen-endpoint <ENDPOINT>` | `/run/tacacs/tacacs.sock` | Absolute Unix domain socket path |
| `--proxy-endpoint <ENDPOINT>` | *(disabled)* | Absolute Unix socket path or numeric IP socket address |
| `--service-mode <MODE>` | `client-api`, or `both` when `--proxy-endpoint` is set | Runtime services to host: `client-api`, `tacacs-proxy`, or `both` |
| `--socket-mode <MODE>` | `660` | File permission mode for the Unix domain socket (octal) |
| `--proxy-credential-source <SOURCE>` | `unobfuscated`, `inline` with a CLI secret, or `local-proxy-row` in SONiC mode | Canonical downstream credential source |
| `--proxy-shared-secret <SECRET>` | none | Nonempty inline downstream secret. Requires a proxy endpoint and conflicts with SONiC mode. |
| `--worker-threads <COUNT>` | `1` | Tokio worker threads. TACACS+ requests are small and I/O bound, so extra workers mainly add cross-thread task migration. |
| `--host-integration <MODE>` | `auto` | Host adapter: `auto`, `none`, or strict `systemd` |

### Runtime service modes

`tacacsrs-agentd` can host the typed local client API, the raw TACACS+ proxy, or both services in one process:

| Mode | Services hosted | Required endpoint flags |
|------|-----------------|-------------------------|
| `client-api` | gRPC/protobuf client API only | `--listen-endpoint` optional, defaults to the platform local endpoint |
| `tacacs-proxy` | raw TACACS+ proxy only | `--proxy-endpoint` required |
| `both` | client API and raw TACACS+ proxy | `--proxy-endpoint` required, `--listen-endpoint` optional |

If `--service-mode` is omitted, the daemon preserves the old behavior: it runs `client-api` by default, and switches to `both` when `--proxy-endpoint` is supplied. Configurations with no hosted services are rejected.

### Canonical listener resource

Service selection, listener endpoints, ingress limits, and Unix socket permissions belong to `tacacsrs:local-services` under `ietf-system:system`. The daemon normalizes listener flags into this generated YANG resource. It derives omitted values from the YANG defaults. The service validates the same source for library callers before binding sockets. Worker threads, verbosity, and host integration remain process bootstrap inputs, not listener configuration.

Example resource for `--local-services`:

```json
{
    "tacacsrs:local-services": {
        "client-api-enabled": true,
        "client-api-endpoint": "/run/tacacs/tacacs.sock",
        "tacacs-proxy-enabled": true,
        "tacacs-proxy-endpoint": "127.0.0.1:49",
        "unix-socket-mode": 432,
        "max-connections": 512,
        "max-client-api-streams": 64,
        "connection-idle-timeout-seconds": 300
    }
}
```

The default document is `{"tacacsrs:local-services":{}}`. It enables only the client API with permissions `0660`. YANG JSON encodes permission bits as a decimal number from 0 through 511. The CLI `--socket-mode` input remains octal. The resource file loads once at startup. A change to the file has no effect until the daemon starts again. A source that supplies local services at runtime, such as SONiC ConfigDB, can change the listeners without a restart. It cannot be combined with listener flags, `--proxy-credential-source`, or `--sonic`. In SONiC mode, the forwarder row supplies the proxy endpoint after startup. The proxy listener reports `Pending` until the first valid row arrives.

Each listener serves at most `max-connections` connections, with a generated default of 512. Further connections wait in the operating system's bounded listen backlog. The client API permits at most `max-client-api-streams` concurrent HTTP/2 streams on each connection, with a generated default of 64. Both limits accept integers from 1 through 65535. Client API protobuf request and response envelopes are limited to 128 KiB, including framing overhead relative to the TACACS+ body limit.

`connection-idle-timeout-seconds` limits how long a local connection can wait for work (default: 300 seconds, minimum: one second). The timer starts when the listener accepts the connection and restarts when all proxy sessions, local reply writes and Client API streams have finished. A queued admission error keeps the connection active until the writer delivers it or its write deadline expires. A proxy session waiting for an authentication response and an open gRPC health watch also count as active, even when no bytes cross the socket. HTTP/2 keepalive traffic alone does not count as an RPC.

The Client API uses the same interval for a separate timer when it has to wait for an incomplete request body. The timer starts on the first wait for data and does not restart as fragments arrive. If the request remains incomplete, the RPC returns `DEADLINE_EXCEEDED`. This timer does not limit handler execution or response streaming.

All endpoint paths must be absolute. Unix paths cannot contain NUL, parent traversal, or more than 107 bytes. These rules apply even to a disabled client API endpoint. Relative paths previously accepted by the IPC parser are no longer valid listener inputs. Preparation normalizes repeated separators and current-directory components to detect lexical Unix path collisions. It does not resolve filesystem symlinks. Proxy TCP targets must use numeric addresses. IPv6 addresses require brackets. Port zero requests an ephemeral port. Wildcard proxy addresses remain supported. Deployments must restrict access to trusted clients.

The resource also selects downstream credentials through `proxy-credential-source`:

| Value | Credential contract |
| --- | --- |
| `unobfuscated` | No secret is configured or inferred from upstream rows. This is the YANG default. |
| `inline` | `proxy-shared-secret` must contain a nonempty string. Matching upstream rows cannot override it. |
| `local-proxy-row` | A numeric TCP endpoint is required. The highest-priority matching upstream row must exist and contain a nonempty shared secret. |

An inline resource can contain these fields alongside its listener controls:

```json
{
    "tacacsrs:local-services": {
        "tacacs-proxy-enabled": true,
        "tacacs-proxy-endpoint": "127.0.0.1:49",
        "proxy-credential-source": "inline",
        "proxy-shared-secret": "replace-with-local-secret"
    }
}
```

CAUTION: Restrict access to files containing inline secrets. The file holds the secret in clear text, although debug output and JSON serialization by the daemon redact it. CLI arguments can also appear in process listings. A protected resource file avoids placing the secret in the command line. Changes to this startup resource, including inline secret rotation, require a restart. With `local-proxy-row`, accepted upstream source updates can rotate the derived secret without changing the credential-source selection. Existing downstream connections retain their captured credentials until they close. This change does not force credential revocation on established connections.

### Upstream encryption

Inline upstream flags (`-k`/`--shared-secret`, `--use-tls`, `--client-certificate`, `--client-key`, `--insecure-disable-certificate-verification`, `--connect-timeout-seconds`, `--dedicated`, `--psk-identity`, `--psk-key`, `--psk-key-exchange`, and `--psk-key-exchange-groups`) apply only with `--server-addr` and are rejected with `--config`, `--sonic`, and `--kubesonic`. `--use-tls` conflicts with `-k`/`--shared-secret`, `--client-certificate` and `--client-key` require `--use-tls` and each other, and `--insecure-disable-certificate-verification` requires `--use-tls` and conflicts with `--psk-*`.

| Flag | Description |
|------|-------------|
| `-k, --shared-secret <KEY>` | Shared secret for TACACS+ packet obfuscation (requires `--server-addr`; conflicts with `--use-tls`) |
| `--use-tls` | Enable TLS 1.3 for upstream connections (requires `--server-addr`; conflicts with `--shared-secret`) |
| `--client-certificate <FILE>` | PEM client certificate chain or single DER certificate (requires `--server-addr`, `--use-tls`, and `--client-key`) |
| `--client-key <FILE>` | PEM- or DER-encoded client TLS private key (requires `--server-addr`, `--use-tls`, and `--client-certificate`) |
| `--insecure-disable-certificate-verification` | Skip upstream TLS certificate verification (requires `--server-addr` and `--use-tls`; conflicts with `--psk-*`) |
| `--psk-identity <ID>` | TLS 1.3 pre-shared key identity (requires `--server-addr`, `--use-tls`, and `--psk-key`) |
| `--psk-key <KEY>` | Standard base64-encoded TLS 1.3 pre-shared key (requires `--server-addr`, `--use-tls`, and `--psk-identity`) |
| `--psk-key-exchange <MODE>` | Select `psk-dhe` or explicit `psk-only` interoperability mode |
| `--psk-key-exchange-groups <GROUP[,GROUP...]>` | Comma-separated PSK-DHE supported groups in preferred order, for example `secp384r1,secp256r1` |
| `--dedicated` | Open a dedicated upstream connection per request instead of negotiating TACACS+ single-connection mode (requires `--server-addr`) |

### TLS client certificates and keys

Without an explicit server port, TLS inputs now select port 300 instead of the previous CLI default of 49. Legacy TCP still defaults to 49. Explicit configured ports are preserved.

When `--use-tls` is set, `--client-certificate` and `--client-key` let the daemon present a TLS client identity to upstream TACACS+ servers.

- Provide both flags together.
- Both files can be PEM or DER. The daemon detects PEM input and converts it to DER before it builds the runtime connection configuration.
- Windows "export with private key" workflows commonly produce PKCS#12 (`.pfx` / `.p12`) bundles. Those container formats are not accepted by these flags. Provide PEM or DER certificate and private-key material instead.
- This PEM-or-DER behavior applies only to the CLI flags. If upstream TLS material is loaded through `--config`, the YANG-backed `tacacsrs-config` path remains DER-only.

Certificate verification now checks the peer's DNS/IP SAN as well as certificate trust. The expected identity is `domain-name` when configured, otherwise `address`. SNI selection is independent of that check. Previously accepted CN-only or mismatched certificates now fail before TACACS+ traffic. See [certificate peer identity](configuration.md#certificate-peer-identity) for the full identity-selection contract.

Configured CA trust and exact end-entity trust are now separate. Empty explicit trust bags fail before publication instead of selecting platform roots. A rejected replacement leaves the previous prepared generation active. See [certificate trust](configuration.md#certificate-trust) for exact-match renewal behavior and additive trust rules.

### Certificate revocation

The daemon checks upstream server certificates against certificate revocation lists (CRLs). The global `tacacsrs:certificate-revocation` YANG container configures the policy. The daemon has no command-line flags for revocation. In KubeSONiC mode, the `TACACSD_REVOCATION_` environment variables set the same container. See [certificate revocation](configuration.md#certificate-revocation) for the leaves and an example.

Every profile registers `revocation::add_crl_revocation` on `ServiceCollection`. That helper creates the `CrlVerifier` from [`tacacsrs-revocation`](../libraries/tacacsrs_revocation/README.md), registers `UpstreamRevocation`, and runs the `"CRL revocation refresh"` hosted service to prefetch and refresh allowed CRLs until shutdown. While `enforcement` is `disabled`, the refresh service performs no network fetches.

The `enforcement` leaf selects one of these policies:

- `disabled` is the default. The daemon does not check revocation.
- `hard-fail` rejects the server when no valid current CRL is available.
- `soft-fail` accepts a validated CRL for `soft-fail-grace-seconds` after its `nextUpdate`. After that time, the daemon rejects the server. The grace never excuses a listed certificate or an invalid CRL.
- `warn-only` accepts the server and logs a warning when CRL evidence is unavailable. It still rejects a certificate that a valid CRL lists.

The daemon checks revocation only when it establishes a new certificate TLS connection. When the verifier needs a CRL, the handshake pauses and the verifier fetches the CRL within the connection timeout. The handshake then continues on the same socket. The daemon never closes an established connection because a CRL expires, a refresh fails, or a refreshed CRL lists the server. A policy-only change applies to future handshakes and retires no connection and no server.

The check applies only to CA-authenticated certificate TLS servers. Exact pinned end-entity trust and disabled `certificate-verification` skip the check. TCP and TLS-PSK servers are not affected.

`tacacsrs-agent-health statistics` reports these per-server counters next to `tls-revoked-certificates`:

| Counter | Recorded event |
| --- | --- |
| `revocation-evidence-waits` | A TLS handshake paused while the verifier obtained CRL evidence |
| `revocation-unverified-accepts` | A connection accepted without fresh CRL evidence under `soft-fail` or `warn-only` |
| `revocation-pinned-skips` | A connection to an exactly pinned peer that skipped the CRL check |

### Timeouts and failover

| Flag | Default | Description |
|------|---------|-------------|
| `--connect-timeout-seconds <SECS>` | `5` | Timeout for upstream TACACS+ connections when `--server-addr` is used. It bounds the TCP connect and the TLS or PSK handshake together. |
| `--runtime-policy <FILE>` | none | Optional live JSON policy for failover and request limits in `--server-addr` and `--config` modes. SONiC uses [CONFIG_DB policy rows](sonic.md#runtime-policy-in-config-db). |
| `--upstream-watchdog-interval-seconds <SECS>` | none (disabled) | Interval between upstream watchdog probes. See [Host Integration](#host-integration). |

### Operational statistics

`--statistics-file FILE` publishes a read-only RFC 7951 JSON snapshot once per second. The parent directory must already exist. Each write uses a private temporary file and atomic replacement, with mode `0600`. The destination cannot be a configuration input, discovery certificate, or local listener socket. Symlink destinations are rejected. No exporter runs when the flag is absent. An export error is a supervised failure and stops the daemon after normal cleanup. The last complete report remains after shutdown; consumers must check process health or file age before treating it as current.

```json
{
    "ietf-system-tacacs-plus:tacacs-plus": {
        "tacacsrs:runtime-generation": "4",
        "server": [{
            "name": "primary",
            "tacacsrs:counter-epoch": "2",
            "statistics": {
                "discontinuity-time": "2026-10-14T12:00:00Z",
                "connection-opens": "1",
                "messages-sent": "2",
                "messages-received": "2",
                "sessions": "2"
            }
        }]
    }
}
```

The example omits other zero-valued counters and diagnostics. The actual report includes every supported counter, configured server names and addresses, and operational diagnostics. All 64-bit counters, identities, gauges, and duration values are JSON strings. RPK counters are omitted because raw-public-key authentication is disabled. Credential references, secret material, command data, and packet payloads are excluded. This operational report cannot be loaded as desired configuration.

Counters belong to prepared endpoint identities. Unchanged endpoints retain their epoch across configuration and policy reloads. Replacements receive a new epoch and discontinuity time. Removed endpoints leave the current report. Late events from an old endpoint update only its old counter owner, never the replacement. The report captures one runtime routing generation. Counters come from native counter snapshots; connection-policy observations identify their own sample time and client generation. The report is not one global atomic transaction.

Read the same data through the Client API socket:

```bash
tacacsrs-agent-health statistics --server primary
tacacsrs-agent-health statistics --server primary --format json
```

The `connection-policy` section under each server's `tacacsrs:diagnostics` explains cold reconnect eligibility, the effective blocker and remaining delay, aggregate-refresh requirements, unused-cache expiry, and the latest retirement cause. Routing rows show which server is preferred for each operation, whether a recovery trial is in progress, when scheduled recovery becomes eligible, and which fresh failures contribute to aggregate evidence. The latest completed operation explains when a non-`ERROR` result cleared that evidence.

Countdowns use a monotonic clock and round up to milliseconds; zero means eligible or due. They do not schedule work. Missing values are omitted rather than synthesized as zero. `observed-at` is the wall-clock observation time. `cache-state` describes a cached client owner, which can exist before any physical connection, and the binding count includes draining generations. Actual TCP/TLS state remains in the transport gauges and connection rows.

Statistics queries do not connect upstream, claim recovery admission, renew backoff, postpone eviction, or change health probes. An endpoint in reconnect backoff does not independently withdraw readiness; the configured watchdog and existing readiness rules still apply. The [health-client guide](../executables/tacacsrs_agent_health/README.md#understanding-connection-and-recovery-policy) describes the fields and missing-value behavior.

#### Local ingress and admission

The root `tacacsrs:local-ingress` container reports manager-lifetime local request outcomes and shared admission pools across all configured servers. Its `discontinuity-time` records when the ingress manager started; runtime configuration reloads, policy updates, and endpoint replacements preserve these totals. Passing `--server` filters only server rows. Text output includes `local-ingress` even when no servers are configured, and displays `Local ingress: unavailable` when talking to an older agent that omits the container.

The `service-operation` list has six fixed rows covering `client-api` and `tacacs-proxy` across `authentication`, `authorization`, and `accounting`. A Client API request counts once on entry to the domain operation before admission; internal watchdog probes are excluded. A proxy request counts once when a new session's initial packet is decoded (or when an oversized initial header is rejected before reading its body), before admission; incomplete frames and connection-level framing errors before session dispatch are excluded, and interactive continuation turns and upstream retries remain part of that logical request. The `in-flight` gauge tracks active requests and releases on completion or cancellation.

Each completed request increments one exclusive outcome counter: `successes` (`PASS`, `PASS ADD`, `PASS REPL`, or `SUCCESS`), `policy-denials` (`FAIL`), `protocol-errors` (upstream `ERROR`), `unsupported-responses` (`FOLLOW` or `RESTART`), `execution-failures` (local or upstream failures, including failed downstream writes), or `cancelled` (abandoned or cancelled requests). Client API outcomes reflect the returned domain response. Proxy outcomes require a completed downstream reply write. On `tacacs-proxy` rows, `local-error-replies` counts locally synthesized `ERROR` packets written downstream, and `downstream-write-failures` counts failed downstream writes (including failed challenge writes); both fields are omitted on `client-api` rows.

The `admission` list reports one budget per operation. `active` tracks work in progress, including setup. `queued` counts waiting places held by initial requests, authentication continuations, and retries across both services. A client waiting for a password can still appear in `service-operation.in-flight` after the agent releases both the admission permit and the reply credit.

Compare changes in `capacity-spillovers`, `wire-wait-refusals`, and `queue-full-rejections` to distinguish a successful move to an alternate from a terminal local rejection. `rate-limit-rejections` records an allowance that cannot arrive in time, while `wait-expiries` records an actual expiry once per ticket. The [diagnostics guide](scheduling/operations.md#reading-the-diagnostics) explains why these totals need not match.

#### Upstream server counters

| Counter | Recorded event |
| --- | --- |
| `connection-opens` | A logical establishment request for the configured server, including DNS and address selection |
| `connection-failures` | An unsuccessful or cancelled establishment request |
| `connection-timeouts` | A configured connection timeout or a server execution deadline that expires during TCP or TLS setup; ordinary cancellation and an earlier caller expiry do not increment this counter |
| `connection-closes` | Clean EOF or successful transport shutdown, recorded once when the transport closes |
| `connection-aborts` | Forced closure, transport error, or failed/cancelled setup after TCP connects |
| `messages-sent` | One fully written TACACS+ packet; queued or partial writes do not count |
| `messages-received` | One complete, decoded packet frame; truncated or invalid frames do not count |
| `errors-received` | A framing-valid wire `ERROR` reply, not an ordinary denial; a typed caller can still reject its content |
| `sessions` | A validated terminal response, once per client session; abandoned or incomplete conversations do not count |
| `cert-errors` | Establishment failures identified by local certificate or revocation verification |

Single-connect negotiation and configured preflight traffic are included. IPC and proxy operations share the same per-endpoint counters. Counters wrap at 64 bits and are never reset in place. A new epoch marks a counter-lifetime discontinuity, not an ordinary counter wrap. Atomic replacement prevents partial reports but does not make filesystem I/O hard-cancellable. Temporary cleanup is best effort if underlying I/O outlives cancellation.

Wire counters describe received messages; operation outcome counters describe replies accepted by the relevant caller. A typed operation that rejects a framing-valid `ERROR` for invalid text therefore increments `errors-received` and its operation's `invalid-replies`, not its operation's `errors`. Raw proxy outcomes use the validated status without decoding opaque fields, so non-ASCII diagnostics cannot suppress an outcome or prevent a successful reply from clearing `consecutive-failures`.

### Debugging

| Flag | Description |
|------|-------------|
| `-v` | Warnings |
| `-vv` | Info |
| `-vvv` | Debug |
| `-vvvv` | Trace |

## Startup Warm-up

The daemon creates server connections on first use by default. Each new socket must negotiate `single-connection` before it can carry concurrent sessions. While negotiation runs, the scheduler can try a different eligible server. Set `connect-preflight` to `accounting-watchdog` in the [runtime policy](#runtime-policy) to perform a reachability check when creating an accounting-capable client. The pool can finish that check even if another server handles the initiating request.

The configured server timeout bounds the pool's preflight, including the reply wait. A client request can stop waiting earlier under its own deadline. If preflight fails, the pool records the failure and applies reconnect backoff. The initiating request does not have to wait for this outcome before checking an eligible backup.

The optional periodic upstream watchdog acts as an in-process client and submits accounting `WATCHDOG` records. It uses normal client API admission, request deadlines, retry policy, and networking recovery. The watchdog does not select endpoints or change circuits itself. It does not test authentication or authorization routes.

## Runtime policy

The optional policy file contains a `tacacsrs:runtime-policy` YANG resource with no credentials. The daemon watches the file and atomically applies each valid update. An invalid update leaves the last-known-good policy active and marks runtime health as degraded.

An omitted field uses its generated YANG default. This example enables same-request failover for both local services:

```json
{
    "tacacsrs:runtime-policy": {
        "shutdown-timeout-seconds": 30,
        "source-stale-timeout-seconds": 300,
        "credential-stale-timeout-seconds": 300,
        "failover-recovery-interval-seconds": 30,
        "upstream-connection-idle-timeout-seconds": 60,
        "max-upstream-packets-per-second": 512,
        "max-packet-body-length": 65536,
        "max-proxy-sessions-per-connection": 64,
        "proxy-frame-read-timeout-seconds": 15,
        "client-api-failover-strategy": "ordered-safe-retry",
        "tacacs-proxy-failover-strategy": "ordered-safe-retry",
        "connect-preflight": "disabled",
        "authentication": {
            "max-body-length": 4096,
            "weight": 4,
            "max-queued-requests": 256,
            "max-packets-per-second": 128,
            "request-timeout-seconds": 30,
            "prompt-idle-timeout-seconds": 120
        },
        "authorization": {
            "max-body-length": 16384,
            "weight": 2,
            "max-queued-requests": 256,
            "max-packets-per-second": 256,
            "request-timeout-seconds": 30
        },
        "accounting": {
            "max-body-length": 16384,
            "weight": 1,
            "max-queued-requests": 256,
            "max-packets-per-second": 512,
            "request-timeout-seconds": 30
        }
  }
}
```

The default document is `{"tacacsrs:runtime-policy":{}}`. The module-qualified container is required. Unknown fields, trailing JSON, zero recovery or request intervals, zero packet rates, zero body or session limits, scheduler weights outside `1..=1024`, and operation body limits that exceed `max-packet-body-length` are rejected. `upstream-connection-idle-timeout-seconds` accepts zero for immediate unused-connection eviction. Recovery seconds, idle retention seconds, packet rates, body lengths, and `max-queued-requests` are unsigned 32-bit values; `weight` and `max-proxy-sessions-per-connection` are unsigned 16-bit values. An omitted operation or field uses the corresponding YANG default, including authentication's smaller body and packet-rate limits. `max-packet-body-length` (default: 65536) bounds raw frame allocations on downstream proxy connections and upstream server replies, and updates apply at runtime.

The resource is defined by the [project YANG augmentation](../libraries/tacacsrs_config/yang/modules/tacacsrs@2026-12-21.yang) under `ietf-system:system`. It is a sibling of the upstream `tacacs-plus` resource, not a field inside the server list. The policy file remains an independently watched resource. Policy and server changes use the shared runtime-generation publication boundary.

`shutdown-timeout-seconds` bounds graceful teardown and defaults to 30 seconds. Its minimum is one second. The daemon captures the applied value when cleanup begins. Service drain and both peer tasks share that absolute deadline. Sequential cleanup steps do not receive new budgets, and policy changes cannot extend cleanup already in progress.

`source-stale-timeout-seconds` limits continued use of stale source configuration. Its default is 300 seconds and its minimum is one second. After the first observed stale-source condition, retries, credential refresh, and policy updates do not renew the captured grace interval. At expiry the agent withdraws the upstream catalog, retires the old endpoints, and reports `SourceExpired`. Readiness becomes `NOT_SERVING`; liveness and configuration observation remain active. A valid source publication restores service without a process restart. Credential refresh alone cannot revive an expired unavailable source. The source budget is independent of provider validity.

`credential-stale-timeout-seconds` defaults to 300 seconds and rejects zero. Relevant credential invalidation, failed refresh, or notification loss starts a grace period for referenced material. Pending resolution counts as stale; a resolver that does not return cannot avoid expiry. Inline-only catalogs are not expired by loss of an unused credential notification source. Repeated failures and policy changes cannot renew the current grace period. Expiry withdraws the whole upstream catalog and reports `CredentialsExpired`, even if the source remains current. Fresh complete revalidation restores service. Pre-expiry work cannot revive withdrawn credentials, and credential recovery cannot bypass an expired source. These staleness budgets do not implement provider validity or CRL retrieval.

The daemon validates client-certificate dates during preparation and before each new connection. It validates peer certificates in the native TLS handshake. These TLS checks do not reauthenticate established connections. Provider validity can withdraw the catalog and shorten request deadlines. In KubeSONiC, the mounted credential provider derives that validity from the client certificate chain. Source staleness and administrative revocation remain independent limits. CRL freshness affects only new connections. See [certificate revocation](#certificate-revocation).

IPC and proxy clients share one weighted scheduler. Each operation has a normal FIFO and a retry FIFO that share its `max-queued-requests` budget (default 256). A ready retry takes priority within its operation. The scheduler shares dispatch opportunities by `weight` (`4` for authentication, `2` for authorization, `1` for accounting). Single-connect pool concurrency is bounded per server by `tacacsrs:max-connections` (default 4) and `tacacsrs:max-in-flight-per-connection` (default 56, reserving up to 8 express slots for pinned `CONTINUE` packets above 48 general slots). The pool defaults to `latency-preferred` selection and each socket defaults to `active-probing` congestion control. `ABORT` packets do not consume reply credits. Dedicated mode bypasses the pool connection cap and remains subject to the agent's packet rate limits and request deadlines.

Queue capacity accepts unsigned 32-bit values from 0 through 4294967295. Zero permits no waiting. Overload at ingress or during rate admission ends the request locally. The agent checks other eligible servers when the preferred pool is busy. If all pools are busy, an admitted request waits in the global operation queue when allowed. See [scheduler admission and spillover](scheduler.md).

Live updates retain the shared queue budgets, rate limiters, and atomic operation weights across routing generations. Reducing `max-queued-requests` preserves active work and existing queued requests while rejecting new queued waiters until occupancy drops below the updated ceiling.

When the scheduler first grants capacity, the request consumes one token from the operation's `max-packets-per-second` limiter (defaults: 128 for authentication, 256 for authorization, 512 for accounting) and one token from `max-upstream-packets-per-second` (default: 512). Safe retries retain that charge. Each authentication `CONTINUE` joins the normal authentication FIFO and consumes a fresh turn and rate allowance on its original session. Each proxy turn releases its operation admission permit and per-connection wire in-flight slot as soon as the server round trip finishes, before awaiting downstream client socket delivery or prompt input. `local-services/max-connections` and `runtime-policy/max-proxy-sessions-per-connection` separately bound open listener connections and per-connection sessions.

Each request captures `request-timeout-seconds` before admission. The default is 30 seconds and the minimum is one second. Admission, setup, retries and the upstream exchange share one deadline per turn.

For interactive authentication, each turn begins when the proxy receives a `START` or `CONTINUE` packet and ends when it delivers the corresponding reply. For example, if the server takes 8 seconds to issue a password challenge, the client's answer still gets a full 30 seconds under the default policy. The wait for the answer has its own `authentication/prompt-idle-timeout-seconds` limit (default: 120 seconds). A reload does not change either timeout for an existing session. A new turn cannot extend the original credential lifetime.

After binding, the selected server's timeout covers setup, writer delays, and the reply. An earlier caller deadline stops the attempt without counting a server timeout. Neither a retry nor a policy reload extends the caller budget. See [attribution of caller and server timeouts](scheduling/recovery.md#attribution-of-caller-and-server-timeouts) for a worked example.

The proxy checks admission before creating each session task. An ingress rejection can use the bounded downstream reply queue without starting a session task. The turn deadline covers upstream execution, reply queueing and socket writes. The agent releases upstream capacity before waiting for downstream delivery. The Client API operation deadline bounds upstream execution independently of the connection idle timer.

An expiry with confirmed withdrawal before transmission permits a `NotSent` classification. Once the writer might have sent the request, a timeout alone cannot prove non-delivery. The agent does not replay an unknown outcome.

If the request expires before any bytes of the reply are written, the proxy ends that session and can send one local `ERROR` with a separate write deadline. If sequence space or queue capacity is unavailable, the proxy skips the fallback. Other sessions can continue on the same socket. If a partial write expires, the proxy closes the connection to protect framing. The writer opens a new client turn only after it writes a full authentication prompt. A packet sent out of turn closes the connection; the read loop does not wait for any session to accept a packet.

## Host builder and service registration

This section explains how the daemon and embedded hosts assemble an agent application using `HostApplicationBuilder` and `ServiceCollection`, modeled on `HostApplicationBuilder` and `Microsoft.Extensions.DependencyInjection`. Startup resolves bootstrap configuration first, registers runtime services, listeners, health checks, and background tasks on `ServiceCollection`, validates the dependency graph on build, and runs the resulting `AgentHost`.

### ServiceCollection and build validation

The [`tacacsrs-composition`](../libraries/tacacsrs_composition/README.md) crate provides `ServiceCollection` and `ServiceProvider` on top of Dill:

- `add_instance` and `add_shared` register resolved configuration values and shared runtime handles for `Arc<T>` injection.
- `add_singleton` and `add_singleton_as` register constructor-injected `#[dill::component]` singletons.
- `add_hosted_service` registers background `HostedService` implementations.
- `add_health_check`, `add_health_check_service`, and `add_health_check_service_in_group` add checks to the application `HealthRegistry`.

`ServiceCollection::build` validates all registrations before any service constructor runs, rejecting non-singleton scopes, duplicate concrete registrations, missing dependencies, ambiguous single-value dependencies, opaque dependency overrides, and dependency cycles.

`HostApplicationBuilder::build` executes this sequence:

```mermaid
flowchart LR
    resolve["Resolve bootstrap config<br/>files and environment"] --> runtime["Construct AgentRuntime<br/>register runtime singletons"]
    runtime --> build["ServiceCollection::build<br/>ValidateOnBuild"]
    build --> listeners["Resolve listeners<br/>and HostedServices"]
    listeners --> run["AgentHost::run_until"]
```

If shutdown is requested while `host::run_until` awaits `HostApplicationBuilder::build`, the build future is dropped before any listener binds or any hosted service starts.

### Host inputs and injected runtime singletons

`HostApplicationBuilder` requires one `SourceBundle` registration (combining `ConfigDatastore`, `CredentialProvider`, and bootstrap `LocalServices`) along with `PolicyInput` and `CertificateVerification`. `UpstreamRevocation` is optional; without it, the agent defaults to `UpstreamRevocation::without_verifier()` and refuses new certificate TLS connections whenever revocation enforcement is active.

Before calling `ServiceCollection::build`, `HostApplicationBuilder` registers these runtime singletons for constructor injection: `RuntimeHealth`, `DiagnosticsHandle`, `HealthRegistry`, `ClientApiAccess`, `TacacsProxyAccess`, `UpstreamProbe`, `LocalServicesView`, `RuntimePolicyView`, `ApplicationReadiness`, and `ApplicationLifetime`. A `ListenerFactory` constructs the listener for one runtime service, and each enabled bootstrap service requires one registered listener.

### Standard registrations

The `tacacsrs_agent::components` module, the source crates, and the daemon provide these registrations:

| Registration | Crate | Contribution |
| --- | --- | --- |
| `DatastoreSourceConfig` / `add_source_bundle` | `tacacsrs-agent` | Resolves bootstrap local services (`LocalServicesInput` from a fixed value, a `tacacsrs:local-services` file, or a CLI patch) and registers a `SourceBundle` without reading the datastore at build time. |
| `SonicSource::register` | `tacacsrs-sonic` | Registers the SONiC ConfigDB datastore, its credential provider, and the bootstrap local services. |
| `tacacsrs_kubesonic::add_kubesonic` | `tacacsrs-kubesonic` | Registers the KubeSONiC `SourceBundle` and, when loopback registration is enabled, registers `LoopbackRegistrar` and its readiness and status health checks. |
| `add_client_api` | `tacacsrs-agent` | Registers the listener serving the Client API, `Diagnostics`, `AgentHealth`, and standard gRPC health on the Client API socket. |
| `add_tacacs_proxy` | `tacacsrs-agent` | Registers the raw TACACS+ proxy listener, waiting in `Pending` until an endpoint is configured. |
| `add_statistics` / `StatisticsFile` | `tacacsrs-agent` | Protects the canonical statistics path from listener sockets and writes the [operational statistics](#operational-statistics) file once each second. |
| `add_systemd` / `SystemdIntegration` | `tacacsrs-agent` | Sends readiness, status, and stopping notifications to systemd. |
| `add_upstream_watchdog` / `UpstreamWatchdogOptions` | `tacacsrs-agent` | Arms readiness gating and sends periodic accounting `WATCHDOG` probes. |
| `add_invalid_source_shutdown` | `tacacsrs-agent` | Stops the process with an error when an immutable static source configuration is rejected. |
| `revocation::add_crl_revocation` | `tacacsrs-agentd` | Registers the CRL verifier and supervises background CRL refreshes, restarting after 5 seconds if the refresh task exits unexpectedly. See [certificate revocation](#certificate-revocation). |

### Hosted services

A hosted service is a background task that `AgentHost` starts after build and joins during shutdown. The [`tacacsrs-lifecycle`](../libraries/tacacsrs_lifecycle/README.md) crate defines `HostedService` with `fn name(&self) -> &'static str` and `async fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> anyhow::Result<()>`. Service constructors must stay synchronous and free of I/O or spawned tasks.

`AgentHost` handles `HostedService::run` outcomes matching .NET `BackgroundService` semantics:

- Returning `Ok(())` before shutdown ends only that service while listeners and other services continue running.
- Returning `Err(...)` or panicking initiates host shutdown and returns an error.
- Calling `ApplicationLifetime::stop_with_error` initiates graceful host shutdown and returns the recorded error once teardown finishes.
- Degraded services that remain operational report their state through `HealthRegistry` checks.

At the shutdown deadline, the host aborts any service that has not yet returned.

The following example registers a constructor-injected `HostedService` that logs readiness transitions until shutdown:

```rust
use std::sync::Arc;

use dill::component;
use tacacsrs_agent::RuntimeHealth;
use tacacsrs_composition::ServiceCollection;
use tacacsrs_lifecycle::{HostedService, ShutdownSignal};

pub fn add_readiness_log(services: &mut ServiceCollection) -> &mut ServiceCollection {
    services.add_hosted_service::<ReadinessLog>()
}

#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn HostedService)]
struct ReadinessLog {
    health: Arc<RuntimeHealth>,
}

#[async_trait::async_trait]
impl HostedService for ReadinessLog {
    fn name(&self) -> &'static str {
        "Readiness log"
    }

    async fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> anyhow::Result<()> {
        let mut readiness = self.health.subscribe_readiness();
        loop {
            tokio::select! {
                biased;
                () = shutdown.requested() => return Ok(()),
                changed = readiness.changed() => {
                    if changed.is_err() {
                        shutdown.requested().await;
                        return Ok(());
                    }
                    log::info!("Agent ready: {}", *readiness.borrow_and_update());
                }
            }
        }
    }
}
```

For more detail on embedding the agent, see the [`tacacsrs-agent` README](../libraries/tacacsrs_agent/README.md).

### Profile configuration in the daemon

`tacacsrs-agentd` parses its command-line or environment inputs into a `SelectedProfile` before starting the Tokio runtime, performing no I/O during parsing. One source selector is required:

| Option | Source registration |
| --- | --- |
| `--server-addr` | `DatastoreSourceConfig` over inline CLI servers |
| `--config` | `DatastoreSourceConfig` over a YANG JSON file |
| `--sonic` | `SonicSource::register` |
| `--kubesonic` | `tacacsrs_kubesonic::add_kubesonic` |

`SelectedProfile::new` configures the runtime policy and certificate verification mode on `HostApplicationBuilder`, registers `add_client_api`, `add_tacacs_proxy`, `add_invalid_source_shutdown`, and `revocation::add_crl_revocation`, and conditionally adds `with_systemd`, `add_statistics_file`, and `add_upstream_watchdog` based on the profile options. Both listener factories are always registered because the active local services control whether each listener binds at runtime, and the CRL refresh service stays idle while revocation enforcement is `disabled`.

## Local IPC API

The daemon runs on Linux and communicates with local clients through gRPC over an absolute Unix domain socket path (`client-api-endpoint`). The protobuf schema defines these client RPCs:

**Available RPCs:**

| RPC             | Description                          |
|-----------------|--------------------------------------|
| `AuthenticatePap` | Authenticate one username/password pair with fixed PAP |
| `Accounting`    | Record user activity (unary)         |
| `Authorization` | Authorize a command (unary)  |

Typed authentication intentionally exposes PAP only. Interactive ASCII remains available through the raw TACACS+ proxy. Authorization requests carry explicit ASCII, PAP, or unauthenticated context. Shell-session profile retrieval uses `service=shell` with an empty `cmd` value.

Error responses carry a structured `ServiceError` with the failure category, phase, delivery state, and retry advice. See [Service errors](#service-errors).

The optional TACACS+ proxy endpoint is separate from IPC. It accepts raw TACACS+ packets and is configured with `--proxy-endpoint`.

### Protocol files and services

The protobuf files in [`libraries/tacacsrs_ipc/proto`](../libraries/tacacsrs_ipc/proto) are the source contract for the local IPC API. If you write a client in another language, generate gRPC stubs from these files. The Client API socket serves these services:

| Service | Proto file | RPCs | Purpose |
| --- | --- | --- | --- |
| `tacacsrs.agent.v1.TacacsAgent` | `tacacsrs_agent.proto` | `AuthenticatePap`, `Accounting`, `Authorization` | TACACS+ operations that the agent routes to an upstream server. |
| `tacacsrs.agent.v1.Diagnostics` | `tacacsrs_agent.proto` | `Statistics` | Read-only operational statistics as an RFC 7951 YANG JSON subtree, optionally for one server. This service never sends upstream traffic. |
| `tacacsrs.agent.v1.AgentHealth` | `tacacsrs_agent_health.proto` | `Details` | Read-only detailed runtime health, including component health checks. |
| `grpc.health.v1.Health` | Standard gRPC health | `Check`, `Watch` | Startup, liveness, and readiness. See [health and probes](#health-and-probes). |

Each `TacacsAgent` reply is a `oneof` that holds either the TACACS+ response or a `ServiceError`. A channel can carry several RPCs, so a client can reuse one connection for many requests.

### Unix socket trust model

The Client API listener and the proxy's Unix socket listener use the [`tacacsrs-unix-socket`](../libraries/tacacsrs_unix_socket/README.md) crate to bind their sockets. That crate assumes that the parent directory is trusted and that the processes which share it cooperate. It does not defend against an attacker who can write to the directory. Place the socket in a directory that only the agent's user can modify, such as `/run/tacacs`.

To bind a socket, the listener takes these steps:

1. Creates the parent directory if it is missing.
2. Takes a non-blocking exclusive advisory lock on `<socket>.lock`, which it creates with mode `0600`. If another process holds the lock, the bind fails with an error that says the socket is locked by another service instance.
3. Checks an existing path. If the path is not a socket, the bind fails and the path is left in place. If the socket accepts a connection, the bind fails because another instance may be active. If the socket refuses connections, the listener removes it as stale.
4. Binds the socket, records its device and inode identity, and applies the configured socket mode. The daemon default for `--socket-mode` is `660`.

At shutdown, the listener removes the socket path only if the path still has the recorded identity. It never removes the `.lock` file. The socket mode and the group of the socket directory therefore control which local users can call the agent. For the listener options, see [IPC listener](#ipc-listener).

### Using `ServiceClient` from Rust

Rust clients use `ServiceClient` from [`tacacsrs-ipc`](../libraries/tacacsrs_ipc/README.md). `ServiceClient::connect` opens one tonic channel to an `IpcEndpoint`, and the client reuses that channel for every request. The client is `Clone`, and clones share the channel, so concurrent calls are multiplexed over one HTTP/2 connection. `IpcEndpoint::default_local()` returns `/run/tacacs/tacacs.sock`.

```rust
use tacacsrs_ipc::{IpcEndpoint, ServiceClient};
use tacacsrs_protocol::operations::AccountingOperation;

async fn example() -> anyhow::Result<()> {
    let client = ServiceClient::connect(IpcEndpoint::default_local()).await?;

    let response = client
        .send_accounting(AccountingOperation {
            user: "admin".into(),
            port: "tty0".into(),
            remote_address: "10.0.0.1".into(),
            command: "show".into(),
            command_arguments: vec!["users".into()],
        })
        .await?;

    println!("Handled by {} → {:?}", response.server, response.status);
    Ok(())
}
```

`authenticate_pap` and `send_authorization` follow the same pattern. Each method returns a `ServiceError` on failure. If the transport fails or the reply is malformed, the delivery outcome is unknown, and the client does not advise a retry. The crate also provides `HealthClient` for the standard health service and `DiagnosticsClient` for statistics.

### Service errors

A `ServiceError` describes a failure with facts instead of a single retry flag. The proto field `retriable` (tag 3) is reserved and no longer sent. The error contains these fields:

| Field | Meaning |
| --- | --- |
| `message` | A readable description for logs and diagnostics. |
| `server` | The server that the agent selected, or empty if it did not select one. |
| `category` | The cause: `INVALID_REQUEST`, `UNAVAILABLE`, `OVERLOADED`, `DEADLINE`, `TRANSPORT`, `PROTOCOL`, `CANCELLED`, or `INTERNAL`. |
| `phase` | Where the failure became known: `VALIDATION`, `ADMISSION`, `ROUTING`, `UPSTREAM`, or `IPC`. |
| `delivery` | `NOT_SENT` if the operation did not reach a server, or `OUTCOME_UNKNOWN` if it can have executed. |
| `retry_advice` | `AFTER_RECOVERY` or `NEVER`, derived from the other facts. |
| `runtime_generation` | The routing generation that the agent captured before admission, if any. |
| `attempt` | The one-based upstream attempt number, if an upstream attempt occurred. |

The agent advises `AFTER_RECOVERY` only when the delivery state is `NOT_SENT` and the category is `UNAVAILABLE`, `OVERLOADED`, `DEADLINE`, or `TRANSPORT`. Every other combination produces `NEVER`. An unknown delivery outcome never permits automatic replay, because a replay can duplicate an accounting record or affect lockout state.

### Optional read-only routes

The IPC listener can serve read-only routes next to the Client API on the same socket. `ListenerServices` collects these optional routes, and `serve_unix_with_services` passes them to the listener. `ListenerServices::with_diagnostics` adds a `DiagnosticsProvider` for `Diagnostics.Statistics`, and `ListenerServices::with_health_details` adds a `HealthDetailsProvider` for `AgentHealth.Details`. If no diagnostics provider is set, `Statistics` returns `UNIMPLEMENTED`. If no health details provider is set, the listener does not add the `AgentHealth` route, and gRPC returns `UNIMPLEMENTED`. A new optional route adds a builder method to `ListenerServices` and leaves the listener signature unchanged. The daemon's client API listener (`add_client_api`) enables both routes.

### Compatibility policy

The v1 contract does not promise compatibility across versions. If the schema changes, update the agent and all clients together, and pin a known commit or release tag for a stable contract. The repository still checks schema changes. [`buf.yaml`](../buf.yaml) declares `libraries/tacacsrs_ipc/proto` as the module and uses the `WIRE_JSON` breaking-change rules. The pull request pipeline runs `buf breaking --against '.git#branch=main'`. Run the same command locally after you change a proto file, and update the domain and protobuf conversions together.

## Raw TACACS+ proxy

When the TACACS+ proxy service is enabled, `tacacsrs-agentd` accepts local TACACS+ client connections and presents itself like a TACACS+ server. This is intended for clients that already speak TACACS+ directly and need a migration path onto the agent without using the gRPC IPC protocol.

For a host-by-host cutover plan from plain TACACS+ clients such as `pam_tacplus` or `audisp-tacplus`, see [Legacy TACACS+ clients](legacy-clients.md).

Proxy mode preserves TACACS+ packet bodies while managing session routing:

- A single-connect downstream connection can carry up to `max-proxy-sessions-per-connection` (default: 64) concurrent active TACACS+ session IDs. An excess new session on that connection receives a local `ERROR` reply.
- Each downstream session owns one sequential upstream conversation with independent sequence validation.
- Different sessions can receive replies out of request order. One downstream writer serializes the resulting packets onto the TCP stream.
- Each session accepts one client packet per turn, and the connection reply queue is bounded to apply backpressure. A packet sent out of turn closes the connection.
- A new downstream connection captures `proxy-frame-read-timeout-seconds` (default: 15 seconds) as its read timeout, tolerating scheduler preemption between client header and body writes while keeping upstream server timeouts independent. While the connection has an active session, the idle timeout does not apply before another frame starts. Once a frame starts, the timeout bounds completion of the header and body. See the [proxy framing contract](spec/proxy-contracts.md#px-002-bound-the-read-from-idle-socket-to-complete-frame).
- Valid packet bodies are forwarded unchanged. The proxy rewrites only session IDs and the locally advertised single-connect flag. The proxy validates every client request and every server reply before it forwards the packet, as [message validation](#message-validation) describes.
- The proxy advertises single-connect support based on its own downstream multiplexer.
- The downstream client and proxy negotiate single-connect mode in the first request and reply. Later packets on a negotiated single-connect stream can omit the flag without ending connection reuse.
- When the first packet on a downstream connection omits `TAC_PLUS_SINGLE_CONNECT_FLAG`, the proxy accepts only that session ID on the connection. The proxy closes the socket immediately after it delivers the session's terminal reply.
- Accounting and authorization conversations close after one reply. Authentication conversations continue across challenge replies and release upstream concurrency capacity while they wait for the client's next `CONTINUE` packet. An authentication conversation closes when the reply status is terminal, or when the client sends `CONTINUE` with `TAC_PLUS_CONTINUE_FLAG_ABORT`. An abort ends the session without a server `REPLY`, as RFC 8907 section 5.3 specifies.
- `FOLLOW` replies are forwarded to the downstream client and complete that session. Per RFC 8907, authorization and accounting `FOLLOW` use the authentication `FOLLOW` behavior. Authentication `FOLLOW` is treated like `FAIL`.
- Authentication `RESTART` replies are forwarded and complete that session. A restarted sequence uses a new session ID and sequence number 1, as required by RFC 8907. A single-connect downstream connection stays open for the restarted session. A connection without single-connect closes, so the client opens a new connection.

Proxy TCP endpoints bind the configured address. On a host, use a loopback address to limit access to local clients.

In a bridge-network container, bind a wildcard address and publish the port only on the host loopback interface:

```yaml
command: ["--proxy-endpoint", "0.0.0.0:49"]
ports:
    - "127.0.0.1:49:49"
```

Other containers on the same Docker network can reach the wildcard listener. Use an isolated Docker network if other containers are untrusted.

Unix domain socket endpoints use the same `--socket-mode` value as the IPC listener. When both services run, their endpoints must be different.

Before publication, the shared loop filter checks upstreams on the proxy's configured TCP port. It removes matching classic rows after downstream credential preparation and rejects matching TLS rows. Wildcard listeners include current interface addresses and loopback destinations. IPv6 wildcard checks conservatively include dual-stack binding. DNS failures, empty answers, unspecified destinations, and lookup timeouts reject the candidate instead of retaining an unchecked upstream. The agent also guards each upstream connection after DNS resolution and before TCP connect. It checks the connected socket again before any TLS handshake or TACACS+ bytes. The TCP proxy registers its actual bound address before accepting clients, including the port selected by an ephemeral bind. Wildcard checks refresh interface addresses and inspect the connected socket's local address. While the TCP proxy is unbound or closed, new upstream connections fail closed. Disabled and Unix-only proxies do not restrict upstream TCP targets. Cached clients retain the same live guard across reconnects and configuration reloads. These checks do not rewrite canonical configuration.

Downstream TACACS+ obfuscation is independent of the selected upstream transport. In SONiC mode, the daemon filters rows that target its loopback proxy.

SONiC mode always uses `local-proxy-row` from ConfigDB and rejects `--proxy-credential-source` and `--proxy-shared-secret` on the command line; the matching loopback row's mapped `passkey` supplies downstream material. Outside SONiC mode, downstream proxy traffic defaults to `unobfuscated`, `--proxy-shared-secret` selects `inline` policy unless an explicit `--proxy-credential-source` conflicts with it, and `--proxy-credential-source unobfuscated` keeps plaintext downstream traffic explicit.

When a downstream shared secret is configured, clients must obfuscate every packet body and clear `TAC_PLUS_UNENCRYPTED_FLAG`, including authentication continuations. A cleartext header closes that client connection before the proxy reads or forwards its body, without sending an error reply. Under the explicit `unobfuscated` policy, clients must set `TAC_PLUS_UNENCRYPTED_FLAG` on every packet; a header that omits the flag or sets nonstandard reserved bits closes only that client connection before body reads. Other client connections and the listener remain available. Accepted requests receive replies matching the configured downstream mode, and forwarded requests normalize upstream flags independently of the downstream hop.

This replaces the previous implicit local-row override and missing-secret fallback. A missing row, missing secret, or empty secret rejects the candidate generation in row-derived mode. Rejected updates retain the previous upstream set and downstream credentials, even if the candidate removed the local row. Before the first valid generation, the proxy rejects connections without reading packets. It never substitutes unobfuscated traffic for unresolved credentials. Upstream failover does not change downstream credentials. Source preparation publishes valid credential and upstream changes together.

If the proxy returns an `ERROR`, only the affected downstream session ends. Other sessions can continue on the same downstream connection. The [failover strategies](#failover-strategies) determine whether the proxy retries the request or returns an `ERROR` to the client.

TACACS+ has no general in-band request to drain a single-connect connection. Clearing the single-connect flag after negotiation has no effect. A server can reject new sessions with `ERROR` until active sessions finish, then close the TCP connection. A downstream client can also close its connection. If it closes at a packet boundary, the daemon logs a normal disconnect at the info level.

## Message validation

The agent validates framing, fixed protocol fields, and conversation state in both directions before forwarding a message or using its result. The [raw TACACS+ proxy](#raw-tacacs-proxy) preserves variable-length fields as opaque bytes. The typed client API also validates text encoding and argument syntax because it interprets those fields. The typed client API serves IPC requests and `tacon` direct mode. `ProxySessionState` and `FixedExchange` in `tacacsrs-protocol` own these distinct validation contracts.

### Framing and header checks

Every packet must have a complete 12-byte header and a body of the declared length. Before reading or decoding a downstream body, the proxy checks that the request sequence number is odd and that the header meets the [downstream obfuscation policy](#raw-tacacs-proxy). If either check fails or the frame is unreadable, the proxy closes that client connection without sending a reply. If an otherwise acceptable header declares a body above `max-packet-body-length`, the proxy checks the dedicated connection's session identity and any existing client turn before returning a local `ERROR` when sequence space allows. An out-of-turn or foreign-session header closes the connection without an additional reply. For an oversized authentication continuation, the proxy inspects only the five-byte fixed prefix, deobfuscating it when needed, and suppresses the reply if it identifies ABORT. This check retains the frame-read deadline and does not enter admission or upstream scheduling. The proxy then closes the connection without allocating or reading the remaining body, even in single-connect mode, because unread bytes would prevent further framing. On an upstream connection, a malformed frame or mismatched reply header counts as a `malformed-disconnect` and a transport failure.

After the frame is complete, the agent checks the header against the conversation. A client request must use major version 1. The first request of a session must use sequence number 1, and a later authentication `CONTINUE` must use the next odd sequence number. A server reply must keep the session ID, packet type, and major and minor versions of the request, and it must use the next even sequence number. The minor version that each message type requires is in the tables that follow.

The raw proxy does not validate the contents of string or byte fields. It forwards usernames, passwords, prompts, diagnostics, and arguments byte-for-byte, including control characters, non-ASCII bytes, invalid UTF-8, and leading, trailing, or repeated spaces. It does not check AV-pair syntax, normalize values, or repair malformed length declarations. Empty argument entries retain their original positions and length octets. Some [SONiC Bash, PAM, and auditd clients](https://github.com/sonic-net/sonic-buildimage/tree/master/src/tacacs) create an empty leading attribute-list entry; preserving that entry allows peers that already accept it to continue doing so.

The typed codecs apply a printable US-ASCII check (`0x20` through `0x7E`) to text fields, including usernames and PAP passwords. They reject control characters and non-ASCII bytes without replacing them, and preserve case and all spaces. They do not implement the RFC 8265 UsernameCasePreserved profile specified by RFC 8907 Section 3.7. Binary authentication data remains unchanged unless the protocol defines that field as text.

Opaque forwarding is an interoperability policy, not a claim that arbitrary field contents conform to RFC 8907. Section 3.7 requires printable US-ASCII for text other than usernames, and Section 8.1 applies that rule to authorization and accounting values. A receiving peer can still reject the content. Passing UTF-8 through the proxy does not add UTF-8 support to either peer, and permissive content handling never makes inconsistent byte lengths acceptable.

### Client to server

The following table lists the checks on each client request. The proxy checks the packet that the client sends. The typed client API checks the request when it builds the packet, so an invalid request never opens a session.

| Message | Raw proxy checks | Typed client API checks |
| --- | --- | --- |
| Authentication `START` | Exact body length, and known action, privilege level, authentication type, and service. The authentication type must be set, and the `SENDAUTH` action is rejected. An authentication exchange using the ASCII authentication type requires minor version 0 and permits challenges. PAP, CHAP, MS-CHAP, and MS-CHAPv2 require minor version 1, the `LOGIN` action, and a nonempty username. CHAP data needs at least 18 bytes, and MS-CHAP data needs at least 50 bytes. Field contents remain opaque. | Only PAP login is available. It uses minor version 1 and requires a nonempty username, a privilege level from 0 to 15, printable-ASCII text, and fields within the codec length limits. |
| Authentication `CONTINUE` | Accepted only in an authentication exchange using the ASCII authentication type after a `GETDATA`, `GETUSER`, or `GETPASS` reply. Requires minor version 0, the expected sequence number, and an exact body length with known flags. The user message and data remain opaque. An abort flag ends the session after the agent forwards the abort. | Not used. PAP performs one request/reply exchange. |
| Authorization `REQUEST` | Minor version 0, exact body length, and known authentication method, privilege level, type, and service. The request needs at least one argument entry; empty entries are accepted. Argument syntax and field contents remain opaque. | Printable-ASCII text, named `name=value` or `name*value` arguments, the `service` and `cmd` argument rules, and fields within the codec length limits. |
| Accounting `REQUEST` | Minor version 0, exact body length and known flags and fields. At least one record flag must be set. `START` and `STOP` cannot be combined, and `STOP` and `WATCHDOG` cannot be combined. Argument syntax and field contents remain opaque. | The same body and flag checks, printable-ASCII text, and named `name=value` or `name*value` arguments. |

If a proxied request fails these checks or exceeds its configured operation body limit, the proxy returns a local `ERROR` reply to the client and ends that session. A dedicated downstream connection then closes. The proxy does not send the invalid packet upstream or try fallback servers, and the failure does not change routing state. For an invalid `START` or `REQUEST`, the proxy does not open an upstream session. For an invalid `CONTINUE`, the proxy ends the existing upstream conversation. A request out of turn closes the client connection instead. If a typed request fails, the agent returns an invalid-request `ServiceError`, and `tacon` reports the error locally.

### Server to client

The following table lists the checks on each server reply. Both paths check the exact body length and a known status. The raw proxy leaves variable-length contents opaque. The typed path also checks printable US-ASCII in the server message and applies the field-specific checks below.

| Message | Raw proxy checks | Typed client API checks |
| --- | --- | --- |
| Authentication `REPLY` | Known reply flags. `GETDATA`, `GETUSER`, and `GETPASS` are valid only in an authentication exchange using the ASCII authentication type. A challenge is invalid in a single-exchange authentication flow, such as PAP. `PASS`, `FAIL`, `ERROR`, `RESTART`, and `FOLLOW` end the session. Message and data contents remain opaque. | Known reply flags and printable-ASCII `ERROR` data. Only `PASS`, `FAIL`, and `ERROR` are valid replies to PAP. |
| Authorization `RESPONSE` | Exact count and lengths for message, data, and argument fields, including empty arguments. Contents and argument syntax remain opaque. | Printable-ASCII data and arguments. The typed path discards arguments on `ERROR`; otherwise arguments require nonempty names and `=` or `*` separators, and the operation layer decides whether they permit the command. |
| Accounting `REPLY` | Exact message and data lengths; contents remain opaque. | Printable-ASCII data. |

Here, a single-exchange authentication flow describes an authentication mechanism that completes with one request and one reply; it does not describe whether the upstream TCP connection uses single-connect. A challenge is invalid for PAP in either connection mode. If the proxy has canceled or closed a session because the downstream client stopped waiting, a later reply with no live session route is discarded. The proxy does not validate or count that late reply as an invalid reply.

A valid `ERROR` reply is a server rejection. The agent can try another server for the same request, as [failover behavior](#failover-behavior) describes. Any other valid reply is the result of the request.

### Invalid server replies

A reply that fails these checks proves that the server received the request, but the reply does not show the result. The agent therefore treats the result as unknown. It never sends the request to another server, because a second attempt could repeat an accounting record or count twice toward an account lockout. The proxy returns a local `ERROR` reply to the client in place of the invalid reply. The typed client API returns a `ServiceError` whose delivery outcome is unknown.

Statistics and routing depend on where the check fails:

- A reply whose header matches the request but whose body fails validation is an invalid reply. The agent counts it in the `invalid-replies` statistic for the reply's operation, and the reply also counts as a consecutive failure. Only that operation's circuit on the server opens. Later requests for the operation use the next server, and the other operations keep their routes. A shared single-connect connection stays open for other sessions. A dedicated connection carries only the failed session, so the agent closes it and also counts it in `malformed-disconnects`.
- A reply with the wrong expected sequence number, type, or version for an armed session can invalidate that connection. The agent records a malformed disconnect. An unknown session ID on a shared socket can also be a late reply, which the reader discards. A failed socket does not by itself invalidate a pool with a viable sibling.

Repeated `invalid-replies` on one server usually mean that the server and the agent disagree about the protocol, for example a vendor extension or a server defect. The [upstream routing design](design/upstream-routing.md#outcome-classification) lists the full effect of each outcome.

## Connection reuse

The daemon caches a client that can manage several sockets to a server or virtual IP address (VIP). Authentication, authorization, and accounting can share that pool. The default pooled cap is four sockets. Compatible names can share the pool, and even incompatible pools can share the lowest socket cap for the same destination and routing constraints.

The pool ranks connections by their own measured round-trip times and committed load. With the default ordinary ceiling of 48, the initial packing threshold is 36. The pool can add sockets as the faster connections fill, then retire extra idle sockets after at least 15 seconds. A valid request-level `ERROR` does not by itself close the pool. When sharing is disabled or declined, dedicated sessions use their own sockets outside the pooled cap. See [connection selection and growth](scheduling/connections.md) for the rules and an example.

`upstream-connection-idle-timeout-seconds` controls the warm connection cache. Its default is 60 seconds. A connection becomes unused when no operation prefers its server and no session or binding still holds it. The daemon keeps an unused connection available for that period, then retires it without waiting for another request. Zero evicts an unused connection immediately. A preferred connection remains cached even when it carries no traffic.

Reuse cancels pending eviction. A fresh idle period begins when the connection becomes unused again. A live policy update recalculates pending deadlines from the original unused-since instant. Configuration removal, credential retirement, and shutdown deadlines take precedence over idle retention. The cache holds at most one client per configured endpoint; idle retention does not create additional connections to an endpoint.

## Failover behavior

Each operation has its own preferred position and its own circuit on each supporting server. IPC and proxy requests share the route. When the preferred pool is busy, the agent can use another eligible server immediately. That choice does not mark the primary as failed or commit a new preference.

### State transitions

A validated `ERROR` means the server did not complete the request. The daemon excludes that server from further attempts of this request and, when replay is safe, tries the next eligible server. Selecting an alternative does not itself change the preferred server. If the alternative completes execution with a non-`ERROR` result, that server becomes preferred for the operation. Earlier servers that returned `ERROR` become eligible for periodic recovery trials. Other operations retain their preferences.

If every attempted server returns `ERROR`, the request does not commit a fallback preference. The daemon returns the final valid error when no further candidate is available, including when a single selection pass consumed several endpoints. The downstream client can then apply its configured local credential fallback policy. Endpoint-wide retirement or an independent timeout or transport failure can still advance routing. The daemon does not perform local credential validation or turn an error into permission.

A server timeout during an established session normally affects that operation. If TCP or TLS setup itself exceeds the server timeout, the endpoint can fail before the request is sent. A reset or truncated packet invalidates the affected socket. If the pool loses its usable transport, the failure affects every supported operation sharing that pool. A viable sibling can isolate the failure to one socket. Reports from an older generation cannot invalidate a replacement.

A clean peer closure between packets while no session is active is normal idle closure. The daemon reconnects on demand without changing server preferences. Planned cache eviction and downstream disconnects also do not count as upstream failures. Caller cancellation does not open a circuit merely because the request ended.

Selection excludes endpoints already attempted by the current request and uses three passes:

1. **Recovery trial.** In configuration order, the client tries open circuits whose `failover-recovery-interval-seconds` has elapsed (default: 30 seconds). Each circuit allows one recovery trial at a time.
2. **Healthy servers.** The client tries closed circuits from the preferred position and wraps to the start of the route.
3. **Last resort.** Only when no eligible healthy route remains does the client consider remaining open circuits from the active position. If healthy pools are busy, the request waits for capacity within its budget or fails locally if waiting is prohibited. Last resort can reuse a warm connection before the operation's recovery interval expires, but it does not bypass shared reconnect backoff.

A connection failure in any pass opens that server's circuits and selection continues. After completed execution on a recovery trial or last-resort binding, the operation's circuit closes. A recovered earlier server becomes preferred again. Recovering a lower-priority alternative does not displace a healthy earlier preferred server.

The recovery interval defaults to 30 seconds. Recovery uses real requests rather than background login probes. Last-resort and scheduled recovery use the same per-operation trial admission. If selection cannot bind a request and one or more untried endpoints have active trials, the request waits within its original deadline. The request tries selection again when any of those trials ends or an endpoint closes. Shutdown also wakes waiting requests. An endpoint that already returned `ERROR` is never retried within that same request. A stale trial result cannot promote a server whose circuit has reopened.

### Aggregate operation failure

The daemon retires a shared connection when every supported operation type has recently returned a validated `ERROR` or reached a genuine server timeout on that transport, with no completed non-`ERROR` result between those failures. At least two distinct supported operation types must fail. Unobserved operations do not count as failed. Evidence expires after the recovery interval and does not carry across connection generations or a clean reconnect to a new transport. Each report retains the originating session or connection-attempt identity. Delayed reports from an earlier transport cannot change the current transport's evidence, recovery state, or routing preference.

A completed operation, including a normal denial, clears the accumulated evidence. For example, AuthN and AuthZ can return `ERROR` for a local account while ordinary accounting succeeds; that connection remains reusable. Accounting WATCHDOG records and connection preflights do not add or clear aggregate evidence. Local validation errors, caller expiry, and cancellation also do not contribute to aggregate failure.

Aggregate failure removes the connection from the reusable cache and opens the endpoint's operation circuits. Existing sessions drain; new sessions select another server or a later replacement connection. This is a bounded refresh policy based on observed operation failures, not proof that TCP or TLS is broken. It does not replay a request with an unknown outcome.

### Last-resort connections and backoff

Last resort selects a server; it does not inherently require a fresh connection. A usable warm connection is reused even when the affected operation is on hold. After aggregate failure retires a generation, a later request can make one immediate fresh-connection trial if no healthy alternative is available. The same request never revisits an endpoint it already attempted.

Error-driven replacement is limited to one trial per endpoint per recovery interval. If the replacement also fails across all operations, it drains without allowing another immediate replacement. When a previously productive transport drops unexpectedly, the endpoint opens its operation circuits so healthy alternatives take precedence, while permitting one immediate replacement reconnect attempt if no healthy alternative is available. If a cold connection attempt fails, or a replacement flaps before completing stable traffic, exponential reconnect backoff (`250ms`, `500ms`, `1s`, doubling up to `failover-recovery-interval-seconds`) blocks further cold dials for the endpoint. Neither last resort nor another operation bypasses active cold backoff, and requests during the interval do not renew it. Concurrent callers share connection setup.

Once backoff expires, a real request can try the endpoint again. Clean idle peer closure, planned unused-connection eviction, and ordinary cold startup do not themselves impose failure backoff.

### Connection sharing and retirement

An operation that selects a server with an open connection reuses that connection. When the server becomes unused, the warm-cache retention period starts. Retirement immediately and permanently closes the cached client's admission to new sessions, including requests that captured that client before retirement. Existing sessions can finish while the connection drains; a later fresh binding must use a replacement client.

For example, the configuration lists A, then B:

- **A returns `ERROR`, and B completes authorization.** Authorization prefers B. Authentication and accounting continue to prefer A. Both servers' connections remain reusable.
- **A and B both return authorization `ERROR`.** The request ends with an error and does not change the authorization preference. Further fallback requests reuse both connections while the cache retains them.
- **A recovers.** A completed authorization recovery trial restores A as preferred. If no operation prefers B and no session holds B's connection, the daemon starts B's idle retention period.
- **A loses its shared transport unexpectedly.** Every supported operation's circuit on A opens. Requests select alternatives, sharing the connection to B. Unknown outcomes from sessions on the lost transport are not replayed.

### Failover strategies

Under [RFC 8907 section 4.4](https://www.rfc-editor.org/rfc/rfc8907#section-4.4), an `ERROR` status means the server did not finish the request. The client must treat the attempt as unsuccessful and can try a backup. A denial is completed execution: it ends retries and can establish a successful fallback server as preferred, but remains a denial.

The `client-api-failover-strategy` and `tacacs-proxy-failover-strategy` policies control typed requests and the first packet of a raw proxy session, respectively:

- `ordered-safe-retry` (default) tries an untried eligible server after a valid `ERROR`. If no retry can be sent, the service returns the last valid `ERROR` when the deadline still permits a reply. If a later attempt is sent and its outcome is unknown, the service reports that failure without replay.
- `deferred-failover` returns a valid `ERROR` without trying an alternative or changing preference solely because of that reply. Transport failures and server timeouts still update routing state.

Under either strategy, proven-unsent initial work can reenter the retry FIFO within the original deadline. If a shared connection closes before transmission, the scheduler can select a surviving socket on the same server or another eligible server. Each pooled endpoint has one additional opportunity for this case. See [delivery evidence at the writer boundary](scheduling/recovery.md#delivery-evidence-at-the-writer-boundary).

The proxy validates each downstream request's framing, minor version, privilege bound, and accounting flag combination before upstream admission or transmission. Variable-length string and byte contents remain opaque. If local request validation fails before transmission, the proxy returns a generic local `ERROR` when sequence space allows and ends the session without opening an upstream conversation, retrying, or reporting an upstream failure. The proxy also validates the complete framing and fixed fields of an upstream `ERROR` before forwarding it or considering a retry. A reply body that fails validation leaves the outcome unknown, just as when the request times out after transmission or the reply is lost. The proxy stops the exchange because replay can duplicate accounting records or affect audit or lockout state.

After an ASCII authentication challenge, the proxy retains the original upstream connection and session identifier. Each ordinary `CONTINUE` joins the normal authentication FIFO. Once the scheduler grants its turn, the continuation leaves the FIFO before waiting for a credit on the original socket. Other logins can then use available connections. If the original connection fails, the proxy cannot resume the conversation elsewhere. See [credit lifetime during authentication](scheduling/conversations.md#credit-lifetime-during-authentication) for the packet sequence.

The first validated challenge releases recovery-trial admission so another request can use the trial while the client supplies a response. The circuit stays open, and the challenge does not commit a fallback preference or clear failure evidence. Later challenges preserve the session's ability to complete recovery. A terminal non-`ERROR` result can complete that recovery only if no newer trial changed the circuit state.

The proxy waits up to `authentication/prompt-idle-timeout-seconds` (default: 120 seconds) for a client `CONTINUE` packet. Receipt starts a new turn with its own deadline. If the prompt wait expires without client input, the proxy closes the session without opening the upstream server's circuit. Under either strategy, the proxy forwards a valid later `ERROR` without replay or preference promotion. If the proxy has no usable upstream reply to forward, it sends a local `ERROR`. Other sessions can continue on the same downstream connection.

Section 4.4 generally recommends leaving a negotiated single-connect connection open after session completion. For an `ERROR` caused by connection issues, it requires refusing new sessions and closing after active sessions finish. The status alone does not identify that cause. The daemon treats a validated request-level `ERROR` separately from observed transport and protocol faults; it does not infer a cause from server message text. When the connector takes more than one second to initiate retirement, the routed client forces closure. Sessions already draining have no separate one-second cutoff.

[RFC 8907 section 3.6](https://www.rfc-editor.org/rfc/rfc8907#section-3.6) also calls for `ERROR` for an unsupported or unrecognized option. Such a validated reply permits a safe attempt on another server while preserving the original connection.

### Preferred server recovery

A recovery trial uses a real request and takes priority over a healthy server. While the trial runs, other requests can use the active server. If the trial server refuses the connection, the same request continues to the next candidate. If the trial server accepts the connection but returns `ERROR`, drops the reply, or times out, the recovery interval starts again.

While a healthy server remains available, each persistently unhealthy server can cost about one failed trial request per operation per recovery interval. With deferred failover, the client receives `ERROR` for that exchange. With ordered safe retry, a backup can answer a first-packet `ERROR`. Neither strategy replays a request after a lost reply or a timeout after transmission.

### Server selection scenarios

The examples describe new proxy sessions. Routing uses server preference and available capacity. Within a pool, the agent ranks sockets by latency or committed load. A slow reply that arrives in time does not by itself open a circuit, although the [window](scheduling/congestion.md) can change. The [runtime policy](#runtime-policy) sets the active request and prompt idle budgets.

| Eligible servers | Where requests go | What the client sees |
| --- | --- | --- |
| One healthy or slow server | Admitted work uses that server as capacity becomes available. | The client receives a reply or a bounded local failure. |
| One unhealthy server | Last resort can reuse a warm connection while the operation is on hold. A cold reconnect waits for endpoint backoff after an actual connection failure. | A validated `ERROR` can reach local fallback immediately. A timed-out exchange is not replayed. Requests during cold reconnect backoff receive an unavailable or local `ERROR` result without another socket attempt. |
| Two responsive servers (fast or slow) | The preferred server receives work while it has capacity. The backup can serve overflow even when the preferred server remains healthy. | Either server can answer. A faster backup does not automatically become preferred. |
| One healthy server and one unhealthy server | If the healthy server is active, it keeps new sessions. If the other server fails first, the healthy server takes over. | A refusal can be invisible to the client. A failure after connection follows the [failover strategy](#failover-strategies). |
| One slow server and one unhealthy server | The slow server keeps new sessions between recovery trials as long as it answers in time. | The client waits for the slow reply. If that server also times out, both servers now have open circuits. |
| Three or more servers, some responsive | Selection favors the preferred server, checks other eligible pools for spare capacity, and can test due recovery candidates. | The first available grant determines where an attempt starts. The retry policy governs what happens after a failure. |
| Two or more servers, all unhealthy | Each new session considers due recovery trials and remaining last-resort candidates, respecting active trials, endpoint backoff, and request exclusions. | The proxy forwards the final eligible upstream `ERROR`. Without a reply, it sends a local `ERROR`. A session can fail before every server receives a packet. |

For example, the configuration lists A, B, then C. A returns `ERROR`, B accepts the request but times out, and C is healthy. Assume that no recovery trial is due yet. With deferred failover, each session receives A's `ERROR`; that reply alone does not move the preference to B. With ordered safe retry, the first session tries B after A's `ERROR` and stops at B's timeout because delivery is uncertain. A later session can try A again, receive its valid `ERROR`, skip B while its operation circuit is on hold, and complete on C. That completed result makes C preferred for the operation.

After ordered safe retry establishes C as preferred, later sessions normally use C while it has capacity. With deferred failover, A can remain preferred because no alternative has completed the rejected request.

### Diagnosing failover and connection reuse

Routing problems usually show up as traffic on an unexpected server, too many upstream connections, or a server that the agent does not try again. Each of these symptoms maps to a small set of fields in the `connection-policy` section of `tacacsrs-agent-health statistics --server NAME`. The command reads a snapshot. It never connects, claims a recovery trial, renews a timer, or changes readiness, so you can run it repeatedly during an incident and watch the countdowns. The [health client README](../executables/tacacsrs_agent_health/README.md#understanding-connection-and-recovery-policy) defines every field, and the [upstream routing design](design/upstream-routing.md) explains the state machines behind them.

Start from the operation that behaves unexpectedly and follow the questions in this flowchart. Each answer names the fields that confirm the cause.

```mermaid
flowchart TD
    start(["Operation uses an unexpected server<br/>or fails"]) --> pref{"Which server shows<br/>preferred = true<br/>for the operation?"}
    pref -- "the expected server" --> cache{"cache-state on<br/>the expected server?"}
    pref -- "another server" --> hold{"on-hold on the<br/>expected server?"}
    hold -- "true" --> due["Waiting for recovery:<br/>read recovery-eligible-in-milliseconds<br/>and recovery-trial-in-progress"]
    hold -- "false" --> moved["Unexpected if it persists: compare<br/>circuit-revision between samples and<br/>collect tacacsrs_networking debug logs"]
    cache -- "absent or draining" --> cold{"cold-reconnect-allowed?"}
    cache -- "preferred, bound,<br/>or warm-idle" --> evidence["Connection is usable: read<br/>recent-failure for ERROR or<br/>timeout evidence on the operation"]
    cold -- "false" --> blocked{"cold-reconnect-blocked-by"}
    cold -- "true" --> next["The next real request<br/>opens a connection"]
    blocked -- "connection-backoff" --> backoff["An actual connection failed:<br/>check reachability and TLS counters,<br/>wait reconnect-eligible-in-milliseconds"]
    blocked -- "refresh-cooldown" --> cooldown["Aggregate failure used the one<br/>immediate replacement: check<br/>last-retirement-reason and<br/>replacement-eligible-in-milliseconds"]
    blocked -- "endpoint-retired" --> retired["Configuration removed the server<br/>or the agent is shutting down"]
```

The following table lists the symptoms that operators report most often, the cause that the routing model predicts, and the fields that confirm the cause.

| Symptom | Likely cause | Fields that confirm it |
| --- | --- | --- |
| Authentication goes to the backup while authorization and accounting stay on the primary. | The backup completed an authentication request after the primary returned `ERROR` or timed out. Routes move per operation. | Authentication `preferred` on the backup, and `on-hold` with `recovery-eligible-in-milliseconds` on the primary. |
| Every request for one account returns `ERROR` from all servers, and preferences do not change. | The servers direct the client to local fallback. No completion occurred, so no route moved. | `recent-failure` = `server-error` on each server, `cache-state` remains `preferred` or `warm-idle`, and `preferred` is unchanged. |
| A server keeps receiving occasional requests while it is unhealthy. | Recovery trials use real requests, one per operation per recovery interval. | `recovery-trial-in-progress`, and `recovery-eligible-in-milliseconds` returning to the full interval after each failed trial. |
| Some user requests are delayed or fail at random while a server is unhealthy. | A real request acted as one or more recovery trials. Each trial can add a connection timeout or a server timeout, and an unknown outcome is not replayed. See [the cost of a recovery trial](design/upstream-routing.md#cost-of-a-recovery-trial). | `recovery-trial-in-progress` on the unhealthy server, and "recovery connection to ... failed" warnings. Increase `failover-recovery-interval-seconds` to make trials less frequent. |
| A server connection was closed although the server answers. | Every supported operation returned `ERROR` or timed out on that connection without a completed result between the failures. | `last-retirement-reason` = `aggregate-failure`, `refresh-required`, and `replacement-eligible-in-milliseconds`. |
| A server is not contacted again after an outage. | Reconnect backoff after an actual connection failure, or refresh cooldown after a failed replacement. | `cold-reconnect-blocked-by` and `reconnect-eligible-in-milliseconds`. The value reports eligibility; a real request must still arrive. |
| A last-resort request does not reach an open-circuit server. | Last resort can bypass the operation recovery interval, but it cannot bypass a cold reconnect backoff or aggregate refresh cooldown. It also cannot claim an operation circuit while another recovery or last-resort trial is active. | Check `cache-state`, `cold-reconnect-blocked-by`, `reconnect-eligible-in-milliseconds`, `replacement-eligible-in-milliseconds`, and that operation's `recovery-trial-in-progress`. If the endpoint has a usable warm connection, cold reconnect timers do not block reuse. |
| The agent keeps a connection to a server that no operation prefers. | Warm retention keeps an unused connection for `upstream-connection-idle-timeout-seconds`. | `cache-state` = `warm-idle` and `idle-evict-in-milliseconds`, or `bound` with `bindings` above zero. |
| Connections to a server are opened and closed repeatedly. | The idle timeout is shorter than the gap between fallback requests, or repeated aggregate failures replace the connection. | `last-retirement-reason` = `idle-expiry` or `aggregate-failure`, and the generation increasing between samples. |
| A connection is reported as draining for a long time. | Existing sessions are finishing after retirement, or a reload cutoff has not expired yet. | `cache-state` = `draining`, `bindings`, and `retirement-cutoff-in-milliseconds`. |

Log messages complement these fields. Aggregate retirement logs "Retiring the connection to ... after recent failures across all supported operations" at the warning level. With debug logging for the `tacacsrs_networking` target, "Using ... for ... although its circuit is open because no other server is available" marks a last-resort attempt, "Retiring the unused upstream connection to ..." marks idle eviction, and "Deferring the shared reconnect to ... until recovery is due" means that reconnect backoff or refresh cooldown skipped the endpoint.

## Health and probes
Alongside standard `grpc.health.v1.Health`, the Client API Unix domain socket serves the read-only `AgentHealth.Details` RPC (from `tacacsrs_agent_health.proto`) and `Diagnostics.Statistics` RPC (from `tacacsrs_agent.proto`) with no additional network listener.

| Service name | Meaning |
|---|---|
| `tacacsrs.agent.health.v1.Startup` | A validated snapshot is applied and every enabled listener is bound |
| `tacacsrs.agent.health.v1.Liveness` | The process is starting or serving and the Client API can answer |
| `tacacsrs.agent.health.v1.Readiness` | Startup is complete, at least one eligible upstream is configured, and the enabled upstream watchdog has a successful probe for the current server set |
| *(empty service name)* | Same as readiness |
| `tacacsrs.agent.v1.TacacsAgent` | Same as readiness for the business RPC service |

Without the upstream watchdog, upstream reachability is diagnostic and does not gate readiness. Upstream reachability never gates liveness. During shutdown all names become `NOT_SERVING` before listeners stop accepting work.

Use the packaged probe for Kubernetes exec probes and local diagnostics:

```bash
tacacsrs-agent-health \
    --endpoint /run/tacacs/tacacs.sock \
    --check readiness \
    --timeout-seconds 2
```

| Exit code | Meaning |
|---|---|
| `0` | The selected health name is `SERVING` |
| `1` | The selected health name is not serving or unknown |
| `2` | Probe invocation or endpoint syntax is invalid |
| `3` | Endpoint, timeout, transport, or protocol failure |

The health endpoint exists only when `client-api` is enabled. A proxy-only process still publishes runtime state to logs and systemd but cannot use this gRPC probe.

## Host integration

`--host-integration auto` selects systemd only when `NOTIFY_SOCKET` is present. `none` never invokes a host API and is the container setting. Explicit `systemd` requires both `NOTIFY_SOCKET` and `systemd-notify`. Missing prerequisites and runtime notification failures are fatal. Systemd receives `READY=1` exactly once, after the enabled listeners bind. `READY=1` does not wait for configuration or upstream health, so a start timeout cannot stop the daemon while its source is unavailable. Status updates report the wait for configuration, a failed upstream watchdog probe, and other degraded states. Systemd receives `STOPPING=1` before listener drain.

The daemon does not exit because the initial configuration is unavailable. It binds its listeners, reports that it is not ready, and retries. One exception applies. If the runtime rejects the configuration of a static source, the configuration cannot change. The runtime then adds the `SourceConfigurationInvalid` degradation reason, and the daemon exits with a failure status. A credential resolver failure does not cause this exit. Use the readiness health name to find this state.

The optional upstream watchdog (`--upstream-watchdog-interval-seconds`) also gates readiness. Readiness waits for the first successful probe after each new server set. A policy reload does not start a new server set. Each tick submits one logical accounting operation through the normal client API path. The operation shares admission capacity, its total request deadline, and the configured client API failover strategy with other accounting requests. Unknown delivery stops the request without special watchdog replay.

The first valid accounting reply ends the probe and proves connectivity, regardless of its status. A valid probe reply leaves accounting recovery and server preference unchanged. A failed probe withdraws readiness until a later probe succeeds. If no accounting server is eligible, the probe fails. Capacity pressure or cancellation produces an inconclusive result and leaves watchdog health unchanged. A result from an old server set has no effect. Frequent server changes can briefly withdraw readiness while the watchdog waits for a new result.

## Retirement and shutdown

When a reload removes an endpoint, existing requests retain it only until a fixed retirement cutoff. The cutoff uses the maximum current `request-timeout-seconds` value when preparation starts; its default is 30 seconds. All endpoints removed by that update share the same cutoff. Later reloads do not extend it. At expiry, retained endpoints reject new bindings, cancel setup, close active sockets, and join their owned tasks. Unchanged endpoints retain their connections.

Shutdown closes admission and stops new upstream work before draining listeners. Library drain uses the smaller of the maximum current operation budget and `shutdown-timeout-seconds`. The daemon also applies one absolute cleanup deadline across service drain, configuration supervision, and host integration. At expiry, outstanding work is cancelled and remaining transports close. Unknown outcomes are not replayed automatically. The service removes its owned socket paths and reports stopped only after explicit cleanup completes. If daemon cleanup exceeds its budget, remaining service and peer futures are cancelled and shutdown reports failure. Pending systemd helper processes are terminated when their owner is dropped. Future cancellation cannot preempt arbitrary blocking code; deployments still need an external process supervisor for that case. An embedded host can use `TacacsClientService::serve_until` to request this sequence without process signals or process exit.

## Deployment examples

### Systemd service

```ini
[Unit]
Description=TACACS+ Agent Service
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=all
ExecStart=/usr/local/bin/tacacsrs-agentd \
    --server-addr tacacs1.example.com:49 \
    --server-addr tacacs2.example.com:49 \
    --listen-endpoint /run/tacacs/tacacs.sock \
    --socket-mode 660 \
    --host-integration systemd \
    --shared-secret "shared_secret" \
    --runtime-policy /etc/tacacs/runtime-policy.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### With TLS

```bash
tacacsrs-agentd \
    --server-addr tacacs1.example.com:449 \
    --server-addr tacacs2.example.com:449 \
    --use-tls \
    --client-certificate /etc/tacacs/client.crt.pem \
    --client-key /etc/tacacs/client.key.pem \
    --listen-endpoint /run/tacacs/tacacs.sock
```

DER input is also supported for the same flags:

```bash
tacacsrs-agentd \
    --server-addr tacacs1.example.com:449 \
    --server-addr tacacs2.example.com:449 \
    --use-tls \
    --client-certificate /etc/tacacs/client.crt.der \
    --client-key /etc/tacacs/client.key.der \
    --listen-endpoint /run/tacacs/tacacs.sock
```

### Multiple servers with fast failover

See [server selection scenarios](#server-selection-scenarios) for how the proxy uses these three servers.

```bash
tacacsrs-agentd \
    --server-addr primary.dc1.example.com:49 \
    --server-addr secondary.dc1.example.com:49 \
    --server-addr primary.dc2.example.com:49 \
    --connect-timeout-seconds 3 \
    --runtime-policy /etc/tacacs/runtime-policy.json \
    --shared-secret "shared_secret" \
    --listen-endpoint /run/tacacs/tacacs.sock \
    -vv
```

### Local TACACS+ proxy

```bash
tacacsrs-agentd \
    --server-addr tacacs1.example.com:49 \
    --server-addr tacacs2.example.com:49 \
    --listen-endpoint /run/tacacs/tacacs.sock \
    --proxy-endpoint /run/tacacs/tacacs-proxy.sock \
    --socket-mode 660 \
    --shared-secret "shared_secret"
```

For proxy-only deployments, select the proxy service explicitly:

```bash
tacacsrs-agentd \
    --server-addr tacacs1.example.com:49 \
    --server-addr tacacs2.example.com:49 \
    --service-mode tacacs-proxy \
    --proxy-endpoint /run/tacacs/tacacs-proxy.sock \
    --socket-mode 660 \
    --shared-secret "shared_secret"
```

### Loading a YANG JSON configuration

```bash
tacacsrs-agentd \
    --config /etc/tacacs/tacacs.json \
    --listen-endpoint /run/tacacs/tacacs.sock
```

When `--config` is used, upstream server definitions are loaded from the `ietf-system-tacacs-plus` RFC 7951 JSON document instead of repeated `--server-addr` flags.
