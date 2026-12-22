# KubeSONiC

This chapter explains how to run `tacacsrs-agentd` with the `--kubesonic` profile. The profile is meant for a SONiC switch that Kubernetes manages, where the kubelet mounts the client identity and CA trust into the container and SONiC CONFIG_DB lists the upstream servers. You learn when to choose this profile instead of `--sonic`, how the daemon combines its three inputs, every `TACACSD_` environment variable, and how the profile reports health, reloads changes, and fails. The [`tacacsrs-kubesonic`](../libraries/tacacsrs_kubesonic/README.md) crate implements the profile.

## KubeSONiC compared with SONiC mode

Both profiles read TACACS+ servers from CONFIG_DB, but they serve different deployments. The [SONiC profile](sonic.md) reads agent settings from `TACPLUS_AGENT` and uses `transport_mode` in `TACPLUS_AGENT|global` to select the server tables. The `--kubesonic` profile reads only the existing `TACPLUS_SERVER` rows and connects to each server with TLS 1.3 and a mounted client certificate (mutual TLS). It does not use a Kubernetes API client or require new ConfigDB tables. Use `--kubesonic` when the switch runs the agent as a Kubernetes workload with kubelet-managed certificates. Use `--sonic` when the agent runs as a native SONiC service or when the servers use shared secrets or PSK.

The following table summarizes the differences:

| Aspect | `--sonic` | `--kubesonic` |
| --- | --- | --- |
| ConfigDB tables | `TACPLUS\|global`, `TACPLUS_SERVER\|*`, `TACPLUS_SERVER_TLS\|*`, `TACPLUS_AGENT\|global` | `TACPLUS_SERVER\|*` only, and only its `tcp_port` and `priority` fields |
| Upstream transport | TCP with a shared secret, or TLS 1.3 with an external PSK | TLS 1.3 with a client certificate and required server certificate verification |
| Credentials | `passkey` fields, SSL profiles and approved mTLS files | Mounted certificate, private key, and CA files |
| Local listeners | `TACPLUS_AGENT\|global` row | `TACACSD_SERVICES_` environment variables |
| Runtime controls | Command-line flags | `TACACSD_` environment variables only |
| Loopback server rows | Kept; the runtime filters proxy self-targets | Excluded on every port |

The `--kubesonic` flag is exclusive. If you combine it with another flag, such as `--worker-threads`, `--host-integration`, `--runtime-policy`, or `-v`, the command line is rejected. All other controls come from the environment.

The KubeSONiC raw proxy requires unobfuscated TACACS+ on the local TCP hop and rejects headers that omit `TAC_PLUS_UNENCRYPTED_FLAG` before reading the body. The profile does not read a downstream shared secret from the environment or from a ConfigDB `passkey`. Before you deploy, confirm that PAM, auditd, and the native SONiC Bash client set the TACACS+ unencrypted flag. Restrict access to the listener to the intended host or container network. Upstream mutual TLS protects traffic after it leaves the agent.

## Architecture

The profile combines three inputs into one agent runtime. Environment variables are startup inputs that the daemon reads once. ConfigDB server rows and mounted credential files are live inputs that the daemon observes while it runs. The diagram shows how these inputs reach the agent and how local clients and upstream servers connect to it.

```mermaid
flowchart LR
    env["TACACSD_ environment"] --> parser["Environment parser"]
    redis[("CONFIG_DB (Redis DB 4)<br/>TACPLUS_SERVER rows")] -- "snapshot and keyspace notifications" --> datastore["KubeSonicConfigDb"]
    files["Mounted certificate, key, and CA files"] -- "file notifications" --> credentials["MountedCredentials"]
    parser --> source["add_kubesonic (SourceBundle)"]
    datastore --> source
    credentials --> source
    source --> agent["tacacsrs-agentd runtime"]
    registrar["LoopbackRegistrar (optional)"] -. "loopback row" .-> redis
    clients["IPC and TACACS+ proxy clients"] --> agent
    agent -- "TLS 1.3 with client certificate" --> upstream["Upstream TACACS+ servers"]
```

The environment parser validates all `TACACSD_` variables before the async runtime starts, producing the canonical `tacacsrs:local-services` and `tacacsrs:runtime-policy` values alongside source, credential, and process settings without reading files or connecting to Redis. `tacacsrs_kubesonic::add_kubesonic` then registers the read-only ConfigDB datastore, the mounted credential provider, and the local services as a `SourceBundle` on [`HostApplicationBuilder`](../libraries/tacacsrs_agent/README.md#host-application-builder). The agent publishes each complete server list, resolves its credential references, and opens upstream connections.

## Starting the daemon

Start the daemon with only the profile flag, and pass every other setting through the environment:

```bash
TACACSD_TLS_CLIENT_CERTIFICATE=/run/certificates/kubelet/pki/kubelet-client-current.pem \
TACACSD_TLS_CA_FILE=/etc/ssl/certs/ca-certificates.crt \
tacacsrs-agentd --kubesonic
```

The daemon reads the environment once at startup. If you change an environment variable, restart the process to apply the change. Changes to server rows and to the contents of mounted credential files apply without a restart.

## Environment variable reference

This section lists every variable that the profile accepts. The tables come from the parser in [`environment.rs`](../libraries/tacacsrs_kubesonic/src/environment.rs) and from the canonical YANG defaults.

### Value rules

The parser applies these rules to all variables:

- Names use the `TACACSD_` prefix followed by uppercase words and underscores. The parser ignores variables outside that prefix.
- An unknown `TACACSD_` name stops startup with `Unknown application input: <name>`.
- A supplied value must not be empty, and it must be valid Unicode.
- Booleans accept only `true` and `false`.
- Numbers use unsigned decimal digits. Socket permissions use octal digits.
- Durations must be greater than zero and fit the platform clock.
- Paths must be absolute.

Error messages name the variable but do not echo its value.

### Source and upstreams

These variables control how the datastore reads ConfigDB and how each mapped server connects:

| Variable | Meaning | Default | Validation |
| --- | --- | --- | --- |
| `TACACSD_CONFIGDB_SOCKET` | Redis Unix socket | `/var/run/redis/redis.sock` | Absolute path |
| `TACACSD_CONFIGDB_DATABASE` | Database for snapshots and notifications | `4` | Unsigned integer |
| `TACACSD_CONFIGDB_CONNECT_TIMEOUT_SECONDS` | Redis connection budget | `5` | Positive |
| `TACACSD_CONFIGDB_COMMAND_TIMEOUT_SECONDS` | Redis command budget | `5` | Positive |
| `TACACSD_CONFIGDB_EMPTY_SERVER_POLICY` | Behavior after a valid read with no servers | `retain` | `retain` or `clear` |
| `TACACSD_CONFIGDB_WATCH_DEBOUNCE_MILLISECONDS` | Quiet period after a notification | `500` | Positive; not greater than the maximum delay |
| `TACACSD_CONFIGDB_WATCH_MAX_DELAY_MILLISECONDS` | Maximum delay during a notification burst | `2000` | Positive |
| `TACACSD_CONFIGDB_WATCH_RETRY_INTERVAL_SECONDS` | Retry interval after a rejected read | `5` | Positive |
| `TACACSD_CONFIGDB_WATCH_RECONCILE_INTERVAL_SECONDS` | Interval between full reads without notifications | `60` | Positive |
| `TACACSD_CONFIG_RETRY_INITIAL_MILLISECONDS` | Initial observation recovery delay | `250` | Positive; not greater than the maximum |
| `TACACSD_CONFIG_RETRY_MAX_MILLISECONDS` | Maximum observation recovery delay | `30000` | Positive |
| `TACACSD_UPSTREAM_CONNECT_TIMEOUT_SECONDS` | Timeout for each mapped server | `5` | `1` to `65535` |
| `TACACSD_UPSTREAM_SINGLE_CONNECTION` | Persistent single-connection mode for each server | `true` | `true` or `false` |
| `TACACSD_UPSTREAM_MAX_CONNECTIONS` | Maximum concurrent pooled connections per server | `4` | `1` to `256` |
| `TACACSD_UPSTREAM_MAX_IN_FLIGHT_PER_CONNECTION` | Hard unanswered wire packet limit per connection | `56` | `1` to `255` |
| `TACACSD_UPSTREAM_CONNECTION_SELECTION` | Pool ranking | `latency-preferred` | `latency-preferred` or `least-outstanding` |
| `TACACSD_UPSTREAM_CONGESTION_CONTROL` | Per-socket window | `active-probing` | `active-probing`, `passive` or `fixed` |
| `TACACSD_TLS_SERVER_NAME` | Shared DNS name for server certificate verification and Server Name Indication (SNI) | Absent | DNS name without a port or wildcard |

If the upstream certificates identify the service by a DNS name while ConfigDB supplies IP addresses, set `TACACSD_TLS_SERVER_NAME` to that DNS name. The profile copies the name into the canonical `domain-name` leaf and enables SNI for every discovered server. ConfigDB still controls the connection addresses, ports, and priority order. Each server must present a certificate with a DNS subject alternative name that covers the name. A change to the setting needs a process restart. Without the setting, the profile verifies each server against its address and sends no SNI.

### Mounted credentials

These variables locate the client identity and the CA trust, and they limit how much the provider reads:

| Variable | Meaning | Default | Validation |
| --- | --- | --- | --- |
| `TACACSD_TLS_CLIENT_CERTIFICATE` | Client certificate chain, PEM or DER | `/run/certificates/kubelet/pki/kubelet-client-current.pem` | Absolute path |
| `TACACSD_TLS_CLIENT_KEY` | Client private key, PEM or DER | The certificate path | Absolute path |
| `TACACSD_TLS_CA_FILE` | PEM CA bundle | `/etc/ssl/certs/ca-certificates.crt` | Absolute path; must exist when set |
| `TACACSD_TLS_CA_DIRECTORY` | OpenSSL-style hashed certificate directory | `/etc/ssl/certs` | Absolute path; must exist when set |
| `TACACSD_TLS_WATCH_DEBOUNCE_MILLISECONDS` | Delay after a credential notification | `200` | Positive |
| `TACACSD_TLS_WATCH_RECONCILE_INTERVAL_SECONDS` | Interval between credential reconciliations | `60` | Positive |
| `TACACSD_TLS_MAX_IDENTITY_BYTES` | Maximum size of each identity file | `1048576` | Positive |
| `TACACSD_TLS_MAX_CA_FILE_BYTES` | Maximum size of each CA file | `4194304` | Positive |
| `TACACSD_TLS_MAX_TRUST_BYTES` | Maximum total DER bytes of distinct CA certificates | `16777216` | Positive |
| `TACACSD_TLS_MAX_DIRECTORY_ENTRIES` | Maximum entries in the CA directory | `4096` | Positive |
| `TACACSD_TLS_MAX_CERTIFICATES` | Maximum distinct CA certificates | `4096` | Positive |

### Certificate revocation

The optional `TACACSD_REVOCATION_` variables set the global `tacacsrs:certificate-revocation` container. The profile copies that container into every ConfigDB snapshot. If no `TACACSD_REVOCATION_` variable is set, the snapshots contain no container, and revocation checks stay disabled. See [certificate revocation](configuration.md#certificate-revocation) for the enforcement modes and the URL pattern syntax.

| Variable | Meaning | Default | Validation |
| --- | --- | --- | --- |
| {yang}`TACACSD_REVOCATION_ENFORCEMENT <tacacsrs:certificate-revocation/enforcement>` | Revocation policy | `disabled` | `disabled`, `hard-fail`, `soft-fail`, or `warn-only` |
| `TACACSD_REVOCATION_SOFT_FAIL_GRACE_SECONDS` | Time after `nextUpdate` during which `soft-fail` accepts a validated CRL | `86400` | Canonical range |
| `TACACSD_REVOCATION_ALLOWED_DISTRIBUTION_POINTS` | Whitespace-separated `http://` URL patterns that the agent can fetch CRLs from | Absent | Not empty; required when enforcement is enabled |
| `TACACSD_REVOCATION_PREFETCH_DISTRIBUTION_POINTS` | Whitespace-separated CRL URLs that the agent fetches at startup and keeps fresh | Absent | Not empty; each URL must match an allowed pattern |
| `TACACSD_REVOCATION_ALLOW_PRIVATE_ADDRESSES` | Allows CRL fetches to RFC 1918 and unique local addresses | `true` | `true` or `false` |
| `TACACSD_REVOCATION_FETCH_TIMEOUT_SECONDS` | Maximum time for one CRL fetch | `5` | Canonical range |
| `TACACSD_REVOCATION_MAX_CRL_BYTES` | Maximum size of one fetched CRL | `16777216` | Canonical range |
| `TACACSD_REVOCATION_CACHE_DIRECTORY` | Directory for the persistent CRL cache | Absent | Absolute path |

The daemon always registers CRL revocation (`revocation::add_crl_revocation`), as described in [certificate revocation](agent.md#certificate-revocation), so these variables need no extra switch. For example, the following settings enable soft-fail checks with one prefetched CRL and a persistent cache:

```bash
TACACSD_REVOCATION_ENFORCEMENT=soft-fail
TACACSD_REVOCATION_ALLOWED_DISTRIBUTION_POINTS="http://**.pki.example.com/** http://crl.example.net/**"
TACACSD_REVOCATION_PREFETCH_DISTRIBUTION_POINTS=http://primary-cdn.pki.example.com/crls/issuing-ca/22/current.crl
TACACSD_REVOCATION_CACHE_DIRECTORY=/var/cache/tacacsrs/crl
```

### Local services and process

The `TACACSD_SERVICES_` variables set the canonical {yang}`tacacsrs:local-services` resource, and the `TACACSD_PROCESS_` and `TACACSD_LOG_` variables control the process. The profile enables both the Client API and the TACACS+ proxy by default. See [canonical listener resource](agent.md#canonical-listener-resource) for the meaning of each listener field.

| Variable | Meaning | Default | Validation |
| --- | --- | --- | --- |
| `TACACSD_SERVICES_CLIENT_API_ENABLED` | Enables the Client API IPC listener | `true` | `true` or `false`; at least one service must stay enabled |
| `TACACSD_SERVICES_CLIENT_API_ENDPOINT` | Client API endpoint | `/run/tacacs/tacacs.sock` | Canonical endpoint rules |
| `TACACSD_SERVICES_TACACS_PROXY_ENABLED` | Enables the raw TACACS+ proxy | `true` | `true` or `false` |
| `TACACSD_SERVICES_TACACS_PROXY_ENDPOINT` | Proxy endpoint | `127.0.0.1:49` | Canonical endpoint rules; must not be set when the proxy is disabled |
| `TACACSD_SERVICES_UNIX_SOCKET_MODE` | Unix socket permissions | `0666` | Octal, `0000` to `0777` |
| `TACACSD_SERVICES_MAX_CONNECTIONS` | Maximum local connections | `512` | Positive |
| `TACACSD_SERVICES_MAX_CLIENT_API_STREAMS` | Maximum Client API streams | `64` | Positive |
| {yang}`TACACSD_SERVICES_CONNECTION_IDLE_TIMEOUT_SECONDS <tacacsrs:local-services/connection-idle-timeout-seconds>` | Seconds a local connection can wait without an active proxy session, pending local reply or Client API stream | `300` | Positive |
| `TACACSD_PROCESS_WORKER_THREADS` | Async worker threads | `1` | Positive |
| `TACACSD_PROCESS_HOST_INTEGRATION` | Host notification mode | `none` | `none`, `auto`, or `systemd` |
| `TACACSD_PROCESS_STATISTICS_FILE` | YANG statistics file | Absent | Absolute path, distinct from protected inputs and listeners |
| `TACACSD_PROCESS_UPSTREAM_WATCHDOG_INTERVAL_SECONDS` | Upstream watchdog interval | Absent (watchdog disabled) | Positive |
| `TACACSD_LOG_FILTER` | Structured JSON log filter, including per-target directives | `info` | Valid `EnvFilter`, not empty |
| `TACACSD_LOG_STYLE` | Compatibility setting accepted at startup; JSON output never uses ANSI color | `auto` | `auto`, `always`, or `never` |

The profile emits compact single-line JSON (`v: 1`), enriches the `device` object from ConfigDB `DEVICE_METADATA|localhost` (`hostname`, `hwsku`, `type`, `deployment_id`, `subtype`) when present, and ignores `RUST_LOG` and `RUST_LOG_STYLE`. The host integration modes behave as described in [host integration](agent.md#host-integration), and the statistics file follows [operational statistics](agent.md#operational-statistics).

### Runtime policy

Each leaf under {yang}`tacacsrs:runtime-policy` maps to a `TACACSD_POLICY_` variable. To form the suffix, replace hyphens and path separators in the relative YANG path with underscores and use uppercase. The profile reads these values at startup. See [runtime policy](agent.md#runtime-policy) for admission and failover behavior.

| Variable | Default |
| --- | --- |
| `TACACSD_POLICY_SHUTDOWN_TIMEOUT_SECONDS` | `30` |
| `TACACSD_POLICY_SOURCE_STALE_TIMEOUT_SECONDS` | `300` |
| `TACACSD_POLICY_CREDENTIAL_STALE_TIMEOUT_SECONDS` | `300` |
| `TACACSD_POLICY_CREDENTIAL_REFRESH_INTERVAL_SECONDS` | `60` |
| `TACACSD_POLICY_FAILOVER_RECOVERY_INTERVAL_SECONDS` | `30` |
| `TACACSD_POLICY_UPSTREAM_CONNECTION_IDLE_TIMEOUT_SECONDS` | `60` |
| `TACACSD_POLICY_MAX_UPSTREAM_PACKETS_PER_SECOND` | `512` |
| {yang}`TACACSD_POLICY_MAX_PACKET_BODY_LENGTH <tacacsrs:runtime-policy/max-packet-body-length>` | `65536` |
| `TACACSD_POLICY_MAX_PROXY_SESSIONS_PER_CONNECTION` | `64` |
| `TACACSD_POLICY_PROXY_FRAME_READ_TIMEOUT_SECONDS` | `15` |
| `TACACSD_POLICY_CLIENT_API_FAILOVER_STRATEGY` | `ordered-safe-retry` |
| `TACACSD_POLICY_TACACS_PROXY_FAILOVER_STRATEGY` | `ordered-safe-retry` |
| `TACACSD_POLICY_CONNECT_PREFLIGHT` | `disabled` |
| `TACACSD_POLICY_CANDIDATE_PREPARATION_TIMEOUT_SECONDS` | `30` |
| `TACACSD_POLICY_CANDIDATE_PREPARATION_MAX_RESOLUTION_REQUESTS` | `256` |
| `TACACSD_POLICY_CANDIDATE_PREPARATION_MAX_RETAINED_MATERIAL_BYTES` | `67108864` |

Both strategies allow the agent to reschedule an initial request that provably never reached the transport. For example, if certificate verification fails during setup, the agent can try another eligible upstream before sending the request. Both strategies require mutual TLS for every KubeSONiC upstream.

The default `ordered-safe-retry` strategy also permits another eligible upstream after a validated `ERROR`. Completed execution on an alternative after that reply can establish the alternative as preferred for the operation. An all-error request leaves preference unchanged. The explicit `deferred-failover` option returns the first validated `ERROR` without trying another server.

Safe retry does not permit replay after uncertain delivery, such as a connection closing before an accounting reply, or after an authentication challenge. A normal denial ends retries. An unexpected shared transport failure moves affected operations to alternatives, while clean idle closure reconnects on demand. Earlier servers receive real recovery trials after `TACACSD_POLICY_FAILOVER_RECOVERY_INTERVAL_SECONDS`.

The same recovery interval bounds aggregate failure evidence and reconnect backoff. A shared connection retires after recent errors or genuine server timeouts across every supported operation type, with at least two types and no intervening completed result. Successful accounting therefore keeps a connection reusable when AuthN and AuthZ return `ERROR` for a local account. Optional watchdog rejections do not count. A later request can make one immediate replacement trial if no healthy alternative remains; subsequent replacements and failed connection attempts observe shared backoff. Last resort can reuse a warm connection but cannot bypass that cold reconnect backoff. See [aggregate failure and last-resort connections](agent.md#aggregate-operation-failure).

`TACACSD_POLICY_UPSTREAM_CONNECTION_IDLE_TIMEOUT_SECONDS` keeps reusable upstream connections warm for 60 seconds after they have no active bindings and no operation prefers their server. Zero evicts unused connections immediately. Reuse starts a fresh idle period after the connection becomes unused again. Preferred connections remain cached. This setting requires upstream single-connect negotiation for socket reuse; dedicated sessions still close their own sockets.

Connect preflight accepts `disabled` or `accounting-watchdog`. The `TACACSD_POLICY_AUTHENTICATION_`, `TACACSD_POLICY_AUTHORIZATION_`, and `TACACSD_POLICY_ACCOUNTING_` families accept these suffixes (`PROMPT_IDLE_TIMEOUT_SECONDS` applies to authentication only):

| Suffix | Authentication default | Authorization default | Accounting default |
| --- | --- | --- | --- |
| `REQUEST_TIMEOUT_SECONDS` | {yang}`30 per turn <tacacsrs:runtime-policy/authentication/request-timeout-seconds>` | {yang}`30 <tacacsrs:runtime-policy/authorization/request-timeout-seconds>` | {yang}`30 <tacacsrs:runtime-policy/accounting/request-timeout-seconds>` |
| `PROMPT_IDLE_TIMEOUT_SECONDS` | {yang}`120 <tacacsrs:runtime-policy/authentication/prompt-idle-timeout-seconds>` | — | — |
| `MAX_BODY_LENGTH` | {yang}`4096 <tacacsrs:runtime-policy/authentication/max-body-length>` | {yang}`16384 <tacacsrs:runtime-policy/authorization/max-body-length>` | {yang}`16384 <tacacsrs:runtime-policy/accounting/max-body-length>` |
| `WEIGHT` | {yang}`4 <tacacsrs:runtime-policy/authentication/weight>` | {yang}`2 <tacacsrs:runtime-policy/authorization/weight>` | {yang}`1 <tacacsrs:runtime-policy/accounting/weight>` |
| `MAX_QUEUED_REQUESTS` | {yang}`256 <tacacsrs:runtime-policy/authentication/max-queued-requests>` | {yang}`256 <tacacsrs:runtime-policy/authorization/max-queued-requests>` | {yang}`256 <tacacsrs:runtime-policy/accounting/max-queued-requests>` |
| `MAX_PACKETS_PER_SECOND` | `128` | `256` | `512` |

`WEIGHT` (`1..=1024`) sets each operation's relative share of the shared scheduler. `MAX_QUEUED_REQUESTS` accepts unsigned 32-bit values and bounds the operation's normal and retry queues together. Zero permits immediate dispatch only. Listener limits are independent.

Redis priority determines server order. A busy preferred pool can spill work to another eligible server without changing that order. If all eligible pools are busy, the request can wait in the global queue. The [dispatch study](scheduling/dispatch.md) explains how retry priority, rate allowance, and server availability interact.

### Loopback registration variables

These variables control the optional ConfigDB writer that [loopback registration](#loopback-registration) describes:

| Variable | Meaning | Default | Validation |
| --- | --- | --- | --- |
| `TACACSD_LOOPBACK_REGISTRATION_ENABLED` | Enables the loopback row writer | `false` | `true` or `false` |
| `TACACSD_LOOPBACK_PRIORITY` | Priority of the registered row | `64` | `1` to `64` |
| `TACACSD_LOOPBACK_RETRY_INTERVAL_SECONDS` | Registration and repair retry interval | `5` | Positive |

If registration is enabled, the proxy must be enabled on `127.0.0.1` with a nonzero port. Otherwise, startup fails.

## Server row mapping

The datastore reads each `TACPLUS_SERVER|<address>` row in one atomic Redis script and maps the rows to canonical YANG servers. Each server uses the row address as its name and host, accepts all server types, and uses TLS server authentication. The datastore applies these rules to each row:

- A row whose address is a loopback is skipped on every port. Loopback addresses include IPv4 and IPv6 loopbacks, IPv4-mapped loopbacks, and the name `localhost`. This rule prevents the agent from forwarding to its own proxy.
- The address must not be empty or have leading or trailing whitespace.
- The key must be a Redis hash.
- `tcp_port` defaults to `49` and must be a decimal number from `1` to `65535`.
- `priority` defaults to `1` and must be a decimal number from `1` to `64`.
- Other fields, such as `passkey` or `timeout`, are ignored.

Servers with a higher priority come first in the failover order. The endpoint text breaks ties. Every server references the same two credential objects: the client identity `kubesonic-client-identity` and the CA trust `kubesonic-server-ca`. The timeout and single-connection mode come from the `TACACSD_UPSTREAM_` variables.

One snapshot accepts at most 4096 rows, keys up to 512 bytes, and `tcp_port` and `priority` values up to 16 bytes. If a row breaks a rule, the daemon rejects the whole snapshot and keeps the last published configuration. The script scans the whole keyspace, so its cost grows with the size of the database. Notifications are debounced, so a burst of writes causes one scan.

The datastore subscribes to `__keyspace@<database>__:TACPLUS_SERVER|*`, so Redis keyspace notifications must be enabled, as described in [enable Redis keyspace notifications](sonic.md#enable-redis-keyspace-notifications). Full reads at the reconcile interval recover missed notifications. For example, this row adds a server on port `449` with priority `2`:

```bash
redis-cli -n 4 HSET 'TACPLUS_SERVER|192.0.2.11' tcp_port 449 priority 2
```

## Mounted credential files

The mounted credential provider supplies the client identity and the CA trust. It reads only the configured paths, and only for the two credential references that the server rows use. The provider never places private key bytes in the canonical configuration.

The client identity consists of a certificate chain and a private key in PEM or DER form. The certificate and the key can share one file, which is the layout of the kubelet client file `kubelet-client-current.pem`. If you leave `TACACSD_TLS_CLIENT_KEY` unset, the provider reads the key from the certificate file. The validity of the identity is the overlap of the validity periods of all certificates in the chain.

The CA trust combines two sources. The CA bundle is a PEM file with one or more certificates. The CA directory is an OpenSSL-style hashed directory; the provider reads only entries named like `012abcde.0` (eight hexadecimal digits, a dot, and a number) and ignores other files. The provider removes duplicate certificates. If you set `TACACSD_TLS_CA_FILE` or `TACACSD_TLS_CA_DIRECTORY` explicitly, that path must exist. A default path can be absent when the other source supplies at least one certificate. Missing explicit paths, invalid PEM data, oversized files, and an empty combined trust set fail closed.

The provider watches the parent directories of the certificate, the key, and the CA bundle, and it watches the CA directory. These watches detect in-place writes, file replacement, symbolic link rotation, and the kubelet volume update, which renames `..data_tmp` to `..data`. A detected change triggers a credential refresh that is independent of ConfigDB notifications. Reconciliation at `TACACSD_TLS_WATCH_RECONCILE_INTERVAL_SECONDS` recovers missed notifications. If a file changes during a read, the read fails and a later refresh tries again.

A rotated credential applies to new upstream handshakes. Existing sessions follow the normal retirement and drain rules. If a replacement is invalid, the agent keeps permitted known-good material, but it does not extend certificate validity or the credential stale timeout.

## Service registrations

The KubeSONiC profile calls `tacacsrs_kubesonic::add_kubesonic` on `HostApplicationBuilder::services`, with required certificate verification and canonical runtime policy from the environment. Registration performs no I/O before startup:

1. `add_kubesonic` registers a `SourceBundle` containing the `kubesonic-configdb` datastore, the observed mounted credential provider, and the bootstrap local services without writing to ConfigDB.
2. When `TACACSD_LOOPBACK_REGISTRATION_ENABLED=true`, `add_kubesonic` also registers `LoopbackRegistrar` as a `HostedService`, registers `application-readiness` in the `kubesonic-registration-readiness` health group, and registers `RegistrationStatus` as the `kubesonic-loopback-registration` check in the `component` health group.

## Health, readiness, and reload

The profile follows the agent rule that an unavailable source is never fatal. If Redis or a credential file is missing at startup, the daemon binds its listeners, reports liveness, and retries with backoff from `TACACSD_CONFIG_RETRY_INITIAL_MILLISECONDS` to `TACACSD_CONFIG_RETRY_MAX_MILLISECONDS`. Readiness requires a published eligible server. If `TACACSD_PROCESS_UPSTREAM_WATCHDOG_INTERVAL_SECONDS` is set, readiness also requires a successful watchdog probe for the current server set. Liveness does not depend on upstream availability. See [health and probes](agent.md#health-and-probes) for the health names and the `tacacsrs-agent-health` exit codes.

Each server row change produces a debounced snapshot. A valid snapshot replaces the server list without a restart and without rebinding the listeners. A rejected snapshot keeps the last published configuration, logs `KubeSONiC ConfigDB snapshot rejected (<reason>); retaining known-good configuration`, and retries after `TACACSD_CONFIGDB_WATCH_RETRY_INTERVAL_SECONDS`. The reason is one of `connection timed out`, `connection failed`, `snapshot timed out`, `upstream row limit exceeded`, `upstream key or field limit exceeded`, `row is not a hash`, `invalid numeric field`, `invalid server configuration`, or `snapshot query failed`. Redis outages and malformed rows count against `TACACSD_POLICY_SOURCE_STALE_TIMEOUT_SECONDS`. A credential refresh does not reset that budget.

### Empty server lists

A valid read can return no servers, for example after an operator deletes all rows. `TACACSD_CONFIGDB_EMPTY_SERVER_POLICY` selects the response:

- With `retain`, the default, the agent keeps the last successfully published server list and stays ready. The typed health diagnostic `RetainedAfterClear` identifies this state. Retention survives Redis reconnects but not a process restart. Without a previously published list, the agent waits for a usable configuration. A confirmed empty read also restores source freshness.
- With `clear`, the agent publishes an empty catalog and withdraws readiness. The process and listeners stay available, and readiness returns when a server row reappears.

Credential expiry stays active while the agent retains a list.

## Loopback registration

The optional registrar publishes the local TACACS+ proxy in ConfigDB as the row `TACPLUS_SERVER|127.0.0.1`. Registration is disabled by default, and the disabled profile never writes to ConfigDB.

Warning: Do not enable registration if an unconditional removal of the loopback row at startup is unacceptable. When enabled, the registrar first deletes any existing `TACPLUS_SERVER|127.0.0.1` row once, which preserves the startup policy of the earlier KubeSONiC add-on.

After the startup cleanup, the registrar waits until its readiness group is healthy and then creates the row atomically, only while the row is absent. The row contains `tcp_port` set to the proxy port and `priority` set to `TACACSD_LOOPBACK_PRIORITY`. If the row disappears later, the registrar recreates it after readiness succeeds. A later readiness loss or upstream error does not remove a registered row. If another writer owns a row with a different Redis type, port, or priority, the registrar leaves that row unchanged. At shutdown, the registrar removes only a row that it created and that still has exactly the registered fields, within the shared shutdown deadline. An interrupted or uncertain Redis write can leave a row for the next startup cleanup.

The `kubesonic-loopback-registration` health check reports the registrar state:

| State | Health | Meaning |
| --- | --- | --- |
| Starting | Degraded | The registrar has not completed a ConfigDB operation. |
| Waiting for readiness | Degraded | The row is absent, and the registrar waits for readiness. |
| Registered | Healthy | The row with the proxy port and priority is present. |
| Unavailable | Unhealthy | The latest ConfigDB operation failed. |
| Conflict | Unhealthy | Another writer owns a row with a different type, port, or priority. |

The check appears in `AgentHealth.Details`.

## Deployment example

The end-to-end test [`test_kubesonic.py`](../tests/e2e/test_kubesonic.py) runs the profile against an isolated Redis server and test PKI. The following command uses the same inputs with production paths. It reads servers from the SONiC Redis socket, uses a separate key file and an explicit CA bundle, writes statistics, and enables loopback registration:

```bash
env \
    TACACSD_CONFIGDB_SOCKET=/var/run/redis/redis.sock \
    TACACSD_TLS_CLIENT_CERTIFICATE=/etc/tacacsrs/client.pem \
    TACACSD_TLS_CLIENT_KEY=/etc/tacacsrs/client.key \
    TACACSD_TLS_CA_FILE=/etc/tacacsrs/ca.pem \
    TACACSD_PROCESS_STATISTICS_FILE=/run/tacacs/statistics.json \
    TACACSD_LOOPBACK_REGISTRATION_ENABLED=true \
    TACACSD_LOG_STYLE=never \
    tacacsrs-agentd --kubesonic
```

The container image in [`containers/tacacsrs-agentd`](../containers/tacacsrs-agentd/Dockerfile) uses `tacacsrs-agentd` as its entrypoint and `--sonic` as its default arguments. To run the KubeSONiC profile in that image, pass `--kubesonic` as the only container argument and set the `TACACSD_` variables in the container environment. The container needs the Redis socket, the credential files at the configured paths, and the directory of the Client API socket. Host networking avoids the bridge NAT problems that [why host networking is recommended on SONiC](sonic.md#why-host-networking-is-recommended-on-sonic) describes.

Use the packaged probe for exec health checks:

```bash
tacacsrs-agent-health --endpoint /run/tacacs/tacacs.sock --check readiness --timeout-seconds 2
```

The daemon handles SIGTERM by draining its listeners within `TACACSD_POLICY_SHUTDOWN_TIMEOUT_SECONDS`, and then exits.

## Troubleshooting

Start with the health state and the log. These checks cover the most common problems:

- If the process exits at startup with a `TACACSD_` message, an environment value is invalid or unknown. The message names the variable.
- If liveness passes but readiness fails, check that Redis is reachable at `TACACSD_CONFIGDB_SOCKET`, that at least one non-loopback `TACPLUS_SERVER` row exists, and that the credential files are valid. Look for `KubeSONiC ConfigDB snapshot rejected` in the log.
- If row changes apply only after a delay of about one reconcile interval, check that Redis keyspace notifications are enabled.
- If the log shows `Mounted credential notifications are unavailable`, the provider still reconciles at `TACACSD_TLS_WATCH_RECONCILE_INTERVAL_SECONDS`.
- If `kubesonic-loopback-registration` is unhealthy, inspect `TACPLUS_SERVER|127.0.0.1` with `redis-cli -n 4 HGETALL 'TACPLUS_SERVER|127.0.0.1'`.

For more diagnostic guidance, see [Errors and debug](errors.md).
