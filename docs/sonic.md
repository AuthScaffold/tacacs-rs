# SONiC

This chapter explains how TACACS-rs runs on a SONiC switch, where `tacacsrs-agentd` reads its TACACS+ configuration from CONFIG_DB and serves local clients. It starts with the roles of the components on the switch and the ConfigDB integration, including the schema mapping. It then explains how to run the daemon on SONiC, how the daemon handles startup and supervision, hot reload, and secrets, and which operational commands help you inspect it. Later sections cover the systemd unit, the Bash command authorization plugin, the Docker container, building for SONiC, and a local Redis smoke test. For Kubernetes-managed switches with mounted client certificates, see [KubeSONiC](kubesonic.md).

The diagram shows the SONiC deployment. The daemon reads the TACPLUS tables from CONFIG_DB. Legacy clients such as `pam_tacplus` and `audisp-tacplus` send classic TACACS+ to the loopback proxy that `TACPLUS_AGENT|global` configures. The Bash plugin and `tacon` use the Client API IPC socket. The daemon forwards requests to the upstream servers over TLS 1.3 for `TACPLUS_SERVER_TLS` rows, or over TCP with a shared secret for compatibility `TACPLUS_SERVER` rows.

```mermaid
flowchart LR
    configdb[("CONFIG_DB (Redis DB 4)")] -- "TACPLUS tables and keyspace notifications" --> agentd
    legacy["pam_tacplus and audisp-tacplus"] -- "TACACS+ over loopback TCP" --> proxy
    bash["tacacsrs-bash-plugin"] -- "IPC" --> api
    tacon["tacon"] -- "IPC" --> api
    subgraph agentd["tacacsrs-agentd"]
        proxy["TACACS+ proxy"]
        api["Client API socket"]
    end
    agentd -- "TACACS+ over TLS 1.3 or TCP" --> upstream["Upstream TACACS+ servers"]
```

## Component roles on a SONiC switch

- `tacacsrs-agentd`: long-running daemon that owns upstream TACACS+ connections and local IPC.
- `tacon`: operator CLI for ad-hoc requests and debugging.
- `tacacsrs-bash-plugin`: shared library loaded by patched bash for per-command authorization through `tacacsrs-agentd`.

## ConfigDB integration

`tacacsrs-agentd` can run as a native SONiC service. It sources its TACACS+ configuration from SONiC's Redis-backed Configuration Database (CONFIG_DB, database index `4`) and reacts to ConfigDB changes through Redis keyspace notifications. This section covers how the daemon reads ConfigDB. [Building for SONiC](#building-for-sonic) covers binaries and container images, and [Running as a Docker container](#running-as-a-docker-container) covers the container deployment.

### Architecture

The agent does not depend directly on Redis. The `tacacsrs_config::source::ConfigDatastore` trait abstracts configuration sources, and the SONiC bridge (`tacacsrs-sonic::SonicConfigDb`) is one concrete backend. Any future vendor datastore (for example a different NOS, a YAML configuration service, or a remote management plane) can be plugged in by implementing the same trait.

```text
+-----------------------+        +----------------------------+
|  tacacsrs-agentd      | -----> |  ConfigDatastore (trait)   |
+-----------------------+        +----------------------------+
                                            |
                       +--------------------+----------------------+
                       |                                           |
              +------------------+                   +-----------------------+
              | CliFileDatastore |                   | SonicConfigDb         |
              |  (file / CLI)    |                   |  (Redis CONFIG_DB)    |
              +------------------+                   +-----------------------+
```

`tacacsrs_config::source::CliFileDatastore` handles file-based and CLI-based configuration. CLI-only input returns one snapshot. Watched YANG, certificate, and key files emit change events. `SonicConfigDb` reads `TACPLUS|global`, `TACPLUS_AGENT|*` and the server tables selected by `transport_mode` in one atomic Redis operation. When available, it reads `DEVICE_METADATA|localhost` (`hostname`, `hwsku`, `type`, `deployment_id`, `subtype`) to enrich structured JSON log events with switch inventory metadata. It emits change events when a watched key changes, subject to the configured debounce window.

### ConfigDB schema mapping

The bridge maps SONiC's existing TACACS+ tables onto the `ietf-system-tacacs-plus` YANG model used by the rest of the workspace.

```text
TACPLUS|global
    auth_type   "pap"             # logged only; no PAM-style selector yet
    timeout     "5"               # default per-server timeout
    passkey     "shared-secret"   # default shared secret
    src_intf    "Management0"     # default source interface

TACPLUS_SERVER|192.0.2.10
    priority           "64"       # higher = preferred; range is 1..64
    tcp_port           "49"
    timeout            "10"       # overrides TACPLUS|global.timeout
    passkey            "..."      # overrides TACPLUS|global.passkey
```

Each `TACPLUS_SERVER` row becomes one `TacacsPlusServer` in the YANG configuration. Per-server fields fall back to the matching `TACPLUS|global` field when absent. SONiC `priority` values are in the range `1..64`. Higher numbers are preferred and therefore appear earlier in the daemon's failover order. The synthesized YANG `name` for each server is `sonic-server-<address>`.

#### Compatibility extension keys

Compatibility rows accept these project extension keys:

| Key                 | YANG field         | Notes |
|---------------------|--------------------|-------|
| `single_connection` | `single-connection`| Boolean |
| `vrf`               | `vrf-instance`     | Canonical SONiC key. `mgmt` selects that VRF. `default` or empty selects no VRF. |
| `vrf_name`          | `vrf-instance`     | Extension alias. Supports other Linux VRF names. |
| `src_ip`            | `source-ip`        | Mutually exclusive with `src_intf` |
| `src_intf`          | `source-interface` | Falls back to the global `TACPLUS` row |
| `egress_intf`       | `tacacsrs:egress-interface` | Forces Linux egress through this device. Supports a global default. |
| `binding_policy`    | `tacacsrs:binding-policy` | `best-effort` (default) or `strict`. Supports a global default. |
| `server_type`       | `server-type`      | Defaults to `all` |

The mapper preserves these controls in canonical YANG. Linux applies them during each connection. `src_intf` derives a source address. It does not force egress. For management egress without a fixed source IP, set `egress_intf` to the Linux device name. Omit `src_ip` and `src_intf` for kernel source selection. An interface in a VRF automatically selects that VRF. An explicit VRF selection must match the VRF of each requested interface. `vrf_name` also normalizes `default` and empty values to no VRF. If both VRF keys exist, their normalized selections must match. Conflicting selections reject the snapshot. The canonical `vrf` key follows the [upstream SONiC TACACS+ model](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-system-tacacs.yang). `config tacacs add --use-mgmt-vrf` writes `vrf=mgmt`. See [local TCP binding](configuration.md#local-tcp-binding) for fallback scope and deployment requirements.

The bridge tolerates unknown compatibility fields and logs their names. It does not log their values. Compatibility rows reject `use_tls`, `domain_name`, and `sni_enabled`. Put TLS configuration in `TACPLUS_SERVER_TLS`.

#### TLS credentials and transport selection

Set `transport_mode` in `TACPLUS_AGENT|global` to `tls`, `tcp`, or `both`. The agent parses and checks for duplicate servers only in the selected tables. With `tls`, an outage cannot send requests to a staged TCP row. Each `TACPLUS_SERVER_TLS|<addr>` row selects exactly one credential layout. Replace the entire row atomically when changing layouts so that obsolete fields cannot remain in Redis.

| Layout | Required fields |
| --- | --- |
| mTLS profile | `tls_profile_id` names a directory containing `ca-bundle.pem`, `cert.pem` and `key.pem` under `/etc/sonic/ssl-certs/`. |
| Separate mTLS files | `tls_ca_certificate`, `tls_client_certificate` and `tls_client_private_key` contain absolute paths. |
| Combined client PEM | `tls_ca_certificate` and `tls_client_pem` contain absolute paths. The client file contains the leaf, intermediates in issuer order and exactly one matching private key. |
| External PSK | `psk_identity` (1–255 bytes) and `psk_secret_ref` (profile ID) select the external identity and `psk.bin`. |

Use only ASCII letters, digits, dots, underscores and hyphens for mTLS profile IDs. Exclude `.`, `..` and `gnxi`. EPSK IDs must start with a letter or digit, exclude dots and `gnxi`, and contain at most 64 characters. Provision `psk.bin` with 16–4096 raw bytes. The agent no longer reads flat EPSK objects.

Provision credential directories as `root:ssl-certs` with mode `0750` and regular files as `root:ssl-certs` with mode `0640`. Use single-link files and avoid symlinks. By default, explicit files must also reside under `/etc/sonic/ssl-certs`. To authorize another dedicated credential tree, use `sudo systemctl edit tacacsrs-agentd.service` to add a vendor drop-in:

```ini
[Service]
ExecStart=
ExecStart=/usr/sbin/tacacsrs-agentd --sonic --host-integration systemd -vv --sonic-credential-root /etc/credentials
```

Repeat `--sonic-credential-root` for additional directories. The option applies only to explicit files. Reload systemd and restart the service during a maintenance window to change the allowlist. Replacing files within an approved directory triggers credential revalidation without a restart.

The following fields control the TLS connection. Use `psk_*` options only with EPSK.

| Key | Requirement |
|-----|-------------|
| `priority` | Optional value from `1` through `64`; default `1` |
| `tcp_port` | Optional TLS port; default `300` |
| `timeout` | Optional timeout from `1` through `60` seconds; default `5` |
| `domain_name` | Expected server DNS identity for mTLS and optional SNI name |
| `sni_enabled` | Optional boolean; requires `domain_name` when true |
| `single_connection` | Optional boolean; default false |
| `psk_hash` | `sha-256` or `sha-384`; default `sha-256` |
| `psk_key_exchange` | `psk-dhe` or `psk-only`; default `psk-dhe` |
| `psk_key_exchange_groups` | Optional colon-separated groups for `psk-dhe` |
| `vrf`, `vrf_name`, `src_ip`, `src_intf`, `egress_intf`, `binding_policy` | Same local binding semantics and VRF conflict rules as compatibility rows |

The client accepts a connection only when the negotiated PSK key exchange matches `psk_key_exchange`. A `psk-only` row rejects a peer-selected DHE exchange, even if the native TLS handshake succeeds. Both modes reject certificate-authenticated fallback before sending TACACS+ data. The ClientHello can still advertise both modes, so a PSK-only peer must select no-DHE exchange.

The omitted TLS port now defaults to 300, as specified by RFC 9887 and the pinned YANG module. This replaces the previous SONiC TLS default of 449. An explicit `tcp_port` remains unchanged. Compatibility server rows and the local forwarder still default to legacy TCP port 49.

`TACPLUS_AGENT|global` maps listener settings to {yang}`tacacsrs:local-services`. SONiC enables the proxy by default and requires a loopback `local_listen_address`. The `local_listen_port` defaults to `49`. Together these fields supply the {yang}`proxy endpoint <tacacsrs:local-services/tacacs-proxy-endpoint>`. Set `proxy_credential_source` to `none` (default) or `global` to use the `TACPLUS|global` passkey. The Client API defaults to `/run/tacacs/tacacs.sock` with {yang}`unix_socket_mode <tacacsrs:local-services/unix-socket-mode>` set to `0660`. Other-user permissions are rejected.

{yang}`connection_idle_timeout_seconds <tacacsrs:local-services/connection-idle-timeout-seconds>` controls how long an unused local connection stays open. An authentication session waiting for user input remains active. Use {yang}`upstream_connection_idle_timeout_seconds <tacacsrs:runtime-policy/upstream-connection-idle-timeout-seconds>` separately for connections to TACACS+ servers.

`TACPLUS_AGENT|certificate_revocation` maps to {yang}`tacacsrs:certificate-revocation`. For mTLS, configure at least one {yang}`allowed_distribution_point <tacacsrs:certificate-revocation/allowed-distribution-point>`. SONiC defaults {yang}`enforcement <tacacsrs:certificate-revocation/enforcement>` to `hard-fail` and rejects `disabled`.

### Runtime policy in CONFIG_DB

The agent reads the complete {yang}`tacacsrs:runtime-policy` resource from `TACPLUS_AGENT`. Use underscores in Redis field names and retain the hyphens in enumeration values. All policy fields are optional. Removing a field restores its YANG default on the next accepted snapshot. Removing an operation row restores all defaults for that operation.

The following fields belong to `TACPLUS_AGENT|global`. They apply alongside the required `transport_mode` and listener settings.

| Setting | Redis fields and YANG definitions |
| --- | --- |
| Failover | {yang}`client_api_failover_strategy <tacacsrs:runtime-policy/client-api-failover-strategy>`, {yang}`tacacs_proxy_failover_strategy <tacacsrs:runtime-policy/tacacs-proxy-failover-strategy>`, {yang}`failover_recovery_interval_seconds <tacacsrs:runtime-policy/failover-recovery-interval-seconds>` |
| Upstream connections | {yang}`upstream_connection_idle_timeout_seconds <tacacsrs:runtime-policy/upstream-connection-idle-timeout-seconds>`, {yang}`connect_preflight <tacacsrs:runtime-policy/connect-preflight>` |
| Rate and packet limits | {yang}`max_upstream_packets_per_second <tacacsrs:runtime-policy/max-upstream-packets-per-second>`, {yang}`max_packet_body_length <tacacsrs:runtime-policy/max-packet-body-length>` |
| Proxy sessions | {yang}`max_proxy_sessions_per_connection <tacacsrs:runtime-policy/max-proxy-sessions-per-connection>`, {yang}`proxy_frame_read_timeout_seconds <tacacsrs:runtime-policy/proxy-frame-read-timeout-seconds>` |
| Configuration and credential freshness | {yang}`source_stale_timeout_seconds <tacacsrs:runtime-policy/source-stale-timeout-seconds>`, {yang}`credential_stale_timeout_seconds <tacacsrs:runtime-policy/credential-stale-timeout-seconds>`, {yang}`credential_refresh_interval_seconds <tacacsrs:runtime-policy/credential-refresh-interval-seconds>` |
| Graceful shutdown | {yang}`shutdown_timeout_seconds <tacacsrs:runtime-policy/shutdown-timeout-seconds>` |

Use `TACPLUS_AGENT|authentication`, `TACPLUS_AGENT|authorization` and `TACPLUS_AGENT|accounting` for independent operation limits. Follow the link for the relevant operation to check its default. Each `max_body_length` must fit within `max_packet_body_length`, including when the operation uses its default.

| Redis field | Authentication | Authorization | Accounting |
| --- | --- | --- | --- |
| `request_timeout_seconds` | {yang}`Timeout per turn <tacacsrs:runtime-policy/authentication/request-timeout-seconds>` | {yang}`Timeout <tacacsrs:runtime-policy/authorization/request-timeout-seconds>` | {yang}`Timeout <tacacsrs:runtime-policy/accounting/request-timeout-seconds>` |
| `prompt_idle_timeout_seconds` | {yang}`Prompt timeout <tacacsrs:runtime-policy/authentication/prompt-idle-timeout-seconds>` | Not applicable | Not applicable |
| `max_body_length` | {yang}`Body size <tacacsrs:runtime-policy/authentication/max-body-length>` | {yang}`Body size <tacacsrs:runtime-policy/authorization/max-body-length>` | {yang}`Body size <tacacsrs:runtime-policy/accounting/max-body-length>` |
| `max_in_flight_requests` | {yang}`Concurrency <tacacsrs:runtime-policy/authentication/max-in-flight-requests>` | {yang}`Concurrency <tacacsrs:runtime-policy/authorization/max-in-flight-requests>` | {yang}`Concurrency <tacacsrs:runtime-policy/accounting/max-in-flight-requests>` |
| `max_queued_requests` | {yang}`Queue size <tacacsrs:runtime-policy/authentication/max-queued-requests>` | {yang}`Queue size <tacacsrs:runtime-policy/authorization/max-queued-requests>` | {yang}`Queue size <tacacsrs:runtime-policy/accounting/max-queued-requests>` |
| `max_packets_per_second` | {yang}`Rate <tacacsrs:runtime-policy/authentication/max-packets-per-second>` | {yang}`Rate <tacacsrs:runtime-policy/authorization/max-packets-per-second>` | {yang}`Rate <tacacsrs:runtime-policy/accounting/max-packets-per-second>` |

`TACPLUS_AGENT|candidate_preparation` limits preparation of a new configuration through {yang}`timeout_seconds <tacacsrs:runtime-policy/candidate-preparation/timeout-seconds>`, {yang}`max_resolution_requests <tacacsrs:runtime-policy/candidate-preparation/max-resolution-requests>` and {yang}`max_retained_material_bytes <tacacsrs:runtime-policy/candidate-preparation/max-retained-material-bytes>`.

The agent validates all rows together. An invalid update leaves the previously accepted policy in effect. For example, to allow authorization request bodies up to 32768 bytes with the default packet limit, set `max_body_length` on `TACPLUS_AGENT|authorization`. Other operations retain their existing limits.

SONiC mode rejects `--runtime-policy` and unknown agent rows or fields. Process settings such as `--worker-threads` remain startup options outside YANG. There is no `TACPLUS_AGENT|process` row. See [runtime policy](agent.md#runtime-policy) for details about admission and retry behavior.

## Running on SONiC

### Enable Redis keyspace notifications

Hot reload requires Redis keyspace notifications to be turned on for the ConfigDB instance. On SONiC, run once (and persist via `/etc/redis/redis.conf` in your image build):

```bash
redis-cli -n 4 CONFIG SET notify-keyspace-events KEA
```

`KEA` enables `K`eyspace events, `E`vent expiration, and `A`ll command classes. The bridge subscribes to `__keyspace@4__:TACPLUS*`.

### Configure the local forwarder

On a test switch with the `aaa-east` profile provisioned, configure the allowed CRL distribution points and TLS server before selecting TLS. Substitute the actual server address, DNS identity and distribution points. These Redis commands assume empty rows. Keep `use_agent=false` while verifying the service so that a host integration implementing the HLD continues to route existing clients directly.

```bash
redis-cli -n 4 HSET 'TACPLUS_AGENT|certificate_revocation' \
    enforcement hard-fail allowed_distribution_point@ 'http://pki.example.net/crl/*'
redis-cli -n 4 HSET 'TACPLUS_SERVER_TLS|192.0.2.30' \
    tls_profile_id aaa-east domain_name aaa.example.net sni_enabled true priority 60
redis-cli -n 4 HSET 'TACPLUS_AGENT|global' \
    enabled true use_agent false transport_mode tls local_listen_address 127.0.0.1
```

### Install the systemd unit

Follow the [Debian package instructions](install.md) to install the [SONiC service](sonic/tacacsrs-agentd.service). Before starting it, check for a local unit in `/etc/systemd/system` that takes precedence over the package. Preserve any required custom settings as drop-ins and verify the effective command before continuing.

```bash
systemctl show -p FragmentPath tacacsrs-agentd.service
systemctl cat tacacsrs-agentd.service
sudo systemctl start tacacsrs-agentd.service
sudo tacacsrs-agent-health --endpoint /run/tacacs/tacacs.sock --check readiness
```

Check a test transaction and the upstream server's authenticated client identity before redirecting traffic. A successful systemd start confirms listener startup. It does not verify the upstream TLS handshake.

### Register in the SONiC `FEATURE` table

[`sonic/feature_table.json`](sonic/feature_table.json) is a sample row that exposes the agent through SONiC's standard `config feature` CLI:

```bash
sonic-cfggen -j docs/sonic/feature_table.json --write-to-db
config save -y
config feature state tacacsrs-agentd enabled
```

### Start the daemon manually (for development)

```bash
sudo /usr/local/bin/tacacsrs-agentd \
    --sonic \
    --listen-endpoint /run/tacacs/tacacs.sock \
    -vv
```

You can override the Redis URL or database index for staging/testing environments:

```bash
tacacsrs-agentd --sonic \
    --sonic-redis-url redis://127.0.0.1:6379 \
    --sonic-redis-db 4
```

## Startup and supervision

The daemon starts the Client API and health service while it waits for Redis. The proxy stays pending until a valid snapshot supplies its endpoint. A missing or invalid `TACPLUS_AGENT|global` rejects the snapshot. Use `tacacs_proxy_enabled` and `client_api_enabled` to select the listeners.

The agent resolves and validates all selected servers before publishing a configuration. A missing credential prevents partial activation. `credential_refresh_interval_seconds` defaults to 60 seconds and `credential_stale_timeout_seconds` defaults to 300 seconds.

When Redis and every referenced credential become available, the same process applies the first complete snapshot and becomes ready. Subscription failures and ended streams trigger a fresh load before resubscription. Invalid ConfigDB or credential candidates leave the previous known-good runtime configuration active and mark health degraded. The reload-safe provider reopens the root for each candidate. This lets a credential mount that appears after startup, or an explicitly replaced provider root, recover without a process restart.

The daemon validates forwarder changes against the same complete ConfigDB snapshot as live upstream changes. Server and credential updates continue to apply.

A change to the proxy endpoint moves the listener at runtime. The proxy binds the new endpoint first, and then stops the old endpoint and drains its connections. If the two endpoints use the same port, the proxy stops the old endpoint first. To disable the proxy, set `tacacs_proxy_enabled=false` and omit the proxy address, port and credential source.

## Hot reload behavior

When a TACPLUS-prefixed key changes in CONFIG_DB, the runtime:

1. Coalesces additional changes that arrive within a short debounce window.
2. Tries to read and validate the global settings, agent settings and selected server tables up to three times.
3. If validation fails, emits `CandidateRejected` and keeps the active server set.
4. Emits `Changed` when the server configuration, local services or runtime policy changes.
5. Includes the `tacacsrs:local-services` and `tacacsrs:runtime-policy` resources from the same snapshot.
6. Filters proxy self-loops against the new local services, and atomically applies a valid changed server set.
7. Publishes the new local services after the server set. The proxy listener binds the new endpoint before it stops the old endpoint. If the two endpoints use the same port, the listener stops the old endpoint first.

Loop validation checks every DNS answer when the upstream port matches the proxy port. Lookup failure, empty answers, unspecified destinations, and timeout reject the candidate while the previous runtime generation remains active. The lookup deadline uses the canonical server timeout. Wildcard listeners also check current interface addresses. IPv4-mapped addresses compare as IPv4, and IPv6 wildcard checks conservatively include dual-stack binding.

The agent supplements this publication-time snapshot with a live connection guard. The guard checks each resolved destination before TCP connect and the resulting socket before TLS or TACACS+ traffic. It uses actual listener ports, refreshed interface addresses, and connected socket addresses. DNS changes after publication cannot bypass the connection check. Unbound or closed TCP proxies block new upstream connections. Listener shutdown and task cancellation retire the guard registration.

A forwarder-only change does not replace the server set. It changes only the local services. After a rejected reload, the datastore waits for the next ConfigDB notification.

If the new endpoint cannot bind, the old endpoint continues to serve. The listener tries the bind again after 1 s, and doubles the delay up to 30 s.

After listener startup, invalid server candidates leave the previous known-good configuration active and mark runtime health stale or degraded. A valid snapshot satisfies the configuration part of startup. Readiness also requires at least one eligible server. Subscription setup errors and ended streams mark the snapshot stale, trigger a fresh load, and resubscribe without exiting.

## Secret handling

The agent cannot resolve encrypted SONiC passkeys. If the selected passkey has `key_encrypt=true`, the agent rejects the configuration. A TCP server uses the flag from the row that supplies its passkey. A per-server passkey overrides the global passkey, and `proxy_credential_source=global` always selects the global passkey. TLS upstreams never use either passkey.

## Operational commands

```bash
# Inspect what the bridge will see.
redis-cli -n 4 HGETALL TACPLUS\|global
redis-cli -n 4 KEYS 'TACPLUS_SERVER|*'

# Tail change notifications the bridge subscribes to.
redis-cli -n 4 PSUBSCRIBE '__keyspace@4__:TACPLUS*'

# Drive the daemon's logs.
journalctl -u tacacsrs-agentd.service -f
```

## systemd interaction

The [packaged unit](sonic/tacacsrs-agentd.service) uses `Type=notify` and starts after the database and network targets. If `shutdown_timeout_seconds` exceeds the default 30 seconds, increase `TimeoutStopSec` in a drop-in to allow the requested drain plus cleanup time. The packaged stop timeout is 45 seconds.

Enable it before testing any wrapper or plugin flow:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tacacsrs-agentd
```

## Bash command authorization plugin

Install the plugin to:

```text
/usr/lib/x86_64-linux-gnu/security/tacacsrs_bash_plugin.so
```

Reference that path from `/etc/bash_plugins.conf`:

```text
plugin=/usr/lib/x86_64-linux-gnu/security/tacacsrs_bash_plugin.so
```

The plugin adds per-command authorization to interactive Bash sessions. SONiC builds Bash with a plugin patch (`src/bash/patches/0001-Add-plugin-support-to-bash.patch`). Patched Bash loads each shared object that `/etc/bash_plugins.conf` lists and calls the plugin before it runs a command. `tacacsrs-bash-plugin` implements this ABI directly. It sends each authorization request to `tacacsrs-agentd` over the Client API IPC socket, and the daemon owns server selection, failover, transport security, and the TACACS+ protocol. The plugin supports Linux GNU targets only. The [`tacacsrs-bash-plugin` README](../libraries/tacacsrs_bash_plugin/README.md) contains build and VM smoke test instructions.

### How the plugin authorizes a command

The shared object exports the three symbols that patched Bash loads: `plugin_init`, `plugin_uninit`, and `on_shell_execve`. `plugin_init` reads the configuration file. Bash calls `on_shell_execve` with the user, the shell level, the command, and the argument vector before it calls `execve`. The plugin then makes these decisions in order:

1. If the shell level is greater than `2`, the plugin allows the command without a check.
2. The plugin reloads the configuration file if its modification time changed. If `tacacs_authorization` is not enabled, the plugin allows the command.
3. The plugin resolves the user name. If Bash supplies no name, the plugin looks up the real user ID and then the effective user ID, and uses `UNKNOWN` if both lookups fail. The plugin allows commands for local users without a request. A user is remote when the GECOS field of its password entry starts with `remote_user`, which matches the SONiC `bash_tacplus` policy. The plugin treats `UNKNOWN` as remote.
4. For a remote user, the plugin sends a TACACS+ authorization request through the agent and applies the result.

The request uses privilege level 15, the ASCII authentication context, the terminal of the first standard file descriptor that is a TTY as the port, and the first token of `SSH_CONNECTION` or `SSH_CLIENT_IPADDR_PORT` as the remote address. If no terminal or remote address is available, the plugin sends `UNK`. The request carries these arguments:

- `task_id=<process ID>` (mandatory)
- `protocol=ssh`
- `service=shell`
- `cmd=<command>`
- One `cmd-arg=<argument>` for each argument after the command name, truncated to 247 characters

The plugin allows the command only when the response status is `PASS_ADD` or `PASS_REPL`, all returned arguments are valid, and no returned argument is mandatory. The plugin cannot apply changed arguments, so any other response denies the command. On denial, the plugin prints `TACACS+ denied <command> with the given arguments. The command will not run.` and Bash does not run the command.

### Plugin configuration

By default, the plugin reads `/etc/tacplus_nss.conf`, the existing SONiC TACACS+ configuration file. Set `TACACSRS_BASH_PLUGIN_CONFIG` to read another file. The parser splits lines on whitespace and commas, skips blank lines and lines that start with `#`, and ignores unknown tokens, so the file can keep settings for other SONiC TACACS+ components. A token enables a setting when it appears alone or as `name=on`, `name=yes`, `name=true`, or `name=1`.

| Token | Effect |
| --- | --- |
| `tacacs_authorization` | Enables per-command authorization through `tacacsrs-agentd`. Without this token, the plugin allows all commands and sends no request. |
| `local_authorization` | Allows commands when the agent or the TACACS+ path is unavailable. Without this token, an unavailable path blocks the command. |
| `debug` | Enables diagnostics on stderr and syslog. |
| `ipc_endpoint=<endpoint>` | Sets the agent IPC endpoint: a Unix socket path on SONiC, or a loopback `host:port` value for developer tests. |

The plugin selects the IPC endpoint from the first available source in this order:

1. `ipc_endpoint` in the plugin configuration file
2. The `TACACSRS_AGENT_ENDPOINT` environment variable
3. An `ipc_endpoint=` line in `/etc/tacacsrs-agentd/config.ini`
4. The built-in default `/run/tacacs/tacacs.sock`

If the configuration file is missing or unreadable, the plugin behaves as if the file defines no tokens. Per-command authorization is then disabled.

### Failure behavior

The plugin separates a denial from an unavailable authorization path. These conditions make the path unavailable:

- The plugin cannot start its internal IPC runtime.
- The configured endpoint is invalid.
- The plugin cannot connect to the agent, or the agent returns an error for the request.

If the path is unavailable and `local_authorization` is enabled, the plugin allows the command. If `local_authorization` is not enabled, the plugin prints `TACACS+ did not authorize <command> with the given arguments. The command will not run.` and Bash does not run the command. If the plugin cannot build a valid request, for example because a field exceeds the protocol length limit, the plugin denies the command without IPC and without local fallback. The plugin itself sets no IPC timeout. The agent applies its [runtime policy](agent.md#runtime-policy) request timeouts and failover rules to the upstream request.

### Logging

The plugin logs only when `debug` is enabled. Each message goes to stderr with the prefix `TACACS+: ` and to syslog at the `LOG_DEBUG` level. The messages record the loaded flags, the selected endpoint and its source, the command name, the user, the terminal, the remote address, the argument count, the response status, and the decision. The messages do not include the command arguments.

### Security notes

Review these properties before you enable the plugin on a switch:

- The plugin fails open in several cases by design: when the configuration file is missing, for local users, for shell levels greater than `2`, and, with `local_authorization`, when the agent is unavailable. Keep `tacacs_authorization` in the configuration file, and enable `local_authorization` only if local fallback is acceptable.
- The plugin runs inside the shell process of each user, so each remote user needs permission to connect to the Client API socket. The socket permissions come from the listener configuration; see [IPC listener](agent.md#ipc-listener).
- The plugin holds no TACACS+ secrets. The agent owns upstream credentials and transport security.
- The plugin uses `unsafe` code only at the C ABI boundary, for C string and argument vector copies, password database lookups, terminal lookups, and syslog. The source documents the safety reasoning for each block.

## Running as a Docker container

`tacacsrs-agentd` can run on SONiC as a container while reading TACACS+ configuration directly from SONiC CONFIG_DB. This is useful for development, image validation, and deployment experiments before packaging the agent as a native SONiC service.

Build the image locally from the pinned release source:

```bash
make -C containers/tacacsrs-agentd build
```

This command loads `tacacsrs/tacacsrs-agentd:dev` into local Docker. TACACS-RS does not publish product images. The local `dev` image tag does not identify an immutable source revision. For build-version overrides, see [Building for SONiC](#building-for-sonic). For CONFIG_DB schema mapping, Redis notification behavior, and local Redis smoke tests, see [SONiC ConfigDB Integration](#configdb-integration).

The container needs access to the SONiC Redis socket and to the same outbound network path that the host uses to reach upstream TACACS+ servers. On SONiC, the built-in service containers commonly use Docker host networking, and that is the recommended mode for this agent.

### Configure the local forwarder

Before you start the container, add the required proxy listener row to CONFIG_DB:

```bash
redis-cli -n 4 HSET 'TACPLUS_AGENT|global' \
    transport_mode tcp local_listen_address 127.0.0.1 local_listen_port 49
```

The Client API and the health service bind at once. The proxy listener reports `pending` until the daemon reads a valid snapshot, and then binds to its endpoint.

### Run the container

```bash
docker run --rm --network host \
    -v /var/run/redis/redis.sock:/var/run/redis/redis.sock \
    -v /run/tacacs:/run/tacacs \
    -p 127.0.0.1:49:49 \
    tacacsrs/tacacsrs-agentd:dev \
    --sonic \
    --host-integration none \
    -vv
```

The flags mean:

| Item | Purpose |
|------|---------|
| `--network host` | Share the SONiC host network namespace. Outbound TACACS+ connections use the host route table instead of Docker bridge NAT. |
| `-v /var/run/redis/redis.sock:/var/run/redis/redis.sock` | Let the agent read SONiC CONFIG_DB through the Redis Unix domain socket. |
| `-p 127.0.0.1:49:49` | Harmless with host networking, but ignored by Docker because there is no separate container network namespace to publish from. |
| `--sonic` | Load TACACS+ server and local forwarder configuration from SONiC CONFIG_DB, database `4`. |
| `--host-integration none` | Disable systemd notification inside the container. |
| `TACPLUS_AGENT|global` | Supplies the loopback proxy endpoint. The proxy binds after the daemon reads this row. |
| `-v /run/tacacs:/run/tacacs` | Expose the Client API UDS and standard gRPC health service to host consumers and exec probes. |
| `-vv` | Enable info-level logging. |

Because `-p` is ignored in host networking mode, the command can also be written without the publish flag:

```bash
docker run --rm --network host \
    -v /var/run/redis/redis.sock:/var/run/redis/redis.sock \
    -v /run/tacacs:/run/tacacs \
    tacacsrs/tacacsrs-agentd:dev \
    --sonic \
    --host-integration none \
    -vv
```

### Security and exposure

With `--network host`, the container shares the host network namespace. Exposure is controlled by the address that `tacacsrs-agentd` binds and by SONiC firewall policy.

The forwarder row in the example configures a loopback-only proxy endpoint:

```bash
redis-cli -n 4 HGETALL 'TACPLUS_AGENT|global'
```

That means the proxy is reachable from local processes on the SONiC host, but not from remote hosts through the management or front-panel interfaces. You can make sure that the bind succeeded after startup:

```bash
sudo netstat -tlpn | grep ':49'
nc -vz 127.0.0.1 49
nc -vz "$(hostname -I | awk '{print $1}')" 49
```

The expected result is that `127.0.0.1:49` connects and the host interface address refuses or times out. The daemon rejects a non-loopback `local_listen_address`.

### Why host networking is recommended on SONiC

Docker bridge networking relies on a private container subnet and normally uses NAT rules in the host `nat` table to let containers reach external addresses. If SONiC's Docker bridge has no masquerade rule, packets can leave the host with the container bridge source address. Upstream devices often do not have a return route for that address, so TCP connections time out even when the SONiC host can connect directly.

Host networking avoids that failure mode. The agent's outbound TACACS+ connections use the same source address and routing behavior as commands run on the SONiC host.

To diagnose a bridge networking failure, compare the host route and packet source address:

```bash
ip route get <tacacs-server-ip>
sudo iptables-save -t nat
sudo tcpdump -ni any 'host <tacacs-server-ip> and tcp port 49'
```

If `tcpdump` shows traffic leaving an external interface with a Docker bridge source address, for example `240.127.1.2`, the bridge path needs a fix. Add NAT or an explicit return route. Use host networking for the agent unless the deployment has a SONiC-supported bridge NAT and firewall design.

### CONFIG_DB requirements

In `--sonic` mode, `TACPLUS_AGENT|global` supplies the proxy endpoint and selects which server tables the agent reads from CONFIG_DB. At least one selected server row must be present for upstream TACACS+ traffic. For the schema mapping and Redis notification details, see [ConfigDB integration](#configdb-integration).

The process starts while Redis is unavailable and retries the initial load. A missing `TACPLUS_AGENT|global` row rejects the candidate. See [Startup and supervision](#startup-and-supervision) for the distinction between listener startup and upstream readiness.

Use the standard exec probe in the image:

```bash
tacacsrs-agent-health \
    --endpoint /run/tacacs/tacacs.sock \
    --check readiness \
    --timeout-seconds 2
```

The startup log includes lines like these:

```text
SONiC ConfigDB datastore uses database index 4
TACACS+ proxy endpoint: Tcp(127.0.0.1:49)
```

Enable Redis keyspace notifications as described in [Running on SONiC](#running-on-sonic). If the subscription fails or ends, the daemon retains its known-good configuration, reloads to cover missed events, and resubscribes.

## Building for SONiC

SONiC runs on a glibc userspace. The supported TACACS-rs build flow produces Linux GNU binaries and shared libraries.

### Rust toolchain

If the base image does not already provide a current stable Rust toolchain, provision one inside WSL:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- \
    --default-toolchain stable -y
```

### Build products

Build the SONiC-relevant artifacts from a Linux environment with GNU targets:

```bash
cargo build --release --target x86_64-unknown-linux-gnu -p tacon
cargo build --release --target x86_64-unknown-linux-gnu -p tacacsrs-agentd
cargo build --release --target x86_64-unknown-linux-gnu -p tacacsrs-bash-plugin
```

The resulting artifacts are:

```text
target/x86_64-unknown-linux-gnu/release/tacon
target/x86_64-unknown-linux-gnu/release/tacacsrs-agentd
target/x86_64-unknown-linux-gnu/release/libtacacsrs_bash_plugin.so
```

TACACS-RS releases contain source, not compiled artifacts or container images. Pin a `tacacs-rs-YYYY.MMDD.BUILD` tag or its hydrated commit before building. CI validates the exact hydrated commit before publication. The SONiC repository owns package builds, installation scripts, and target paths.

If you are starting from Windows, run these Linux-targeted Cargo commands from WSL. Do not copy Windows-built binaries or libraries into SONiC.

### ARMhf build and executed tests

ARMhf is 32-bit ARM hard-float (`linux/arm/v7`), not ARM64. Its Rust target is `armv7-unknown-linux-gnueabihf`. The required ARMhf CI job cross-compiles release executables on AMD64 Debian Bookworm with Rust 1.91, the ARMhf linker and OpenSSL libraries, and a host-native Protobuf compiler. It then executes Cargo tests and all three release executables with QEMU, checking ELF32 and hard-float ABI. Existing AMD64 build/test coverage remains separate.

Both protobuf build scripts honor an explicit `PROTOC` and use their vendored compiler only when it is unset. An invalid explicit path is an error; it does not silently select another compiler. Native ARMhf builds must install a compatible host compiler and set `PROTOC`, for example `/usr/bin/protoc`.

From the repository root in WSL on an AMD64 Docker host:

```bash
# Only if ARM execution is not already configured on this Docker host:
docker run --rm --privileged \
  tonistiigi/binfmt@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0 \
  --install arm

docker buildx build --platform linux/amd64 \
  --file .github/steps/armhf/Dockerfile --no-cache-filter verify \
  --output type=local,dest=target/armhf-evidence .
```

Installing the handler changes the Docker host. Do not reset unrelated handlers on shared hosts. Cargo's QEMU runner alone is insufficient for integration tests that start ARM child processes; those require working binfmt execution too.

The uncached verification stage runs Cargo tests across the three executable packages (`tacacsrs-agentd`, `tacacsrs-agent-health`, and `tacon`) plus `tacacsrs-networking`, `tacacsrs-revocation`, `tacacsrs-config`, `tacacsrs-agent`, `tacacsrs-lifecycle`, `tacacsrs-composition`, `tacacsrs-sonic`, `tacacsrs-kubesonic`, `tacacsrs-provider`, `tacacsrs-ipc`, `tacacsrs-agent-ipc-emulator`, and `tacacsrs-testkit`, checks ELF32 hard-float headers and `--help` execution, and runs `pytest -v tests/e2e --bin-dir /evidence`. Evidence includes the verification log, release binaries, ELF headers, help output, binary checksums, and a checksum manifest of the source inputs; failures retain their exit status in the build log, and a timeout or cross-compilation alone does not count as executed-test coverage.

PRs call the reusable pipeline, whose `CI Success` gate explicitly requires ARMhf success, rejecting skipped or cancelled ARMhf jobs. Repository protection must require the PR workflow's aggregate `CI Success` check. Adding a workflow job does not itself configure GitHub branch protection.

For downstream SONiC validation, use the aaaagent service's `make test` on both architectures. When advancing its source pin to this fix, retire its old ARMv7 patch atomically with the pin update. An unpublished local-source overlay is useful for development but is not evidence for the final immutable source pin.

### Publishing artifacts to the SONiC VM

Use the existing helper scripts instead of raw `scp` or `ssh` commands.

Publish GNU binaries:

```powershell
.\lde\sonic-vm\Publish-SonicBinary.ps1 -Package tacon -Profile release
.\lde\sonic-vm\Publish-SonicBinary.ps1 -Package tacacsrs-agentd -Bin tacacsrs-agentd -Profile release
```

Publish the bash plugin shared library:

```powershell
.\lde\sonic-vm\Publish-SonicSharedLibrary.ps1 -Package tacacsrs-bash-plugin -Profile release
```

The shared library publisher copies `libtacacsrs_bash_plugin.so` to the VM and is the preferred path for SONiC bash plugin smoke testing.

### Container image

This section covers building the agent image. [Running as a Docker container](#running-as-a-docker-container) covers runtime flags, host networking, Redis socket access, and exposure checks.

The multi-stage container build for `tacacsrs-agentd` lives under `containers/tacacsrs-agentd/`. It compiles `tacacsrs-agentd` and `tacacsrs-agent-health` from source against OpenSSL (including certificate TLS and TLS 1.3 PSK support) and ships a minimal glibc runtime image that stays compatible with SONiC's Debian userspace.

Build and test the image with the container Makefiles (run from a Linux environment or WSL with Docker BuildKit available):

```bash
# Build just the agent image
make -C containers/tacacsrs-agentd build

# Run the agent daemon test suite inside the build container
make -C containers/tacacsrs-agentd test

# Build every container image in the repo
make -C containers build
```

The image name, tag, and registry are overridable:

```bash
make -C containers/tacacsrs-agentd build REGISTRY=<your-registry> BUILD_VERSION=<version>
```

The toolchain and runtime base images are `docker buildx` build arguments (`BUILDER_IMAGE` and `RUNTIME_IMAGE`). Downstream builders can substitute their own bases without editing the Dockerfile. The default `ENTRYPOINT`/`CMD` mirrors the SONiC systemd unit and can be overridden at `docker run` time.

### Verification

Before enabling SONiC command authorization broadly, make sure that:

1. `tacacsrs-agentd` is active and its IPC socket exists.
2. A manual `tacon` request against the configured endpoint succeeds.
3. The plugin shared library is present at the expected security path.
4. Any SONiC VM testing is performed with Linux artifacts built from WSL, not Windows binaries.

## Local Redis smoke test

For branch validation on a development machine, run Redis locally over TCP and seed database `4` with SONiC-style TACACS+ rows. On Windows, Docker Desktop or WSL Redis is usually the simplest path.

The repository includes a PowerShell helper that runs the whole proof with Podman, including Redis startup, seed data, example execution, ConfigDB mutations, and output assertions:

```powershell
.\lde\run-sonic-configdb-smoke.ps1
```

From WSL, make sure that Cargo is on the PowerShell process path:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
pwsh -NoLogo -NoProfile -File ./lde/run-sonic-configdb-smoke.ps1
```

To validate the SONiC-style Unix domain socket path instead of TCP, run the same helper from WSL with `-RedisTransport UnixSocket`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
pwsh -NoLogo -NoProfile -File ./lde/run-sonic-configdb-smoke.ps1 -RedisTransport UnixSocket
```

To run the same flow manually, start Redis first:

```bash
docker run --rm -p 6379:6379 redis
```

In a second terminal, prepare the CONFIG_DB-like database:

```bash
redis-cli -n 4 CONFIG SET notify-keyspace-events KEA

redis-cli -n 4 DEL 'TACPLUS|global'
for key in $(redis-cli -n 4 --raw KEYS 'TACPLUS_SERVER|*'); do
    redis-cli -n 4 DEL "$key"
done

redis-cli -n 4 HSET 'TACPLUS_AGENT|global' \
    transport_mode tcp local_listen_address 127.0.0.1 local_listen_port 49
redis-cli -n 4 HSET 'TACPLUS|global' \
    timeout 5 passkey shared-secret auth_type pap
redis-cli -n 4 HSET 'TACPLUS_SERVER|192.0.2.10' \
    priority 64 tcp_port 49 timeout 10 passkey server-secret \
    single_connection true
```

Run the `tacacsrs-sonic` watcher example to validate the datastore contract directly:

```bash
cargo run -p tacacsrs-sonic --example configdb_watch -- \
    --redis-url redis://127.0.0.1:6379 \
    --redis-db 4
```

Then mutate ConfigDB rows. Make sure that the example emits a `ConfigChange` with the expected delta:

```bash
redis-cli -n 4 HSET 'TACPLUS_SERVER|192.0.2.20' \
    priority 32 tcp_port 49 passkey backup-secret
redis-cli -n 4 HSET 'TACPLUS_SERVER|192.0.2.10' timeout 20
redis-cli -n 4 DEL 'TACPLUS_SERVER|192.0.2.20'
redis-cli -n 4 HSET 'TACPLUS|global' timeout 7
```

Expected results:

1. The initial load prints one server synthesized from `TACPLUS_SERVER|192.0.2.10`.
2. Adding `TACPLUS_SERVER|192.0.2.20` reports an added server.
3. Changing `TACPLUS_SERVER|192.0.2.10.timeout` reports a modified server.
4. Deleting `TACPLUS_SERVER|192.0.2.20` reports a removed server.
5. Updating `TACPLUS|global` emits a change event after the debounce window. The exact delta depends on whether the global value changes the effective validated YANG snapshot.

To validate the daemon path, start `tacacsrs-agentd` against the same Redis instance:

```bash
cargo run -p tacacsrs-agentd -- \
    --sonic \
    --sonic-redis-url redis://127.0.0.1:6379 \
    --sonic-redis-db 4 \
    --listen-endpoint /tmp/tacacs.sock \
    -vv
```

Mutating the Redis rows produces the documented configuration-change log message. The daemon atomically applies each valid filtered snapshot to new sessions without restarting. In-flight sessions keep their existing server-set snapshot and connection handles.
