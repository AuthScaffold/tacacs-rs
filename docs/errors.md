# Errors and debug

This chapter explains how TACACS-rs reports problems and how you find their cause. It covers log output and verbosity, the error facts that the local IPC API returns, the difference between a TACACS+ denial and a failure, the exit codes of the command-line tools, the health states of the agent, and the statistics that help you debug a server. The last section lists common symptoms with their likely causes and the checks that confirm them.

For queue growth, window changes, orphaned requests, or connection-pool churn, use the [scheduler troubleshooting guide](scheduling/operations.md#troubleshooting).

## Structured JSON logging and verbosity

`tacacsrs-agentd`, `tacon`, `session-wrapper`, and `tacacsrs-agent-ipc-emulatord` write single-line compact JSON records (`v: 1` NDJSON) to standard error through [`tacacsrs-logging`](../libraries/tacacsrs_logging/README.md). Under systemd, the journal collects each JSON line, so `journalctl -u tacacsrs-agentd.service -o cat` yields newline-delimited JSON suitable for `jq`, Splunk, or Kusto ingestion across large switch fleets. The `-v` flag enables logging and sets the default filter level, and each additional `-v` raises it:

| Flag | Default level |
| --- | --- |
| *(none)* | No logger is installed. The program writes no log output. |
| `-v` | `warn` |
| `-vv` | `info` |
| `-vvv` | `debug` |
| `-vvvv` or more | `trace` |

If you pass at least one `-v`, the `RUST_LOG` environment variable overrides the default level and accepts `tracing_subscriber::EnvFilter` directives, for example `RUST_LOG=warn,tacacsrs_networking=debug`. Without `-v`, the program ignores `RUST_LOG` because no subscriber is installed. Handshake and CRL revocation events use the `tacacsrs_networking::revocation` target, so you can raise that target independently.

The KubeSONiC profile of `tacacsrs-agentd` reads its filter from `TACACSD_LOG_FILTER` (default `info`) and ignores `RUST_LOG`. `TACACSD_LOG_STYLE` remains accepted (`auto`, `always`, or `never`) for container configuration compatibility, though JSON output never emits ANSI escape codes. An invalid filter stops startup with the error "The configured log filter is invalid". See the [tacacsrs-kubesonic README](../libraries/tacacsrs_kubesonic/README.md).

A build of `tacacsrs-agentd` with the `console` feature and `RUSTFLAGS="--cfg tokio_unstable"` replaces the JSON subscriber with the Tokio Console subscriber. Without the `tokio_unstable` flag, the `console` feature prints a notice and installs the standard JSON subscriber.

### JSON record envelope and operational objects

Every emitted record uses schema version `1` and carries the process, device, and domain object fields needed to pinpoint affected switches and upstream servers without inspecting AAA payloads:

| Field | Description |
| --- | --- |
| `v` | Schema version (`1`) |
| `ts` | UTC RFC 3339 timestamp with millisecond precision |
| `level` | `ERROR`, `WARN`, `INFO`, `DEBUG`, or `TRACE` |
| `event` | Dotted semantic event name, for example `upstream.connection.established`, `revocation.decision.rejected`, or `upstream.failure.summary` |
| `code` | Stable uppercase event or fault code, for example `CONN_IDLE_EOF`, `CERT_REVOKED`, `CRL_SIGNATURE_MISMATCH`, or `SERVER_REPLY_ERROR` |
| `msg` | Concise human-readable summary |
| `service` and `profile` | Process name (such as `tacacsrs-agentd`) and active profile (`sonic`, `kubesonic`, `file`, or `inline`) |
| `device` | Hostname from the operating system, enriched from ConfigDB `DEVICE_METADATA|localhost` (`host`, `hwsku`, `role`, `deployment_id`, `subtype`) on SONiC and KubeSONiC |
| `server` | Configured server identity (`name`, `addr`, connected `peer_addr`, `transport`, `vrf`, `interface`, `source_ip`) |
| `conn` | Upstream connection state (`id` matching `tacacsrs-agent-health statistics`, `mode`, `single_connect`, `active_sessions`, `sessions_served`, `age_ms`) |
| `tls`, `cert`, and `crl` | Negotiated TLS version/cipher/SNI, leaf certificate `subject`/`issuer`/`serial`/`sha256`, and CRL distribution point `url`/`next_update`/`retry_after_ms` |

Upstream AAA servers record individual transaction decisions and user audit trails, so `tacacsrs-agentd` does not log routine successful AAA requests or inspect `user`, `port`, `rem_addr`, or command arguments on request hot paths. Instead, the daemon logs cold operational transitions (connection establishment and closure, single-connect negotiation, TLS and CRL verification issues, circuit breaker opening and recovery, route preference changes, and configuration reloads) and aggregates repeated failures into 10-second windows. When a server or local admission limit fails, the first occurrence in a window immediately emits an `upstream.request.failed` or `ingress.request.rejected` `WARN` record, and subsequent matching failures increment lock-free atomic counters that flush as a single `upstream.failure.summary` or `ingress.rejection.summary` `WARN` record reporting `count`, `suppressed`, `terminal_failures`, and `failover_rescued`.

`tacacsrs-agentd` never writes log records on an async worker thread. The logger places each formatted JSON line into a bounded queue of 1024 records, and a dedicated `log-writer` thread writes the queue to standard error so a stalled journal pipe cannot block traffic. If the queue fills, the writer drops new records without blocking and emits a valid JSON `logging.queue.dropped` (`LOG_QUEUE_OVERFLOW`) warning with the `dropped` count before the next record. On orderly shutdown, the host flushes active failure rollups and drains queued log records within the shutdown deadline.

Secret-bearing types redact their values, and operational logs omit usernames, passwords, shared secrets, PSK keys, and command arguments. Legacy clients behind the proxy have their own debug options, which can log passwords. See [behavioral differences](legacy-clients.md#behavioral-differences).

## Error reporting surfaces

A request can end in three different ways, and each way appears in a different place. The following diagram shows where each outcome comes from:

```mermaid
flowchart LR
    client["Local client"] --> admission["Admission"]
    admission -- "queue full, body too large" --> error["ServiceError"]
    admission --> routing["Routing"]
    routing -- "no eligible server" --> error
    routing --> upstream["Upstream exchange"]
    upstream -- "connect, TLS, timeout" --> error
    upstream -- "PASS, FAIL, ERROR, FOLLOW" --> reply["TACACS+ reply"]
```

### TACACS+ replies: FAIL and ERROR

A TACACS+ server that completes an exchange returns a status. `FAIL` is a decision: the server rejected the login, the command, or the record. A denial leaves the route unchanged. `ERROR` means that the server did not finish the request. The agent counts an `ERROR` as a server failure and applies its [failover strategy](agent.md#failover-strategies). The typed client API returns both statuses as normal responses and reports a deprecated `FOLLOW` status as a failure. If you investigate a denial, check the policy on the TACACS+ server. If you investigate an `ERROR`, check the server logs and the agent's failover messages.

### Service errors

If the agent cannot produce a TACACS+ reply, the local IPC API returns a `ServiceError`. The [tacacsrs-protocol](../libraries/tacacsrs_protocol/README.md) crate defines its facts, and the protobuf contract carries them. A `ServiceError` contains these fields:

| Field | Values and meaning |
| --- | --- |
| `message` | Human-readable text, for example "The TACACS+ request admission queue is full" |
| `server` | The upstream server involved, or empty when no server was selected |
| `category` | `Unclassified`, `InvalidRequest`, `Unavailable`, `Overloaded`, `Deadline`, `Transport`, `Protocol`, `Cancelled`, or `Internal` |
| `phase` | Where the failure happened: `Unknown`, `Validation`, `Admission`, `Routing`, `Upstream`, or `Ipc` |
| `delivery` | `NotSent` if the request never reached a server, or `OutcomeUnknown` if the server might have processed it |
| `retry_advice` | `Never`, or `AfterRecovery` if a retry is safe after the agent recovers |
| `runtime_generation` | Optional configuration generation that served the request |
| `attempt` | Optional attempt number within the failover sequence |

The agent advises a retry only when the request was not sent and the category is `Unavailable`, `Overloaded`, `Deadline`, or `Transport`. A request with delivery `OutcomeUnknown` is never retriable, because a replay could duplicate an accounting record or affect lockout state. The text form of an error is the message followed by `via <server>` when a server is known.

The following messages identify local admission decisions. A refusal to wait can also occur on a later attempt, so use the final delivery facts to decide whether replay is safe.

- "The TACACS+ request admission queue is full" (`Overloaded`)
- "The packet rate limit prevents admission before the deadline" (`Overloaded`)
- "TACACS+ request body length ... exceeds the configured maximum of ..." (`InvalidRequest`)
- "No request capacity became available within ..." (`Deadline`)
- "No configured TACACS+ server supports ...; waiting for initial configuration" (`Unavailable`)
- "No TACACS+ server is currently available for ..." (`Unavailable`)
- "The TACACS+ service is closed" (`Cancelled`)

The two `Unavailable` messages distinguish missing operation support from a route that currently cannot connect. In the latter case, check `cold-reconnect-blocked-by` and the remaining delay. When a bound attempt runs out of caller time, `ingress.deadline.elapsed` and `ingress.deadline.summary` identify the selected endpoint without reporting a server failure. Neither event proves delivery.

If the client cannot reach the agent at all, the error comes from the client side. The IPC client reports "Failed to connect to IPC Unix domain socket ..." for a connect failure. A failure during a call reports that the RPC failed at the IPC transport and treats the outcome as unknown.

## Exit codes

The command-line tools use their exit status to tell scripts and probes what happened.

`tacon` exits with `0` when every request produced a TACACS+ reply and `1` when a request failed. The [tacon exit codes](tacon.md#exit-codes) section lists these codes. A reply with status `FAIL`, `ERROR`, or `FOLLOW` counts as a reply: `tacon` prints it ("Received ... response") and exits with `0`, so scripts must inspect the printed status. Connection, TLS, configuration, and service errors print `Error: ...` and exit with `1`. In batch mode, `tacon` reports how many requests failed and exits with `1` if any failed. Invalid command-line arguments exit with `2`, which is the `clap` default.

`tacacsrs-agent-health` uses these exit codes:

| Code | `--check` | `details` and `statistics` |
| --- | --- | --- |
| `0` | The selected health name is `SERVING` | The query succeeded |
| `1` | The selected health name is not serving or unknown | Not used |
| `2` | Invalid invocation or endpoint syntax | Invalid invocation |
| `3` | Endpoint, timeout, transport, or protocol failure | Query failure or timeout |

`tacacsrs-agentd` exits with a failure status when startup fails, when a hosted service fails, or when a static configuration source is rejected. The last case is described under `SourceConfigurationInvalid` in the next section.

## Health states and degradation reasons

The agent publishes startup, liveness, and readiness through standard gRPC health, and the [health and probes](agent.md#health-and-probes) section defines each name. When readiness is false, run `tacacsrs-agent-health details` to see why. The output contains the lifecycle state, the datastore and listener states, upstream availability, the upstream watchdog state, the degradation reasons, the runtime revisions, and each component health check. See the [tacacsrs-agent-health README](../executables/tacacsrs_agent_health/README.md).

The states use these values:

- **Lifecycle**: `Starting`, `Serving`, `Draining`, `Stopped`, or `Failed`.
- **Datastore**: `Loading`, `Current`, `Stale`, or `Unavailable`.
- **Listener**: `Disabled`, `Pending`, `Binding`, `Bound`, or `Stopped`. `Pending` means that the listener is enabled but has not started to bind. A proxy listener stays `Pending` until it has an endpoint.
- **Upstream availability**: `Unknown`, `Available`, or `Unavailable`.

Degradation reasons explain a degraded or unready state. The `details` command prints them in short form, for example `upstream-watchdog-failed`, and prints `unknown-<number>` for a value that the build does not know. The reasons are as follows:

| Reason | Meaning |
| --- | --- |
| `RetainedAfterClear` | A valid empty source keeps the last published server list |
| `DatastoreUnavailable` | The agent cannot reach the datastore |
| `DatastoreStale` | The agent keeps an older known-good datastore snapshot |
| `SourceExpired` | The source exceeded its stale budget, and the agent withdrew its upstream servers |
| `CredentialsStale` | Applied credentials wait for a successful refresh after invalidation or failure |
| `CredentialsExpired` | Credential freshness exceeded its grace budget, and the agent withdrew the upstream servers |
| `ChangeNotificationsUnavailable` | Datastore change notifications are not connected |
| `CredentialNotificationsUnavailable` | Credential provider notifications are not connected |
| `CandidateConfigurationRejected` | A candidate configuration was rejected, and the older snapshot stays active |
| `CandidatePolicyRejected` | A candidate runtime policy was rejected, and the older policy stays active |
| `SourceConfigurationInvalid` | A source without change notifications supplied an invalid configuration. This state is final, and the daemon stops with a failure status. |
| `CredentialResolutionFailed` | Credential resolution failed for a candidate configuration |
| `UpstreamsUnavailable` | Each eligible server failed an authoritative connection attempt |
| `UpstreamWatchdogFailed` | The latest upstream watchdog probe got no accounting reply from any eligible server. Readiness is withdrawn. |
| `UpstreamWatchdogPending` | The enabled upstream watchdog has no result for the current server set. Readiness is withdrawn. |
| `InternalFailure` | A runtime invariant or internal component failed |

An unavailable configuration source never stops the agent. The agent starts its listeners, reports the state through health, and retries. Only `SourceConfigurationInvalid` stops the process, and a credential resolution failure never sets it. Under systemd, the status text follows the same state, for example "Waiting for initial validated configuration" or "Serving local endpoints without an eligible upstream server". Run `systemctl status tacacsrs-agentd.service` to see it.

## Statistics as a debugging aid

The agent keeps per-server counters for connections, packets, AAA results, and TLS failures. Read them with `tacacsrs-agent-health statistics`, optionally with `--server NAME`, or publish them to a file with `--statistics-file`. The statistics command works while the agent is not ready, and it does not contact upstream servers. See [operational statistics](agent.md#operational-statistics) for the file and the meaning of the counters.

The following counters are most useful when you debug a server:

- `handshake-failures`, `cert-errors`, `tls-certificate-errors`, `tls-untrusted-ca`, `tls-expired-certificates`, `tls-protocol-mismatches`, `tls-cipher-mismatches`, and `tls-other-errors` show why TLS connections fail.
- `tls-revoked-certificates`, `revocation-evidence-waits`, `revocation-unverified-accepts`, and `revocation-pinned-skips` show the effect of CRL checks.
- `connection-successes` compared with the connection attempts shows whether connections fail before they complete transport setup and TLS verification.
- `invalid-replies` for each operation shows replies that the agent rejected because they failed [message validation](agent.md#message-validation). The agent does not resend those requests, and later requests for the operation move to the next server.

For a server that is connected but not receiving an operation, inspect that operation's `preferred`, `on-hold`, and `recovery-trial-in-progress` values. For a disconnected server, inspect `connection-policy/cold-reconnect-blocked-by` and `reconnect-eligible-in-milliseconds`. These report eligibility rather than a scheduled reconnect. `connection-backoff` follows an actual failed attempt, while `refresh-cooldown` limits replacements after aggregate failure. The last retirement reason and recent per-operation failure evidence explain why the shared generation was removed. Use the same command repeatedly to observe countdowns; reading does not renew them or initiate a connection. [Diagnosing failover and connection reuse](agent.md#diagnosing-failover-and-connection-reuse) maps common symptoms to these fields.

## Troubleshooting by symptom

Each subsection names an observable sign, the likely cause, and the checks that confirm it. Other chapters contain troubleshooting for specific deployments. See [session wrapper troubleshooting](session-wrapper.md#troubleshooting), the [SONiC operational commands](sonic.md#operational-commands), and the [legacy client rollback](legacy-clients.md#rollback).

### TLS handshake or certificate identity failure

If TLS connections fail, the agent emits an `upstream.connection.failed` JSON warning with `server` context and a specific fault `code` (`TLS_UNTRUSTED_CA`, `TLS_CERT_EXPIRED`, `TLS_CERT_IDENTITY_MISMATCH`, `TLS_PROTOCOL_CIPHER_MISMATCH`, `TLS_CLIENT_CERT_INVALID`, or `TLS_PSK_HANDSHAKE_FAILED`), and the TLS counters in the statistics increase. The agent matches the configured `domain-name`, or the `address` when no domain name is set, against the DNS and IP address subject alternative names of the server certificate. A certificate that carries the name only in its common name fails.

Check these items:

1. Filter journal JSON records for the failing server with `journalctl -u tacacsrs-agentd.service -o cat | jq 'select(.event == "upstream.connection.failed")'` or run `tacacsrs-agent-health statistics --server NAME` to inspect the TLS counters.
2. Inspect the server certificate with `openssl s_client -connect HOST:300` and compare its subject alternative names with the configuration. See [certificate peer identity](configuration.md#certificate-peer-identity).
3. Confirm that the trust bag contains the issuing CA, or the exact end-entity certificate for pinned trust. See [certificate trust](configuration.md#certificate-trust).
4. For PSK servers, confirm that the identity, key, hash, and key exchange groups match the server. See [TACACS+/TLS PSK-DHE augmentation](configuration.md#tacacstls-psk-dhe-augmentation).

### CRL check rejects a server

If revocation enforcement rejects a server, the handshake fails with "Certificate revocation check rejected the server" and the log contains a `revocation.decision.rejected` JSON warning with `code` (`CERT_REVOKED`, `CRL_STALE_EXPIRED`, `CRL_DP_UNALLOWED`, or `CRL_EVIDENCE_UNAVAILABLE`), `server`, `cert` (`subject`, `serial`, `sha256`), and `revocation.enforcement`. If a downloaded CRL does not match the issuer public key, the verifier logs `revocation.crl.signature_mismatch` (`CRL_SIGNATURE_MISMATCH`) with `crl.url`.

Check these items:

1. Inspect `revocation.crl.fetch_failed`, `revocation.crl.stale_fetched`, and `revocation.crl.signature_mismatch` events in the journal. Fetches use HTTP only and do not follow redirects.
2. Confirm that the distribution point URL in the certificate matches the allowlist, and that its address is not loopback, link-local, or multicast.
3. Compare `tls-revoked-certificates` with `revocation-unverified-accepts` in the statistics.
4. Review the enforcement mode in [certificate revocation](configuration.md#certificate-revocation). A temporary switch to `warn-only` accepts servers without CRL evidence (`revocation.decision.degraded_accept`) and still rejects a listed certificate.

### Local socket is missing or access is denied

If `tacon --service-endpoint` or another client reports "Failed to connect to IPC Unix domain socket ...", the agent is not running, listens on another path, or the client lacks permission. The default path is `/run/tacacs/tacacs.sock`, and the default socket mode is `660`.

Check these items:

1. Run `systemctl status tacacsrs-agentd.service` and confirm that the agent runs.
2. Compare `--listen-endpoint` in the unit with the path that the client uses.
3. Check the owner, group, and mode of the socket with `ls -l`, and set `--socket-mode` for the client users. The SONiC unit uses `666`.
4. If the agent log shows "Unix domain socket ... is locked by another service instance", stop the other instance. If it shows "Path ... is not a Unix domain socket", remove the file at that path.

### SONiC configuration does not load

If the agent runs on SONiC but serves no servers or ignores changes, the likely cause is the ConfigDB content or missing Redis keyspace notifications. Hot reload requires `notify-keyspace-events` to include `KEA` on database 4.

Check these items:

1. Read the `TACPLUS` and `TACPLUS_SERVER` rows with the commands in [operational commands](sonic.md#operational-commands).
2. Enable notifications as [Enable Redis keyspace notifications](sonic.md#enable-redis-keyspace-notifications) describes.
3. Look in the journal for "Datastore ... configuration candidate was rejected", "Failed to prepare or publish the configuration candidate", and "Datastore ... observation could not start" messages.
4. Run `tacacsrs-agent-health details` and look for `change-notifications-unavailable`, `datastore-unavailable`, or `candidate-configuration-rejected`.

### Raw proxy listener reports pending

If `tacacsrs-agent-health details` shows the proxy listener as `Pending` on SONiC, check [the agent settings in CONFIG_DB](sonic.md#configure-the-sonic-agent). The daemon requires `TACPLUS_AGENT|global` with a valid `transport_mode`. When the proxy is enabled, `local_listen_address` must be a loopback address. The port defaults to `49` if you omit `local_listen_port`.

If `proxy_credential_source` is `global`, verify that `TACPLUS|global` supplies a usable `passkey`. Check the journal for a rejected configuration candidate. The proxy waits for the first valid snapshot before binding. If the daemon rejects a later update, the previous listeners stay active.

### All servers fail

If every request fails with an `Unavailable` service error, or readiness is false with `upstreams-unavailable` or `upstream-watchdog-failed`, no upstream server answers. The log shows "Failed to connect to TACACS+ server ..." or "... recovery connection to ... failed".

Check these items:

1. Confirm network reachability and the port: 49 for plain TCP and 300 for TLS when the configuration omits the port.
2. Run `tacacsrs-agent-health statistics` and compare the connection attempts with `connection-successes` and the TLS counters for each server.
3. Use `tacon` in direct mode against one server to isolate the agent from the network. See [transport options](tacon.md#transport-options).
4. If servers return `ERROR`, check the server logs. The [failover behavior](agent.md#failover-behavior) section explains how the agent moves between servers and when it retries the preferred server.
