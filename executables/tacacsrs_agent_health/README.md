# tacacsrs-agent-health

`tacacsrs-agent-health` probes the standard gRPC health service exposed by
`tacacsrs-agentd`. It supports Unix domain sockets and loopback TCP endpoints.

```bash
tacacsrs-agent-health \
    --endpoint /run/tacacs/tacacs.sock \
    --check readiness \
    --timeout-seconds 2
```

Exit status is `0` when the selected service is serving, `1` when it is not
serving, `2` for invalid invocation, and `3` for connection or timeout errors.

## Detailed Health

The `details` command reads the facts behind the health probes through the same
local socket. Use it to find why the agent is not ready. The command does not
connect to an upstream server or change health state.

```bash
tacacsrs-agent-health details
tacacsrs-agent-health details --format json --endpoint /run/tacacs/tacacs.sock
```

The output gives the lifecycle, the startup, liveness, and readiness results,
the datastore and listener states, the upstream availability, the upstream
watchdog state, the degradation reasons, and the runtime revisions. It also
lists each component health check, with its group, name, status, and
description. Enum values
use short names, for example `upstream-watchdog-failed`. A value that this build
does not know shows as `unknown-<number>`. Successful queries exit with `0`,
invalid invocations with `2`, and query failures or timeouts with `3`. Do not
combine `details` with `--check`.

## Operational Diagnostics

The `statistics` command reads the agent's current operational snapshot through
the same local socket. It does not connect to an upstream server or change
routing, counters, or health state. The command also works while readiness is
false, provided the local listener is available.

```bash
tacacsrs-agent-health statistics
tacacsrs-agent-health statistics --server primary
tacacsrs-agent-health statistics --format json --endpoint /run/tacacs/tacacs.sock
```

The server filter matches the configured name exactly. An unknown name returns
an error. Successful queries exit with `0`, invalid invocations with `2`, and
query failures or timeouts with `3`. Do not combine `statistics` with `--check`.

Text output groups each server's connection, packet, AAA, and TLS measurements.
JSON output is the RFC 7951 operational subtree under
`ietf-system-tacacs-plus:tacacs-plus`. It is not loadable desired configuration.
The `tacacsrs:diagnostics` augmentation describes new observations. Counter64 and
uint64 values use decimal JSON strings to preserve their full range.

The root `tacacsrs:local-ingress` augmentation reports manager-lifetime logical request outcomes and admission pools. Text output shows these totals even with no configured servers, and `--server` filters only server rows. Older agents can omit this augmentation; text then shows `Local ingress: unavailable`. The six service-operation rows separate `client-api` and `tacacs-proxy` authentication, authorization, and accounting requests from per-server retries. Admission rows report reserved slots, FIFO concurrency queues, rejection and expiry counts, and completed queue wait durations in whole microseconds. See [local ingress and admission semantics](../../docs/agent.md#local-ingress-and-admission) for completion boundaries, overlapping event counters, and measurement limits.

### Understanding connection and recovery policy

The `connection-policy` section explains whether a cold connection attempt is eligible, why it is blocked, and how long the effective delay remains. `connection-backoff` follows an actual connection failure; `refresh-cooldown` limits replacement after aggregate operation failure; `endpoint-retired` means that owner no longer accepts new work. These are policy facts. A countdown reaching zero does not schedule a reconnect: a later request or recovery trial must initiate it.

```text
Connection policy (eligibility, not a scheduled reconnect):
  Client generation: 9
  Cache state: absent
  Cold reconnect allowed: false
  Cold reconnect blocked by: connection-backoff
  Reconnect eligible in (ms): 18000
  Last retirement reason: transport-failure
```

`cache-state` describes the cached client owner as `absent`, `preferred`, `bound`, `warm-idle`, or `draining`. The owner can exist before a transport opens, so use the established-connection gauges and connection rows for actual TCP/TLS state. Captured binding counts include draining generations of the same endpoint. `idle-evict-in-milliseconds` appears only while unused retention is armed. The last-retirement fields identify the generation, cause, and age of retirement initiation; they do not claim that socket closure has completed.

Each operation's routing row reports eligibility, preference, circuit revision, whether scheduled or last-resort recovery holds a trial, and the remaining scheduled recovery delay. A due recovery countdown does not bypass an active trial or endpoint-wide cold backoff. Fresh failure evidence identifies `server-error` or `server-timeout`, its age, and its remaining validity. Unobserved or expired evidence is omitted. A completed non-`ERROR` result clears aggregate failure evidence; `last-completed-operation` and its result age explain that reset, including successful accounting while authentication and authorization return `ERROR`.

All relative durations use the monotonic clock and round up to milliseconds. Zero means eligible or due now. An absent value means that observation or timer does not apply or has not been observed; absence is never represented as a made-up zero. `observed-at` is the wall-clock sample time. Client generation, shared transport epoch, circuit revision, runtime generation, and counter epoch identify different lifetimes; their values are local to the running process.

Reading these fields does not start a connection, acquire a recovery trial, renew backoff, postpone idle eviction, or change readiness/liveness. JSON returns the same fields under `tacacsrs:diagnostics`. Text output shows `Connection policy: unavailable` when the queried agent does not supply the optional policy snapshot.

### Measurement Semantics

- Connection opens count attempts. Successful connections have a separate
    counter and require completed transport setup and required TLS verification.
- `connected` and `connecting` are gauges. Connection state is not agent
    readiness or proof that a remote server will accept an operation.
- `expected-replies` counts requests awaiting validated completion, including
    queued sends. Completion, failure, or cancellation releases the gauge. It is
    not the difference between sent and received packet totals.
- AAA counters count per-server attempts and validated terminal responses.
    Authentication challenges are not terminal responses. Denials do not become
    transport failures or trigger a different retry policy. `invalid-replies`
    counts replies that failed message validation; the agent never resends
    those requests. Consecutive failure counts include invalid replies, use
    local completion order, and reset on a successful terminal reply.
- Active connections have separate IDs and negotiated TLS metadata. At most
    32 active detail rows are retained per server; `connections-omitted` reports
    additional active transports. Aggregate connection gauges remain complete.
    `last-connection` is explicitly historical and can describe a closed connection.
- Configured single-connect policy is separate from the first-reply negotiated
    observation. The last connection's cipher does not describe every connection.
- Disconnect counters retain the first observed cause. Secondary cleanup errors
    do not replace that cause. Packet counts since reset restart when any
    connection in the endpoint's counter epoch closes non-gracefully.
- TLS categories use native numeric error and verification codes, not diagnostic
    string matching. Unclassified TLS failures increment `tls-other-errors`.
    Certificate subcategories overlap the aggregate certificate failure counter.
- `revocation-evidence-waits` counts TLS handshakes that paused while the CRL
    verifier obtained evidence. `revocation-unverified-accepts` counts
    connections accepted without fresh CRL evidence under `soft-fail` or
    `warn-only`. `revocation-pinned-skips` counts connections to exactly pinned
    peers that skipped the CRL check. A listed certificate increments
    `tls-revoked-certificates`.
- `client-certificate-sha256` reports the lowercase hexadecimal SHA-256 digest
    of the prepared DER leaf client certificate. The JSON leaf is absent for
    TCP, TLS-PSK, and TLS without a client certificate, and text output shows
    `unknown` when the leaf is absent.
- Runtime generation identifies the captured server set. Counter epoch and discontinuity time identify counter lifetime. Unchanged endpoints retain counters across reloads; replacements begin new epochs. Counters come from one native counter snapshot. Routing and connection policy have their own generation-scoped observation time; the report is not one global atomic transaction.

### Limits And Unsupported Observations

Queries include at most 128 selected servers and 120 KiB of encoded JSON.
Oversized results fail explicitly; use the server filter. Metadata limits apply
before copying, and byte limits apply during serialization. Public provider
errors use fixed messages rather than arbitrary exception text.

The unsupported `idle-timeout` token refers to unmeasured peer-controlled transport idle disconnects. Locally configured unused-cache retention is measured under `connection-policy`. Per-connection watchdog timers and packet counters since peer idle or watchdog timer events remain unsupported. Daemon-level periodic upstream watchdog probes (`--upstream-watchdog-interval-seconds`) appear in `tacacsrs-agent-health details`, while optional accounting-watchdog preflights report attempt, success, failure, and since-reset counters in `statistics` without diagnostics enabling them. FIPS mode is not inferred from cipher names and is reported as unknown. Missing observations never appear as invented zero counters, and cleartext connections explicitly report `tls-enabled: false`.

This report contains no passwords, shared secrets, PSK identities or values,
private keys, commands, or packet payloads. Server names and addresses are
operator metadata. Text output escapes control characters in returned strings.

## Cisco-Inspired Field Coverage

| Operational field | Source and coverage |
| --- | --- |
| Server name, address, port, source and routing context | Captured canonical server metadata |
| Socket opens, closes, aborts, failures and timeouts | Owned connection attempts and records |
| Packets sent and received | Complete codec I/O, not byte counts |
| Expected replies | Request-lifetime guards, including queued requests |
| Alive / connected / on hold | Explicit transport state and operation-specific routing circuit state |
| Preference, recovery trials, reconnect backoff, and aggregate failure evidence | Read-only generation-scoped networking policy snapshots |
| Local warm-cache retention and retirement cause | Owned cache deadlines and recorded generation retirement initiation |
| Single-connect, family, last attempt | Configured policy, first reply, observed peer address, setup timestamp |
| Authentication/authorization failure streaks and invalid replies | Validated terminal replies and rejected invalid replies in local completion order |
| TLS version, cipher, client certificate SHA-256, and successful handshakes | Prepared DER client certificate digest and native established streams before transport erasure |
| TLS errors, revoked certificates and untrusted issuers | Structured native verification results and error codes |
| Reset reasons and packets since reset | First observed connection close cause and endpoint event counters |
| Accounting-watchdog preflights | Existing configured preflight attempts, successes, failures, and since-reset count |
| Peer idle-disconnect policy, per-connection watchdog timer, and FIPS mode | Explicitly unsupported or unknown in `statistics`; daemon-level periodic probes appear in `details`, and diagnostics create no traffic |

The corresponding invariants are tested in networking statistics, managed
transport and native certificate fixtures, agent snapshot tests, IPC bounds
tests, and health-client process tests.