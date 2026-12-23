# tacon

A command-line TACACS+ client for authentication, authorization, and accounting (AAA) operations.

## Overview

`tacon` is a CLI tool for interaction with TACACS+ servers. It supports both traditional TACACS+ with obfuscation and modern TACACS+ over TLS 1.3. It works with legacy and next-generation network infrastructure.

## Features

- **Authentication** - Make sure that user credentials are valid for a TACACS+ server
- **Authorization** - Make sure that a user can run specific commands
- **Accounting** - Record user activity and command execution
- **TLS Support** - Secure connections using TLS 1.3 with optional client certificate and key files
- **Batch Mode** - Run multiple requests from a JSON file (sequential or parallel)
- **Configurable Verbosity** - Multiple logging levels for debugging

## Installation

Build from source using Cargo:

```bash
cargo build --release -p tacon
```

The binary will be available at `target/release/tacon`.

## Usage

### Basic Syntax

```bash
tacon --server-addr <HOST:PORT> [OPTIONS] <COMMAND>
```

### Global Options

| Option | Description |
| --- | --- |
| `-s, --server-addr <ADDR>` | TACACS+ server address and port (for example, `192.168.1.1:49`) |
| `--config <FILE>` | Load direct connection configuration from a YANG JSON configuration file |
| `--service-endpoint <PATH_OR_ADDR>` | Connect through the local agent service (Linux only) |
| `-k, --shared-secret <KEY>` | Shared secret for TACACS+ packet obfuscation |
| `--use-tls` | Enable TLS 1.3 for the connection |
| `--tls-server-name <NAME>` | Override the TLS server name used for SNI and certificate verification |
| `--client-certificate <FILE>` | Path to a PEM- or DER-encoded client certificate for TLS authentication |
| `--client-key <FILE>` | Path to a PEM- or DER-encoded client private key for TLS authentication |
| `--insecure-disable-certificate-verification` | Skip TLS certificate verification in direct mode (conflicts with `--psk-*`) |
| `--psk-identity <IDENTITY>` | TLS 1.3 PSK identity sent during the handshake |
| `--psk-key <KEY>` | TLS 1.3 pre-shared key material (standard base64) |
| `--psk-key-exchange <psk-dhe\|psk-only>` | Select PSK-DHE or explicit PSK-only interoperability mode |
| `--psk-key-exchange-groups <GROUPS>` | Comma-separated PSK-DHE supported groups in preferred order |
| `--validation-relaxation <RELAXATION>` | Opt into `allow-tls-with-shared-secret` or `allow-plain-tcp-without-shared-secret` |
| `--dedicated` | Open a dedicated one-shot connection per request in direct mode |
| `-v, --verbose` | Increase verbosity (`-v` warn, `-vv` info, `-vvv` debug, `-vvvv` trace) |

### TLS Client Certificates and Keys

When `--use-tls` is set, `--client-certificate` and `--client-key` let `tacon` present a TLS client identity to the upstream TACACS+ server.

- Provide both flags together. The certificate flag requires the key flag. The key flag requires the certificate flag.
- Both files can be PEM or DER. The client detects PEM input and converts it to DER before it builds the runtime connection configuration.
- If you connect to a TLS server by IP address, or by any socket address that does not match the certificate DNS name, use `--tls-server-name`. `tacon` uses the supplied value for both SNI and certificate name verification in direct mode.
- Windows "export with private key" workflows commonly produce PKCS#12 (`.pfx` / `.p12`) bundles. These flags do not accept that container format. Provide PEM or DER certificate and private-key material instead.
- This PEM-or-DER behavior applies only to the CLI flags. If you load TLS material through `--config`, the YANG-backed `tacacsrs-config` path remains DER-only.

### TLS 1.3 PSK

When `--use-tls` is set, `--psk-identity` and `--psk-key` select TLS 1.3 PSK authentication. The default key-exchange mode is PSK-DHE with the preferred group order `secp384r1,secp256r1`.

Use `--psk-key-exchange-groups` to constrain the PSK-DHE groups offered in ClientHello. Supplying groups implies PSK-DHE mode. If an interoperability peer cannot negotiate PSK-DHE, use `--psk-key-exchange psk-only`. PSK-only mode cannot be combined with `--psk-key-exchange-groups`.

### Commands

#### Accounting

Record command execution to the TACACS+ server:

```bash
tacon -s 192.168.1.1:49 -k "secret" accounting \
    --user admin \
    --port tty0 \
    --rem-addr 10.0.0.100 \
    "show running-config"
```

**Accounting Options:**

| Option | Description |
| --- | --- |
| `-u, --user <USER>` | Username for the request |
| `-p, --port <PORT>` | Port identifier (for example, `tty0`, `console`) |
| `-r, --rem-addr <ADDR>` | Remote address of the client |

#### Authentication

Authenticate a user with PAP:

```bash
tacon -s 192.168.1.1:49 -k "secret" authentication \
    --user admin \
    --port tty0 \
    --rem-addr 10.0.0.100
```

#### Authorization

Request shell-session attributes:

```bash
tacon -s 192.168.1.1:49 -k "secret" authorization \
    --user admin \
    --port tty0 \
    --rem-addr 10.0.0.100 \
    --authentication-context pap session
```

Authorize one command:

```bash
tacon -s 192.168.1.1:49 -k "secret" authorization \
    --user admin \
    --port tty0 \
    --rem-addr 10.0.0.100 \
    --authentication-context pap command show users brief
```

#### Batch Mode

Run multiple requests from a JSON file:

```bash
tacon -s 192.168.1.1:49 -k "secret" batch requests.json
```

#### Dump Effective YANG Configuration

Render the effective direct-mode configuration as RFC 7951 JSON (with secret fields redacted) and exit:

```bash
tacon -s 192.168.1.1:49 -k "secret" dump-yang-config
```

### Examples

#### Using Traditional TACACS+ with Obfuscation

```bash
tacon \
    --server-addr tacacsserver.local:49 \
    --shared-secret "tac_plus_key" \
    -vvv \
    accounting \
    --user testuser \
    --port tty1 \
    --rem-addr 192.168.1.100 \
    "show version"
```

#### Loading a YANG JSON configuration

```bash
tacon \
    --config ./tacacs.json \
    accounting \
    --user testuser \
    --port tty1 \
    --rem-addr 192.168.1.100 \
    "show version"
```

Direct mode checks certificate revocation when a `--config` file enables the `tacacsrs:certificate-revocation` container. `tacon` builds one CRL verifier from [`tacacsrs-revocation`](../../libraries/tacacsrs_revocation/README.md) for each run. Certificate TLS connections, including mTLS, can reuse its cached CRLs. The handshake can fetch a missing CRL and waits no longer than the connection timeout. `tacon` does not prefetch the `prefetch-distribution-point` URLs. To keep CRLs between runs, set `cache-directory`. TCP and TLS-PSK servers are not checked. Exact pinned end-entity trust and `--insecure-disable-certificate-verification` also skip the revocation check. See [certificate revocation](../../docs/configuration.md#certificate-revocation).

#### Using TACACS+ over TLS 1.3

```bash
tacon \
    --server-addr tacacsserver.local:449 \
    --use-tls \
    --client-certificate /path/to/client.crt.pem \
    --client-key /path/to/client.key.pem \
    accounting \
    --user testuser \
    --port tty1 \
    --rem-addr 192.168.1.100 \
    "show interfaces"
```

DER input works the same way:

```bash
tacon \
    --server-addr tacacsserver.local:449 \
    --use-tls \
    --client-certificate /path/to/client.crt.der \
    --client-key /path/to/client.key.der \
    accounting \
    --user testuser \
    --port tty1 \
    --rem-addr 192.168.1.100 \
    "show interfaces"
```

#### Using TLS 1.3 PSK-DHE

```bash
tacon \
    --server-addr tacacsserver.local:449 \
    --use-tls \
    --psk-identity client@example.com \
    --psk-key "$TACACS_TLS_PSK" \
    --psk-key-exchange-groups secp384r1,secp256r1 \
    accounting \
    --user testuser \
    --port tty1 \
    --rem-addr 192.168.1.100 \
    "show interfaces"
```

For PSK-only interoperability mode:

```bash
tacon \
    --server-addr legacy-tacacs.example.com:449 \
    --use-tls \
    --psk-identity client@example.com \
    --psk-key "$TACACS_TLS_PSK" \
    --psk-key-exchange psk-only \
    accounting \
    --user testuser \
    --port tty1 \
    --rem-addr 192.168.1.100 \
    "show interfaces"
```

## Batch File Format

Batch files use JSON format to define multiple TACACS+ requests:

```json
{
  "metadata": {
    "description": "Sample batch file",
    "parallel": false
  },
  "requests": [
    {
      "type": "accounting",
      "user": "user1",
      "port": "tty1",
      "rem_addr": "192.168.1.101",
      "cmd": "show version"
    },
    {
      "type": "accounting",
      "user": "user2",
      "port": "tty2",
      "rem_addr": "192.168.1.102",
      "cmd": "show interfaces"
    }
  ]
}
```

### Batch Metadata Options

| Field | Description |
| --- | --- |
| `description` | Optional description of the batch |
| `parallel` | Run requests in parallel (`true`) or sequentially (`false`) |

### Load Test Scheduling

The optional `metadata.load_test` object sets `repetitions` and `max_parallel`.
The scheduler repeats the request list and runs no more than `max_parallel` requests at the same time.

After the first failure, pending requests do not start. In-flight requests finish, and every completed success, policy denial, and execution error counts toward the load summary while retaining only the first failure message. An empty request list or zero repetitions succeeds without sending requests.

The scheduler uses atomic counters and retains no per-request result history.

### Request Fields

All supported requests use these fields:

| Field      | Description                              |
| ---------- | ---------------------------------------- |
| `type`     | `accounting` or `authorization`          |
| `user`     | Username for the request                 |
| `port`     | Port identifier                          |
| `rem_addr` | Remote address of the client             |

Accounting requests require `cmd`. They can include `cmd_args`.

Authorization requests require `authentication_context`. Valid values are
`ascii`, `pap`, and `unauthenticated`. They can include `privilege_level`,
`cmd`, and `cmd_args`.

Batch files parse the `authentication` type, but both executors reject it. Use the `authentication` command with a prompt or `--password-stdin` instead.

### Batch outcomes

Regular batches count an accounting request as successful only when the server returns `SUCCESS`. Authorization `PASS_ADD` and `PASS_REPL` count as successful authorization responses; `FAIL` counts as a policy denial. Accounting and authorization `ERROR` replies count as execution errors, as do invalid requests, transport failures, and malformed replies. Deprecated `FOLLOW` referrals are unsupported execution errors: `tacon` does not follow them. Direct connections and agent IPC use the same classification.

The regular batch summary reports successes and failures, with failures split into denials and execution errors. A regular batch runs every request and exits with code 1 if any request is denied or has an execution error. Batch authentication remains unsupported and counts as an execution error.

Load tests use the same request classification and exit with code 1 on any denial or execution error. After the first failure, pending requests do not start; requests already in flight finish, and all their outcomes count. The load summary reports the planned request count, successful requests, and failed requests split into denials and execution errors. The failed-request count includes every completed failure, even when several requests fail in flight. Only the first failure message is retained; the load test does not keep individual result history. Requests that never started do not count as successes or failures. A load test with no planned requests succeeds without contacting the backend. Load tests print only their load summary, not an additional empty regular batch summary.

Batch reports show the request mix and configured concurrency independently of the batch description. Peak client concurrency counts overlapping request futures, including time spent waiting for backend capacity. It does not measure the number of simultaneous wire requests or sockets. Outcome percentages use completed requests as the denominator; pass, deny, and execution error are separate categories. Client round-trip time (RTT) measures each request from local dispatch to the classified pass or deny reply, so it includes client work, connection setup when needed, and IPC or upstream queuing. The report shows approximate p50, p95, and p99 and the measured maximum. Execution errors do not contribute RTT samples. Throughput divides pass and deny replies by the elapsed workload time.

### Batch profiling

Use `--profile` to compare how a repeated workload performs across client concurrency levels. Run profiling against an upstream where you are authorized to generate test traffic. Every measurement sends real requests, including any accounting records in the file.

```shell
tacon --service-endpoint /path/to/agent.sock batch examples/load_test_batch.json \
  --profile 1,2,4,8,16 --profile-sweeps 2
```

`--profile` accepts comma-separated positive concurrency levels. Each level must be no greater than the number of planned requests in one measurement. The profiler sorts and deduplicates levels, then sweeps upward and downward on alternating passes. Each measurement runs the entire batch with the specified concurrency. It uses `load_test.repetitions` if present (otherwise one repetition), and overrides `parallel` and `load_test.max_parallel`. The profiler reuses the backend across all measurements, so later measurements may use connections warmed by earlier ones.

At the end of each sweep, the profiler selects the level with the highest observed reply rate, breaking ties in favor of lower concurrency. A pass or policy denial contributes one reply; execution errors contribute none. Between sweeps, the profiler runs one additional measurement at the selected level, when there is one, before sweeping again. `--profile-sweeps` defaults to 3; set it to `0` to repeat until interrupted with Ctrl+C. A finite profile finishes its planned measurements and exits with code 1 if any execution error occurred. Policy denials alone do not cause a nonzero exit.

Each measurement also reports per-upstream changes in completed wire sessions, successful connection establishments, and wire `ERROR` replies, along with connected and pooled socket counts sampled at the end. By default, direct mode reports counters for the CLI's upstream. Agent mode reads the optional diagnostics service; its counters cover all agent traffic during the measurement, including other clients. If diagnostics are unavailable or the counter generation changes, the report marks the missing data. Sampling failures do not affect the measured request duration or the profile exit code.

On Linux, `batch --diagnostics-endpoint PATH_OR_ADDR` selects a separate agent diagnostics endpoint while leaving the traffic backend unchanged. For example, when the configured server is the agent's raw loopback TACACS+ proxy, this option shows the agent's upstream pools instead of the client's connections to the proxy. The profiler uses the same read-only diagnostics IPC as `tacacsrs-agent-health statistics`, without spawning a health command for each sample. Client RTT, including the main p95, still measures the complete client request through the proxy to the classified reply. The option requires `--profile`. An invalid or unreachable explicitly selected diagnostics endpoint fails before profiling traffic starts; subsequent sampling errors are displayed as unavailable data.

The repository-root `runit.sh` lab runner defaults to the raw proxy at `127.0.0.1:9049`, with TLS upstreams through ports `5449`, `6449`, and `7449`. Its dashboard reads agent-wide upstream statistics over a private Unix socket. `./runit.sh --mode direct` bypasses the agent and selects the first TLS upstream, port `5449`. Both modes use the same workload, sweep levels, connection-selection and congestion-control settings, and limits of two connections and 56 in-flight packets per connection; proxy mode applies those limits to both the client pool and each agent upstream pool. Agent routing, multiple upstreams, and the agent's packet-rate policy still distinguish the proxy run from the direct run. `--max-session-rate`, `--single-upstream`, and `--worker-threads` apply only to proxy mode. The runner uses `target/release` binaries unless you pass `--debug`. A debug agent saturates its single default Tokio worker at roughly 1,700 replies per second in the lab, so debug proxy results describe the build rather than the proxy. Without `--max-session-rate`, the agent's default packet-rate policy (512 per second) also caps proxy throughput, and requests beyond it fail.

The first concurrent measurement against a fresh agent can open connections to several upstreams while the preferred server's first socket negotiates single-connect. See [cold-start spillover](../../docs/scheduler.md#cold-start-spillover) for how to interpret those connection counts.

#### Live profiling dashboard

Add `--tui` to a profiling command to see live reply activity, active and peak concurrency, and outcome counts. The sweep comparison matches the current and previous sweeps by concurrency level and shows replies per second and p95 RTT side by side. Current values appear as each level finishes, and the dashboard highlights the current leader. The live view requires interactive stdin and stdout and suppresses structured logs while the dashboard is enabled.

The upstream table samples each server about once per second. `Up` and `Pool` show connected sockets and pool slots in use. On wider terminals, `In flight` counts outstanding replies across the server's connections. A request enters this count when the connection writer takes it for sending. Requests still queued for dispatch do not count. Columns marked `+` show changes in completed sessions, successful connection openings, connection closures (graceful or aborted), and wire `ERROR` replies since the first sample in the measurement. A dash means that the statistic or counter baseline is unavailable. In agent mode, diagnostics include traffic from other clients.

After the final sweep of a finite profile, `tacon` stops sending batch requests and keeps the dashboard open. The upstream table continues sampling, with deltas relative to the first idle sample, so you can watch connections close under the backend's existing idle policy. Some connections can remain open for reuse. Press `q`, Esc, or Ctrl+C to exit. If you quit during a measurement, `tacon` cancels its in-flight work, but requests already sent can still take effect. On exit, `tacon` restores the terminal and prints the last completed sweep, if available. Without `--tui`, finite profiles still exit immediately after the final sweep.

See the [examples](examples/) directory for sample batch files.

## Exit Codes

| Code | Description |
| ---- | ----------- |
| 0    | Single command completed (including a terminal TACACS+ rejection status), ordinary batch completed with no denials or errors, or profile completed with no execution errors |
| 1    | Runtime, configuration, connection, or request execution error; also any denial in an ordinary batch or load test |
| 2    | Command-line usage or argument parsing error |

## Related

- [tacacs-rs](../../README.md) - Parent project documentation
- [tacacsrs-protocol](../../libraries/tacacsrs_protocol/) - TACACS+ message library
- [tacacsrs-networking](../../libraries/tacacsrs_networking/) - TACACS+ networking library

## License

See the [LICENSE](../../LICENSE) file in the repository root.
