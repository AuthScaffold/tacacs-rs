# Isolated upstream connection reproduction

This harness runs the agent and a repeating 100-way dedicated-connection `tacon` load outside SONiC. Five containers provide three TACACS-TLS servers, Toxiproxy, and a Python coordinator that runs the agent, health client, load client, and CRL HTTP service. Each run creates a private Docker network, a fresh CA and server certificates, empty routing state, and an empty CRL cache. It publishes no host ports and does not use or change the SONiC LDE's containers, volumes, certificates, or chaos controller.

The default experiment replays the first three latency waves from the observed lite-chaos failure. Each wave delays both directions on one server while leaving the other two paths unfaulted. Fresh, CA-verified TLS probes with SNI `MyServer` run before each wave. Certificate TLS, single-connect, hard-fail CRL checking, a five-second server timeout, and the agent's default recovery and admission settings remain enabled.

## Run an experiment

Use Linux or WSL with Python 3.11 or later, OpenSSL, Docker Engine, and Docker Compose. Build matching release binaries from the product revision you want to test:

```sh
cargo build --release --locked -p tacacsrs-agentd -p tacacsrs-agent-health -p tacon
```

The default backend image is the existing local `tac_plus:ubuntu` image. To build a separate image without changing that tag, run this from the repository root:

```sh
docker build -t tacacs-repro-server:local lde/containers/tacplus
```

For repeatable server diagnostics, set `TACPLUS_REF` to the upstream commit you want to test and enable its debug build. Use a separate image tag:

```sh
docker build -t tacacs-repro-server:debug \
  --build-arg TACPLUS_REF=5f77f05eb38f92d163e8b45b656939105ff4de2e \
  --build-arg TACPLUS_CONFIGURE_OPTIONS=--debug \
  --build-arg 'TACPLUS_CC=gcc -Wno-error=old-style-definition -Wno-error=unterminated-string-initialization' \
  lde/containers/tacplus
```

Select that image with `--server-image tacacs-repro-server:debug --server-debug`. The compiler options allow the upstream source's older C definitions and fixed-length character array to compile with the Alpine image's GCC while preserving other debug-build checks. Optimized backend builds can omit network diagnostics even when the runtime mask is enabled.

Run the harness from the repository root, pointing it at the matching Linux binaries:

```sh
python3 lde/connection-repro/run.py \
  --bin-dir /path/to/checkout/target/release \
  --server-image tacacs-repro-server:local
```

If you already have the LDE backend image, omit `--server-image`. The harness resolves all three image tags to image IDs before startup and records those IDs and the binary hashes. It pulls a missing Python runtime or Toxiproxy image, but never replaces or rebuilds the selected backend image.

The run takes about three minutes after container startup. It keeps generating load through request failures and records outcomes from the agent's ingress counters. It stops and removes only its own containers and network afterward. Exit code `0` means no all-disconnected sample was observed, `2` means the condition reproduced, and other nonzero exits indicate a harness or process failure. A run with no successful upstream connection or no observed ingress traffic is inconclusive and exits with an error. A passing run establishes only what happened during that observation window.

Artifacts remain in the printed directory under `~/.local/state/tacacsrs/connection-repro/`. Use `--output /absolute/new/directory` to select another fresh directory. Artifacts include disposable development private keys; keep the directory private and do not commit it.

## Separate the possible triggers

Run each scenario separately so that every comparison starts with fresh agent state and PKI:

```sh
python3 lde/connection-repro/run.py --bin-dir /path/to/binaries --scenario baseline
python3 lde/connection-repro/run.py --bin-dir /path/to/binaries --scenario probes
python3 lde/connection-repro/run.py --bin-dir /path/to/binaries --scenario latency-no-probes
python3 lde/connection-repro/run.py --bin-dir /path/to/binaries --scenario latency
```

`baseline` generates load without steady-state probes or faults. `probes` adds only the pre-wave TLS probes. `latency-no-probes` injects the delays without those probes. `latency` combines probes and delays, matching the observed sequence. All scenarios perform TLS preflight before starting the agent and load.

| Wave | Target | Latency per direction | Fault duration | Restored interval |
| --- | --- | --- | --- | --- |
| 1 | Server 3 | 220 ms, 55 ms jitter | 6 s | 45 s |
| 2 | Server 2 | 277 ms, 69 ms jitter | 8 s | 49 s |
| 3 | Server 3 | 333 ms, 83 ms jitter | 4 s | 58 s |

Use `--cycles 2` to stop after the two latency waves that preceded the first observed outage. `--parallel` changes the load concurrency. `--time-scale` scales wave durations and restored intervals for harness smoke checks; leave it at `1` for reproduction because changing timing can change the failure.

## Inspect the evidence

The server connection logs go to separate retained files. The backend image's local `syslogd` captures operational messages, including server-side errors, without adding a logging container. Successful authentication, authorization, and accounting transaction logs remain disabled. Add `--server-debug` for the upstream server's `NET` category, which adds network diagnostics without enabling configuration parsing, packet dumps, or password input. Network diagnostics can still increase CPU use and log volume; compare runs with the same setting.

The agent defaults to INFO (`-vv`). Use `--log-filter 'info,tacacsrs_networking::connection=debug'` for targeted driver diagnostics. Avoid global TRACE when measuring timing.

| File | Evidence |
| --- | --- |
| `summary.json` | All-disconnected samples, ingress outcome deltas, and admission counters |
| `statistics.jsonl` | Timestamped endpoint state and counters, sampled approximately once a second |
| `events.jsonl` | Warmup, probes, exact fault windows, connection-state transitions, and load exits |
| `agent.log` | Agent connection identities, close reasons, routing events, and failure rollups |
| `backend-*/connections.log` | Each upstream server's connection log |
| `backend-*/system.log` | Server operational and error messages from local syslog, with one rotated 8 MB backup |
| `tacplus*.log` | Server container stdout and stderr, including optional `NET` diagnostics |
| `toxiproxy.log` | Proxy-side connection closures and injected faults |
| `load.log` | Batch progress and outcomes; the loop continues through failed batches |
| `manifest.json` | Binary hashes, image IDs, scenario, and timing parameters |

Docker retains up to two 16 MB log files per container. The directly written backend and agent logs remain in the artifact directory and are bounded only by the experiment duration. All-endpoint cold detection excludes initial connection establishment: at least one upstream establishment must have succeeded, including connections that opened and closed between samples. Sampling can miss an outage shorter than the polling interval.
