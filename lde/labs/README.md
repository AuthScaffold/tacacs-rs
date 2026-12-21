# TACACS+ scheduler labs

Use the [single-server topology](topologies/single-server/compose.yml) to isolate processing limits, session limits and shutdown on one TLS server. Use the [multi-region topology](topologies/multi-region/README.md) to study connection distribution, regional spillover and network faults. The regional stack runs `tac_plus-ng` for interoperability unless you select the emulator overlay. Both topologies use the same certificate generator under `infrastructure/pki`.

The Rust emulator accepts synthetic logins without verifying credentials. Keep these labs isolated, use only test data, and leave the published ports on loopback. The commands below use Linux, Docker Compose 2.24.4 or later and the workspace's default Cargo target directory. Run each example from the repository root in a separate shell.

## Distinguish processing capacity from open sessions

Each connection has two independent limits. `LAB_PROCESSING` counts requests being processed now. When the count reaches the limit, the emulator stops reading that connection until a request completes. It does not close the connection or reject a request just because all processing slots are busy.

`LAB_SESSIONS` counts the sessions being processed plus ASCII conversations waiting for a continuation. A parked prompt releases its processing slot but keeps its session slot. Once the server can read again, it returns a type-specific `ERROR` for each new session that exceeds this limit. An existing conversation can still continue or abort. A terminal reply, an abort or about 120 seconds of inactivity releases the session.

For example, start a server that processes one request at a time and allows two active sessions. Two logins can both reach a password prompt. A third login receives `ERROR` until one of the first two sessions ends. Another connection has its own full allowance.

```sh
cargo build --locked --release -p tacacsrs-testkit --example lab_upstream
cd lde/labs/topologies/single-server
export COMPOSE_PROJECT_NAME=lab-direct LAB_PROCESSING=1 LAB_SESSIONS=2
export LAB_DELAY_MS=25 LAB_JITTER_MS=20
docker compose up -d --build --wait
docker compose logs upstream
```

The TLS endpoint is `127.0.0.1:4449` (`LAB_SERVER_PORT`). Use `MyServer` as the TLS identity. The public lab CA is at `http://127.0.0.1:8080/ca.crt` (`CRL_HOST_PORT`). To exercise a rolling shutdown, send `SIGTERM` with `docker compose kill -s SIGTERM upstream`. For the next 120 seconds the emulator accepts continuations but returns `ERROR` to new sessions, including on new connections. The process then exits. Run `docker compose down --volumes --timeout 2` for immediate cleanup when you do not need to observe the grace period.

The default limits are 1,000 processing slots and 4,096 sessions per connection. These are synthetic experiment settings, not production sizing recommendations. `LAB_DELAY_MS` defaults to 1 and `LAB_JITTER_MS` to 0. Each request receives a separate simulated service time in the inclusive range from delay minus jitter to delay plus jitter. Replies can finish out of order. A separate writer drains completed replies while the reader and service timers continue to run. If a client stops reading, the reply queue can hold up to `min(LAB_SESSIONS, 4096)` packets before applying backpressure. When a connection closes, its summary reports completed requests, rejected requests, peak processing and session counts, and the number and total duration of processing-limit pauses.

For paired multi-region experiments, set `LAB_DELAY_SEED` to an unsigned integer before starting the emulator overlay. Each connection then starts at the same point in the sequence of service delays. For example, with `LAB_DELAY_MS=25` and `LAB_JITTER_MS=20`, seed `9` starts with 44 ms and seed `13` starts with 10 ms. This deliberately correlates the connections. It isolates sensitivity to startup timing, but cannot reproduce network and runtime scheduling delays. Leave the variable unset to select a different sequence by connection number. The arrival runner's `--seed` controls the arrival schedule separately.

## Compare regional routing under processing pressure

This example uses three round-robin VIPs with three independently delayed TLS peers each. The meter runs the agent with a maximum of three connections per VIP and the default operation queues. `--no-stream-delay` keeps regional network latency but disables extra Toxiproxy backend delays. Do not start the chaos controller while the meter owns the proxy settings.

```sh
cargo build --locked --release -p tacacsrs-testkit --example lab_upstream
cargo build --locked --release -p tacacsrs-agentd -p tacacsrs-agent-health -p tacon
cd lde/labs/topologies/multi-region
export COMPOSE_PROJECT_NAME=lab-processing COMPOSE_FILE=compose.yml:emulator.yml:jitter.yml
export CRL_DISTRIBUTION_URL=http://crl/crl/ca.crl
export LAB_PROCESSING=8 LAB_SESSIONS=256 LAB_DELAY_MS=25 LAB_JITTER_MS=20
docker compose build pki
docker compose up -d --wait lb-region-1 lb-region-2 lb-region-3 crl
docker compose run --rm -T --no-deps meter --depth 100 --no-stream-delay --raised
docker compose logs tacplus-1-1
docker compose down --volumes --timeout 2
```

Compare each region's session count as well as total throughput. If one mode uses a second region while another stays in the preferred region, the two modes draw on different amounts of server capacity. The meter uses closed-loop concurrency, so it does not reproduce a fixed arrival rate.

Run `cargo test --locked -p tacacsrs-testkit --example lab_upstream` from the repository root for deterministic checks without Docker. The tests use a virtual clock and bounded byte streams to distinguish a suspended read from a session rejection.

## Exercise mixed direct and routed acquisition

Run `cargo test --locked -p tacacsrs-networking --all-features --test upstream_archetypes mixed_direct_and_routed` from the repository root. This loopback lab runs without Docker so it can control the order in which the callers compete for a socket. It uses one physical permit across a catalog replacement, two routed operation heads, and a direct pooled caller. Cancelling the first grant must let the direct caller proceed before the remaining routed head. The test repeats the sequence with each pool policy.

Use the regional replay below to measure throughput and latency. Its traffic reaches the agent through a proxy, so it cannot establish the order in which a direct library caller and the agent would acquire a shared permit.

## Replay device arrival rates

Use the open-loop runner to measure what happens when new requests arrive while earlier requests are still waiting. Each simulated device gets an independent single-worker agent with its own queues, rate limits and pool of up to three connections per region. The Rust driver opens a dedicated loopback connection to the appropriate agent for each arrival. It sends 19 authorization requests followed by one accounting request per device. All agents share the same nine TLS backends. The runner needs exclusive control of this Compose project because it resets the proxy settings and reads backend connection summaries after each run.

Run these commands from the repository root in a fresh shell. The first experiment models three busy devices. The second models a one-second peak surrounded by five seconds of steady traffic on either side. These are synthetic schedules, not production traces.

```sh
cargo build --locked --release -p tacacsrs-testkit --example lab_upstream --example lab_traffic
cargo build --locked --release -p tacacsrs-agentd -p tacacsrs-agent-health
cd lde/labs/topologies/multi-region
export COMPOSE_PROJECT_NAME=lab-arrivals COMPOSE_FILE=compose.yml:emulator.yml:jitter.yml
export CRL_DISTRIBUTION_URL=http://crl/crl/ca.crl
export LAB_PROCESSING=1000 LAB_SESSIONS=4096 LAB_DELAY_MS=1 LAB_JITTER_MS=1
docker compose build pki
docker compose up -d --wait lb-region-1 lb-region-2 lb-region-3 crl
python3 ../../runner/rates.py --rates 133 129 84 --seconds 30 --shape random
python3 ../../runner/rates.py --rates 133 129 84 --seconds 30 --shape random --region-rtt two-local
python3 ../../runner/rates.py --trace ../../profiles/workloads/one-second-peak.csv
docker compose down --volumes --timeout 2
```

The runner starts a fresh agent for each mode on the same schedule. Use `--mode latency-preferred+passive least-outstanding+passive` to compare pool ranking at a fixed window policy. Either selection can be paired with `active-probing`, `passive` or `fixed`. The default lab aliases preserve earlier schedules: `adaptive` selects `latency-preferred+active-probing`, `fixed` selects `latency-preferred+fixed`, and `least-outstanding` selects `least-outstanding+passive`. The aliases are runner arguments only.

`--window 16`, `32` or `56` selects the hard per-connection limit including continuation credits. `--raised` raises both aggregate and per-operation rate limits while preserving the default queue lengths. Use this flag to distinguish upstream capacity limits from local admission delays. After changing the server environment, rerun `docker compose up` before measuring.

`--region-rtt two-local` models two local VIPs followed by a remote VIP. The first two paths each add 1 ms per direction and the third adds 45 ± 8 ms per direction. These are synthetic delays. The runner records the selected profile in the manifest. Compare the third region's session count separately from traffic that moved between local VIPs.

`--rates` takes one rate per device. For time-varying demand, `--trace` accepts a headerless CSV of nonnegative integer counts with one row per second and one column per device. Zero counts represent silence. `--shape even` spaces arrivals evenly within each second, `random` samples their positions using `--seed`, and `burst` groups them at 100 ms boundaries. The runner supports up to 32 devices, an hour and two million requests per comparison mode.

Open `target/labs/<timestamp>/index.html` in the repository to compare outcomes, latency percentiles and regional session counts. Each mode directory contains the manifest, scheduled arrivals, per-request timings, sampled agent statistics, backend summaries and `summary.json`. The meter closes `agent.jsonl` on success and when sampling or the driver fails. A failed run can leave partial samples.

The driver measures latency from the intended arrival time, including startup and generator delay. Check `driver_p99_ms`, failures and `driver_full` before interpreting successful request percentiles. The driver records `driver_full` rather than waiting if 8,192 requests are already pending. Backend counters cover closed connections; if the counts do not reconcile, inspect the raw results before attributing delays to a particular backend.
