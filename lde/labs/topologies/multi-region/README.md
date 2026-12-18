# Multi-region load-balanced TACACS-TLS servers

This Compose stack models three regional TACACS-TLS virtual IPs (VIPs), an HTTP certificate revocation list (CRL) server, and two-tier network and server-load simulation. Each regional entry (`5449`, `6449`, `7449`) passes through a regional Toxiproxy WAN link to an HAProxy Layer 4 TCP load balancer, which balances TLS connections across three `tac_plus-ng` instances (nine backend instances total). All three `tac_plus-ng` instances in a region share that region's certificate and key, signed by the local development certificate authority (CA) for SNI `MyServer`.

## Prerequisites and startup

Use Docker Compose v2 or later on a development host. The lab supplies the upstream servers and fault controller. Run the agent and workload separately. This stack uses the development server policy in `../../../containers/config/tac_plus.cfg` and generates its own certificates. Keep it isolated from production traffic.

Run the following commands from `lde/labs/topologies/multi-region`. The first build creates the PKI image and one project-specific server image shared by all nine instances. Start in steady mode to verify connectivity before introducing faults.

```sh
docker compose build pki tacplus-1-1
CHAOS_MODE=steady docker compose up -d --wait
docker compose logs chaos
```

The `steady` log entry lists the regional endpoints that completed a verified TLS handshake. Check that all three appear before starting a comparison. On first startup, the PKI service creates a ten-year development CA, issues a 90-day server certificate per region, and publishes the CA certificate and DER-encoded CRL through Nginx. Private keys remain in project-specific Docker volumes.

The published ports bind to loopback by default. If another lab already uses these ports, set `VIP_1_PORT`, `VIP_2_PORT`, `VIP_3_PORT`, `CRL_HOST_PORT`, and `TOXIPROXY_API_PORT` in the environment before startup. The default CRL URL uses `CRL_HOST_PORT`. Choose the URL before creating the volumes because it is embedded in each certificate.

## Client configuration and topology

Configure the agent with three distinct [TLS server entries](../../../../docs/configuration.md), one per port, using single-connect, the DNS identity `MyServer`, SNI, and the lab CA as the trust anchor. If revocation checking is enabled, allow the CRL distribution URL and private addresses in the lab policy. HAProxy forwards the TLS stream to a backend without terminating TLS, so the agent verifies the selected backend's regional certificate.

| Regional endpoint | Local address | Load balancer and backend instances | Default WAN baseline per direction |
| --- | --- | --- | --- |
| `lde-region-1` | `127.0.0.1:5449` | `lb-region-1` → `tacplus-1-1` through `tacplus-1-3` | `1 ± 0 ms` (~2 ms RTT) |
| `lde-region-2` | `127.0.0.1:6449` | `lb-region-2` → `tacplus-2-1` through `tacplus-2-3` | `18 ± 3 ms` (~36 ms RTT) |
| `lde-region-3` | `127.0.0.1:7449` | `lb-region-3` → `tacplus-3-1` through `tacplus-3-3` | `45 ± 8 ms` (~90 ms RTT) |
| Signed CRL | `http://127.0.0.1:8080/crl/ca.crl` | `crl` (outside Toxiproxy fault paths) | `0 ms` |
| Public CA | `http://127.0.0.1:8080/ca.crt` | `crl` | `0 ms` |

HAProxy assigns new connections in round-robin order among nodes that pass a TLS handshake check. The check tests reachability through Toxiproxy, not certificate trust or willingness to accept new TACACS+ sessions. Two consecutive failed or successful checks change a node's health. When all three checks fail, HAProxy rotates across unchecked backup entries for the same three nodes until a primary recovers. Established connections stay on their original nodes. HAProxy can retry connection establishment but cannot recover a lost reply. See the [scheduler recovery guide](../../../../docs/scheduling/recovery.md).

For an isolated guest, set `LAB_BIND_ADDRESS` to a host interface reachable from the guest and `CRL_DISTRIBUTION_URL` to the corresponding HTTP URL. For example, a QEMU guest using the `10.0.2.2` host alias needs `http://10.0.2.2:8080/crl/ca.crl` with the default CRL port. The Toxiproxy API stays on host loopback.

## Regional faults and backend load

Toxiproxy sits at two points in the request path: in front of the three regional VIPs (`lde-region-1`..`3`) for inter-region WAN latency and network faults, and in front of each of the nine `tac_plus-ng` instances (`r1-node-1`..`r3-node-3`) for rolling maintenance and server-load latency simulation.

### Backend load bands

Backend profiles add synthetic delay only to the reply stream. The `off` setting adds no delay. The other settings specify latency and jitter: `normal` adds 1 ± 1 ms, `elevated` adds 2 ± 2 ms, `burst` adds 6 ± 6 ms, and `overloaded` adds 25 ± 20 ms. The delays model service time variation independently of the regional network path. They do not enforce a server throughput limit.

### Chaos modes and environment controls

The default controller mode is `lite`. To run a bounded experiment, stop the current controller and run a single foreground controller while the workload is active. The commands below select the three-wave standard profile used in the scheduler evaluation. For the severe profile, use `--mode wow --seed 344`. Replaying a seed produces the same plan when the set of healthy regions at each probe is the same. Connection assignment and timing can still vary.

```sh
docker compose stop chaos
docker compose run --rm --no-deps chaos python /chaos/chaos.py --mode standard --seed 69 --cycles 3
```

| Mode | Regional VIP faults per wave | Rolling backend maintenance (`down`) | Auto backend load mix | Guard behavior |
| --- | --- | --- | --- | --- |
| `off` | None | `0` instances | `off` | Clears all toxics across all 12 proxies |
| `steady` | Baseline WAN RTT only | `0` instances | `normal` (or `CHAOS_BACKEND_LOAD`) | Keeps all regions and backends online with steady latencies |
| `lite` | `0-1` VIP (`100-400 ms` latency or reset) | `0-1` instance | `normal`, `elevated` | Reserves one TLS-verified VIP with at least `2` online backends |
| `standard` | `1-2` VIPs (`500-1,500 ms` latency, reset, down, stall, `16 KB/s`) | `1-2` instances | `normal`, `elevated`, `burst` | Reserves one TLS-verified VIP with at least `2` online backends |
| `wow` | `2` VIPs (`2,500-7,000 ms` latency, reset, down, stall, `2 KB/s`) | `2-4` instances | `elevated`, `burst`, `overloaded` | Reserves one TLS-verified VIP with at least `1` non-overloaded backend |
| `hardcore` | `2-3` VIPs (`6,000-15,000 ms` latency, reset, down, stall, `1 KB/s`) | `2-6` instances | `burst`, `overloaded` | Can fault all three VIPs or drain all three instances in a region |

For unattended runs, set `CHAOS_MODE`, `CHAOS_SEED`, and `CHAOS_CYCLES` before starting the Compose service. Zero cycles means continuous operation. A finite run clears the faults after the last wave. For a timed recovery measurement, restart the controller with `CHAOS_MODE=steady` and `CHAOS_CYCLES=0` to restore baseline delays. Set `CHAOS_REGION_RTT=flat` to remove the baseline WAN delay or `CHAOS_BACKEND_LOAD` to a specific band to override automatic selection.

To clear all VIP and backend faults immediately, stop the controller or run an explicit reset:

```sh
docker compose stop chaos
docker compose run --rm --no-deps chaos python /chaos/chaos.py --reset
```

## Interactive terminal UI and certificate revocation

Stop the `chaos` container when you want exclusive manual control, then launch `chaos/tui.py` from a Python 3.10+ environment with `chaos/requirements-tui.txt` installed:

```sh
python3 -m venv .venv-tui
.venv-tui/bin/python -m pip install -r chaos/requirements-tui.txt
.venv-tui/bin/python chaos/tui.py
```

The TUI displays one column per region with VIP fault checkboxes, instance maintenance toggles, and load selectors. Use `--api http://127.0.0.1:PORT` if you changed the API port. Quitting the TUI leaves faults in place. Run the reset command above when finished.

All three instances in a region share a certificate. To test revocation, run the first command and allow a client enforcing CRL validation to refresh its evidence before checking a **new** handshake. Existing sessions can remain open. The last two commands issue a replacement certificate and restart only the affected servers.

```sh
docker compose exec pki sh /opt/lde/pki.sh revoke 2
docker compose exec pki sh /opt/lde/pki.sh renew 2
docker compose restart tacplus-2-1 tacplus-2-2 tacplus-2-3
```

## Reproduce the adaptive window response to jitter

Run this comparison from `lde/labs/topologies/multi-region` on Linux with a fresh Compose project. The meter controls all twelve proxy paths and clears their settings when it exits. Do not run the chaos controller or the interactive console in this project. The meter needs a certificate issued with a CRL address reachable inside the Compose network, so use new PKI volumes. If the default host ports are occupied, set the port variables before starting the project.

```sh
cargo build --release --locked -p tacacsrs-agentd -p tacacsrs-agent-health -p tacon
(
  export COMPOSE_PROJECT_NAME=tacacs-jitter COMPOSE_FILE=compose.yml:jitter.yml
  export CRL_DISTRIBUTION_URL=http://crl/crl/ca.crl
  docker compose build pki tacplus-1-1 &&
  docker compose up -d --wait lb-region-1 lb-region-2 lb-region-3 crl &&
  docker compose run --rm -T --no-deps meter > default.csv &&
  docker compose run --rm -T --no-deps meter --depth 100 --raised > raised.csv &&
  docker compose run --rm -T --no-deps meter --depth 100 --raised --jitter 0 > control.csv
  docker compose down --volumes
)
```

Each row represents a fresh single-worker agent with a limit of three pooled connections per regional VIP. The driver alternates authorization and accounting requests over dedicated downstream connections. The default depths are 1, 4, 16 and 100 concurrent requests. The meter leaves the operation queues at their defaults. `--raised` raises the operation and aggregate packet rates to 1,000,000/s to expose capacity above the normal 512/s aggregate limit.

The meter preserves regional WAN delays and adds 25 ms of downstream backend delay. `--jitter` sets the variation in milliseconds (default 20). Toxiproxy delays ordered stream chunks, so adjacent replies can share a delay. The networking test `independent_service_jitter_distinguishes_limited_workers_from_parallel_peers` separately models independent processing times with 1, 4, 8 and 48 workers.

After six seconds of warmup, the meter records about 16 seconds of traffic. Compare `sessions_s` and the mean `queued` count with each region's median ordinary window, median connected socket count and total new sessions. A socket opened during the initial burst may remain idle throughout measurement. Use the regional session counts to distinguish that case from sustained spillover. With one client, a persistent drop from 48 to four credits cannot be explained by requests queueing behind one another.

## Cleanup and offline tests

Run `docker compose down` to stop the lab and retain its PKI for reuse. If you intend to discard the lab CA, certificates, and revocation state, use `docker compose down --volumes` instead. A new CA requires a corresponding update to the client's trust anchor.

Run the offline controller tests from the repository root:

```sh
python3 -m unittest discover -s tests/e2e -p test_lde_multi_region.py -v
```
