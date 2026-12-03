# Black-Box End-to-End Tests (`tests/e2e`)

This `pytest` suite exercises compiled Linux binaries (`tacacsrs-agentd`, `tacacsrs-agent-health`, and `tacon`) as external OS processes alongside real dependencies such as `redis-server`, `openssl`, Unix domain sockets, TCP proxy sockets, POSIX signals, and `systemd-notify` helpers.

## Scope and scenario files

Use `tests/e2e` for black-box multi-process workflows, live file and ConfigDB reloads, CLI interoperability, and end-to-end client-to-proxy-to-TLS-upstream behavior. Keep deterministic paused-clock unit tests and fine-grained internal state-machine checks in Rust (`#[cfg(test)]` and `libraries/tacacsrs_testkit`).

When adding a complex multi-actor scenario, place the scenario in its own `test_scenario_<name>.py` module and document the scenario at the top of the file before the test code:

- **Motivation**: Explain the operational risk or deployment behavior under test.
- **Topology**: Name the processes, listeners, credentials, and `tacacsrs:local-services` or `tacacsrs:runtime-policy` settings.
- **Expected sequence and outcomes**: List each step in order and state the observable wire, socket, health, and process outcomes that must hold.

Shared process, Redis, and PKI fixtures live in [`conftest.py`](./conftest.py). Minimal RFC 8907 framing, MD5 obfuscation, and TLS 1.3 upstream peer helpers live in [`tacacs_wire.py`](./tacacs_wire.py). Keep timing assertions compatible with slow emulated targets because CI runs this suite on both native AMD64 and QEMU ARMhf.

## Running locally

```bash
# Builds current debug binaries with Cargo and runs all E2E scenarios
python3 -m pytest -v tests/e2e

# Point at prebuilt release or cross-compiled binaries (used in CI and ARMhf QEMU)
python3 -m pytest -v tests/e2e --bin-dir target/release
```

## KubeSONiC three-upstream deployment check

The [three-peer scenario](./test_scenario_kubesonic_proxy_mtls.py) starts `tacacsrs-agentd --kubesonic` and configures it through isolated `TACACSD_` values. It seeds a private Redis ConfigDB with three upstream addresses and uses generated client and server certificate chains. The peers verify client certificates and record which TLS connection carried each request. The scenario runs both proxy failover strategies. It checks TCP session closure, TLS 1.3 single-connect negotiation and reuse, route recovery, certificate verification and rotation, Redis outage and recovery, and accounting delivery under mixed traffic.

Run the scenario on Linux with `unshare`, `ip`, and permission to create an unprivileged user and network namespace. Install the existing E2E prerequisites (`pytest`, Redis, and OpenSSL). Build the binaries before isolating the network. The namespace keeps the TLS peers and loopback proxy local without touching host interfaces or ConfigDB. Use test credentials only.

```bash
cargo build --release --locked --bins -p tacacsrs-agentd -p tacacsrs-agent-health -p tacon

unshare --user --map-root-user --net sh -c '
    set -eu
    ip link set lo up
    ip addr add 192.0.2.31/32 dev lo
    ip addr add 192.0.2.32/32 dev lo
    ip addr add 192.0.2.33/32 dev lo
    ip route add 192.0.2.1/32 dev lo src 192.0.2.31
    exec env TACACSRS_E2E_KUBESONIC_NETWORK=1 python3 -m pytest -v tests/e2e \
        --bin-dir target/release -o junit_family=xunit1 --junitxml target/kubesonic-e2e.xml
'
```

The suite skips the three-peer scenario unless `TACACSRS_E2E_KUBESONIC_NETWORK=1` is set. The test requires the private fixture network when enabled. If Linux blocks unprivileged namespaces, run on an isolated Linux test host where they are available. A report that skips the scenario does not establish the deployment path.

`tacon --dedicated` exercises PAP, session and command authorization, and command accounting over the raw TCP listener. The packet fixtures cover interactive ASCII login and native-shaped accounting START, STOP, and WATCHDOG records. Verify native PAM admission, Bash enforcement, auditd retry behavior, and production capacity separately. Confirm the [KubeSONiC downstream credential mode](../../docs/kubesonic.md#kubesonic-compared-with-sonic-mode) and deployment trust layout.
