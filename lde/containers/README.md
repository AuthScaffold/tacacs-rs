# TACACS-TLS development servers

This Compose setup runs three TACACS-TLS servers, an HTTP certificate revocation list (CRL) endpoint, and Toxiproxy network chaos in lite mode by default. Each server has its own certificate and key, signed by the persistent development CA, and uses the SNI name `MyServer`. The setup is for local testing: the TACACS configuration permits the listed test users, and chaos deliberately interrupts upstream traffic.

Run these commands from `lde/containers` in a Linux shell with Docker and Compose. On Windows, use WSL.

```sh
docker compose up -d --build --wait
```

The three TACACS servers share the local [build recipe](tacplus/Dockerfile), which builds upstream `tac_plus-ng` from the `event-driven-servers` master branch. The Alpine build dependencies include `linux-headers`, required for `linux/sockios.h`. The build needs network access to the Alpine package repositories and GitHub.

On an empty installation, the PKI service generates a ten-year CA in its private volume, issues 90-day server certificates, and publishes a signed, seven-day CRL. Existing volumes retain their CA, certificates, and revocation history; upgrading does not rotate trust or extend the existing CA's lifetime. The service refreshes the CRL every five minutes and after each revocation. Nginx serves only the public CA certificate and CRL; it has no access to private keys or the CA database. The TACACS containers each receive only their own certificate, key, and CA certificate. No seed certificates or private keys are required in the checkout.

## Connect from SONiC

The default addresses use the QEMU host alias. Enable SNI and certificate verification, and trust the running PKI's public CA rather than pinning a server certificate. To export that CA from the local stack:

```sh
docker compose exec -T pki cat /public/ca.crt > lde-ca.crt
```

| Service | Address from SONiC |
| --- | --- |
| TACACS server 1 | `10.0.2.2:5449`, SNI `MyServer` |
| TACACS server 2 | `10.0.2.2:6449`, SNI `MyServer` |
| TACACS server 3 | `10.0.2.2:7449`, SNI `MyServer` |
| Signed CRL | `http://10.0.2.2:8080/crl/ca.crl` |
| Public CA certificate | `http://10.0.2.2:8080/ca.crt` |

For an agent elsewhere, set `CRL_DISTRIBUTION_URL` before the first startup to an HTTP URL reachable from that agent. The published host port remains `8080`. The PKI service rejects a later URL change because existing certificates still contain the original URL.

## Install the agent in the SONiC VM

The checked-in [upstream template](agent/upstreams.json.template) and [systemd override](agent/90-lde-yang.conf) reproduce the tested VM configuration. The agent uses YANG file mode because the current SONiC ConfigDB TLS mapping supports PSK credentials only; it cannot represent these certificate TLS and CRL settings.

Start the containers first, and ensure the SONiC VM is running with key-based SSH and passwordless `sudo`. From `lde\containers` in Windows PowerShell, run:

```powershell
..\sonic-vm\Set-SonicLdeAgent.ps1
```

The helper builds `tacacsrs-agentd` and `tacon` together through WSL. Use `-NoBuild` to reuse existing Linux artifacts in `target\debug`, or `-Profile release` to build and use release artifacts. By default, it exports the public CA from the running PKI service through WSL Compose and embeds its DER data in the generated YANG configuration. Use `-CaCertificate` to supply a public CA file explicitly. The helper does not export private keys.

Before the guest preflights and installation, the helper stops a running chaos controller and clears stale faults so that all three upstreams can be tested. It resumes the controller afterward, including after a deployment failure, only if the controller was running before the preflights. The existing chaos mode and seed are preserved.

**Warning:** The helper replaces `/etc/tacacsrs/lde.json` and the managed `/etc/systemd/system/tacacsrs-agentd.service.d/90-lde-yang.conf` override, installs `/usr/local/libexec/tacacsrs-agentd-lde`, and restarts the service. It preserves an existing base unit and uses the repository's SONiC example unit when none is installed. It does not change native SONiC AAA policy, ConfigDB rows, or the original installed agent binary.

The installed agent keeps the three TLS upstreams in the table above and provides these local services:

| Setting | Installed value |
| --- | --- |
| Upstream configuration | `/etc/tacacsrs/lde.json`, watched for changes |
| Client API | `/run/tacacs/tacacs.sock`, mode `0666` |
| TCP proxy | `127.0.0.1:49`, unobfuscated TACACS+ with no downstream shared secret |
| Revocation | Hard-fail, with the CRL URL above allowed and prefetched |
| Persistent CRL cache | `/var/cache/tacacsrs/crl` |

The local TCP proxy accepts clients only inside SONiC. Upstream traffic still uses certificate TLS, SNI `MyServer`, and CA verification. The helper tests authentication, authorization, and accounting through the proxy, plus authorization through IPC, and removes its staging files. Re-running the helper reapplies the managed configuration.

Inspect the service logs in the guest:

```sh
sudo journalctl -f -u tacacsrs-agentd.service
```

## Network chaos

The main Compose file includes [Toxiproxy](https://github.com/Shopify/toxiproxy) and the chaos controller. Toxiproxy owns the three host ports and forwards TLS bytes to the servers. The SONiC configuration, SNI, certificates, and CRL URL do not change. The CRL server is outside the fault paths. A normal `docker compose up -d --wait` starts lite-mode chaos.

Run these commands from `lde/containers` in WSL or another Linux shell to select a mode and seed:

```sh
export CHAOS_MODE=lite
export CHAOS_SEED=42
docker compose up -d --wait
docker compose logs -f chaos
```

Set `CHAOS_MODE` to choose the intensity. Timing and fault selection are random within these ranges. Latency is applied in each direction, with an additional 25% jitter; the table gives the configured delay before jitter.

| Mode | Affected servers per wave | Fault duration | Fully restored interval | Latency per direction | Faults |
| --- | --- | --- | --- | --- | --- |
| `lite` | 1 | 4-8 s | 45-75 s | 100-400 ms | Latency or connection resets |
| `standard` | 1-2 | 8-15 s | 25-40 s | 500-1,500 ms | Latency, resets, refused connections, silent stalls, or bandwidth limits |
| `wow` | 2 | 15-30 s | 20-30 s | 2,500-7,000 ms | The same faults, with longer disruptions and tighter bandwidth limits |
| `hardcore` | 2-3 | 20-40 s | 5-10 s | 6,000-15,000 ms | The same faults, including simultaneous faults on all three paths |

Lite, standard, and wow reserve one path with no injected faults for the entire wave. Before each wave, the controller checks TLS connectivity, CA trust, and SNI, then chooses the reserved path from the successful checks. Every wave ends by restoring all paths, and the fully restored interval lets the agent reconnect before the next wave. These controls preserve an available route when the backing servers and PKI are healthy; an individual request can still time out while the agent discovers that route. The checks do not prove application-level authorization or certificate revocation status.

**Warning:** Hardcore can make all three paths unusable for a wave. Requests can fail until the recovery interval, and recovery is not a guarantee that every request succeeds.

The controller affects established single-connect streams as well as new connections. A silent stall blocks traffic in both directions without immediately closing the connection. Bandwidth limits are 16 KB/s in standard, 2 KB/s in wow, and 1 KB/s in hardcore; small TACACS messages might not be noticeably affected by bandwidth limits alone.

To change modes, update the variable and recreate the controller:

```sh
export CHAOS_MODE=wow
docker compose up -d chaos
```

`CHAOS_SEED` makes the controller's selections repeatable; actual connection timing and Toxiproxy jitter remain nondeterministic. An empty seed generates and logs a new seed at startup. `CHAOS_CYCLES=0` runs until stopped; a positive integer runs that many waves and exits after restoring the paths. The default mode is lite, with a ten-second startup recovery window.

Control API requests allow ten seconds for a response because removing a toxic can take five seconds to drain buffered traffic. Restoration retries failed proxies once, reading their current state again because a timed-out request might already have applied its change. The controller starts no new wave until restoration succeeds. An unrecovered API error or absence of a verified TLS path stops injection, attempts cleanup, and reports the error. Docker retries a failed controller up to three times.

Stop injection with the following command. Normal shutdown restores all three paths and leaves Toxiproxy forwarding without faults.

```sh
docker compose stop chaos
```

If the controller was forcibly killed or cleanup reported an error, keep it stopped and explicitly clear the faults after Toxiproxy becomes reachable:

```sh
docker compose run --rm --no-deps chaos python /chaos/chaos.py --reset
```

Set `CHAOS_MODE=off` to keep the stack running without random faults:

```sh
CHAOS_MODE=off docker compose up -d --wait
```

Off mode clears faults and leaves the controller idle, so Compose can still wait for the full stack. To preserve your chosen mode across commands, export `CHAOS_MODE` in the shell or set it in a Compose `.env` file. Toxiproxy remains in the traffic path in every mode. It keeps fault state in memory, so restarting Toxiproxy clears injected faults too, but also disconnects clients. Neither container requires the Docker socket or privileged networking. The unauthenticated control API is published on host loopback at `http://127.0.0.1:8474`; containers on the Compose network can also reach it and must be trusted.

### Host-side terminal controls

The [chaos TUI](chaos/tui.py) runs outside Docker on Windows or Linux with Python 3.10 or later. It reads Toxiproxy directly, so it displays faults injected by the random controller and continues working when that controller is stopped. Toxiproxy and the backing servers must remain running.

After updating an existing stack, run `docker compose up -d toxiproxy` from this directory in your Docker-enabled shell to publish the loopback API port. Recreating Toxiproxy disconnects existing clients and clears its in-memory faults.

From `lde\containers` in Windows PowerShell, install and launch the TUI:

```powershell
python -m venv .venv-tui
.\.venv-tui\Scripts\python.exe -m pip install -r chaos\requirements-tui.txt
.\.venv-tui\Scripts\python.exe chaos\tui.py
```

From `lde/containers` in Linux or WSL:

```sh
python3 -m venv .venv-tui
.venv-tui/bin/python -m pip install -r chaos/requirements-tui.txt
.venv-tui/bin/python chaos/tui.py
```

Each of the three managed servers has a column with a large clickable header and defect checkboxes. Click a header to disconnect or reconnect its proxy. Green means no active configured defect, orange means at least one active toxic, and red means the proxy is disconnected. These colors describe injected faults; they do not measure backend health. State text accompanies each color. Missing proxies and API errors disable their controls; an API error marks the displayed state as stale until polling succeeds.

Use the mouse or press Tab to move between controls and Space to toggle a checkbox. Press Enter or Space on a server header to toggle its connection, `r` to refresh, and `q` to quit. The TUI polls approximately once per second. API operations run in the background, and controls pause while a manual change is pending. A slow toxic removal can take several seconds.

The severity selector defaults to `standard`. You can start with another preset using `--mode lite`, `--mode wow`, or `--mode hardcore`. The selector affects newly enabled defects, using the controller's existing latency ranges, jitter, and bandwidth values. All five defect types are available at every severity, and multiple checkboxes can be active together. The details below the checkboxes show observed toxic parameters and directions, including faults set by other clients. A checked box means that at least one toxic of that type is configured, even if its toxicity is zero or only one direction is present.

To use a different reachable control endpoint, pass `--api http://HOST:PORT`. Keep the unauthenticated API accessible only to trusted clients; the Compose mapping binds it to loopback by default.

Manual changes are allowed while random chaos runs. The controller can overwrite those changes, especially when it restores every proxy between waves. Stop only the controller for exclusive manual control:

```sh
docker compose stop chaos
```

Wait for this command to finish its cleanup before selecting faults in the TUI. Do not stop Toxiproxy. Restart random injection with `docker compose start chaos`.

**Warning:** Manual controls can fault or disconnect all three servers simultaneously. Opening and quitting the TUI leave the fault state unchanged. Uncheck defects and reconnect the servers when you finish, or use the explicit controller reset command above. A failed operation can be partially applied; inspect the refreshed state and error message before retrying.

The controller regression tests need only Python's standard library. Run them from the repository root:

```sh
python3 -m unittest discover -s tests/e2e -p test_lde_chaos.py
```

With the TUI requirements installed, run the terminal control tests from the repository root using the same Python environment:

```sh
python -m unittest discover -s tests/e2e -p test_lde_chaos_tui.py
```

The two live tests are skipped unless `CHAOS_TEST_API` and `CHAOS_TEST_CA` point to a dedicated running LDE Toxiproxy and its public CA certificate. Stop its chaos controller before running live tests; the tests inject faults into the three managed proxies and restore them afterward.

The PKI regression tests use isolated Docker volumes and require the built image. They do not use or change the running stack's PKI:

```sh
docker compose build pki
LDE_TEST_PKI_IMAGE=containers-pki python3 -m unittest discover -s ../../tests/e2e -p test_lde_pki.py
```

The image name assumes the default Compose project name, `containers`. Set `LDE_TEST_PKI_IMAGE` to your PKI image name if you use another project name.

## Configure another agent

Add this container next to the `server` list under `ietf-system-tacacs-plus:tacacs-plus` in the agent's YANG JSON configuration:

```json
"tacacsrs:certificate-revocation": {
  "enforcement": "hard-fail",
  "allowed-distribution-point": ["http://10.0.2.2:8080/crl/ca.crl"],
  "prefetch-distribution-point": ["http://10.0.2.2:8080/crl/ca.crl"],
  "allow-private-addresses": true,
  "cache-directory": "/var/cache/tacacsrs/crl"
}
```

In KubeSONiC mode, the equivalent process environment is:

```sh
TACACSD_REVOCATION_ENFORCEMENT=hard-fail
TACACSD_REVOCATION_ALLOWED_DISTRIBUTION_POINTS=http://10.0.2.2:8080/crl/ca.crl
TACACSD_REVOCATION_PREFETCH_DISTRIBUTION_POINTS=http://10.0.2.2:8080/crl/ca.crl
TACACSD_REVOCATION_ALLOW_PRIVATE_ADDRESSES=true
TACACSD_REVOCATION_CACHE_DIRECTORY=/var/cache/tacacsrs/crl
```

These settings are for `tacacsrs-agentd` with a YANG file or KubeSONiC source. They do not configure the native SONiC TACACS client. Ensure that the cache directory is writable by the agent. See [certificate revocation configuration](../../docs/configuration.md#certificate-revocation) for policy details.

## Test revocation and recovery

Revoke server 3 and publish the updated CRL:

```sh
docker compose exec pki sh /opt/lde/pki.sh revoke 3
```

After the agent refreshes its cached CRL, new connections to server 3 fail revocation checks. Servers 1 and 2 remain valid. Established connections remain open, so use a fresh client or re-establish the upstream connection to test enforcement. A new `tacon --config` process without a persistent CRL cache fetches the published CRL on its first handshake.

To restore server 3, issue a new certificate and restart that server to load it:

```sh
docker compose exec pki sh /opt/lde/pki.sh renew 3
docker compose restart tacplus-3
```

The new certificate has a new serial number. The old serial remains revoked. To publish a CRL immediately without changing certificates, run:

```sh
docker compose exec pki sh /opt/lde/pki.sh refresh
```

Normal container recreation and `docker compose down` preserve certificate identities and revocations in named volumes. Do not use `docker compose down -v` unless you intend to delete this development PKI, including the CA database and revocation history. Server certificates are not automatically renewed; use `renew` and restart the corresponding TACACS service before its certificate expires. If the CA expires, replace the development PKI and redistribute its trust certificate.
