# tacacsrs-sonic

SONiC ConfigDB datastore backend for the central TACACS+ client service
(`tacacsrs-agentd`).

This crate is one concrete implementation of the
[`tacacsrs_config::source::ConfigDatastore`] trait. It bridges between SONiC's
Redis-backed Configuration Database (`CONFIG_DB`, database index `4`) and the
shared `ietf-system-tacacs-plus` YANG configuration consumed by the agent.

## What the bridge does

1. Reads `TACPLUS|global`, `TACPLUS_AGENT|*` and the server tables selected by `transport_mode` as one atomic snapshot. Redis skips inactive tables entirely.
2. Parses raw Redis hashes into private typed rows before producing any RFC
   configuration.
3. Orders TLS candidates before TCP candidates, then sorts each transport by descending priority with a stable normalized name/endpoint tie-breaker.
4. Maps compatibility rows into [`tacacsrs_config::TacacsPlusServer`] values.
5. Subscribes to Redis keyspace notifications (`__keyspace@4__:TACPLUS*`) and
   re-emits a [`tacacsrs_config::source::ConfigChange`] when relevant keys change.

The [`mapping`] module implements parsing and field mapping as pure functions
and fully unit-tests them without a live Redis. The Redis client only handles
I/O.

## Service registration

`SonicSource::register` adds the SONiC `SourceBundle` to a `ServiceCollection` for [`HostApplicationBuilder`](../tacacsrs_agent/README.md#host-application-builder) without reading ConfigDB at startup. The bundle contains the datastore, credential provider and bootstrap local services. The Client API and health endpoints start while the proxy waits for a valid `TACPLUS_AGENT|global` row. Missing or invalid settings reject the candidate.

## Observation Ownership

`SonicConfigDb::observe()` establishes Redis notification delivery before the baseline read.
The returned session owns a notification pump and its pending snapshot future.
The pump coalesces invalidations through a bounded watch channel and never waits for a slow snapshot consumer.
There is no separate reload worker. Cancelling `next()` retains the pending read and concurrent invalidations.

Dropping the observation cancels the pump and drops the pending Redis operation. Loss of the Pub/Sub connection returns an observation error, and the agent opens a new session before it reads a recovery baseline. Rejected snapshots or downstream candidate rejections retain the previous accepted snapshot, retry after `SonicConnection::retry_interval` (default 5 seconds), and reconcile periodically every `SonicConnection::reconcile_interval` (default 60 seconds). The first valid snapshot after a rejection emits a recovery change even when its TACACS+ delta is empty, and a change to the forwarder local services also emits a change when the TACACS+ delta is empty. The native tests verify idle cleanup, pending-read cleanup, cancellation, disconnect recovery, and removal of the final server.

`ConfigDatastore` requires an explicit observation implementation. Its former `subscribe()` method and default observation adapter are removed.
One-shot `load()` remains available for non-observing callers.

## Listener settings

`TACPLUS_AGENT|global` supplies the listener settings. The proxy requires a loopback address when enabled. Its port defaults to 49. Select `proxy_credential_source=global` to inherit `TACPLUS|global.passkey`; the default `none` accepts unobfuscated traffic.

Mapping no longer deletes local compatibility rows or rejects TLS self-targets.
Canonical snapshots retain those rows and their credentials. The daemon's shared runtime filter performs both decisions before publication.
Distinct loopback addresses remain distinct hosts. IPv4-mapped addresses normalize to their IPv4 equivalents, but hostnames do not imply a particular IP address.

The daemon checks resolved destinations against the bound listener configuration and current local interfaces.
Uncertain DNS results reject the candidate instead of bypassing loop validation.
The agent also applies a connection-time guard using the actual bound proxy address, refreshed interfaces, and connected socket addresses.
Every resolved destination is checked before TCP connect. The connected socket is checked again before TLS or TACACS+ I/O.
These runtime checks supplement publication-time validation without changing the canonical SONiC snapshot.

## TLS credentials

Each TLS row selects an mTLS profile, explicit mTLS files or an EPSK profile. The mapper builds central keystore and truststore references without opening files. Mixed layouts, verification overrides and inline keys reject the snapshot. Certificate authentication also requires `TACPLUS_AGENT|certificate_revocation`. See [TLS credentials and transport selection](../../docs/sonic.md#tls-credentials-and-transport-selection) for the field names and file layout.

## Compatibility isolation

Existing `TACPLUS` and `TACPLUS_SERVER` rows retain plain TCP/shared-secret
behavior. The mapper rejects the former provisional `use_tls`, `domain_name`,
and `sni_enabled` fields in those tables. TLS configuration belongs only in
`TACPLUS_SERVER_TLS`.

| Key on `TACPLUS_SERVER|<addr>` | YANG field                             |
|------------------------------------------|----------------------------------------|
| `single_connection`                      | `single-connection`                    |
| `vrf`                                    | `vrf-instance` for `mgmt`, absent for `default` or empty |
| `vrf_name`                               | Extension alias for `vrf-instance`     |
| `src_intf` (also on `global`)            | `source-interface`                     |
| `src_ip`                                 | `source-ip`                            |
| `egress_intf` (also on `global`)          | `tacacsrs:egress-interface`             |
| `binding_policy` (also on `global`)       | `tacacsrs:binding-policy`               |
| `server_type`                            | `server-type` bitset, defaults to `all`|

Unknown compatibility keys remain tolerated for existing SONiC deployments,
but the mapper never logs their values. TLS and forwarder tables are strict
because unknown fields there can change security behavior.

Both server tables accept `vrf`, `vrf_name`, `src_ip`, `src_intf`, `egress_intf`, and `binding_policy`.
The upstream SONiC `vrf` key accepts `mgmt` or `default`. Empty values also select no VRF.
The extension alias `vrf_name` supports other Linux VRF names. Its `default` and empty values also select no VRF.
If both keys exist, their normalized selections must match. Conflicting selections reject the snapshot.
These rules apply to both the compatibility and TLS tables.
The [upstream SONiC model](https://github.com/sonic-net/sonic-buildimage/blob/master/src/sonic-yang-models/yang-models/sonic-system-tacacs.yang)
defines the canonical `vrf` key that `config tacacs add --use-mgmt-vrf` writes.
`src_intf` selects a source address, not the egress path.
For named management egress and automatic source selection, set `egress_intf` to the Linux device name.
Omit `src_ip` and `src_intf` for kernel source selection.
Per-server values override global values. `binding_policy` accepts `best-effort` (default) or `strict`.
See [local TCP binding](../../docs/configuration.md#local-tcp-binding) for fallback scope and Linux requirements.

## Credential provider

`SonicCredentialResolver` reads SSL profiles below `/etc/sonic/ssl-certs`. A profile supplies `ca-bundle.pem`, `cert.pem` and `key.pem` for mTLS or `psk.bin` for EPSK. `SonicCredentialRoots::allow_directory` extends the host allowlist for explicit mTLS files only.

`credentials` creates the resolver and the optional change source from a `SonicConnection`.

The Linux provider opens each component relative to a directory descriptor without following symlinks. Production requires `root:ssl-certs` ownership, `0750` credential directories and `0640` regular files with one link. EPSKs contain 16 through 4096 raw bytes. PEM inputs are limited to 4 MiB per file. The resolver parses both parts of a combined identity from the same buffer and propagates the certificate chain's validity interval. Metadata must remain stable across each read. Errors expose only typed request context.

Each resolution receives the caller's registered `WorkScope`.
The provider registers a lease before `spawn_blocking` and moves it inside the actual closure.
The returned private tuple retains that lease while its result waits for consumption or disposal.
Cancellation before start, during execution, or after completion cannot release coordinator capacity while registered work or results remain.
Errors and unwind also release their leases. Dropping a join handle alone is not completion.
The provider cannot hard-cancel a started OS read. Permanently stuck registered work deliberately retains its preparation slot.

`SonicCredentialChangeSource` watches each credential directory independently. If a watch fails while another remains active, the source logs the failure and retries that directory every five seconds. Recovery triggers reconciliation across references. If all watches fail, the agent retries the subscription. File replacement and rescan events also trigger reconciliation. The watcher ignores access-only events.

Dropping the subscription cancels its workers. A blocking registration or re-registration already in progress can finish after cancellation, but cannot deliver events to the dropped stream.
`watch_credential_changes` exposes the owned debounced stream directly and requires an active Tokio runtime.
The agent re-resolves affected credentials and prepares an atomic runtime candidate from its retained canonical source.
The watcher never patches bytes into an active runtime. This supports
immutable-ID ConfigDB switches and explicit same-ID atomic replacement while
preserving the prior runtime on missing or rejected material.

## Example watcher

The `configdb_watch` example demonstrates the crate's runtime contract: it
opens one observation, prints its baseline, and then prints each
`ConfigChange` from that same session. Each change
event carries the complete latest TACACS+ snapshot plus a delta that consumers
can use to decide whether an incremental update is enough. The example defaults
to a local TCP Redis instance so it works with Docker or WSL. Production SONiC
deployments normally use the Unix domain socket default from `SonicConnection`.

Run the full local smoke test with Podman from the repository root:

```powershell
.\lde\run-sonic-configdb-smoke.ps1
```

The manual equivalent is:

SONiC TACACS+ server priorities are in the range `1..64`. The daemon prefers
higher values and places them earlier in its failover order.

```bash
podman run --rm -p 6379:6379 redis
redis-cli -n 4 CONFIG SET notify-keyspace-events KEA

redis-cli -n 4 HSET 'TACPLUS|global' \
   timeout 5 auth_type pap src_intf Management0
redis-cli -n 4 HSET 'TACPLUS_SERVER|192.0.2.10' \
   priority 64 tcp_port 49 timeout 10 single_connection true

cargo run -p tacacsrs-sonic --example configdb_watch -- \
   --redis-url redis://127.0.0.1:6379 \
   --redis-db 4
```

In another terminal, mutate the Redis rows and watch the example print the
computed delta:

```bash
redis-cli -n 4 HSET 'TACPLUS_SERVER|192.0.2.20' \
   priority 32 tcp_port 49
redis-cli -n 4 HSET 'TACPLUS_SERVER|192.0.2.10' timeout 20
redis-cli -n 4 DEL 'TACPLUS_SERVER|192.0.2.20'
```

The example intentionally reports only whether a shared secret is configured.
It never prints secret values or the credential-bearing Redis URL. The mapper treats compatibility rows without a
per-server or global `passkey` as unobfuscated plain TCP.
