# Configuration

This chapter explains how you configure `tacacsrs-agentd` and `tacon`: which settings exist, where each setting lives, which source supplies it, and when a change takes effect. It covers the YANG JSON document shape, the configuration sources of each run mode, local TCP binding, transport security, credentials, runtime policy, and validation and reload. Developers who change the YANG modules or the parsing code can find the model details in the [YANG](yang.md) chapter.

The configuration is a canonical YANG model in RFC 7951 JSON encoding. Upstream servers, shared credential bundles, and their transport security belong to the IETF `ietf-system-tacacs-plus:tacacs-plus` container. The project module `tacacsrs` augments that container with local binding leaves and the global `tacacsrs:certificate-revocation` container. The same project module adds two separate resources under `ietf-system:system`: `tacacsrs:local-services` for the local listeners and `tacacsrs:runtime-policy` for daemon timeouts, failover, and admission limits. A small set of process bootstrap inputs, for example worker threads and logging, stays outside the YANG model.

The following table summarizes where each group of settings lives, how you change it, and whether a change applies while the daemon runs. The [configuration sources](#configuration-sources) and [validation and reload](#validation-and-reload) sections explain the details.

| Setting | Where it lives | How you change it | When a change applies |
| --- | --- | --- | --- |
| Upstream servers and shared credential bundles | `ietf-system-tacacs-plus:tacacs-plus` (`server`, `client-credentials`, `server-credentials`) | `--server-addr` and the inline upstream flags, a `--config` YANG JSON file, or ConfigDB rows in SONiC and KubeSONiC mode | The daemon reloads a `--config` file and ConfigDB rows while it runs. Inline flag values need a restart. |
| Certificate revocation | `tacacsrs:certificate-revocation` inside `tacacs-plus` | The `--config` file, or `TACACSD_REVOCATION_` variables in KubeSONiC mode | The daemon reloads the `--config` file. KubeSONiC environment changes need a restart. |
| Local listeners | `tacacsrs:local-services` under `ietf-system:system` | Listener flags, a `--local-services` file, the SONiC `TACPLUS_AGENT\|global` row, or `TACACSD_SERVICES_` variables | SONiC applies listener changes at runtime. Other sources require a restart. |
| Runtime policy | `tacacsrs:runtime-policy` under `ietf-system:system` | A `--runtime-policy` file, SONiC `TACPLUS_AGENT` rows, or KubeSONiC `TACACSD_POLICY_` variables | File and SONiC updates apply at runtime. KubeSONiC environment changes need a restart. |
| Process bootstrap | Command-line flags or environment, not YANG | `--worker-threads`, `-v`, `--host-integration`, `--statistics-file`, and `--upstream-watchdog-interval-seconds`, or the `TACACSD_PROCESS_` and `TACACSD_LOG_` variables in KubeSONiC mode | Restart. |

The agent options are listed in [command-line options](agent.md#command-line-options). The listener resource is described in [canonical listener resource](agent.md#canonical-listener-resource), and the policy resource in [runtime policy](agent.md#runtime-policy).

## Basic JSON shape

Both `tacon` and `tacacsrs-agentd` can load TACACS+ server definitions from an RFC 7951 JSON document:

```json
{
  "ietf-system-tacacs-plus:tacacs-plus": {
    "server": [
      {
        "name": "primary",
        "server-type": "authentication authorization accounting",
        "address": "192.0.2.2",
        "port": 49,
        "shared-secret": "example-shared-secret",
        "timeout": 10
      }
    ]
  }
}
```

Use `--config <file>` with `tacon` or `tacacsrs-agentd` to load the configuration.

## Configuration sources

This section explains where `tacacsrs-agentd` gets its configuration in each run mode, how the runtime observes changes, and how `tacon` loads the same document. Every run mode produces the same canonical `TacacsPlus` snapshot, so the runtime applies one set of validation and publication rules to all of them.

### Datastores and observations

The `ConfigDatastore` trait in `tacacsrs_config::source` is the contract between a configuration source and the agent runtime. A datastore opens a `ConfigObservation` before the datastore reads its baseline, so a change that happens during the first read is not lost. Each observation event is either `Changed`, which carries the complete new snapshot with a `ConfigDelta`, or `CandidateRejected`, which carries no error text or configuration value. The snapshot is authoritative. The delta only describes which servers and root data changed. A `Changed` event can also carry the `tacacsrs:local-services` and `tacacsrs:runtime-policy` sections when the source owns them.

Each datastore declares its `SourceBehavior`. A datastore with change notifications (`Continuous`) is observed for the life of the process and restored after an observation failure. A datastore without change notifications (`None`) supplies one snapshot only. This difference controls what happens when the runtime rejects the initial configuration, as [validation and reload](#validation-and-reload) explains.

The following diagram shows how the run modes feed the runtime. The datastore supervisor and the policy supervisor both publish through the same runtime-generation boundary.

```mermaid
flowchart LR
    inline["--server-addr flags"] --> file_ds["CliFileDatastore"]
    yang["--config YANG JSON file"] --> file_ds
    sonic["SONiC ConfigDB"] --> sonic_ds["SONiC datastore"]
    kube["KubeSONiC ConfigDB rows"] --> kube_ds["KubeSONiC datastore"]
    file_ds --> obs["ConfigObservation events"]
    sonic_ds --> obs
    kube_ds --> obs
    obs --> supervisor["Configuration supervisor:<br/>resolve, validate, prepare"]
    policy["--runtime-policy file"] --> policy_sup["Policy supervisor"]
    supervisor --> publish["Revision-fenced publication"]
    policy_sup --> publish
    publish --> runtime["Active runtime generation"]
```

### Run modes of the agent

`tacacsrs-agentd` requires exactly one configuration source selector: `--server-addr`, `--config`, `--sonic`, or `--kubesonic`. Each selector owns a set of inputs, and the command line rejects flags that belong to another source. The rules are defined in [`cli.rs`](../executables/tacacsrs_agentd/src/cli.rs) and the [source registry](../executables/tacacsrs_agentd/src/source_registry.rs).

| Run mode | Source of servers | Datastore and credentials | Flags that the mode rejects |
| --- | --- | --- | --- |
| `--server-addr` | Repeated `--server-addr` values plus the inline upstream flags | `CliFileDatastore` over the inline values. No credential provider. | None. The inline upstream flags require `--server-addr`. |
| `--config <FILE>` | A YANG JSON file | `CliFileDatastore` that watches the file. No credential provider. | All inline upstream flags, for example `--shared-secret`, `--use-tls`, `--psk-key`, `--connect-timeout-seconds`, and `--dedicated`. |
| `--sonic` | SONiC ConfigDB `TACPLUS` tables | SONiC datastore with the SONiC credential provider | The inline upstream flags, `--local-services`, `--proxy-endpoint`, `--proxy-shared-secret`, `--proxy-credential-source`, and `--service-mode`. |
| `--kubesonic` | KubeSONiC ConfigDB `TACPLUS_SERVER` rows | KubeSONiC datastore with the mounted credential provider | Every other flag. All settings come from `TACACSD_` environment variables. |

In `--server-addr` mode, the daemon builds the snapshot from the flags and validates the flag values before the runtime starts, so an invalid address or security combination stops startup. The flag values cannot change later. If you supply `--client-certificate` and `--client-key`, the datastore watches those two files and publishes a new snapshot when their contents change. Without these files, the inline source has no change notifications. The flags are listed in [upstream encryption](agent.md#upstream-encryption).

In `--config` mode, the datastore watches the YANG JSON file. After each relevant file event, the datastore reads and validates the whole file again. A valid result becomes a new candidate, and an invalid result produces `CandidateRejected` while the previous snapshot stays active. The file follows the [basic JSON shape](#basic-json-shape).

In `--sonic` mode, the SONiC datastore maps ConfigDB rows into the YANG model and observes Redis keyspace notifications. The `TACPLUS_AGENT|global` row also supplies the proxy endpoint of the local services. `--listen-endpoint` and `--socket-mode` remain available and patch the SONiC local services. See [SONiC](sonic.md) for the schema mapping, startup, and [hot reload behavior](sonic.md#hot-reload-behavior).

In `--kubesonic` mode, ConfigDB server rows and mounted credential files are live inputs, and environment values are startup inputs. See [KubeSONiC](kubesonic.md) for the `TACACSD_` variables.

### Local services and runtime policy inputs

Outside SONiC and KubeSONiC mode, the listener flags (`--listen-endpoint`, `--proxy-endpoint`, `--service-mode`, `--socket-mode`, `--proxy-credential-source`, and `--proxy-shared-secret`) patch the default `tacacsrs:local-services` resource. Alternatively, `--local-services <FILE>` loads a complete resource from a file, and the command line rejects the listener flags when you use it. The daemon reads either input once at startup. See [canonical listener resource](agent.md#canonical-listener-resource).

In `--server-addr` and `--config` modes, `--runtime-policy <FILE>` selects a watched policy file. Without the flag, these modes use the generated YANG defaults. In `--sonic` mode, configure [runtime policy in CONFIG_DB](sonic.md#runtime-policy-in-config-db) alongside the server rows. An invalid update leaves the last known-good policy active and marks runtime health as degraded. See [runtime policy](agent.md#runtime-policy).

### How tacon loads configuration

`tacon` uses the same parser and validation rules but no datastore. In direct mode, `tacon --config <FILE>` reads the YANG JSON file once for each run, applies any `--validation-relaxation` options, inlines the shared credential bundles, and selects the first server whose `server-type` supports the command. `--config` conflicts with `--service-endpoint`, `--shared-secret`, `--use-tls`, `--client-certificate`, and `--client-key`. Without `--config`, `tacon` builds the same canonical model from its direct-mode flags. The `dump-yang-config` command prints the effective configuration as RFC 7951 JSON. See [tacon CLI](tacon.md).

## Local TCP binding

Linux applies the same local binding controls to plain TCP, certificate TLS, mTLS, and PSK TLS. The canonical YANG server remains authoritative. Endpoint preparation does not require interfaces or routes to exist. Each new connection reads current interfaces and addresses. Existing connections retain their original binding.

| Server leaf | Behavior |
| --- | --- |
| `source-ip` | Binds a concrete local IPv4 or IPv6 source address. |
| `source-interface` | Derives a usable address from this interface, as RFC 9950 specifies. It does not force egress. |
| `vrf-instance` | Selects a Linux VRF device and its routing table. |
| `tacacsrs:egress-interface` | Forces egress through this Linux device with `SO_BINDTODEVICE`. |
| `tacacsrs:binding-policy` | Selects `best-effort` or `strict`. The default is `best-effort`. |

The `source-ip` and `source-interface` leaves remain mutually exclusive. An explicit source choice is independent of `tacacsrs:egress-interface`. Without a source choice, the kernel selects an address for the destination family. With `source-interface`, the client selects the lowest usable same-family address in numeric order. The client excludes tentative addresses, deprecated addresses, and addresses that fail duplicate address detection. It excludes IPv6 link-local addresses for non-link-local destinations. The client prefers the local address, not the peer address, on point-to-point interfaces.

RFC `source-interface` can select a loopback address while traffic exits through another device. It does not select a VRF implicitly. In contrast, `tacacsrs:egress-interface` forces egress and lets Linux derive the VRF of that interface. When both interface and VRF are explicit, the interface must belong to that VRF. The same membership rule applies to RFC `source-interface` with an explicit VRF. An existing device that is not a VRF, or an interface in another VRF, causes an error in both policies. The client binds one device only. It never overwrites a VRF binding with an unchecked interface binding.

### Named management deployment

This example forces egress through `mgmt0`. The operator does not need its source IP. The destination uses a numeric IP. DNS and a hostname are not required. The example selects strict mode to prevent traffic from leaving through a different interface.

```json
{
  "ietf-system-tacacs-plus:tacacs-plus": {
    "server": [{
      "name": "management",
      "server-type": "authentication authorization accounting",
      "address": "192.0.2.49",
      "port": 300,
      "server-authentication": {},
      "tacacsrs:egress-interface": "mgmt0",
      "tacacsrs:binding-policy": "strict",
      "timeout": 5
    }]
  }
}
```

Certificate TLS still requires a trusted server certificate with a matching IP subject alternative name. The egress policy does not relax TLS identity, certificate, PSK, or TACACS+ checks. If `mgmt0` belongs to a VRF, Linux uses that VRF. An optional `vrf-instance` provides an additional membership check.

### Local availability and fallback

`best-effort` warns before each retry that removes unavailable local constraints. This policy can send traffic outside the requested management interface or VRF. For mandatory isolation, select `strict`.

- An unavailable source address removes only the source choice. Available egress and VRF constraints remain.
- An unavailable egress device or its device-binding capability removes only the egress request. An available explicit VRF and source remain in effect.
- An unavailable VRF removes the VRF and egress requests together. It also removes an interface-derived source that depends on explicit VRF membership. An independent explicit source IP remains.
- Verified local route absence removes the egress constraint first. A retained explicit VRF receives its own route check on the next attempt. The VRF is removed only if that independent check also fails. An independent explicit source IP remains until a separate availability check fails. With only a source choice left, verified route absence permits a retry without that source.
- TCP error numbers alone never authorize fallback. A fresh socket must report `ENETUNREACH`, `EHOSTUNREACH`, or `ENETDOWN` and a complete `TCP_INFO` counter of zero transmitted segments. This proves a local failure before any TCP packet left that socket. Remote ICMP errors follow transmitted segments and do not permit fallback. Connection refusal, connection reset, and generic timeouts do not permit fallback. DNS errors, host-guard errors, TLS errors, and authentication errors do not permit fallback.

The client applies `SO_BINDTODEVICE` and checks the full route and resolved route for the pinned TCP flow. Before Linux 5.18, a VRF-member socket binding alone does not enforce physical egress. Linux commit [`40867d74c374`](https://github.com/torvalds/linux/commit/40867d74c374) preserves the original member during route selection. The full-route query uses `RTM_F_FIB_MATCH`. Every live multipath hop must use the requested member before the resolved output can pass. Mixed-device multipath fails without fallback, even when the resolved query selects the requested member. Nexthop-ID routes and incomplete full-route replies fail without fallback because they do not prove physical egress. IPv6 source-bearing queries do not model the socket's strict physical-device selection. For a different output device, source-free queries can supply physical evidence within the same policy table. This alternate evidence requires a source-independent pinned route. A source-specific pinned route through another member fails explicitly, without fallback, because physical egress is unverifiable. Source-free errors permit fallback only when no IPv6 policy rule has a source prefix. The pinned table must also lack a possible member route for the destination. An available member route with an inconclusive lookup produces an explicit error, not a missing-route classification. Source-free table differences never permit fallback. These checks preserve valid nonpreferred IPv6 routes without a kernel-version assumption. The source-specific regression runs on the current kernel. Legacy-kernel runtime behavior remains untested.

For automatic selection, a short-lived local socket reserves the TCP port before the source lookup. The connection socket then binds that source and port before the reservation closes. It then checks the VRF table with that concrete source, TCP protocol, destination port, and reserved source port. All queries use the actual socket device, not a substituted VRF master. Thus, source-plus-member policy rules cannot escape the selected VRF table. The preliminary automatic-source query also uses the reserved port, including for VRF-master-only bindings. This check prevents main-table fall-through even when the VRF has no unreachable default. The application does not require the operator to install an unreachable default.

An inconclusive route query never permits route-based fallback. Device type and VRF membership errors remain invalid configuration, even when a device is down. Without a routing constraint, an unavailable route-inspection capability retains the enforced source binding and emits a warning. Unknown or truncated `TCP_INFO` evidence also retains the requested constraints. No UDP probe stands in for TCP routing. Protocol-specific and port-specific rules apply to the real TCP socket.

Every retry creates a fresh socket. Each destination permits at most four socket attempts. DNS resolution, destination attempts, and local fallback share the canonical TCP connection timeout. An enclosing request deadline can shorten this interval. Fallback does not restart either deadline. Malformed names, malformed source addresses, and inconsistent canonical choices always fail validation. Missing OS resources are connection-time availability errors, not invalid canonical configuration.

### Host requirements and validation

The host supplies devices, VRFs, addresses, and routes. The client never installs routes or changes network namespaces. Linux device names use the OS name, not a display alias. Names must contain 1–15 bytes. Windows direct mode remains available without local binding constraints. On other platforms, strict binding returns an unsupported error. Best-effort warns and retries without local binding.

Native Linux Docker deployments can use `--network host`. The application does not require `--privileged` or `CAP_NET_ADMIN`. Recent Linux kernels permit the initial device binding without `CAP_NET_RAW`. Older kernels and capability or seccomp restrictions can reject device binding. These errors follow the selected binding policy. Strict deployments need the required host permission.

DNS resolution still uses the process resolver. VRF-aware DNS and scoped destination addresses are not supported. Distinct named server entries may use the same address and port, including through different VRFs or source bindings. Entries with matching destination and routing constraints share pooled socket capacity; different routing constraints have separate budgets. See [scheduler connection modes](scheduler.md#single-connect-and-dedicated-mode).

The reproducible Linux lab uses disposable user and network namespaces:

```bash
python3 libraries/tacacsrs_networking/tests/linux_binding_lab.py
```

The lab requires Python 3, `iproute2`, `nft`, `unshare`, `setpriv`, and permission to create user namespaces. The lab captures peer-side SYN packets to verify actual source addresses and egress for IPv4 and IPv6. It also covers membership, source changes, local-route fallback, missing devices, and connection refusal. Regression cases cover VRFs without unreachable defaults, independent egress failures, remote ICMP errors, and deadline expiry. They also cover source-plus-member policy rerouting, UP unused VRF members, IPv6 output mismatches, and ordinary local-address paths. Metric and prefix cases compare all three source choices and both policies against independent bound Rust TCP controls. TCP-only route rules also disagree deliberately with no-send UDP probes. The peer uses nftables to generate remote ICMP errors while the client retains a valid local route. The lab repeats read-only connection cases without effective capabilities. It does not change host interfaces or routes.

Validation ran on Linux 6.18.33 under WSL2. SONiC 5.10 was not tested. VRF validation requires selected-source and table metadata, plus TCP protocol and port lookup support. Local routing-error classification requires the Linux `TCP_INFO.tcpi_segs_out` field and its complete ABI prefix. That counter exists in Linux 5.10, but the implementation checks the returned length instead of assuming a kernel version. QEMU 7.2 linux-user treats `SOL_TCP` replies as four-byte integers and truncates `TCP_INFO`. The socket regression reports this unsupported result explicitly and still exercises socket ownership transfer. Unsupported or inconclusive evidence does not authorize fallback.

## Transport security

Each upstream server uses exactly one transport security choice. In the YANG model, the `security` choice of a server selects either the TLS branch (`client-identity` and `server-authentication`) or the `shared-secret` leaf, and validation rejects a server that sets both. This rule keeps every server in one valid state: TCP, certificate TLS, mutual TLS (mTLS), and TLS 1.3 pre-shared keys (PSK) are never mixed in one server entry. The available choices are these:

- Plain TCP with a `shared-secret`. TACACS+ obfuscates packet bodies with an MD5-based XOR stream. This obfuscation is not encryption, so use it only on networks that you otherwise protect.
- Certificate TLS 1.3, where the client verifies the server certificate against configured trust.
- mTLS, which is certificate TLS 1.3 plus a client certificate that the client presents to the server.
- TLS 1.3 with an external pre-shared key (EPSK), where both peers authenticate through a shared key instead of certificates.

The following table maps each choice to its inputs and to the subsection that documents it. The agent flags apply only in `--server-addr` mode, as [upstream encryption](agent.md#upstream-encryption) describes. `tacon` uses the same flag names in direct mode; see [encryption](tacon.md#encryption-direct-mode-only).

| Choice | YANG inputs on the server | Command-line inputs | Details |
| --- | --- | --- | --- |
| Plain TCP | `shared-secret` | `-k`/`--shared-secret` | [Basic JSON shape](#basic-json-shape) |
| Certificate TLS 1.3 | `server-authentication` with `ca-certs`, `ee-certs`, or both; optional `domain-name` and `sni-enabled` | `--use-tls` | [Certificate peer identity](#certificate-peer-identity), [certificate trust](#certificate-trust), [certificate input boundary](#certificate-input-boundary) |
| mTLS | The certificate TLS inputs plus `client-identity/certificate` | `--use-tls` with `--client-certificate` and `--client-key` | [TLS with inline certificate material](#tls-with-inline-certificate-material), [client certificate chains](#client-certificate-chains) |
| TLS 1.3 EPSK | `client-identity/tls13-epsk`, optional `server-authentication/tls13-epsks`, and optional `tacacsrs:psk-dhe-ke-groups` | `--use-tls` with `--psk-identity`, `--psk-key`, `--psk-key-exchange`, and `--psk-key-exchange-groups` | [EPSK presence](#epsk-presence), [TACACS+/TLS PSK-DHE augmentation](#tacacstls-psk-dhe-augmentation) |

The YANG model requires an explicit `port` on every server. When you omit the port in a command-line server address, the input builder selects port `49` for plain TCP and port `300` for the TLS choices. Certificate revocation checks apply to the certificate TLS choices and are configured once for all servers; see [certificate revocation](#certificate-revocation).

The `--insecure-disable-certificate-verification` flag is for development only. Do not use it in production. The flag skips server certificate verification and permits server impersonation.

### Certificate peer identity

For certificate TLS, `domain-name` selects the expected peer identity when configured. Otherwise, verification uses `address`. DNS names match certificate DNS SANs, and numeric addresses match IP SANs. The client also performs its existing certificate trust verification. Setting SNI alone is not identity verification.

`sni-enabled` controls the DNS name sent in the TLS `ClientHello`, not whether the peer identity is verified. When it is true, `domain-name` is required and sent as SNI. An omitted or false value sends no SNI. A configured domain remains the verification identity even when SNI is disabled. IP addresses are not sent as certificate-TLS SNI names.

The implementation disables CN fallback and partial-label wildcards. A complete leftmost-label wildcard can match one label, not multiple nested labels. This follows the DNS/IP identity rules referenced by RFC 9887 Section 3.4.2 and RFC 9525. Full RFC 9887 conformance remains unclaimed. Revocation coverage and other profile requirements remain incomplete.

Migration can require certificates with matching SAN entries. Chain trust alone no longer permits a certificate for a different identity. The explicit development-only verification override still bypasses certificate verification and permits server impersonation.

### Certificate trust

The pinned TLS YANG model gives CA and end-entity bags different meanings:

| Selection | Accepted certificate |
| --- | --- |
| `server-authentication/ca-certs` | A peer with a valid path to a configured authority |
| `server-authentication/ee-certs` | A peer whose DER certificate exactly matches a configured entry |
| Both | A peer accepted by either trust rule |

An end-entity entry is not a CA grant. It cannot authorize another leaf, including a renewed certificate with the same public key. A CA-signed exact entry works without its issuer in the authority bag. Identity, time validity, and server-purpose checks still apply. When both bags are configured, a separate valid authority path remains sufficient even if an exact entry shortens OpenSSL's initial path.

Explicitly selected bags must contain materialized certificates. Empty selections fail during preparation and cannot silently enable platform trust. With neither bag selected, the existing server-authentication-only API retains its platform-trust behavior. Configured trust excludes platform roots. Preparation does not modify the authoritative bags or their references.

This replaces the old combined-root behavior. Certificate renewal can require updating an exact `ee-certs` entry. Use CA trust only when authorizing other valid certificates issued by that authority is intended. For CRL checks, see [certificate revocation](#certificate-revocation). Full RFC 9887 conformance remains unclaimed.

### Certificate input boundary

Each `cert-data` value must contain exactly one DER certificate. Concatenated certificates and trailing bytes fail before runtime publication. This rule also applies to each CA or end-entity trust-bag entry. Multiple entries remain supported. CLI client certificate files accept a PEM chain or one DER certificate. Each individual DER value must still contain exactly one certificate. The development verification override does not relax certificate framing.

If separate `public-key` metadata is supplied, `public-key-format` must also be present, and vice versa. TLS preparation supports `ietf-crypto-types:subject-public-key-info-format` with exactly one DER SPKI value that matches the certificate's public key. The private key must still match the certificate. SSH public-key encoding is explicitly unsupported for TLS certificate metadata. Malformed, incomplete, mismatched, and trailing public-key data fail before publication, including when certificate verification is disabled for development.

#### Client certificate chains

During mutual TLS, the TACACS+ server verifies the client's identity. A common certificate hierarchy is:

```text
Root CA --signs--> Intermediate CA --signs--> Client certificate
```

The server can trust the root without already having the intermediate certificate. The client certificate identifies its issuer, but does not contain that issuer's certificate or public key. Sending the intermediate lets the server verify the signatures along the path to its trusted root. The client must not assume that the server will download missing certificates.

Supplying an intermediate does not make it trusted. The server still requires a valid path to a trust anchor it already accepts. The client sends public certificates, never their private keys. This configuration omits the root because sending it cannot establish trust.

An intermediate chain is optional. A leaf alone can suffice when a trusted root signs it directly or the server already has the intermediates. Client-chain provisioning does not affect server-only TLS or PSK authentication.

Inline client identities use the following fields under `certificate/inline-definition`:

| Field | Content |
| --- | --- |
| `cert-data` | One base64-encoded DER leaf certificate |
| `tacacsrs:intermediate-certificate` | An ordered JSON array of base64-encoded DER intermediate certificates |
| `cleartext-private-key` | The private key that matches the leaf, using the declared key format |

The intermediate list starts with the leaf's issuer and proceeds toward the root. Do not include the leaf again or a self-signed root. The same fields work in per-server identities and reusable `client-credentials` bundles. Omit the list when no intermediates are needed. Each list entry must be nonempty and unique. Native preparation checks framing, issuer order, signatures, client purpose, and certificate validity. Malformed, duplicate, out-of-order, or unrelated intermediates fail before publication. The development peer-verification override does not bypass these local checks.

For CLI PEM files, put the leaf first and append intermediates in issuer order. Do not append the root or concatenate DER certificates. The file loader preserves this order in canonical configuration. Native preparation sends the leaf and supplied intermediates to the peer. The peer still decides whether the supplied path reaches one of its trust anchors; a missing intermediate can cause handshake rejection.

Credential providers return ordered intermediate bytes with the leaf and key. Materialization installs them only in a derived server value. Authoritative snapshots and provider references remain unchanged. Preparation validates all supplied certificate dates. Each connection validates them before TCP setup and again before the TLS handshake. An established connection continues after a client or server authentication certificate expires. Certificate dates do not limit the prepared identity, the agent catalog, or a request deadline. See [certificate revocation](#certificate-revocation) for CRL checks of server certificates.

### Certificate revocation

The global `tacacsrs:certificate-revocation` container configures certificate revocation list (CRL) checks for certificate TLS servers. The container is a member of `ietf-system-tacacs-plus:tacacs-plus`, so one policy applies to all servers. The configuration has no per-server revocation settings. OCSP, both stapled and fetched, is not supported.

The agent reads the CRL distribution points from each server certificate path. It fetches only allowed CRLs and caches them. Revocation is checked only when a connection is established. An established connection is not closed when a CRL expires, when a refresh fails, or when a refreshed CRL lists the server. A configuration change that changes only this policy applies to future handshakes. It retires no connection and no server.

The container has these leaves:

| Leaf | Default | Meaning |
| --- | --- | --- |
| {yang}`enforcement <tacacsrs:certificate-revocation/enforcement>` | `disabled` | The policy: `disabled`, `hard-fail`, `soft-fail`, or `warn-only`. |
| `soft-fail-grace-seconds` | `86400` | Time after the `nextUpdate` of a CRL during which `soft-fail` still accepts that CRL. The range is 1 to 2592000. |
| `allowed-distribution-point` | none | Ordered URL patterns for CRLs that the agent can fetch. At least one pattern is required when `enforcement` is not `disabled`. |
| `prefetch-distribution-point` | none | Exact CRL URLs that the agent fetches at startup and keeps fresh. Each URL must match an allowed pattern. |
| `allow-private-addresses` | `true` | Allows CRL fetches to RFC 1918 and unique local addresses. |
| `fetch-timeout-seconds` | `5` | Maximum time for one CRL fetch, including DNS, connect, and the complete body. The range is 1 to 60. |
| `max-crl-bytes` | `16777216` | Maximum size of one fetched CRL. The range is 1024 to 67108864. |
| `cache-directory` | none | Absolute directory for a persistent CRL cache. |

The `enforcement` values have these effects:

- `disabled` does not check revocation.
- `hard-fail` rejects the server when no valid current CRL is available.
- `soft-fail` accepts a validated CRL for `soft-fail-grace-seconds` after its `nextUpdate` when a fresh CRL cannot be obtained. After that time, or without a validated CRL, it rejects the server. The grace never excuses a listed certificate or an invalid CRL.
- `warn-only` accepts the server and logs a warning when CRL evidence is unavailable. It still rejects a certificate that a valid CRL lists.

An allowed pattern has the form `http://HOST[:PORT]/PATH`. Patterns must use `http://`. In the host, the leftmost label can be `*`, which matches exactly one label, or `**`, which matches one or more labels. At least two literal labels must follow the wildcard. In the path, a `**` segment matches zero or more whole segments, and `*` matches characters inside one segment. Host names match without regard to case, and paths match exactly. The agent fetches a distribution point only when it is an `http://` URL that matches a pattern. It ignores LDAP distribution points.

A prefetched CRL is used only for a certificate whose distribution points reference the same URL. Loopback, link-local, unspecified, and multicast addresses are always rejected, also when `allow-private-addresses` is `true`. When `cache-directory` is set, the agent stores validated CRLs and loads them at startup. The agent validates each loaded CRL again before use. Thus `soft-fail` works after a restart while the CRL server is unreachable.

Some issuers publish CRLs below host names that you cannot know in advance. Use a host wildcard for such an issuer, and prefetch a URL that you know:

```json
{
  "ietf-system-tacacs-plus:tacacs-plus": {
    "tacacsrs:certificate-revocation": {
      "enforcement": "soft-fail",
      "soft-fail-grace-seconds": 86400,
      "allowed-distribution-point": [
        "http://**.pki.example.com/**",
        "http://crl.example.net/**"
      ],
      "prefetch-distribution-point": [
        "http://primary-cdn.pki.example.com/crls/issuing-ca/22/current.crl"
      ],
      "cache-directory": "/var/cache/tacacsrs/crl"
    }
  }
}
```

The example shows only the revocation container. Add it next to the `server` list of a complete configuration.

The check applies to CA-authenticated certificate TLS servers. Exact pinned end-entity trust skips the check, and the agent counts each skip. Disabled `certificate-verification` also skips the check. TCP and TLS-PSK servers are not affected.

The host must supply a revocation verifier. `tacacsrs-agentd` always supplies the CRL verifier of [`tacacsrs-revocation`](../libraries/tacacsrs_revocation/README.md). When `enforcement` is not `disabled` and the host supplies no verifier, the agent refuses new certificate TLS connections. `tacon` direct mode also supplies the CRL verifier. It shares one verifier across the connections of a run, fetches missing CRLs during the handshake, and does not prefetch. Set `cache-directory` to keep CRLs between `tacon` runs.

### TLS with inline certificate material

```json
{
  "ietf-system-tacacs-plus:tacacs-plus": {
    "server": [
      {
        "name": "tls-inline",
        "server-type": "authentication",
        "address": "192.0.2.1",
        "port": 49,
        "domain-name": "tacacs.example.com",
        "sni-enabled": true,
        "client-identity": {
          "certificate": {
            "inline-definition": {
              "public-key-format": "ietf-crypto-types:subject-public-key-info-format",
              "public-key": "BASE64VALUE=",
              "private-key-format": "ietf-crypto-types:rsa-private-key-format",
              "cleartext-private-key": "BASE64VALUE=",
              "cert-data": "BASE64VALUE="
            }
          }
        },
        "server-authentication": {
          "ca-certs": {
            "inline-definition": {
              "certificate": [
                {
                  "name": "CA-1",
                  "cert-data": "BASE64VALUE="
                }
              ]
            }
          }
        }
      }
    ]
  }
}
```

### EPSK presence

`server-authentication/tls13-epsks` is a YANG `empty` leaf, not a boolean. A present leaf uses RFC 7951 JSON `[null]`. Omit the field when it is absent. Boolean values, bare `null`, and arrays with the wrong shape are rejected for direct fields and server-credential bundles. Rust callers use `Some(YangEmpty::default())` for presence.

```json
{
  "server-authentication": {
    "tls13-epsks": [null]
  }
}
```

This selector requires a client EPSK identity after credential-bundle expansion. It cannot select certificate TLS implicitly. Client EPSK configuration still works without the optional server selector. The current PSK transport cannot apply CA or end-entity trust bags alongside a client EPSK identity, so preparation rejects that combination. Root configuration parsing also rejects trailing JSON after the first complete document.

### TACACS+/TLS PSK-DHE augmentation

The repository includes a local `tacacsrs` YANG module that augments TACACS+ TLS 1.3 EPSK configuration with `psk-dhe-ke-groups`. RFC 7951 JSON uses the module-qualified key `tacacsrs:psk-dhe-ke-groups`:

```json
{
  "ietf-system-tacacs-plus:tacacs-plus": {
    "server": [
      {
        "name": "tls-psk-dhe",
        "server-type": "accounting",
        "address": "192.0.2.10",
        "port": 49,
        "client-identity": {
          "tls13-epsk": {
            "inline-definition": {
              "cleartext-symmetric-key": "BASE64VALUE="
            },
            "external-identity": "client@example.com",
            "tacacsrs:psk-dhe-ke-groups": [
              "x25519",
              "secp256r1",
              "ffdhe3072"
            ]
          }
        }
      }
    ]
  }
}
```

Supported group values are `x25519`, `secp256r1`, `secp384r1`, `secp521r1`, `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, and `ffdhe8192`. Unknown values fail during JSON deserialization.

### Inline key format identities

TLS inline key material uses YANG `identityref` fields from `ietf-crypto-types`. RFC 7951 JSON represents those values as module-qualified strings.

#### Private key format

| JSON value | Meaning |
| --- | --- |
| `ietf-crypto-types:rsa-private-key-format` | DER-encoded RSAPrivateKey. |
| `ietf-crypto-types:ec-private-key-format` | DER-encoded ECPrivateKey. |
| `ietf-crypto-types:one-asymmetric-key-format` | DER-encoded CMS OneAsymmetricKey. |

#### Public key format

| JSON value | Meaning |
| --- | --- |
| `ietf-crypto-types:subject-public-key-info-format` | DER-encoded SubjectPublicKeyInfo. |
| `ietf-crypto-types:ssh-public-key-format` | SSH public key format. |

The TACACS+ YANG model constrains TLS client identity and server authentication paths to `subject-public-key-info-format`.

#### Symmetric key format

| JSON value | Meaning |
| --- | --- |
| `ietf-crypto-types:octet-string-key-format` | Raw octet string. |
| `ietf-crypto-types:one-symmetric-key-format` | DER-encoded CMS OneSymmetricKey. |

## Credentials and secrets

This section explains how the configuration carries credential material, how the agent turns credential references into usable material, and how the workspace keeps secrets out of logs and reports. Credential material includes shared secrets, TLS client certificates and private keys, trust certificates, and TLS 1.3 EPSK keys.

### Inline material and central references

A server can carry its credentials in one of three forms. An inline definition places the material directly in the server entry, for example `shared-secret`, `client-identity/certificate/inline-definition`, or `server-authentication/ca-certs/inline-definition`. A shared bundle in the top-level `client-credentials` or `server-credentials` list holds a reusable definition under an `id`, and a server selects the bundle through `credentials-reference` (YANG feature `credential-reference`). A central reference names material in a keystore or truststore instead: `central-keystore-reference` selects an asymmetric key with its certificate or a symmetric key, and `central-truststore-reference` selects a certificate bag.

Validation checks that bundle `id` values are unique and that every `credentials-reference` names an existing bundle. Server enumeration (`enumerate_servers` in `tacacsrs-config`) then copies each referenced bundle into the server entry, so later steps see one complete definition per server. `inspect_central_references` reports which central references a configuration uses without exposing material.

### Resolution and providers

Central references are opaque names. The configuration crate never reads keystore or truststore files itself. Instead, the agent builds a resolution plan for each server, passes the plan to a `CredentialResolver` from [`tacacsrs-credential-resolution`](../libraries/tacacsrs_credential_resolution/README.md), validates the returned material, and uses the material only to prepare runtime endpoints. The source snapshot keeps the reference strings unchanged. Material that fails preparation rejects the whole candidate.

A run mode supplies its resolver through a `CredentialProvider` from [`tacacsrs-provider`](../libraries/tacacsrs_provider/README.md). The provider pairs a resolver with an optional change source, so a credential change can produce a new candidate without a configuration change. The available providers differ by run mode:

| Run mode | Credential provider | Source of material |
| --- | --- | --- |
| `--server-addr`, `--config` | None | Inline values and shared bundles only. A central reference fails preparation. |
| `--sonic` | SONiC resolver | `passkey` supplies the TCP shared secret. mTLS uses `tls_profile_id` or explicit PEM paths under approved directories. `psk_secret_ref` selects `/etc/sonic/ssl-certs/<id>/psk.bin`. See [SONiC TLS credentials](sonic.md#tls-credentials-and-transport-selection). |
| `--kubesonic` | Mounted credential files | The client certificate, client key, and CA trust come from files that `TACACSD_TLS_` variables name. The provider watches the file contents. See [KubeSONiC](kubesonic.md). |
| `tacon` | None | Inline values and shared bundles only. |

Provider-backed material can become stale when a provider reports an invalidation, a refresh fails, or notifications stop. `credential-stale-timeout-seconds` in the runtime policy sets the grace period before the agent withdraws the upstream catalog, and `credential-refresh-interval-seconds` sets the maximum interval between scheduled revalidations. See [provider refresh](#provider-refresh) and [runtime policy](agent.md#runtime-policy) for the exact rules.

### Redaction

The generated configuration types store `shared-secret`, `cleartext-private-key`, `cleartext-symmetric-key`, and `proxy-shared-secret` in `SecretString` or `SecretBytes` from `tacacsrs-secrets`. These types print `<redacted>` in debug output and write the string `"<redacted>"` when the configuration is serialized as RFC 7951 JSON, for example by `tacon dump-yang-config`. They also clear their memory when they are dropped and require an explicit `expose_secret` call to read the value. Rejection events, health details, and the statistics file contain no secret material, and debug output of a central reference does not show the reference value.

Redaction does not protect the inputs. Configuration files contain inline secrets as plain text, and command-line arguments such as `--shared-secret` and `--psk-key` can appear in process listings. Restrict access to files that contain inline secrets, and prefer a protected file over a command-line secret.

## Runtime policy

The separate `tacacsrs:runtime-policy` container under `ietf-system:system` configures daemon-level timeouts, failover strategies, admission limits, credential refresh, and upstream connection preflight without modifying `ietf-system-tacacs-plus:tacacs-plus` server definitions.

### Request admission and rate limits

The [scheduler guide](scheduler.md) explains how these controls interact, how the connection window self-tunes, and how to distinguish local overload from upstream failure.

`runtime-policy` bounds pending operation queues, work-conserving scheduling shares, and steady upstream packet rates across the Client API and the raw TACACS+ proxy:

```json
{
  "tacacsrs:runtime-policy": {
    "max-upstream-packets-per-second": 512,
    "max-packet-body-length": 65536,
    "max-proxy-sessions-per-connection": 64,
    "proxy-frame-read-timeout-seconds": 15,
    "authentication": {
      "max-body-length": 4096,
      "weight": 4,
      "max-queued-requests": 256,
      "max-packets-per-second": 128,
      "request-timeout-seconds": 30,
      "prompt-idle-timeout-seconds": 120
    }
  }
}
```

Each operation container (`authentication`, `authorization`, and `accounting`) sets five shared controls, and `authentication` adds `prompt-idle-timeout-seconds`:

| Leaf | Default | Meaning |
| --- | --- | --- |
| `request-timeout-seconds` | `30` | Time allowed per request, including admission, connection setup and retries. For interactive authentication, each `START` or `CONTINUE` gets a fresh timeout through delivery of its reply. |
| `prompt-idle-timeout-seconds` | `120` (authentication only) | Maximum idle wait for one downstream `CONTINUE` packet after a server challenge reply, without consuming `request-timeout-seconds`. |
| `max-body-length` | `4096` for {yang}`authentication <tacacsrs:runtime-policy/authentication/max-body-length>`, `16384` for {yang}`authorization <tacacsrs:runtime-policy/authorization/max-body-length>` and {yang}`accounting <tacacsrs:runtime-policy/accounting/max-body-length>` | Largest request body. The value must not exceed {yang}`max-packet-body-length <tacacsrs:runtime-policy/max-packet-body-length>`. |
| `weight` | `4` for {yang}`authentication <tacacsrs:runtime-policy/authentication/weight>`, `2` for {yang}`authorization <tacacsrs:runtime-policy/authorization/weight>`, `1` for {yang}`accounting <tacacsrs:runtime-policy/accounting/weight>` | Relative share (`1..=1024`) of the agent's weighted dispatch turns when multiple operations are eligible. A class can use unused opportunities. |
| `max-queued-requests` | `256` | Waiting places shared by this operation's normal and retry FIFOs across both interfaces. Zero permits no waiting. `CONTINUE` joins the normal authentication queue. Valid `ABORT` packets bypass admission. |
| `max-packets-per-second` | `128` for authentication, `256` for authorization, `512` for accounting | Steady upstream packet rate for the operation. |

Set the pool limits in each server entry. `tacacsrs:max-connections` accepts `1..=256` and defaults to `4`. Single-connect entries for the same configured network destination and local routing constraints share the lowest cap in the active configuration. [Allow extra server capacity](scheduling/connections.md#allow-for-overlap-during-configuration-changes) for retiring configurations, round-robin destinations that reach the same backend, and dedicated sockets.

`tacacsrs:max-in-flight-per-connection` accepts `1..=255` and defaults to `56`. The default leaves eight credits for continuations above a maximum of 48 ordinary requests. For [connection selection](scheduling/connections.md#connection-ranking-behind-a-load-balancer), choose `latency-preferred` (default) or `least-outstanding` in `tacacsrs:connection-selection`. Either ranking works with any [window policy](scheduling/congestion.md): set `tacacsrs:congestion-control` to `active-probing` (default), `passive` or `fixed`.

The agent checks alternative servers as soon as the preferred pool is busy, even when the queue has space. If all eligible pools are busy, a request may wait within its original deadline. Known unavailability can fail immediately. A safe retry keeps its rate charge and can seek a waiting place under the current limit. Live policy updates adjust weights, queue bounds, and rates in place while retaining existing work.

Four top-level leaves apply to downstream proxy framing and aggregate operation limits. `max-packet-body-length` (default 65536) bounds the frame buffer for downstream proxy requests and upstream server replies. `max-proxy-sessions-per-connection` (default 64) bounds the concurrent active sessions on one single-connect proxy connection. `proxy-frame-read-timeout-seconds` (default 15) bounds the time to complete a downstream frame after its first byte arrives. Before that byte, `local-services/connection-idle-timeout-seconds` applies only when no sessions are active and no local replies are pending. `max-upstream-packets-per-second` (default 512) bounds the combined upstream packet rate of all three operations. Every rate limiter allows a one-second burst and paces excess arrivals within the caller's deadline. [Runtime policy](agent.md#runtime-policy) in the agent chapter describes how admission and the limiters interact.

Set each operation's `max-body-length` to a request size supported by every upstream server that can receive that operation. Include the fixed body fields, argument-count and length octets, and every payload byte. Individual fields can fit their one-byte lengths while the complete message exceeds a server's receive limit. Increasing the proxy's limit does not increase the upstream server's limit. Some servers actively disconnect instead of returning a protocol error for an oversized request.

The raw proxy rejects a request above a local size limit before forwarding it. It sends a local `ERROR` when a reply is permitted and can be encoded. A valid `ABORT` expects no reply. If the declared frame exceeds `max-packet-body-length`, the proxy drains accepted sibling exchanges and closes the downstream connection because the remaining body is unread. See [oversized frames](scheduling/conversations.md#why-an-oversized-frame-ends-a-downstream-connection).

A disconnect after possible transmission leaves the outcome unknown. The proxy cannot infer from the disconnect alone that the server rejected a large message. Compare the encoded message size with the server's receive limit before changing either setting.

### Connect preflight

The `connect-preflight` leaf controls whether the runtime probes accounting-capable upstream servers when opening a new client connection:

```json
{
  "tacacsrs:runtime-policy": {
    "connect-preflight": "accounting-watchdog"
  }
}
```

- `disabled` (default) opens upstream transports on first use and negotiates `single-connection` capability on the first real reply.
- `accounting-watchdog` sends an RFC 8907 accounting `WATCHDOG` probe when creating an accounting-capable upstream client; any valid accounting reply packet proves transport reachability and latches `single-connection` capability before user traffic runs, while servers that do not support accounting skip the probe.

### Provider refresh

The agent supervisor periodically revalidates provider-backed credentials, even without credential notifications. The separate canonical runtime-policy resource controls the maximum scheduled interval:

```json
{
  "tacacsrs:runtime-policy": {
    "credential-refresh-interval-seconds": 60
  }
}
```

The value must be positive and defaults to 60 seconds. When prepared material has an earlier expiry, the supervisor schedules refresh at half its remaining lifetime, with at least one second between attempts. Health updates and longer policy intervals do not postpone an already scheduled refresh. A shorter interval can bring it forward. The next interval starts after an attempt completes. This interval is not a provider I/O timeout; providers must bound their own retrieval operations.

A scheduled attempt does not mark still-valid material stale. Failed revalidation uses the existing credential-failure and stale-grace rules. Repeated failures do not renew stale grace. Provider validity expiry still withdraws the catalog while a resolver is pending. Successful revalidation can recover an expired credential catalog, but cannot revive an expired configuration source. Unchanged provider validity bounds retain their earlier monotonic cutoff; rereading the same material cannot extend its lifetime.

Refresh uses the existing credential revision and atomic publication path without changing canonical references or source revisions. The supervisor owns the refresh future and cancels it on host stop. It creates no detached refresh worker. Without a resolver, or when the accepted source has no provider references, no automatic resolution occurs. Inline-only material still requires a new source snapshot. CRL refresh is separate. See [certificate revocation](#certificate-revocation).

## Validation and reload

This section explains which checks a configuration candidate must pass, what happens when a candidate fails, and which changes apply without a restart. A candidate is a complete new snapshot from a source, together with the local services, runtime policy, and revocation settings that the source owns.

### Validation stages

A candidate passes three stages before the agent publishes it. First, schema validation in `tacacsrs-config` checks the parsed model. Second, runtime readiness checks that the agent can use every server. Third, native preparation resolves credentials and builds the runtime endpoints. Schema validation enforces these rules, among others:

- Server names are unique. Different names may share an address and port.
- Each server selects either `source-ip` or `source-interface` for local binding, and the source and destination address families match. See [local TCP binding](#local-tcp-binding).
- `sni-enabled` requires `domain-name`.
- Each server selects TLS or `shared-secret`, not both and not neither. `tacon --validation-relaxation` can relax this rule for migration and testing; the agent cannot.
- The TLS client identity and server authentication choices are supported. Unsupported EPSK `context`, `target-protocol`, and `target-kdf` values are rejected.
- Credential bundle `id` values are unique, every `credentials-reference` names an existing bundle, and the `tacacsrs:certificate-revocation` settings and key format identities are valid.

Preparation adds the checks that need material, for example certificate framing and empty trust bags (see [certificate input boundary](#certificate-input-boundary) and [certificate trust](#certificate-trust)). A central reference that no resolver can satisfy also fails preparation.

### Rejected candidates

The agent never publishes part of a candidate. If any stage rejects a candidate, the previous known-good generation stays active, and runtime health becomes degraded with `CandidateConfigurationRejected`. A rejected runtime policy update keeps the previous policy and reports `CandidatePolicyRejected`. The next valid candidate restores healthy status without a restart. Health reasons are listed in [health and probes](agent.md#health-and-probes).

Startup follows the same rule with one exception. If the initial source is unavailable, the agent starts its listeners, reports the state through health, and retries; it does not fail fast. If a source without change notifications supplies an invalid initial candidate, no later candidate can repair the configuration. The agent reports `SourceConfigurationInvalid`, and a host component stops the process with a failure exit status. This rule applies to a `--server-addr` source without watched certificate files. A candidate that fails only because credential resolution failed is not final, because the credential provider can still recover.

### Hot reload and restart

The following table summarizes which inputs the agent reloads while it runs. Inputs that the table marks as startup inputs need a process restart.

| Input | Behavior |
| --- | --- |
| `--config` YANG JSON file | Live. The datastore watches the file and validates each new version. |
| `--server-addr` flag values | Startup input. The agent watches the `--client-certificate` and `--client-key` files. |
| SONiC and KubeSONiC server rows | Live through Redis keyspace notifications. See [SONiC hot reload behavior](sonic.md#hot-reload-behavior). |
| SONiC `TACPLUS_AGENT\|global` row | Live. The runtime moves the proxy listener to the new endpoint. |
| `--runtime-policy` file | Live. |
| Provider-backed credentials | Live through provider notifications and scheduled refresh. See [provider refresh](#provider-refresh). |
| `--local-services` file and listener flags | Startup input. |
| KubeSONiC `TACACSD_` environment variables | Startup input. |
| Process bootstrap flags | Startup input. |

### Revision-fenced publication

The agent publishes each accepted candidate as one runtime generation. The agent counts source, credential, and policy revisions separately and prepares the complete server catalog before it takes the publication locks. The agent then swaps the catalog, the generation number, the server count, and the health state in one step. If a newer candidate arrives before the agent decides on an older one, the agent discards the older candidate as superseded, so an old result can never replace a newer one. If preparation is cancelled before the swap, the previous generation stays active. Unchanged endpoints keep their connections. Requests that already use an endpoint removed by a reload can keep that endpoint only until a fixed retirement cutoff, as [retirement and shutdown](agent.md#retirement-and-shutdown) describes. The read-only `tacacsrs:runtime-generation` leaf reports the generation of an operational snapshot.
