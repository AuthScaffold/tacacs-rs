# YANG

This chapter is the developer companion to the [Configuration](configuration.md) chapter. Operators read the Configuration chapter to learn which settings exist and how to change them. Developers read this chapter to learn how the YANG modules define those settings, how `tacacsrs-config` parses and validates the RFC 7951 JSON encoding, and how the generated Rust types are produced.

`tacacsrs-config` owns the model support for the `ietf-system-tacacs-plus` YANG module and the project module `tacacsrs`. The crate provides parsing, generated model types, validation, local credential bundle enumeration, and helper APIs that `tacon` and `tacacsrs-agentd` use. Use this chapter if you change the model, generate code from it, or consume the model from Rust.

## What the configuration crate provides

- Generated Rust types that mirror the expanded TACACS+ YANG tree.
- RFC 7951 JSON parsing into the generated TACACS+ model.
- Validation for required server data, unique names, TLS choice constraints, SNI requirements, key format identities, base64-encoded key material, and configuration-local credential references.
- Bundle enumeration helpers that inline local `client-credentials` and `server-credentials` references onto server entries.
- Secret-free inspection of central keystore and truststore references.
- A `TacacsPlusServerBuilder` for constructing valid server definitions in Rust.
- A project-owned TACACS+/TLS augmentation for TLS 1.3 PSK-DHE key exchange group selection.

Central references remain opaque in this crate. Parse and enumerate configuration first, then use `tacacsrs-credential-resolution` to build provider-neutral requests, validate resolved results, and materialize generated inline fields. Provider-specific retrieval remains a separate integration concern.

## Modules

The configuration model combines IETF standard modules with one project module. The repository ships only the project module, under [`libraries/tacacsrs_config/yang/modules`](../libraries/tacacsrs_config/yang/modules). The code generator fetches the IETF modules from the [YangModels repository](https://github.com/YangModels/yang) at the commit pinned in [`generation-manifest.json`](../libraries/tacacsrs_config/yang/generation-manifest.json), so every build uses the same module revisions.

The following table lists the modules that define the configuration and the role of each one. The feature columns in [`feature-flags.ini`](../libraries/tacacsrs_config/yang/feature-flags.ini) use the same module names.

| Module | Owner and revision | Role in the model |
| --- | --- | --- |
| `ietf-system-tacacs-plus` | IETF, RFC 9950, revision 2026-03-31 | Defines the `tacacs-plus` container under `/sys:system`: servers, transport security, local binding, statistics, and the shared `client-credentials` and `server-credentials` bundles. The `credential-reference` feature is enabled. |
| `ietf-system` | IETF, RFC 7317 | Provides the `/sys:system` container that both TACACS+ modules augment. |
| `ietf-tls-client`, `ietf-tls-common` | IETF | Define the TLS client identity and server authentication groupings that the TACACS+ server entry uses. TLS 1.3 EPSK client identity is enabled. Raw public key identity is disabled. |
| `ietf-crypto-types`, `ietf-keystore`, `ietf-truststore` | IETF | Define key and certificate formats and the central keystore and truststore references. Cleartext private and symmetric keys, inline definitions, and central references are enabled. Encrypted keys, hidden keys, and certificate signing request generation are disabled. |
| `tacacsrs` | Project, namespace `urn:authscaffold:tacacs-rs:yang:tacacsrs`, prefix `trs`, revision 2026-12-21 | Augments the IETF model with the features of this project. |

The `tacacsrs` module records its history in revision statements. Each revision added one group of features:

| Revision | Change |
| --- | --- |
| 2026-05-20 | TLS 1.3 PSK `psk_dhe_ke` supported group configuration (`psk-dhe-ke-groups`, feature `psk-dhe-ke-hello-params`). |
| 2026-10-06 | Local service listeners, failover, and request-admission policy. |
| 2026-10-16 | Bounded read-only server, connection, TLS, and operation diagnostics. |
| 2026-10-19 | Admission limits for candidate preparation. |
| 2026-10-20 | Explicit egress selection and the local binding failure policy. |
| 2026-11-20 | Global CRL revocation checking for certificate TLS servers, replacing per-server CRL and OCSP evidence. |
| 2026-11-25 | Renames the per-operation concurrency limit to `max-in-flight-requests`, raises the default `max-connections` to 512, and adds the packet body length, proxy sessions per connection, and upstream packet rate limits. |
| 2026-12-10 | Adds independent per-operation `max-queued-requests` (defaulting to 64, with zero disabling queueing for new requests) and manager-lifetime `local-ingress` operational statistics. |
| 2026-12-11 | Replaces static per-operation `max-in-flight-requests` with work-conserving scheduler `weight` (`4:2:1` defaults), raises default `max-queued-requests` to 256, and adds per-server `max-connections` (default 4), `max-in-flight-per-connection` (default 56), `connection-selection` (default `latency-preferred`), `congestion-control` (default `active-probing`) and wire-in-flight diagnostics. |
| 2026-12-21 | Defines `connection-idle-timeout-seconds`, separates frame completion from idle waiting, and gives each authentication turn its own request timeout. |

### Tree overview

The following tree is a shortened view of [`expanded-tree.txt`](../libraries/tacacsrs_config/yang/expanded-tree.txt), which `expand_yang_tree.py` generates with pyang and the feature selection above. Nodes with the `trs:` prefix come from the `tacacsrs` module. `rw` marks configuration, `ro` marks read-only operational state, and `...` marks omitted children. The full file is the reference for the generated Rust types.

```text
module: ietf-system-tacacs-plus
  augment /sys:system:
    +--rw tacacs-plus
       +--rw client-credentials* [id] {credential-reference}?
       |  +--rw id                         string
       |  +--rw (auth-type)?               certificate | tls13-epsk ...
       +--rw server-credentials* [id] {credential-reference}?
       |  +--rw id                         string
       |  +--rw ca-certs!, ee-certs! ...   inline-definition | central-truststore-reference
       |  +--rw tls13-epsks?               empty
       +--rw server* [name]
       |  +--rw name                       string
       |  +--rw server-type                tacacs-plus-server-type
       |  +--rw domain-name?               inet:domain-name
       |  +--rw sni-enabled?               boolean
       |  +--rw address                    inet:host
       |  +--rw port                       inet:port-number
       |  +--rw (security)
       |  |  +--:(tls)
       |  |  |  +--rw client-identity!
       |  |  |  |  +--rw credentials-reference?  (or an explicit definition)
       |  |  |  |     certificate: inline-definition (+ trs:intermediate-certificate*) | central-keystore-reference
       |  |  |  |     tls13-epsk: inline-definition | central-keystore-reference, external-identity, hash?, ... (+ trs:psk-dhe-ke-groups*)
       |  |  |  +--rw server-authentication
       |  |  |     +--rw credentials-reference?  (or ca-certs!, ee-certs!, tls13-epsks?)
       |  |  +--:(obfuscation)
       |  |     +--rw shared-secret?       string
       |  +--rw (source-type)?             source-ip | source-interface
       |  +--rw vrf-instance?
       |  +--rw single-connection?         boolean
       |  +--rw trs:max-connections?       uint16
       |  +--rw trs:max-in-flight-per-connection? uint16
       |  +--rw trs:connection-selection?  trs:connection-selection-mode
       |  +--rw trs:congestion-control?    trs:congestion-control-mode
       |  +--rw timeout?                   uint16
       |  +--ro statistics ...             (+ trs:connection-successes)
       |  +--rw trs:egress-interface?      string
       |  +--rw trs:binding-policy?        enumeration
       |  +--ro trs:diagnostics ...
       |  +--ro trs:counter-epoch?         uint64
       +--ro trs:runtime-generation?       uint64
       +--ro trs:local-ingress! ...
       +--rw trs:certificate-revocation
          +--rw trs:enforcement?           enumeration
          +--rw trs:allowed-distribution-point* ...

module: tacacsrs
  augment /sys:system:
    +--rw local-services
    |  +--rw client-api-enabled?, client-api-endpoint?
    |  +--rw tacacs-proxy-enabled?, tacacs-proxy-endpoint?
    |  +--rw unix-socket-mode?, max-connections?, ...
    |  +--rw proxy-credential-source?, proxy-shared-secret?
    +--rw runtime-policy
       +--rw candidate-preparation ...
       +--rw shutdown-timeout-seconds?, credential-stale-timeout-seconds?, ...
       +--rw client-api-failover-strategy?, tacacs-proxy-failover-strategy?
       +--rw connect-preflight?
       +--rw max-upstream-packets-per-second?, max-packet-body-length?
       +--rw max-proxy-sessions-per-connection?, proxy-frame-read-timeout-seconds?
       +--rw authentication, authorization, accounting
          +--rw request-timeout-seconds?, max-body-length?
          +--rw weight?, max-queued-requests?, max-packets-per-second?
          +--rw prompt-idle-timeout-seconds?  (authentication only)
```

The tree shows the split between the two configuration resources. Everything under `tacacs-plus` describes upstream servers and can change with each source snapshot. The `local-services` and `runtime-policy` containers sit beside `tacacs-plus` under `/sys:system` and describe the local daemon, so the agent loads and reloads them separately. The operator view of these resources is in [configuration sources](configuration.md#configuration-sources) and [runtime policy](configuration.md#runtime-policy).

### Where scheduling settings belong

The parent of a leaf determines the resource it controls. `local-services/max-connections` limits downstream listener connections. The `tacacsrs:max-connections` augmentation on a server entry instead limits pooled sockets to an upstream destination. The normal and retry queues share `runtime-policy/<operation>/max-queued-requests`, and the sibling `weight` controls the operation's relative share of dispatch turns.

The configured wire ceiling is an input. The current `effective-window`, `wire-in-flight`, and `orphaned-in-flight` values are observations under a connection's diagnostics. Do not copy the operational report into a configuration file. The [configuration and diagnosis article](scheduling/operations.md) shows how to compare configured settings with runtime state.

## Three-layer processing model

The crate separates parsing and runtime preparation into three layers.

### Raw YANG model

If you need the submitted YANG model preserved exactly for round-tripping or reporting, use the raw pipeline:

```rust
use tacacsrs_config::parse_root_json;

let raw_config = parse_root_json(json_str)?;
# anyhow::Ok::<()>(())
```

### Configuration-local bundle enumeration

Credential references can point to bundles in the same configuration. Validate those references, then enumerate the selected server:

```rust
use tacacsrs_config::{enumerate_server, parse_yang_json, validate_credential_references};

let config = parse_yang_json(json_str)?;
validate_credential_references(&config)?;

let server = enumerate_server(&config, "primary")?;
# anyhow::Ok::<()>(())
```

### Central credential resolution

Build `tacacsrs_credential_resolution::ResolutionPlan` values after enumeration. The resolution crate emits deterministic requests for central certificate-with-key, TLS 1.3 symmetric key, CA bag, and end-entity bag usages. Its async resolver contract returns secret-safe typed material, and `resolve_plan` rejects incomplete or mismatched result sets.

Neither generic crate interprets a central string as a SONiC identifier or filesystem path. P3 supplies provider retrieval, refresh behavior, and projection into networking inputs.

## Parsing API

For simple application code, parse the JSON and enumerate per-server entries:

```rust
use tacacsrs_config::{enumerate_servers, parse_yang_json};

let config = parse_yang_json(json_str)?;
let servers = enumerate_servers(&config)?;
# anyhow::Ok::<()>(())
```

The primary entry points are:

| Function | Purpose |
| --- | --- |
| `parse_yang_json(&str)` | Parse and structurally validate a JSON string without mutating credential references. |
| `parse_yang_json_file(&Path)` | Parse a JSON file from disk. |
| `validate_credential_references(&TacacsPlus)` | Validate configuration-local credential bundle references. |
| `enumerate_servers(&TacacsPlus)` | Inline shared credential bundles onto every server. |
| `enumerate_server(&TacacsPlus, &str)` | Inline shared credential bundles for one named server. |
| `inspect_central_references(&TacacsPlusServer)` | Inspect typed central usages without retrieving material. |

The module-oriented API is also available for callers that want grouped imports:

- `builders` - programmatic construction helpers.
- `model` - generated YANG model types and namespaces.
- `extensions` - helper traits layered over generated model types.
- `pipeline` - step-by-step parsing and processing.
- `runtime` - bundle enumeration helpers.
- `stats` - runtime statistics types.

## Programmatic server construction

When code needs to construct server definitions directly instead of parsing RFC 7951 JSON, use `TacacsPlusServerBuilder`:

```rust
use tacacsrs_config::{TacacsPlusServerBuilder, TacacsPlusServerExt, TacacsPlusServerType};

let server = TacacsPlusServerBuilder::new(
    "primary",
    TacacsPlusServerType::ACCOUNTING,
    "192.0.2.10",
    49,
)
.with_timeout(10)
.with_shared_secret("example-shared-secret")
.build();

assert_eq!(server.address, "192.0.2.10");
assert_eq!(server.port, 49);
assert!(server.is_obfuscation());
# anyhow::Ok::<(), anyhow::Error>(())
```

The builder is for runtime construction of valid server shapes. It is not a replacement for schema validation of submitted YANG JSON.

## Linking to YANG nodes

The [YANG configuration reference](yang-reference.md) uses Sphinx objects for the expanded containers, leaves and leaf lists. Link to a node with its module-qualified resource name and relative path. For example, the following MyST role links a Redis field to the authorization limit:

```markdown
{yang}`max_body_length <tacacsrs:runtime-policy/authorization/max-body-length>`
```

Use the operation path even for leaves defined in a shared grouping. For example, authentication refines `max-body-length` to 4096 bytes, while authorization inherits the grouping default. Sphinx reports an unresolved path as a warning, which fails the documentation check.

## Code generation workflow

The generated Rust types come from the checked-in YANG tooling under `libraries/tacacsrs_config/yang/`:

- `plugins/yang2rust.py` emits Rust structs, enums, bitflags, and helper methods.
- `plugins/yang2myst.py` emits `reference.md` from the same expanded schema. Sphinx includes this checked-in file without fetching upstream modules.
- `expand_yang_tree.py` refreshes the expanded tree reference and generated Rust output.
- `modules/` contains project-owned YANG modules passed to `pyang` alongside the upstream TACACS+ model.
- `generated_types.rs` is copied into `src/generated.rs` after regeneration.

Regenerate after YANG module updates:

```bash
cd libraries/tacacsrs_config/yang
python -m pip install -r requirements.txt
python expand_yang_tree.py --list-features
python expand_yang_tree.py --list-features --list-features-format ini > feature-flags.ini
python expand_yang_tree.py --features-ini feature-flags.ini > expanded-tree.txt
python expand_yang_tree.py --features-ini feature-flags.ini -f yang-reference -o reference.md
python expand_yang_tree.py \
  -f rust \
  --features-ini feature-flags.ini \
  -o generated_types.rs
cp generated_types.rs ../src/generated.rs
```

Review the changes and update the SHA-256 hashes of changed artifacts in `generation-manifest.json` using LF line endings. Run `python verify_generated.py` to regenerate each artifact twice and compare it with the checked-in version. Run formatting, Clippy, build and tests after regeneration.
