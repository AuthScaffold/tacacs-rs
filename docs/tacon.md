# tacon CLI

`tacon` is a command-line TACACS+ client for sending authentication, authorization, and accounting (AAA) requests to TACACS+ servers.

## Connection modes

`tacon` supports two connection modes, selected by which endpoint flag you provide:

### Direct mode (`--server-addr`)

Connects directly to a TACACS+ server. You manage encryption, TLS, and connection configuration.

```bash
tacon -s tacacs-server:49 -k shared_secret \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
  "show version"
```

**Best for:** testing, one-off requests, development, scripts.

### Service mode (`--service-endpoint`)

Connects to the central [tacacsrs-agentd](agent.md) service. The service maintains upstream connections and manages automatic failover.

```bash
tacon --service-endpoint /run/tacacs/tacacs.sock \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
  "show version"
```

**Best for:** production deployments where multiple clients share TACACS+ connections with automatic failover.

## Global options

### Transport target (one required)

| Flag | Description |
| --- | --- |
| `-s, --server-addr <ADDR>` | Direct connection to a TACACS+ server, for example `192.168.1.1:49` |
| `--config <FILE>` | Load the direct connection from a YANG JSON configuration file |
| `--service-endpoint <PATH>` | Connect through the agent service (Unix domain socket or TCP address) |

### Encryption (direct mode only)

| Flag | Description |
| --- | --- |
| `-k, --shared-secret <KEY>` | Shared secret for TACACS+ packet obfuscation |
| `--use-tls` | Enable TLS 1.3 |
| `--tls-server-name <NAME>` | TLS server name used for SNI and certificate verification (requires `--use-tls`) |
| `--client-certificate <FILE>` | Client TLS certificate (requires `--use-tls` and `--client-key`) |
| `--client-key <FILE>` | Client TLS private key (requires `--use-tls` and `--client-certificate`) |
| `--insecure-disable-certificate-verification` | Skip server certificate verification (conflicts with `--psk-*`) |
| `--psk-identity <ID>` | TLS 1.3 pre-shared key identity (requires `--use-tls` and `--psk-key`) |
| `--psk-key <KEY>` | Standard base64-encoded TLS 1.3 pre-shared key (requires `--use-tls` and `--psk-identity`) |
| `--psk-key-exchange <MODE>` | Select `psk-dhe` or explicit `psk-only` interoperability mode |
| `--psk-key-exchange-groups <GROUP[,GROUP...]>` | Comma-separated TLS 1.3 PSK-DHE groups in preferred order |
| `--validation-relaxation <RELAXATION>` | Opt into `allow-tls-with-shared-secret` or `allow-plain-tcp-without-shared-secret` |

Strict validation rejects combining `--use-tls` with `-k`/`--shared-secret` because RFC 9887 TLS replaces TACACS+ body obfuscation; pass `--validation-relaxation allow-tls-with-shared-secret` only when migrating against a server that still requires both.

### Connection behavior (direct mode only)

| Flag | Description |
| --- | --- |
| `--dedicated` | Use a one-shot connection per request (no session multiplexing) |

For a direct connectivity check, use `--dedicated` without a service endpoint. Each request connects to the selected server without entering the agent's dispatch queues, waiting for a pooled turn, or ranking connections. Without `--dedicated`, the selected server's `single-connection` setting determines whether the direct client can reuse connections.

For direct and batch execution, the selected YANG server's `timeout` bounds TCP connection establishment. This timeout does not bound TLS handshakes or complete request execution.

An omitted server port now selects 49 for legacy TCP or 300 with `--use-tls`, including PSK mode. The earlier CLI default was 49 for both modes. Explicit ports remain unchanged, and malformed explicit ports fail. Certificate TLS now requires a matching DNS or IP SAN. Disabling SNI does not disable peer identity verification. See [certificate peer identity](configuration.md#certificate-peer-identity) for YANG identity selection and migration details.

### Debugging

| Flag | Description |
| --- | --- |
| `-v` | Warnings |
| `-vv` | Info |
| `-vvv` | Debug |
| `-vvvv` | Trace |

## Commands

### `accounting`

Send one command accounting START record to a TACACS+ server. Direct and agent IPC modes use the same command-accounting operation.

```bash
tacon -s server:49 \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
  "show running-config" arg1 arg2
```

| Argument | Description |
| --- | --- |
| `<CMD>` | The command being recorded |
| `[ARGS...]` | Optional command arguments |

### `authentication`

Authenticate a username/password pair using the fixed RFC 8907 PAP exchange. The password is never accepted as a command-line argument.

```bash
# Hidden terminal prompt
tacon -s server:49 authentication \
  --user admin --port tty0 --rem-addr 10.0.0.1

# Non-interactive input
printf '%s\n' "$PAP_PASSWORD" | tacon -s server:49 authentication \
  --user admin --port tty0 --rem-addr 10.0.0.1 \
  --password-stdin
```

PAP follows the configured direct or agent upstream connection. Classic TACACS+ obfuscation is not encryption. If you need password confidentiality, use TACACS+ over TLS 1.3.

### `authorization`

Authorization requires the authentication context and an explicit shell mode.

```bash
# Session profile / shell provisioning (`service=shell`, `cmd=`)
tacon -s server:49 authorization \
  --user admin --port tty0 --rem-addr 10.0.0.1 \
  --authentication-context pap session

# Per-command authorization
tacon -s server:49 authorization \
  --user admin --port tty0 --rem-addr 10.0.0.1 \
  --authentication-context pap command show users brief
```

Authentication contexts are `ascii`, `pap`, and `unauthenticated`. Session authorization is the TACACS+ mechanism for retrieving shell profile attributes. It does not require ASCII authentication.

### `batch`

Run multiple requests from a JSON file.

```bash
tacon -s server:49 -k secret batch requests.json
```

### `dump-yang-config`

Print the effective direct-mode configuration as RFC 7951 JSON with secrets redacted and exit without connecting.

```bash
tacon -s server:49 -k secret dump-yang-config
```

## Batch file format

Batch files are JSON documents containing metadata and a list of requests.

### Minimal example

```json
{
  "requests": [
    {
      "type": "accounting",
      "user": "admin",
      "port": "tty0",
      "rem_addr": "10.0.0.1",
      "cmd": "show version"
    }
  ]
}
```

### Full example

```json
{
  "metadata": {
    "description": "Nightly accounting audit",
    "parallel": true,
    "load_test": {
      "repetitions": 100,
      "max_parallel": 10
    }
  },
  "requests": [
    {
      "type": "accounting",
      "user": "admin",
      "port": "tty0",
      "rem_addr": "10.0.0.1",
      "cmd": "show running-config",
      "cmd_args": ["brief"]
    },
    {
      "type": "authorization",
      "user": "admin",
      "port": "tty0",
      "rem_addr": "10.0.0.1",
      "authentication_context": "pap",
      "privilege_level": 15
    }
  ]
}
```

### Metadata fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `description` | string | — | Optional description |
| `parallel` | bool | `false` | Run all requests concurrently |
| `load_test` | object | — | Enable load testing mode |
| `load_test.repetitions` | number | — | Number of times to repeat all requests |
| `load_test.max_parallel` | number | `10` | Maximum concurrent requests |

Batch authorization is shell-only. Omitting `cmd` performs session-profile authorization. Providing `cmd` and `cmd_args` performs command authorization. PAP authentication is intentionally unavailable in batch files because the format has no credential-source abstraction, and plaintext JSON passwords are rejected.

### Run modes

| `parallel` | `load_test` | Behavior |
| --- | --- | --- |
| `false` | absent | Run requests sequentially |
| `true` | absent | Run all requests concurrently |
| any | present | All requests repeat N times with bounded parallelism |

### Batch outcomes

Accounting `SUCCESS` and authorization `PASS_ADD` or `PASS_REPL` count as successes. Authorization `FAIL` counts as a policy denial, while protocol `ERROR` replies, unsupported `FOLLOW` referrals, invalid requests, and transport errors count as execution errors. Regular batches run every request, report failures split into denials and execution errors, and exit `1` if any request is denied or fails. Load tests stop scheduling new requests after the first failure, let in-flight requests finish, count every completed success, denial, and execution error, retain only the first failure message, and print only the load summary.

### Batch with different connection modes

```bash
# Direct — multiplexed sessions on one connection
tacon -s server:49 -k secret batch requests.json

# Dedicated — one TCP/TLS connection per request
tacon -s server:49 -k secret --dedicated batch requests.json

# Service — routed through the agent with failover
tacon --service-endpoint /run/tacacs/tacacs.sock batch requests.json
```

## Transport options

### Legacy TACACS+ (obfuscation only)

```bash
tacon -s tacacs-server:49 -k tac_plus_key \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
  "show version"
```

### YANG JSON configuration

```bash
tacon --config ./tacacs.json \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
  "show version"
```

The configuration file must use RFC 7951 JSON encoding with the root key `ietf-system-tacacs-plus:tacacs-plus`.

### TLS 1.3 with certificates

```bash
tacon -s tacacs-server:449 --use-tls \
    --client-certificate client.crt.der --client-key client.key.der \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
  "show version"
```

### TLS 1.3 with pre-shared keys

```bash
tacon -s tacacs-server:300 --use-tls \
    --psk-identity client1 --psk-key "$TACACS_TLS_PSK" \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
  "show version"
```

`TACACS_TLS_PSK` must contain standard base64-encoded key material of at least 16 decoded bytes.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Single command completed its protocol exchange (even if the reply status was `FAIL` or `ERROR`), `dump-yang-config` succeeded, or a batch finished with zero denials and zero errors |
| `1` | Runtime, configuration, connection, or request execution error, or any batch policy denial or execution error |
| `2` | Command-line usage or argument parsing error |
