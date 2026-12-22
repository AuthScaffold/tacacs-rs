# TACACS-rs documentation

TACACS-rs is a Rust implementation of the client side of TACACS+, the authentication, authorization, and accounting (AAA) protocol for network devices. It sends operator logins, command authorization requests, and accounting records to existing TACACS+ servers over plain TCP or TLS 1.3. A local agent daemon keeps the upstream connections and handles failover for every client on the host, and a raw TACACS+ proxy moves legacy clients such as `pam_tacplus` and `audisp-tacplus` to TLS without changes to the clients.

## At a glance

The project consists of a command-line client, a local agent daemon, a set of Rust libraries, and integrations for SONiC switches.

- **Protocol**: TACACS+ authentication, authorization, and accounting packets and exchanges as RFC 8907 specifies, with TLS 1.3 transport as RFC 9887 specifies.
- **Transport security**: server-authenticated TLS, mutual TLS, TLS 1.3 pre-shared keys with ephemeral key exchange (PSK-DHE), PSK-only interoperability, and CRL-based certificate revocation.
- **Configuration**: one YANG model, `ietf-system-tacacs-plus` from RFC 9950, encoded as JSON (RFC 7951). The same model drives the CLI, the daemon, and the SONiC and KubeSONiC mappings.
- **Resilience**: ordered failover across servers, connection reuse, preferred-server recovery, health probes, and hot reload from configuration sources that publish changes.
- **Integration**: a gRPC client API on a Unix socket, a loopback TACACS+ proxy, SONiC ConfigDB support, a KubeSONiC profile, and a SONiC Bash command authorization plugin.

The [Standards](standards.md) chapter lists every standard and its implementation status.

## How it fits together

Local clients send requests to the agent, and the agent sends them to the TACACS+ servers. The [Overview](overview.md) chapter explains each path in the diagram.

```mermaid
flowchart LR
    tacon["tacon"] --> agent["tacacsrs-agentd"]
    plugin["SONiC Bash plugin"] --> agent
    legacy["pam_tacplus<br/>audisp-tacplus"] -- "plain TACACS+<br/>loopback" --> agent
    config["YANG JSON / ConfigDB"] --> agent
    agent -- "TLS 1.3 with failover" --> servers[("TACACS+ servers")]
```

## A first request

After you [install](install.md) `tacon`, this command sends an accounting record directly to a server. The [Quick start](quickstart.md) chapter continues with the agent daemon and TLS.

```bash
tacon -s tacacs-server:49 --shared-secret "$TACACS_SHARED_SECRET" \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 \
  "show running-config"
```

## Choose your path

| If you want to | Read |
|----------------|------|
| Understand the components and supported platforms | [Overview](overview.md) |
| Build TACACS-rs from source | [Installation](install.md) |
| Send a first request and run the agent | [Quick start](quickstart.md) |
| Write a server configuration with TLS credentials | [Configuration](configuration.md) |
| Deploy and operate the agent daemon | [Agent daemon](agent.md) |
| Follow a request from the shared queues to an upstream reply | [Upstream scheduling and congestion control](scheduler.md) |
| Diagnose a burst, a shrinking window, or a failover | [Configuration, diagnosis, and tuning](scheduling/operations.md) |
| Interpret measured throughput and tail latency | [Where requests wait under load](scheduling/performance.md) |
| Reproduce overload, cancellation, and recovery in a test environment | [Verification of the scheduling design](scheduling/verification.md) |
| Move `pam_tacplus` or `audisp-tacplus` to TLS | [Legacy TACACS+ clients](legacy-clients.md) |
| Run on a SONiC switch or in KubeSONiC | [SONiC](sonic.md) and [KubeSONiC](kubesonic.md) |
| Diagnose a failed request or startup | [Errors and debug](errors.md) |
| Use or change the Rust crates | [Rust crate guide](crates.md) and [Development](development/index.md) |

For questions and support, use [GitHub Discussions](https://github.com/AuthScaffold/tacacs-rs/discussions).

```{toctree}
:caption: Contents
:numbered: 3
:maxdepth: 2

overview
install
quickstart
standards
configuration
agent
scheduler
tacon
yang
yang-reference
sonic
kubesonic
legacy-clients
session-wrapper
upgrade
crates
errors
misc
```

```{toctree}
:caption: Appendices
:maxdepth: 1

development/index
design/index
spec/index
```
