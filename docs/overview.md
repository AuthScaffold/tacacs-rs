# Overview

TACACS-rs is a Rust implementation of TACACS+ (Terminal Access Controller Access-Control System Plus), the authentication, authorization, and accounting (AAA) protocol that network devices use to check operator logins, approve commands, and record activity. The project provides a command-line client, a local agent daemon, configuration and protocol libraries, and integrations for SONiC and KubeSONiC switches. This chapter describes the components, how they fit together, the supported platforms, and where to get help.

## What TACACS-rs provides

TACACS-rs covers the client side of TACACS+. It does not include a TACACS+ server. The components send AAA requests to existing servers over plain TCP or over TLS 1.3, and they share one configuration model based on the `ietf-system-tacacs-plus` YANG module.

| Component | Role |
|-----------|------|
| `tacon` | Command-line client for authentication, authorization, and accounting. It connects directly to a server or sends requests through the local agent. See [tacon CLI](tacon.md). |
| `tacacsrs-agentd` | Local agent daemon. It keeps upstream connections, handles failover, serves a local gRPC client API, and can run a raw TACACS+ proxy for legacy clients. See [Agent daemon](agent.md). |
| `tacacsrs-agent-health` | Probe for the standard gRPC health service of the agent, for use by systemd, containers, and orchestrators. |
| `tacacsrs-bash-plugin` | Shared object for the SONiC Bash `execve` plugin interface that authorizes commands through the agent. See [Bash command authorization plugin](sonic.md#bash-command-authorization-plugin). |
| Libraries | Protocol codecs, networking, configuration, credential resolution, certificate revocation, IPC, and runtime composition. See [Rust crate guide](crates.md). |
| `session-wrapper` and the IPC emulator | Experimental components outside the supported core. See [Session wrapper](session-wrapper.md). |

## Architecture

The agent daemon is the center of a host deployment. Local clients talk to the agent, and the agent owns the upstream TACACS+ connections. This split keeps TLS credentials, server selection, and failover in one process, so each client does not need its own TLS configuration.

```mermaid
flowchart LR
    subgraph host["Network device or server"]
        tacon["tacon"]
        bash["Bash plugin"]
        legacy["pam_tacplus / audisp-tacplus"]
        agent["tacacsrs-agentd"]
        source["Configuration source<br/>YANG JSON, SONiC ConfigDB,<br/>or KubeSONiC environment"]
    end
    servers[("TACACS+ servers")]

    tacon -- "gRPC over Unix socket" --> agent
    bash -- "gRPC over Unix socket" --> agent
    legacy -- "TACACS+ over loopback TCP" --> agent
    source --> agent
    agent -- "TCP or TLS 1.3" --> servers
    tacon -. "direct mode" .-> servers
```

The diagram shows these paths:

- Typed clients such as `tacon` and the Bash plugin use the local client API, a gRPC service on a Unix domain socket. The agent turns each request into a TACACS+ exchange and returns a structured result. See [Local IPC API](agent.md#local-ipc-api).
- Legacy clients that only speak TACACS+ over TCP connect to the raw proxy on a loopback endpoint. The agent forwards their packets over TLS. See [Raw TACACS+ proxy](agent.md#raw-tacacs-proxy) and [Legacy TACACS+ clients](legacy-clients.md).
- A configuration source supplies the server list and credentials. The agent watches the source and applies changes without a restart where the source supports change notifications. See [Configuration](configuration.md).
- `tacon` can also skip the agent and connect directly to a server, which is useful for testing and on Windows.

The two client paths through the agent share one upstream scheduler. The scheduler holds unassigned work in operation queues and selects a connection only when it can grant capacity. A dedicated client using `tacon` directly does not join those queues. The [upstream scheduling series](scheduler.md) follows a login and an accounting burst from admission to reply, then examines how the agent responds to overload and connection loss.

Inside the workspace, the crates form layers. `tacacsrs-protocol` owns the wire format and has no networking dependency. `tacacsrs-networking` adds transports, sessions, and server selection. `tacacsrs-config` parses and validates YANG JSON and prepares endpoints for networking. `tacacsrs-agent` combines these layers with supervision, health, and the IPC service from `tacacsrs-ipc`. The daemon executables only select components and pass settings to them.

## Integration models

Choose an integration model according to the clients on the host and the source of configuration.

| Scenario | Model | Chapter |
|----------|-------|---------|
| Test a server or send one-off AAA requests | `tacon` in direct mode | [tacon CLI](tacon.md) |
| Run AAA for several local clients on a Linux host | `tacacsrs-agentd` with a YANG JSON file or command-line servers | [Agent daemon](agent.md) |
| Move `pam_tacplus` or `audisp-tacplus` to TLS without changing them | Agent raw proxy on loopback | [Legacy TACACS+ clients](legacy-clients.md) |
| Run on a SONiC switch | Agent with `--sonic`, configured from ConfigDB | [SONiC](sonic.md) |
| Run in a KubeSONiC container | Agent with `--kubesonic`, configured from environment variables, ConfigDB, and mounted credentials | [KubeSONiC](kubesonic.md) |
| Authorize shell commands on SONiC | Bash `execve` plugin through the agent | [SONiC](sonic.md#bash-command-authorization-plugin) |

## Supported core and platforms

The workspace `default-members` list in `Cargo.toml` defines the supported core. A plain `cargo build` or `cargo test` selects these packages. The session wrapper, the Rego IPC emulator library, and the emulator daemon are experimental. They remain available for explicit builds and tests, and `cargo build --workspace` includes them, but a dependency guard prevents the supported core from depending on them.

| Environment | Supported scope |
|-------------|-----------------|
| Linux GNU | Complete workspace, including experimental packages |
| Linux `musl` with 64-bit `time_t`, including 32-bit ARMhf on musl 1.2 or later | Supported core |
| Windows MSVC | `tacon` direct mode and its dependency crates |
| Linux GNU x86-64 | Experimental `session-wrapper` |

macOS is not supported. For complete workspace development on Windows, use the development container that the [Development Guide](../DEVELOPMENT.md) describes. The minimum supported Rust version is 1.91.

## Getting the source

TACACS-rs releases contain versioned source code only. The project does not publish compiled binaries, packages, or container images. Get the source from the tip of the `release` branch or from the [latest GitHub release](https://github.com/AuthScaffold/tacacs-rs/releases/latest), then build the components you need. See [Installation](install.md) for the build prerequisites and steps, and [Upgrade and release](upgrade.md) for the release process.

The workspace crates are internal to this repository and are not published to crates.io.

## Support and bug reports

Use [GitHub Discussions](https://github.com/AuthScaffold/tacacs-rs/discussions) for questions, support, design discussion, and migration help. Report confirmed defects as [GitHub issues](https://github.com/AuthScaffold/tacacs-rs/issues). Before you report a problem, read [Errors and debug](errors.md) and include the TACACS-rs version, the relevant log output, and the configuration with secrets removed.

The project is licensed under the [MIT License](../LICENSE).
