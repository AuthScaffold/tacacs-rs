# TACACS-rs

TACACS-rs is a Rust implementation of the client side of TACACS+ (RFC 8907), the authentication, authorization, and accounting (AAA) protocol for network devices. It sends logins, command authorization requests, and accounting records to existing TACACS+ servers over plain TCP or TLS 1.3 (RFC 9887), with server-authenticated TLS, mutual TLS, and TLS 1.3 pre-shared keys.

**Read the documentation at [authscaffold.github.io/tacacs-rs](https://authscaffold.github.io/tacacs-rs/).** The documentation source is in [`docs/`](docs/index.md).

## What is in the workspace

The workspace contains a command-line client, a local agent daemon, the Rust libraries that both use, and integrations for SONiC switches. One YANG model, `ietf-system-tacacs-plus` encoded as JSON, configures every component.

| Component | Purpose |
|-----------|---------|
| `tacon` | Command-line client for AAA requests, either directly to a server or through the agent |
| `tacacsrs-agentd` | Local agent daemon with upstream connection reuse, failover, a gRPC client API, and a raw TACACS+ proxy |
| `tacacsrs-agent-health` | Health probe for the agent daemon |
| `tacacsrs-bash-plugin` | SONiC Bash `execve` plugin for command authorization |
| `libraries/` | Protocol, networking, configuration, credential, revocation, IPC, and runtime crates |

The agent's raw proxy lets legacy clients such as [`pam_tacplus`](https://github.com/kravietz/pam_tacplus) and [`audisp-tacplus`](https://github.com/daveolson53/audisp-tacplus) use TLS without changes. The clients send plain TACACS+ to a loopback endpoint, and the agent forwards the packets to the servers over TLS 1.3.

```bash
tacacsrs-agentd \
  --server-addr tacacs1.example.com:449 \
  --service-mode tacacs-proxy \
  --proxy-endpoint 127.0.0.1:9049 \
  --proxy-shared-secret "$TACACS_SHARED_SECRET" \
  --use-tls
```

Releases contain versioned source only. The complete workspace supports Linux GNU, the supported core also builds for Linux `musl` with 64-bit `time_t`, and Windows supports `tacon` direct mode. The minimum supported Rust version is 1.91.

## Quick start

Get the source from the `release` branch or the [latest release](https://github.com/AuthScaffold/tacacs-rs/releases/latest), then build `tacon` and send an accounting record:

```bash
git clone --branch release --single-branch https://github.com/AuthScaffold/tacacs-rs.git
cd tacacs-rs
cargo build --locked --release --package tacon
target/release/tacon -s tacacs-server:49 --shared-secret "$TACACS_SHARED_SECRET" \
  accounting --user admin --port tty0 --rem-addr 10.0.0.1 "show running-config"
```

The [Installation](docs/install.md) and [Quick start](docs/quickstart.md) chapters list the build prerequisites and continue with the agent daemon and TLS.

## Documentation

| Chapter | Contents |
|---------|----------|
| [Overview](docs/overview.md) | Components, architecture, integration models, and supported platforms |
| [Installation](docs/install.md) and [Quick start](docs/quickstart.md) | Build from source, first requests, and a first agent deployment |
| [Standards](docs/standards.md) | RFCs and YANG modules, with implementation status |
| [Configuration](docs/configuration.md) | YANG JSON configuration, TLS credentials, revocation, and runtime policy |
| [Agent daemon](docs/agent.md) | `tacacsrs-agentd` options, IPC API, raw proxy, failover, health, and deployment |
| [Upstream scheduling](docs/scheduler.md) | How the agent shares capacity, adapts to latency, retries safely, and recovers from failures |
| [tacon CLI](docs/tacon.md) | Connection modes, AAA commands, and batch execution |
| [YANG](docs/yang.md) | Configuration crate, parsing API, and code generation |
| [SONiC](docs/sonic.md) and [KubeSONiC](docs/kubesonic.md) | ConfigDB integration, switch deployment, containers, and the Bash plugin |
| [Legacy TACACS+ clients](docs/legacy-clients.md) | Move `pam_tacplus` and `audisp-tacplus` to TLS through the local proxy |
| [Session wrapper](docs/session-wrapper.md) | Experimental seccomp session wrapper |
| [Upgrade and release](docs/upgrade.md) | Upgrades and source release validation |
| [Rust crate guide](docs/crates.md) | Workspace crates and their responsibilities |
| [Errors and debug](docs/errors.md) | Logs, error messages, and troubleshooting |

Contributors start with the [Development Guide](DEVELOPMENT.md). For questions, support, and design discussion, use [GitHub Discussions](https://github.com/AuthScaffold/tacacs-rs/discussions).

## License

This project is licensed under the [MIT License](LICENSE).
