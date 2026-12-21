# Installation

This chapter explains how to build TACACS-rs from source and install its executables. TACACS-rs releases contain source code only, so every installation starts with a Rust build. You learn which tools and libraries the build needs, which platforms each component supports, how to select a release, which Cargo features exist, and how to check that the installed binaries run. If you plan to change the code, read the [development guide](development/index.md) for the development container and the complete set of checks.

## Prerequisites

The build needs a Rust toolchain, the OpenSSL development files, and `pkg-config` on Linux. The workspace declares Rust `1.91` as its minimum supported version (`rust-version` in the root `Cargo.toml`), because the Dill 0.17 dependency injection crate requires it. The repository has no `rust-toolchain` file, so Cargo uses the toolchain that [rustup](https://rustup.rs/) selects for your user. A stable toolchain at version 1.91 or later builds the workspace. Only `cargo +nightly fmt` needs a nightly toolchain, because `rustfmt.toml` uses unstable options.

`tacacsrs-networking` links dynamically to the system OpenSSL library for certificate-based TLS and TLS 1.3 pre-shared key (PSK) support. Install the OpenSSL development package for your distribution:

```bash
# Debian/Ubuntu
sudo apt-get install libssl-dev pkg-config

# Fedora/RHEL
sudo dnf install openssl-devel
```

The target system also needs the OpenSSL runtime library, because source consumers supply OpenSSL for their platform. On Windows, `tacon` needs a prebuilt OpenSSL installation and the `OPENSSL_DIR` environment variable. The [developer documentation](../DEVELOPMENT.md) describes the vcpkg procedure and the manual variables.

You do not need to install the Protocol Buffers compiler. The build scripts of `tacacsrs-ipc` and `tacacsrs-agent-ipc-emulator` use the vendored `protoc` from `protoc-bin-vendored` when the `PROTOC` environment variable is unset. If you set `PROTOC`, the build scripts use that compiler, and an invalid path is an error. Native ARMhf builds must install a compatible host compiler and set `PROTOC`, as [ARMhf build and executed tests](sonic.md#armhf-build-and-executed-tests) explains.

## Platform support

Platform support differs by component. The complete workspace targets Linux, and only the direct-mode client and its library dependencies build on Windows. The following table summarizes the supported platforms:

| Platform | Supported components | Notes |
| --- | --- | --- |
| Linux GNU (x86_64) | Complete workspace | Primary development and CI platform. |
| Linux GNU ARMhf (`armv7-unknown-linux-gnueabihf`) | Release executables and the libraries that CI tests on ARMhf | CI cross-compiles on AMD64 and executes the tests with QEMU. ARMhf is 32-bit ARM hard-float, not ARM64. |
| Linux `musl` with 64-bit `time_t` | Supported core (`default-members`) | The root [README](../README.md) lists this target for the core packages. |
| Windows | `tacon` direct mode and the portable libraries | Agent IPC mode, the agent, and the SONiC components are Linux-only. |
| Linux GNU x86_64 only | `session-wrapper` | Experimental. A build for any other target stops with a compile error. |

The [ARMhf section of the SONiC chapter](sonic.md#armhf-build-and-executed-tests) describes the ARMhf validation job and how to reproduce it locally.

## Getting the source

Each repository release has a tag of the form `tacacs-rs-YYYY.MMDD.BUILD`, for example `tacacs-rs-2026.1124.0`. A release tag points to a generated commit on the append-only `release` branch. That commit contains the hydrated crate versions in the manifests and `Cargo.lock`. GitHub publishes the automatic source ZIP and TAR downloads for each tag. CI does not publish binaries, packages, or container images.

To build a release, clone the repository and check out the tag:

```bash
git clone https://github.com/AuthScaffold/tacacs-rs.git
cd tacacs-rs
git checkout tacacs-rs-2026.1124.0
```

The `main` branch uses the placeholder version `0.0.0-dev` in every manifest. A build from `main` therefore reports `0.0.0-dev` in `--version` output. The [upgrade and release chapter](upgrade.md) explains the version scheme and how CI produces release commits.

## Building

Build each executable you need in release mode from the repository root. The release profile includes full debug symbols for crash analysis.

```bash
cargo build --release -p tacon
cargo build --release -p tacacsrs-agentd
cargo build --release -p tacacsrs-agent-health
```

Cargo writes the binaries to `target/release/`. The `tacon` build script also generates the `tacon.1` man page from the clap definitions into the build output directory (`target/release/build/tacon-*/out/man/tacon.1`).

The workspace `default-members` list defines the supported core. A plain `cargo build` without `-p` or `--workspace` builds the core libraries and the `tacon`, `tacacsrs-agentd`, and `tacacsrs-agent-health` executables. The experimental `session-wrapper`, `tacacsrs-agent-ipc-emulator`, and `tacacsrs-agent-ipc-emulatord` packages and the test-only `tacacsrs-testkit` are outside this list. Build an experimental package explicitly when you need it:

```bash
cargo build --release -p session-wrapper -p tacacsrs-agent-ipc-emulatord
```

The SONiC Bash plugin is a shared library in the core. Build it with `cargo build --release -p tacacsrs-bash-plugin`, which produces `target/release/libtacacsrs_bash_plugin.so`. The [SONiC build section](sonic.md#building-for-sonic) lists the SONiC artifacts and the target triple to use.

## Feature flags

Default builds include certificate TLS and TLS 1.3 PSK support. Only two workspace crates declare optional Cargo features, and neither feature changes protocol behavior:

| Crate | Feature | Effect |
| --- | --- | --- |
| `tacacsrs-agentd` | `console` | Adds `console-subscriber` for Tokio Console profiling. Profiling is active only when you also build with `RUSTFLAGS="--cfg tokio_unstable"`. Without that flag, the daemon reports that profiling is disabled and uses normal logging. |
| `tacacsrs-secrets` | `rfc7951` | Adds serde support for secret types: deserialization from base64 strings and serialization as `<redacted>`. Workspace crates that need it enable it as a dependency feature. |

To build the daemon with Tokio Console support, run:

```bash
RUSTFLAGS="--cfg tokio_unstable" cargo build --release -p tacacsrs-agentd --features console
```

## Install the SONiC Debian package

Build this package on a Debian system matching the switch image's architecture and library versions. The package includes `/usr/sbin/tacacsrs-agentd`, `/usr/bin/tacacsrs-agent-health` and the [SONiC systemd unit](sonic/tacacsrs-agentd.service). It does not provision credentials, modify CONFIG_DB or redirect consumers. On SONiC, `hostcfgd` normally manages startup and consumer redirection separately.

### Build and inspect the package

Use a build environment whose Debian repositories provide `cargo` and `rustc` version 1.91 or later. A rustup-only installation does not satisfy Debian's build dependency checks. From the repository root, run:

```bash
sudo apt-get build-dep .
dpkg-buildpackage -b -us -uc
deb="../tacacsrs-agentd_$(dpkg-parsechangelog -S Version)_$(dpkg --print-architecture).deb"
dpkg-deb --field "$deb" Package Version Architecture Depends
dpkg-deb --contents "$deb"
```

The build uses `cargo build --locked --release`. Debhelper derives runtime library dependencies from the binaries, including the OpenSSL runtime. The package also depends on `systemd` for `systemd-notify`. The package version comes from `debian/changelog`, independently of Cargo's version. Assign a newer Debian version there before distributing an upgrade.

To check the package without installing it, extract it into a **new** directory. Supply the build host's systemd targets so the offline verifier can resolve dependencies:

```bash
stage="$PWD/target/package-check"
mkdir "$stage" &&
    dpkg-deb --extract "$deb" "$stage" &&
    mkdir -p "$stage/usr/lib/systemd/system" &&
    cp /usr/lib/systemd/system/*.target "$stage/usr/lib/systemd/system/" &&
    systemd-analyze --root="$stage" verify tacacsrs-agentd.service
```

### Select the packaged unit

Use an isolated SONiC test image with console access. Keep `use_agent=false` throughout staging and leave automatic startup off. Before upgrading, arrange a maintenance window: debhelper can restart an already running service. Preserve any existing local unit and drop-ins before making changes.

1. Copy the `.deb` to the image. Set `deb` to its absolute path on the image and run:

   ```bash
   sudo apt install "$deb"
   sudo systemctl daemon-reload
   systemctl cat tacacsrs-agentd.service
   systemctl show -p FragmentPath tacacsrs-agentd.service
   dpkg -L tacacsrs-agentd | grep '/tacacsrs-agentd.service$'
   ```

2. Check that `FragmentPath` resolves to the package's unit under `/lib/systemd/system` or `/usr/lib/systemd/system`. A file at `/etc/systemd/system/tacacsrs-agentd.service` takes precedence. If present, move that file to a backup location outside the unit search path, preserve any required settings in a drop-in, and run `sudo systemctl daemon-reload`. Repeat both systemctl checks. Stop if a local unit or drop-in still overrides the intended command.

3. On a fresh image, check that these commands print `disabled` and `inactive`, respectively. Both states return nonzero exit codes.

   ```bash
   systemctl is-enabled tacacsrs-agentd.service
   systemctl is-active tacacsrs-agentd.service
   ```

### Configure host permissions and timeouts

Before starting the service, follow the [SONiC configuration instructions](sonic.md) to configure `TACPLUS_AGENT|global`, including `transport_mode`, server rows and credentials. Confirm that `getent group ssl-certs` succeeds. Systemd requires this supplementary group even if the upstream uses TCP. Provision credential directories as `root:ssl-certs` with mode `0750` and files with mode `0640`. Do not grant clients access to the credentials.

The default Client API socket is `/run/tacacs/tacacs.sock` with `unix_socket_mode` set to `0660`. The packaged service runs as root with primary group root, so the socket normally belongs to `root:root`. For non-root clients, create a dedicated client group, add only approved clients and set `Group=` to that group in a service drop-in. The supplementary `ssl-certs` group does not grant socket access. The daemon rejects socket modes that grant permissions to others.

Use `sudo systemctl edit tacacsrs-agentd.service` for host-specific changes. Include only the settings you need. For example, the following drop-in selects an existing client group, allows a 60-second drain with 15 seconds for cleanup and adds a vendor directory for explicit credential files:

```ini
[Service]
Group=tacacs-clients
TimeoutStopSec=75s
ExecStart=
ExecStart=/usr/sbin/tacacsrs-agentd --sonic --host-integration systemd -vv --sonic-credential-root /etc/vendor/tacacs
```

The packaged `TimeoutStopSec=45s` allows for the default 30-second drain. Increase the systemd timeout before increasing the daemon's shutdown budget. Repeat `--sonic-credential-root` for each additional approved absolute directory. Keep server-specific file choices in CONFIG_DB. The empty `ExecStart=` clears the packaged command before replacing it. Review command overrides after upgrades.

### Verify activation and shutdown

On the isolated image, run the following checks with the default socket and an approved client account. Replace `client-user` with that account and adjust the endpoint if necessary.

```bash
sudo systemctl daemon-reload
sudo systemctl start tacacsrs-agentd.service
systemctl show -p ActiveState -p StatusText tacacsrs-agentd.service
stat -c '%U:%G %a' /run/tacacs/tacacs.sock
sudo -u client-user /usr/bin/tacacsrs-agent-health --endpoint /run/tacacs/tacacs.sock --check readiness
```

An active service means systemd received `READY=1` after the listeners bound. Redis can still be unavailable. Check the socket owner, group and mode, and require the readiness probe to exit with zero. If it fails, inspect `sudo journalctl -u tacacsrs-agentd.service` and `/usr/bin/tacacsrs-agent-health details` before proceeding. Readiness alone does not prove that an upstream accepts credentials. Complete an approved end-to-end request and check that existing consumers still use their original configuration.

On a fresh image, test manual enablement and disablement without rebooting. Restart the daemon, repeat the health check and then stop it:

```bash
sudo systemctl enable tacacsrs-agentd.service
systemctl is-enabled tacacsrs-agentd.service
sudo systemctl disable tacacsrs-agentd.service
systemctl is-enabled tacacsrs-agentd.service
sudo systemctl restart tacacsrs-agentd.service
sudo -u client-user /usr/bin/tacacsrs-agent-health --check readiness
sudo systemctl stop tacacsrs-agentd.service
systemctl show -p ActiveState -p Result tacacsrs-agentd.service
test ! -e /run/tacacs/tacacs.sock
```

Expect `enabled` followed by `disabled`, then `ActiveState=inactive`, `Result=success` and no socket after the stop. Leave the service disabled for host-managed startup. If validation fails, keep consumer redirection off and restore any previous configuration before returning the host to service.

## Installing binaries

For a manual installation without the SONiC package, copy the binaries to the location that your service manager references. The general Linux examples use `/usr/local/bin/tacacsrs-agentd`:

```bash
sudo install -m 0755 target/release/tacacsrs-agentd /usr/local/bin/
sudo install -m 0755 target/release/tacacsrs-agent-health /usr/local/bin/
sudo install -m 0755 target/release/tacon /usr/local/bin/
```

The daemon runs under a service manager in production. The [systemd service example](agent.md#systemd-service) shows a unit for a general Linux host. The SONiC chapter describes the [SONiC systemd unit](sonic.md#install-the-systemd-unit) and its [systemd interaction](sonic.md#systemd-interaction). The default client API socket is `/run/tacacs/tacacs.sock`, so the service needs permission to create `/run/tacacs`.

## Container images

The repository contains local container recipes but does not publish product images. The `containers/` directory holds a top-level `Makefile` that runs the requested target in each image directory, and `containers/tacacsrs-agentd/` builds an image with `tacacsrs-agentd` and `tacacsrs-agent-health`. The build context is the repository root. Docker BuildKit (`docker buildx`) is required.

```bash
# Build the agent image.
make -C containers/tacacsrs-agentd build

# Run the agent test suite inside the build container.
make -C containers/tacacsrs-agentd test

# Build every image.
make -C containers build
```

The image name defaults to `tacacsrs/tacacsrs-agentd:dev`. Set `REGISTRY` and `BUILD_VERSION` to change the tag, and pass `BUILDER_IMAGE` or `RUNTIME_IMAGE` build arguments to replace the base images. The [container image section](sonic.md#container-image) and [running as a Docker container](sonic.md#running-as-a-docker-container) describe the runtime flags and network setup.

## Verifying the installation

Each executable prints its package version with `--version` and its options with `--help`. Run these commands to check that the binaries start and find their OpenSSL runtime:

```bash
tacon --version
tacacsrs-agentd --version
tacacsrs-agent-health --version
```

A build from `main` prints `0.0.0-dev`, for example `tacacsrs-agentd 0.0.0-dev`. A build from a release tag prints the hydrated release version.

After you start the daemon, check its readiness with the health probe. The command exits with `0` when the daemon is ready and prints nothing:

```bash
tacacsrs-agent-health --endpoint /run/tacacs/tacacs.sock --check readiness
```

The [health and probes](agent.md#health-and-probes) section lists the health names and exit codes. To send a first request end to end, follow the [quick start](quickstart.md).
