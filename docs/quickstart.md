# Quick start

This tutorial takes you from a source checkout to working TACACS+ requests on one Linux host. You build the executables, start an independent TACACS+ test server, and send accounting, authorization, and PAP authentication requests three ways: directly with `tacon`, through the `tacacsrs-agentd` client API, and through the agent's raw TACACS+ proxy. Then you check the agent's health and clean up. Each step shows the result to expect, so you can stop at the first difference.

The following diagram shows the processes that you start and the paths that the requests take:

```mermaid
flowchart LR
    tacon1["tacon (direct mode)"] -- "TCP 4949, key tac_plus_key" --> server["tac_plus-ng test server"]
    tacon2["tacon --service-endpoint"] -- "gRPC over Unix socket" --> agent["tacacsrs-agentd"]
    tacon3["tacon (direct mode)"] -- "TCP 9049, key local_proxy_key" --> agent
    health["tacacsrs-agent-health"] -- "gRPC health" --> agent
    agent -- "TCP 4949, key tac_plus_key" --> server
```

## Before you begin

You need a Linux host with the build prerequisites from the [installation chapter](install.md#prerequisites) and a TACACS+ test server. The tutorial uses the `tac_plus-ng` server and the [test configuration](../lde/containers/config/tac_plus.cfg) from the [independent server tests](development/tacplus-interop.md). That configuration listens for plain TACACS+ on TCP port `4949`, uses the shared secret `tac_plus_key`, and permits any password and any command for the users `testuser`, `admin`, and `tacacsremote`.

Do not expose this test server outside your host. Its credentials are public and it permits every request.

Run all commands from the repository root. The tutorial keeps its files in one working directory:

```bash
export QS="$HOME/tacacs-quickstart"
mkdir -p "$QS"
```

## Build the executables

Build the client, the daemon, and the health probe in release mode:

```bash
cargo build --release -p tacon -p tacacsrs-agentd -p tacacsrs-agent-health
export PATH="$PWD/target/release:$PATH"
```

The build ends with a line that starts with `Finished` for the `release` profile. Check that the binaries run:

```console
$ tacon --version
tacon 0.0.0-dev
```

A build from `main` reports `0.0.0-dev`. A build from a release tag reports the release version.

## Start a test TACACS+ server

Start the server with one of the following options in a separate terminal. Both options use the same configuration file.

### Option A: the development container

The [development container](development/dev-container.md) installs `tac_plus-ng` and sets `TACPLUS_SERVER_BINARY` and `TACPLUS_LIBRARY_DIR`. The checked-in configuration expects its certificates under `/usr/local/etc/certificates`, so copy the configuration and point it at the repository certificates first. The server needs the certificates for its TLS listeners on ports `4449` and `4450`, which this tutorial does not use.

```bash
sed "s#/usr/local/etc/certificates#$PWD/lde/containers/config/certificates#" \
    lde/containers/config/tac_plus.cfg > "$QS/tac_plus.cfg"
"$TACPLUS_SERVER_BINARY" -P "$QS/tac_plus.cfg"
LD_LIBRARY_PATH="$TACPLUS_LIBRARY_DIR" \
    "$TACPLUS_SERVER_BINARY" -f -1 -p "$QS/tac_plus.pid" "$QS/tac_plus.cfg"
```

The `-P` command only parses the configuration and exits with status `0` when the file is valid. The second command runs the server in the foreground (`-f`) as a single process (`-1`) until you stop it.

### Option B: Docker Compose

The [Compose fixture](../lde/containers/compose.yml) builds a `tac_plus-ng` image from an upstream repository and publishes ports `4949`, `4449`, and `4450` on the host. It mounts `lde/containers/config` at `/usr/local/etc/`, so the certificate paths in the configuration are correct without changes.

```bash
docker compose -f lde/containers/compose.yml up -d --build
```

The Compose build tracks moving upstream branches, so an upstream change can break this build independently of TACACS-rs. If the build fails, use option A.

### Check the server

With either option, port `4949` now accepts connections:

```console
$ ss -ltn | grep ':4949 '
```

The output contains a `LISTEN` line for port `4949`. If the port is already in use by another process, stop that process or change the ports in your copy of the configuration and in the commands below.

## Send requests in direct mode

In direct mode, `tacon` connects to the server itself. The `-s` (`--server-addr`) flag selects the server and `-k` (`--shared-secret`) sets the TACACS+ obfuscation key. Send an accounting record first:

```console
$ tacon -s 127.0.0.1:4949 -k tac_plus_key \
    accounting --user testuser --port tty0 --rem-addr 10.0.0.1 "show version"
Received accounting response: AccountingOperationResponse {
    server: "cli",
    status: Success,
    server_message: "",
    data: "",
}
```

Next, authorize one shell command. Authorization needs an explicit authentication context and a mode, here `command`:

```console
$ tacon -s 127.0.0.1:4949 -k tac_plus_key \
    authorization --user testuser --port tty0 --rem-addr 10.0.0.1 \
    --authentication-context pap command show version
Received authorization response: AuthorizationOperationResponse {
    server: "cli",
    status: PassAdd,
    server_message: "",
    args: [],
    data: "",
}
```

Finally, authenticate with PAP. `tacon` never accepts a password as a command-line argument. Without `--password-stdin`, it shows a hidden prompt. The test server accepts any password:

```console
$ printf '%s\n' 'any-password' | tacon -s 127.0.0.1:4949 -k tac_plus_key \
    authentication --user testuser --port tty0 --rem-addr 10.0.0.1 --password-stdin
Received PAP authentication response: PapAuthenticationOperationResponse {
    server: "cli",
    status: Pass,
    server_message: "",
    data: [],
}
```

Each command exits with status `0`. The `server: "cli"` field shows that the request used the server from the command line. The [tacon chapter](tacon.md) describes all commands and the TLS options.

## Start the agent

`tacacsrs-agentd` keeps the upstream connection open and serves local clients. The following command starts the agent in the foreground with one upstream server, the client API on a Unix socket in the working directory, and the raw TACACS+ proxy on loopback TCP port `9049`. The `--proxy-shared-secret` flag sets the key that downstream proxy clients use, which is independent of the upstream key. Run the command in a second terminal, with the same `QS` and `PATH` values:

```bash
tacacsrs-agentd \
    --server-addr 127.0.0.1:4949 \
    --shared-secret tac_plus_key \
    --listen-endpoint "$QS/run/tacacs.sock" \
    --proxy-endpoint 127.0.0.1:9049 \
    --proxy-shared-secret local_proxy_key \
    -vv
```

The agent creates the socket directory when it is absent. With `-vv`, the log shows the bound listeners and the upstream connection. The log contains lines like these:

```text
INFO  tacacsrs_agent::services::tacacs_proxy::listener::tcp] The TACACS+ proxy listener accepts clients on TCP 127.0.0.1:9049
INFO  tacacsrs_agent::upstream::manager::publication] Reloaded the TACACS+ server set: 1 server(s)
INFO  tacacsrs_ipc::server::listener] The IPC listener accepts clients on Unix domain socket /home/user/tacacs-quickstart/run/tacacs.sock
INFO  tacacsrs_networking::destination::connect_tcp] Connected to TACACS+ server 127.0.0.1:4949
INFO  tacacsrs_networking::session::manager::set_single_connection_state] Set single-connection state to Supported
```

The last line shows that the server accepted TACACS+ single-connection mode, so the agent multiplexes later sessions over one connection. The [agent chapter](agent.md#command-line-options) lists all daemon options.

## Send requests through the client API

In service mode, `tacon` sends the request to the agent over gRPC. Replace `-s` and `-k` with `--service-endpoint`. The agent owns the upstream key, so the client does not need it:

```console
$ tacon --service-endpoint "$QS/run/tacacs.sock" \
    accounting --user testuser --port tty0 --rem-addr 10.0.0.1 "show version"
Received accounting response: AccountingOperationResponse {
    server: "127.0.0.1:4949",
    status: Success,
    server_message: "",
    data: "",
}
```

The `server` field now names the upstream server that the agent selected. Authorization and PAP authentication work the same way:

```bash
tacon --service-endpoint "$QS/run/tacacs.sock" \
    authorization --user testuser --port tty0 --rem-addr 10.0.0.1 \
    --authentication-context pap command show version
printf '%s\n' 'any-password' | tacon --service-endpoint "$QS/run/tacacs.sock" \
    authentication --user testuser --port tty0 --rem-addr 10.0.0.1 --password-stdin
```

The responses report `status: PassAdd` and `status: Pass`, again with `server: "127.0.0.1:4949"`.

## Send requests through the raw TACACS+ proxy

The raw proxy accepts ordinary TACACS+ packets, so any TACACS+ client can use it. This step uses `tacon` in direct mode as that client. Point it at the proxy port and use the downstream key:

```console
$ tacon -s 127.0.0.1:9049 -k local_proxy_key \
    accounting --user testuser --port tty0 --rem-addr 10.0.0.1 "show version"
Received accounting response: AccountingOperationResponse {
    server: "cli",
    status: Success,
    server_message: "",
    data: "",
}
```

The response looks like a direct-mode response because `tacon` talks TACACS+ to the proxy as if it were a server. The agent forwards the packet body to the upstream server with the upstream key. The [raw TACACS+ proxy](agent.md#raw-tacacs-proxy) section explains session routing, and the [legacy clients chapter](legacy-clients.md) shows how to move `pam_tacplus` and `audisp-tacplus` to the proxy.

## Check the agent health

`tacacsrs-agent-health` queries the health service on the client API socket. Check readiness first. A ready agent produces no output and exit status `0`:

```console
$ tacacsrs-agent-health --endpoint "$QS/run/tacacs.sock" --check readiness; echo "exit=$?"
exit=0
```

The `details` subcommand reports the runtime state behind the probes:

```console
$ tacacsrs-agent-health --endpoint "$QS/run/tacacs.sock" details
Lifecycle: serving
Probes: startup=serving liveness=serving readiness=serving
Listening: yes
Applied configuration: yes
Datastore: current
Notifications connected: no
Listener client-api: enabled=yes state=bound
Listener tacacs-proxy: enabled=yes state=bound
Eligible servers: 1
Upstream availability: available
Upstream watchdog: armed=no server-set-epoch=1
Degradation reasons: none
Revisions: runtime-generation=1 applied-policy=none materialized-source=1 materialized-credentials=0 source-recovery=1
Credential validity (Unix seconds): from=none until=none
```

The `statistics` subcommand prints per-server counters such as `Packets sent`, `Packets received`, and `Completed sessions`. After the requests above, these counters are greater than zero:

```bash
tacacsrs-agent-health --endpoint "$QS/run/tacacs.sock" statistics
```

The [health and probes](agent.md#health-and-probes) section explains the health names and exit codes.

## Clean up

Stop the processes and remove the working directory:

1. In the agent terminal, press `Ctrl+C`. The agent handles `SIGINT` and `SIGTERM` the same way. The log shows `Shutdown requested by the host`, and the agent removes its socket. The `tacacs.sock.lock` file stays in the socket directory by design.
2. Stop the test server. For option A, press `Ctrl+C` in the server terminal. For option B, run `docker compose -f lde/containers/compose.yml down`.
3. Remove the working directory with `rm -r "$QS"`.

## Next steps

To run the agent as a service, read the [agent deployment examples](agent.md#deployment-examples). To configure upstream servers with TLS, certificates, or PSK, read the [configuration chapter](configuration.md). To deploy on a switch, read the [SONiC chapter](sonic.md).
