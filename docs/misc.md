# Misc

This chapter collects operational topics that do not belong to one component. It explains how `tacacsrs-agentd` reacts to process signals, how it shuts down, how the per-server failover circuit changes state, how to plan for high availability, which file and socket locations the daemon uses by default, and which settings size its resources. Each section links to the detailed reference in the [agent daemon](agent.md) chapter.

## Process handling and signals

`tacacsrs-agentd` runs in the foreground and does not fork. Before it starts the asynchronous bootstrap, it registers handlers for two signals:

| Signal | Effect |
| --- | --- |
| `SIGTERM` | Requests a graceful shutdown. |
| `SIGINT` | Requests a graceful shutdown. |

When either signal arrives, the daemon logs `Shutdown requested by the host` and starts the shutdown sequence. The daemon registers no handler for `SIGHUP` or any other signal, so it has no signal-driven reload. Configuration changes reach the daemon through its source instead: the file source watches its files, and the SONiC and KubeSONiC sources react to change notifications. For reload behavior, see [hot reload behavior](sonic.md#hot-reload-behavior) and [runtime policy](agent.md#runtime-policy).

If a signal arrives during bootstrap, the host drops the bootstrap before any listener binds or any hosted service starts. The process exits with a failure status if bootstrap fails, if a hosted service fails, if a component calls `ApplicationLifetime::stop_with_error`, or if cleanup exceeds its deadline. One example is a rejected configuration from a static source, as described in [host integration](agent.md#host-integration).

## Shutdown ordering

A graceful shutdown stops new work before it releases resources. The daemon takes these steps:

1. All gRPC health names become `NOT_SERVING`, and systemd receives `STOPPING=1` when host integration is active.
2. Admission closes, and the routed client starts no new upstream work.
3. The listeners stop accepting connections and drain their active work.
4. Outstanding work is cancelled at the drain deadline, and the remaining upstream transports close.
5. The listeners remove the socket paths that they own, and the runtime reports that it stopped.

The drain deadline is the smaller of the largest current operation budget and `shutdown-timeout-seconds`. The daemon also applies one absolute cleanup deadline across service drain, configuration supervision, and host integration. The daemon does not replay a request whose outcome is unknown. For the complete rules, see [retirement and shutdown](agent.md#retirement-and-shutdown).

## Failover circuit states

Each server has one circuit for each operation: authentication, authorization, and accounting. The circuit decides whether the routed client sends new sessions of that operation to that server. The following diagram shows the states of one circuit. It is derived from [failover behavior](agent.md#failover-behavior) and the routed client in [`tacacsrs-networking`](../libraries/tacacsrs_networking/src/routed/circuit.rs).

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> Open: Operation failure or committed rejection
    Closed --> Open: Pool transport or aggregate failure
    Open --> Open: failure during last resort restarts the interval
    Open --> RecoveryTrial: recovery interval elapsed
    RecoveryTrial --> Closed: successful exchange
    RecoveryTrial --> Open: failure restarts the interval
    RecoveryTrial --> Open: trial abandoned, interval kept
    Open --> Closed: successful last-resort exchange
```

A closed circuit permits ordinary selection. A single valid `ERROR` on that circuit is provisional. If an alternative completes the request, the agent can open the rejecting server's circuit for that operation. An operation timeout can also open that circuit. A failure of the usable transport generation or aggregate failure affects all supported operations sharing the pool. A failed trial restarts its recovery interval, which is `failover-recovery-interval-seconds` (default: 30 seconds).

When the recovery interval has elapsed, the next binding can start a recovery trial. Each circuit allows one trial at a time. A successful exchange closes the circuit, and a failure reopens it and restarts the interval. If a trial is abandoned before it produces a result, the circuit stays open without a new interval, so a later binding can start another trial. A successful exchange through the last-resort pass also closes the circuit. Each circuit also carries a revision, so a result from an older attempt cannot change a newer state.

## High availability

For redundancy, configure at least two servers for each operation. The agent normally uses the preferred server while it has capacity. It can dispatch to a backup when the preferred pool is busy without changing the preference. A connection reset raises a separate question: whether a particular request is safe to send again. The [recovery article](scheduling/recovery.md) traces both decisions. See also [multiple servers with fast failover](agent.md#multiple-servers-with-fast-failover) and [server selection scenarios](agent.md#server-selection-scenarios).

After a failure, the routed client returns to a preferred server through recovery trials. A trial uses a real request, so a persistently unhealthy server can cost about one failed request per operation per recovery interval. If that cost is too high, increase `failover-recovery-interval-seconds` or remove the server from the configuration. For details, see [preferred server recovery](agent.md#preferred-server-recovery).

To let an orchestrator act on upstream reachability, enable the upstream watchdog with `--upstream-watchdog-interval-seconds`. Readiness then waits for a successful probe of the current server set, and a failed probe withdraws readiness. Without the watchdog, upstream reachability does not gate readiness. See [health and probes](agent.md#health-and-probes).

Only one agent instance can serve one socket path. The advisory lock on `<socket>.lock` and the check for an active socket stop a second instance from taking over the path. Run each instance with its own endpoints. For the binding rules, see [Unix socket trust model](agent.md#unix-socket-trust-model).

## Default file and socket locations

The daemon has few built-in paths. The following table lists the defaults that the code defines:

| Item | Default | Option or setting |
| --- | --- | --- |
| Client API socket | `/run/tacacs/tacacs.sock` | `--listen-endpoint` or `client-api-endpoint` |
| Client API lock file | `/run/tacacs/tacacs.sock.lock` | Derived from the socket path |
| Client API socket mode | `660` (octal) | `--socket-mode` or `unix-socket-mode` |
| TACACS+ proxy endpoint | None, so the proxy is disabled | `--proxy-endpoint` |
| SONiC ConfigDB connection | `unix:///var/run/redis/redis.sock?db=4` | SONiC source options, see [ConfigDB integration](sonic.md#configdb-integration) |

The configuration file, the runtime policy file, the local services file, and the statistics file have no default path. You set each path on the command line when you need it. The examples in this book use paths under `/etc/tacacs`.

## Resource sizing

The defaults suit a single host with many short TACACS+ requests. Size the daemon with these settings:

| Setting | Default | Effect |
| --- | --- | --- |
| `--worker-threads` | `1` | Tokio worker threads. TACACS+ requests are small and I/O bound, so extra workers mainly add cross-thread task migration. Raise this value only for CPU-bound workloads. |
| `max-connections` | `512` | Connections that each listener serves at once. Further connections wait in the operating system listen backlog. |
| `max-client-api-streams` | `64` | Concurrent HTTP/2 streams on each Client API connection. |
| `connection-idle-timeout-seconds` | `300` | Time a local connection can wait without an active proxy session, pending local reply or Client API stream. |
| `tacacsrs:max-connections` (per server) | `4` | Maximum pooled sockets per active destination budget. Allow [extra backend capacity](scheduling/connections.md#allow-for-overlap-during-configuration-changes) for retiring configurations, overlapping destinations and dedicated sessions. |
| `tacacsrs:max-in-flight-per-connection` (per server) | `56` | Hard unanswered wire packet ceiling per upstream connection (`48` general + `8` express continuation slots). |
| `weight` | `4`, `2`, `1` | Work-conserving smooth weighted round-robin share for authentication, authorization, and accounting. |
| `max-queued-requests` | `256` per operation | Normal and retry FIFOs share one limit. Zero requires immediate dispatch. |
| `max-packets-per-second` | `128`, `256`, `512` | Steady upstream packet rate for authentication, authorization, and accounting. |
| `max-upstream-packets-per-second` | `512` | Combined upstream packet rate of all operations. |
| `max-proxy-sessions-per-connection` | `64` | Concurrent sessions on one single-connect proxy connection. |
| `proxy-frame-read-timeout-seconds` | `15` | Time to complete one downstream proxy frame from its first byte. |
| `request-timeout-seconds` | `30` | Time per request or authentication turn, including admission, connection setup and retries. |
| `prompt-idle-timeout-seconds` | `120` | Idle wait for one authentication `CONTINUE` packet at a challenge prompt. |
| `shutdown-timeout-seconds` | `30` | Upper bound for graceful teardown. |

IPC and proxy clients share each operation's admission capacity and rate limiters. The [SONiC unit file](sonic/tacacsrs-agentd.service) sets `LimitNOFILE=4096` for the daemon's open file descriptors. For the listener settings, see [canonical listener resource](agent.md#canonical-listener-resource). For the admission and timeout settings, see [runtime policy](agent.md#runtime-policy).
