# Configuration, diagnosis, and tuning

The agent exposes several counts of work in progress because a client request, an upstream attempt, and a packet exchange have different lifetimes. A single authorization request can produce two attempts if the first server returns `ERROR` and a backup completes the operation. An interactive login can produce several exchanges on one attempt, separated by long intervals during which the agent is waiting for client input. A timed-out request can disappear from the client count while its packet still occupies a reply credit. These relationships determine which counters can be compared and which conclusions can be drawn from a difference between them.

The first step in diagnosing a growing queue is to establish where the rate of progress changed. A decrease in dispatches can follow a reduction in the configured rate allowance, a shortage of eligible connections, or an increase in the time taken to return credits. Each condition can produce a similar increase in client latency, but each affects a different part of the statistics report. Routing observations provide further context. Traffic on a backup, for example, is consistent with both a failed primary and a healthy primary that has temporarily exhausted its available capacity.

Before changing policy or restarting the daemon, preserve the delivery classification and at least two statistics reports from the same counter lifetime. The [diagnostic commands](#reading-the-diagnostics) require access to the Client API socket. On a proxy-only deployment, use the configured [operational statistics file](../agent.md#operational-statistics). Check process health and configuration validity before interpreting an old statistics file as current.

## Configuration and reloads

When tracing a limit back to the configuration, start with the object that owns it. Increasing `max-connections` on a proxy listener lets more local clients connect, which can increase the load presented to an already busy server. Increasing `tacacsrs:max-connections` on a server entry gives the upstream pool permission to grow, subject to the limits it shares with other entries for that destination. Neither change alters how the scheduler divides its turns among the three operations. Those weights, along with the waiting limits and rate allowances, belong to runtime policy.

| Resource | Setting | Default | Scope |
| --- | --- | ---: | --- |
| Waiting requests | `max-queued-requests` | 256 | Normal and retry FIFOs combined, per operation |
| Scheduling share | `weight` | 4, 2, 1 | Authentication, authorization, accounting respectively |
| Operation allowance | `max-packets-per-second` | 128, 256, 512 | Same operation order, shared across local interfaces |
| Aggregate allowance | `max-upstream-packets-per-second` | 512 | Across operations |
| Request timeout | `request-timeout-seconds` | 30 s | One request or authentication turn, including admission and safe retries |
| Prompt wait | `authentication/prompt-idle-timeout-seconds` | 120 s | Each downstream challenge |
| Pooled sockets | `tacacsrs:max-connections` | 4 | Lowest cap for a shared destination and routing context |
| Unanswered requests | `tacacsrs:max-in-flight-per-connection` | 56 | Each pooled socket, including orphans |
| Connection ranking | `tacacsrs:connection-selection` | `latency-preferred` | Each pool |
| Window control | `tacacsrs:congestion-control` | `active-probing` | Each pooled socket |
| Downstream sessions | `max-proxy-sessions-per-connection` | 64 | Each downstream proxy connection |
| Frame completion | `proxy-frame-read-timeout-seconds` | 15 s | One downstream frame from its first byte |
| Local connection idle time | `connection-idle-timeout-seconds` | 300 s | Between frames or streams when no session, local reply or Client API stream is active |
| Frame allocation | `max-packet-body-length` | 65,536 bytes | Downstream requests and upstream replies |

At the default hard limit of 56, ordinary requests have at most 48 credits. The remaining eight allow continuations to progress. This is a different count from both the 64 downstream sessions and the 256 waiting requests. See [the credit calculation](conversations.md#calculating-continuation-headroom) for other limits.

### A controlled configuration change

Suppose the investigation concerns short accounting bursts rather than sustained traffic. The following is a minimal runtime policy document for a file-based comparison. It raises only the accounting waiting limit relative to an otherwise default policy. On a configured host, edit that leaf in the existing policy so that unrelated controls keep their values.

```json
{
  "tacacsrs:runtime-policy": {
    "accounting": {
      "max-queued-requests": 384
    }
  }
}
```

This change permits 128 additional waiting accounting requests. It neither creates sockets nor increases the rate allowance. If the backlog drains at a net rate of 64 requests per second after a burst, 128 additional requests would take about two seconds to clear. If arrivals continue to exceed completions, there is no finite drain time under those conditions.

For a connection-level comparison, the following fields belong **inside an existing server entry**, not in the runtime policy file. Preserve its address, credentials, transport, and other required fields.

```json
{
  "single-connection": true,
  "tacacsrs:max-connections": 4,
  "tacacsrs:max-in-flight-per-connection": 56,
  "tacacsrs:connection-selection": "least-outstanding",
  "tacacsrs:congestion-control": "fixed"
}
```

The example disables adaptive changes on that server while retaining ordinary and continuation limits. Use the [configuration reference](../configuration.md#request-admission-and-rate-limits) for the enclosing resources. KubeSONiC maps the corresponding upstream settings from [environment variables](../kubesonic.md). Changing a startup environment variable requires restarting the process; a file-based policy update follows the host's reload path.

Runtime policy publication updates shared weights, rates, and waiting limits in place. Lowering the queue limit retains existing work and refuses new waiting places until usage falls. A captured request keeps its original execution budget. Replacing server settings can create a new counter epoch while older sessions drain. Confirm the applied generation before interpreting the next sample.

## Reading the diagnostics

Replace `primary` with the configured server name. If the listener uses another path, change `--endpoint`. The first command gives a readable summary. The second preserves the structured values for comparison.

```bash
tacacsrs-agent-health --endpoint /run/tacacs/tacacs.sock statistics --server primary
tacacsrs-agent-health --endpoint /run/tacacs/tacacs.sock statistics --server primary --format json
```

The query does not connect upstream, start a recovery trial, refresh a timer, or change readiness. The server filter narrows server rows but leaves shared local-ingress rows visible. Do not sum those rows across separate server queries.

```mermaid
flowchart TB
    Report["Statistics report"] --> Local["Manager lifetime"]
    Report --> Server["Server row"]
    Report --> Route["Routing sample"]
    Local --> Requests["Client outcomes and admission"]
    Server --> Wire["Counter epoch: socket activity"]
    Server --> Budget["Destination: shared permits"]
    Route --> Timers["Preference and timers"]
```

*Figure 1. A report combines several scopes. A server row can include a destination-wide permit count even when the current counter epoch has no connected sockets.*

Figure 1 explains two ways a seemingly reasonable calculation can go wrong. If two compatible server entries share a pool, both can expose the same activity under the same **counter epoch**, the identifier for a set of counters over its lifetime. Adding those rows would count the activity twice. Conversely, after a configuration change the same server name may refer to a new epoch. Subtracting the old value from the new one would then compare counters that started at different times.

Record `tacacsrs:runtime-generation`, `tacacsrs:counter-epoch`, `discontinuity-time`, and the observation time with each sample. Count shared activity once, and begin a new comparison whenever the epoch changes. If you process the JSON report programmatically, convert the 64-bit counters to integers before subtraction because RFC 7951 represents them as strings.

### Logical requests and admission accounting

The `tacacsrs:local-ingress.service-operation` rows separate Client API traffic from raw proxy traffic. A login remains one logical request across challenges. A retry of its initial packet does not create a second client request. `in-flight` here counts logical requests that are still open; it can include a person reading a prompt.

The three `admission` rows describe shared scheduling work. A *gauge* records the value of a quantity at the time of observation. The `queued` and `active` gauges can therefore decrease as requests make progress. A cumulative counter, such as `queue-full-rejections`, records events over the manager's lifetime. Subtracting successive values of that counter gives the number of rejections during the interval. Subtracting successive values of `queued` gives only the net change in occupancy, since every request that left the queue during the interval offsets an arrival. The table identifies the event or population represented by each field.

| Admission field | Interpretation |
| --- | --- |
| `queued` | Waiting places charged to this operation, including retries that must wait |
| `active` | Active work, including connection setup and admitted continuation turns |
| `queue-full-rejections` | Requests rejected because the operation had no waiting place, including retries that could not wait for a weighted turn |
| `capacity-spillovers` | Requests that selected an alternate for capacity, counted at most once each |
| `wire-wait-refusals` | Requests refused a wait for a weighted retry turn or upstream capacity, even if another result determines the final response |
| `rate-limit-rejections` | Requests or continuations whose next allowance could not arrive in time |
| `wait-expiries` | Admission or upstream capacity waits that actually expired, recorded once per ticket |

A refused wait need not become a terminal queue rejection. For example, an earlier server may already have replied `ERROR`. If the backup cannot accept the retry, the agent can return the saved reply. Conversely, a zero-queue dispatch can fail before the agent tries a wire wait.

### Transport activity and reply accounting

The per-server operation counter `requests` increments when the writer starts a transport write for an initial packet. It includes `WATCHDOG` requests and writes that may subsequently fail. The `messages-sent` counter increments on completion of a packet write and includes continuations. Either count can exceed the other over a given interval: a failed initial write contributes only to the first, while a continuation written successfully contributes only to the second. Their difference cannot be used to count lost packets.

The `passed`, `denied`, `errors`, and `invalid-replies` counters describe outcomes. An exchange dispatched just before a sampling interval may contribute its reply during that interval, and one dispatched near the end may complete later. To estimate client success rates, use the logical outcomes for the service and operation of interest. To investigate a connection that appears to have stopped making progress, compare the following transport observations over successive samples.

| Observation | How to interpret it |
| --- | --- |
| `connecting`, `connected` | Transport setup and open connections in this counter epoch |
| `expected-replies` | Outstanding requests across the epoch's connection scopes |
| `connection[].single-connect` | First-reply negotiation on this socket. `true` means the server agreed and `false` means it declined. The field is absent before negotiation and on sockets opened directly in dedicated mode, including later sockets after a denial. |
| `connection[].wire-in-flight` | Packets awaiting replies on the socket |
| `connection[].orphaned-in-flight` | The subset whose callers stopped waiting; do not add it again |
| `connection[].effective-window` | Current ordinary window; zero indicates a handoff pause, absence means no confirmed pooled window |
| `configured-max-connections`, `shared-max-connections` | This entry's cap and the cap shared by matching destinations |
| `scale-out-max-connections` | Current ceiling for additional sockets, which can be below existing usage |
| `pooled-connections-in-use` | Permits held in the current destination budget, including setup and ordinary draining. [Retiring configurations](connections.md#allow-for-overlap-during-configuration-changes) may still have sockets open outside this count. |
| `configured-connection-selection`, `configured-congestion-control`, `configured-max-in-flight-per-connection` | Applied ranking, window policy and hard limit |
| `last-disconnect-reason`, `send-timeouts`, `receive-timeouts`, `resets` | Evidence about how the transport stopped making progress |
| `connection-policy`, `routing` | Connection generation, remaining delays, retirement reason, operation preference, and recovery state |

The agent retains at most 32 active connection detail rows per server. `connections-omitted` tells you when the list is incomplete. The aggregate gauges still include omitted connections. The report samples several independently changing objects, so recheck an apparent inconsistency before treating it as a leak. Smoothed RTT, the baseline estimate, and the full probe state are not exported. Measure exchange times with a controlled client when you need those values.

## Troubleshooting

Start with the result the client received. A policy denial, a local overload, and a missing reply can all look like a failed login, but they require different actions. If delivery is uncertain, preserve the upstream audit evidence before considering another submission.

```mermaid
flowchart TD
    Start["Slow or failed request"] --> Decision{"Valid upstream reply?"}
    Decision -->|Denial| Policy["Check policy and identity"]
    Decision -->|ERROR| Failure["Check operation logs and retry result"]
    Decision -->|No| Local{"Local rejection?"}
    Local -->|Yes| Admission["Compare queue, rate and size counters"]
    Local -->|No| Sent{"Proven unsent?"}
    Sent -->|Yes| Route["Inspect eligibility, setup and capacity"]
    Sent -->|Unknown| Audit["Stop replay and check upstream records"]
```

*Figure 2. Evidence of delivery determines the safe next action. A raw proxy `ERROR` alone may not identify which branch applies.*

On systemd hosts, collect the recent operational log alongside the snapshots. Other deployments can use their configured standard-error collector.

```bash
journalctl -u tacacsrs-agentd.service --since "10 minutes ago" -o cat
```

Correlate `event`, `code`, `config_gen`, server identity, and connection ID where available. A repeated failure may produce one warning followed by a summary. Count the events in the summary rather than counting lines. `ingress.deadline.elapsed` and `ingress.deadline.summary` identify caller expiry during a bound attempt without labeling it a server failure. Avoid capturing passwords, request bodies, or command arguments.

### A worked investigation

For example, suppose two reports taken ten seconds apart show the same server epoch. The accounting `queued` gauge rises from 20 to 180 and `rate-limit-rejections` increases by 12. The queue grew by an average of 16 entries per second. This is the net change in waiting work; the arrival and dispatch rates can both be much higher.

If `wire-in-flight` is near two in both reports on a socket with an effective window of 48, the samples provide little evidence that the window limited throughput. Short bursts between samples are still possible. Given the twelve rate rejections, compare the offered accounting rate with both the operation and aggregate allowances. Authentication and authorization can consume shared tokens even when accounting stays within its individual limit.

The same queue growth calls for a different investigation if repeated samples show 48 outstanding packets, 20 of them orphans. Those 20 packets still occupy credits even though their callers have stopped waiting. Increasing the queue would let more clients wait behind work that may never receive a reply. Compare the server's completion times with the caller deadlines and look for transport errors. If replies are merely late, the orphan count should fall as the reader matches them. A connection closure also removes orphans, so check for a change of connection ID before concluding that the server caught up.

### Other symptoms and decisions

| Symptom | Evidence to collect | Next action |
| --- | --- | --- |
| Backups receive traffic while A stays preferred | Spillover delta, A's windows, and `routing[].on-hold` | Distinguish normal spillover from a circuit transition before changing preference. |
| A queue is full but no socket appears busy | Rate limits, `connecting`, active trials, draining permits, operation eligibility | Check the constraint that prevents a grant. A server that does not support the operation cannot help. |
| A window briefly falls to two | Adaptive mode, timing of recovery, traffic level | Compare with [baseline sampling](congestion.md#baseline-sampling-under-sustained-load). A configured ceiling of two is a different case. |
| A window is zero or missing | Requested mode, negotiated flag, compatible aliases and pending handoff | Check for a pause, negotiation, or dedicated operation before treating the value as congestion. |
| Fewer sockets open than configured | Shared cap, growth ceiling, permits in use, recent dial failures | Check destination and peer limits. A larger configured cap cannot override a lower shared cap. |
| An endpoint is absent after a reset | `cold-reconnect-blocked-by`, `reconnect-eligible-in-milliseconds`, trial status | Check DNS, local binding, TLS, and server availability. An elapsed timer permits the next attempt; it does not initiate one. |
| `write-error` or `no-response` closes a socket | Send and receive timeouts, outstanding work, peer logs | Separate a blocked write from silence after a completed write. Check whether the peer stopped reading or processing. |
| Many logins remain open while accounting succeeds | Prompt idle time, downstream session count, wire count | Check client input delays and listener limits. A prompt alone need not occupy a credit. |
| A continuation fails after a reset | Connection identity and last validated challenge | Begin a new login when appropriate. Do not move the original continuation to a different socket. |
| Dedicated socket usage exceeds the pool cap | `configured-single-connect`, negotiated status and file descriptors | Size the host for dedicated conversations and prompt duration; the pooled cap does not constrain them. |

## Controlled comparisons of scheduling policy

The purpose of a controlled comparison is to determine whether a proposed change improves completion of the intended workload within its deadlines. A larger waiting queue, for example, may reduce immediate rejections while increasing the number of clients that expire before dispatch. If the comparison counts only rejections, it will favor the larger queue even when fewer clients receive a useful answer. Record the offered load, successful completions per second, end-to-end latency percentiles, queue growth, timeouts, orphans, and connection churn. Retain the previous configuration for rollback.

Change one control at a time. To test the window, compare `fixed`, `active-probing` and `passive` with the same ranking, hard limit, connection cap, rates and request mix. To test additional connections, hold the window constant and check whether the pool actually opens and uses them. A higher send rate with flat successful throughput and longer waits is evidence against the increase.

Repeat the experiment with delayed replies, a failed connection, a held prompt, and a configuration reload. Check that gauges return to their expected idle levels and that the preferred route can recover. The [verification article](verification.md) describes reproducible local scenarios and their limits. For deployment-specific logging and error categories, see [errors and debug](../errors.md).
