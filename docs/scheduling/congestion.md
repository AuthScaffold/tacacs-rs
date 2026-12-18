# Latency, throughput, and the adaptive window

The throughput of a TACACS+ connection depends on the duration of an exchange and the number of exchanges that the client allows to overlap. A client that waits for each reply before sending the next request can complete at most ten exchanges per second when each reply takes 100 ms. This limit applies even if the server has sufficient processing capacity to handle thousands of requests per second. During much of the interval between transmission and receipt of a reply, the server may be available to process other requests from the same client.

Single-connect allows the client to overlap exchanges from independent sessions on an established connection. The extent to which this improves throughput depends on where the time is spent. If most of the delay is attributable to network propagation, the client can use the interval during which one packet is in transit to submit work from other sessions. If the server is already processing requests at its sustainable rate, additional packets must wait for earlier work to finish. In the latter case, increasing concurrency principally increases the duration of each exchange and the number of requests exposed to a connection failure.

The objective of the adaptive controller is to maintain enough outstanding work to use the available capacity without allowing a persistent increase in delay to consume the clients' execution budgets. TACACS+ replies disclose neither the server's processing capacity nor the length of its internal queues. The controller must infer the effect of concurrency from the timing of replies and the number of exchanges completed over the same interval. It makes this estimate independently for each pooled connection because two connections to the same address can reach different servers.

## Relationship between occupancy and throughput

An exchange occupies a [wire credit](conversations.md) from the time the writer claims its request until the reader matches its reply. For a stable workload in which each request receives a reply, let *L* denote the mean number of occupied credits, *λ* the mean completion rate in exchanges per second, and *W* the mean duration of an exchange in seconds. [Little's law](https://doi.org/10.1287/opre.9.3.383) relates these quantities:

*L* = *λ* × *W*

The relationship follows from two ways of accounting for the time credits are occupied. Over a sufficiently long observation interval, adding the duration of every exchange gives the total number of credit-seconds consumed. Dividing that total by the length of the interval gives the mean number of occupied credits. The same total can be obtained by multiplying the number of completed exchanges by their mean duration, provided the contribution from exchanges crossing the observation boundaries is negligible. Dividing by the interval again gives the completion rate multiplied by the mean duration.

For example, at 1,000 exchanges per second and a mean duration of 10 ms, each second of traffic consumes 1,000 × 0.010 = 10 credit-seconds. The connection therefore has ten outstanding packets on average. Increasing the duration to 100 ms at the same completion rate requires an average of 100 outstanding packets. Figure 1 plots this requirement against the ordinary ceiling of a single connection with the default credit settings.

![At 1,000 exchanges per second, mean occupancy grows from 10 at 10 ms to 100 at 100 ms. The line crosses a single socket's 48-credit ordinary ceiling at 48 ms.](../_static/scheduling/latency-and-occupancy.svg)

*Figure 1. The solid line shows the occupancy needed to sustain 1,000 exchanges per second. The dashed line marks a fixed ordinary ceiling of 48 on one socket. The calculation assumes stable demand and sufficient server capacity.*

At 48 ms the two lines meet. Sustaining the target would occupy every ordinary credit on average, leaving no room for variation in the arrival rate or reply times. To the right of that point, even a continuously full socket falls short. The calculation isolates the effect of the credit limit. Admitting 1,000 new requests per second would also require higher rate allowances than the agent supplies by default.

For capacity planning, the same relationship can be rearranged to estimate a completion rate from a known window. With all 48 ordinary credits in use and a constant exchange time of 0.100 seconds, one socket could sustain 48 / 0.100 = 480 exchanges per second. Two equivalent sockets could sustain about 960 if the backend scales and latency stays constant. With an aggregate admission rate of 512 per second, the agent would exhaust its initial burst allowance before it could sustain that rate of new work. The operation-specific allowance may impose a lower limit still.

For sockets with different response times, estimate each socket separately and sum the rates. Do not multiply by the configured maximum number of connections if the pool has opened only one. Equally, do not equate packets per second with completed logins per second. A challenge and a continuation require two request/reply exchanges, and a retry can add traffic without admitting another client request.

## Measurements on a pooled connection

The client measures **round-trip time (RTT)** from writer dispatch to the matching reply. The interval includes local write delay, network travel in both directions, server processing, and any waiting along that path. It excludes time spent in the global FIFO before dispatch. A rise in user-visible latency with stable exchange times may therefore point to local waiting.

The pool compares recent RTT estimates when ranking connections. The controller also compares each connection with its own timing under light load. For example, two connections with a recent RTT of 100 ms can rank equally even if one normally takes 100 ms and the other has slowed from 10 ms. Only the second shows an increase relative to its baseline.

| Observation | Question | Use |
| --- | --- | --- |
| Smoothed RTT | How quickly has this socket answered recently? | Rank sockets in the same pool |
| Low-occupancy RTT baseline | How quickly can this path answer with little work outstanding? | Estimate additional delay under load |
| Outstanding count at dispatch | Was the window in use when this request started? | Distinguish meaningful pressure from sparse demand |
| Completions during the exchange | How much other work finished while this request occupied a credit? | Estimate useful concurrency |

Smoothed RTT uses an exponentially weighted moving average: an ordinary update gives the previous estimate seven eighths of the weight and the new sample one eighth. Low-occupancy outliers can be capped before the update. Late replies to abandoned requests update the socket's ranking estimate separately, rather than contributing a normal control sample.

The fastest reply can be a poor predictor of typical service time. For example, a backend that usually takes 25 ms may occasionally answer in 5 ms even when the client sends just one request at a time. Comparing every group of replies with that exceptional result would make normal variation look like queueing.

The controller normalizes delay against each connection's own low-load mean. For example, a change from 25 to 50 ms on a local path and a change from 100 to 200 ms on a remote path both represent a 100% increase. The absolute delays differ, but the controller can compare the increases without configuring a target RTT for each destination.

After the first reply initializes the baseline, exchanges dispatched with at most two packets outstanding update the mean and its variation. The mean gives each new sample one eighth of the weight. The smoothed absolute deviation gives each new distance from the previous mean one quarter of the weight. The controller caps each input at four times the previous mean to limit the influence of an isolated slow reply. A single fast reply under load cannot lower the baseline. After a gap of at least two seconds between samples, a reply for a request sent alone can reinitialize the timing estimates.

### Limits of client-side queue estimates

A server may have a worker queue, an output queue of completed replies, and a separate delayed-reply queue. The client sees a request leave and a reply return. It cannot tell how much of the interval the packet spent in any one queue. A matching reply reduces the client's outstanding count regardless of which server queue was involved.

The [analysis of a specific `tac_plus-ng` revision](../design/upstream-routing.md#client-wire-window-and-server-queues) illustrates the distinction. Its 64-packet limit applies separately to two output-side queues. It does not imply a universal limit of 64 open sessions, workers, or unanswered requests. Similarly, successfully completing a burst of 100 requests does not establish that 100 replies occupied a server queue at once.

## Window adjustment from groups of replies

The adaptive window, called `cwnd` in the code, limits **new-session packets on one socket**. The window starts at the ordinary ceiling, which defaults to 48 after reserving continuation headroom. Its normal minimum is four or the ordinary ceiling if smaller. When the ceiling is four or less, there is no ordinary adjustment range.

The controller evaluates groups of replies called *cohorts*. A cohort normally contains as many replies as the current window, with a minimum of four samples and a maximum of 64. Grouping reduces the influence of a single slow exchange. It also allows the controller to distinguish a lightly used connection with short response times from one that sustains those response times while most of its credits are occupied. The second observation provides stronger evidence that the connection could benefit from a larger window. Figure 2 shows how the controller combines utilization and delay, and where it temporarily suspends ordinary adjustment to refresh the baseline.

```mermaid
flowchart TD
    R["Match a reply and update timing"] --> P{"Need a low-load sample?"}
    P -->|Yes| Probe["Temporarily reduce the window and sample"]
    Probe --> Restore["Restore the saved window"]
    P -->|No| C{"Cohort complete?"}
    C -->|No| Wait["Wait for more replies"]
    C -->|Yes| Util{"Window sufficiently used?"}
    Util -->|Yes| Q{"Mean delay above the noise and relative thresholds?"}
    Q -->|No| Grow["Grow toward the configured ceiling"]
    Util -->|No| Hold["Keep the window"]
    Q -->|Yes| Mixed{"Fast reply and mean below twice the baseline?"}
    Mixed -->|Yes| Hold
    Mixed -->|No| Estimate["Estimate useful concurrency"]
    Estimate --> Adjust["Move partway toward the target"]
    Adjust --> Check["Check the next cohort for a path change"]
```

*Figure 2. A temporary measurement probe and an ordinary load adjustment have different purposes. The probe restores a saved window; ordinary adjustments change the working window.*

Ordinary adjustment requires at least half the samples to have started with at least half the window occupied. Otherwise, the controller holds the window. This prevents a sequence of isolated slow replies from reducing capacity before a burst arrives.

For a sufficiently busy cohort, the mean RTT must exceed the baseline by more than 35%, more than 5 ms and more than the smoothed absolute deviation. If any threshold is unmet, the controller adds two credits below a window of 24 and one thereafter, up to the ordinary ceiling. If all thresholds are exceeded but at least one reply was faster than the baseline and the mean was less than twice the baseline, the controller holds the window. This mixed evidence can occur when normal service times vary widely.

When the remaining evidence indicates queueing, the controller estimates how many exchanges could sustain the observed completion rate if the additional delay were removed. For a single observed exchange, let *C* be the number of completions on the connection during that exchange, *R* its observed RTT, and *B* the baseline RTT in the same units. The observed completion rate is *C* / *R*. Multiplying that rate by *B* gives the estimated occupancy at the baseline delay. The controller rounds the result up to a whole number of credits, denoted by *U*:

*U* = ⌈*C* × *B* / *R*⌉

Two different thresholds enter this calculation. The 35% test applies to the mean of the entire cohort and determines whether to adjust for congestion. An individual sample can contribute an estimate when its RTT exceeds the baseline by more than 25% and more than 5 ms, and at least one exchange completed during the interval. The controller uses the largest qualifying estimate in the cohort, falling back to three quarters of the current window rounded down if none qualifies. It adds two credits of headroom and applies the configured bounds. Because the measured rate may change as the load falls, the controller moves approximately halfway toward the target and limits a single reduction to half the previous window, subject to integer rounding.

For example, assume a window of 32, a baseline of 10 ms, and a cohort mean of 40 ms. If the largest qualifying estimate comes from 32 completions during 40 ms, the estimate is `32 × 10 / 40 = 8`. Adding two credits gives a target of ten. Moving halfway from 32 to ten produces a window of 21. The controller can then measure how much of the delay persists at the lower concurrency.

### Separating a slower path from queueing

If reducing concurrency lowers exchange time, waiting under load is a plausible explanation. If nearly every exchange remains uniformly slower after a substantial reduction, the old baseline may no longer represent the path. The controller checks for that pattern after a reduction of at least 20%. It allows older, higher-occupancy work to drain before comparing the next group with the earlier observations.

The controller recognizes a step change when the new cohort satisfies three conditions. Its minimum must exceed twice the previous long-term estimate, its maximum must be at most 1.35 times its minimum, and its minimum must remain at least 85% of the preceding slow cohort's maximum. Together these conditions describe a substantial, consistent increase that persists even after the reduction in concurrency. The controller uses the cohort mean as its new baseline, resets the deviation estimate and restores the earlier window. The same pattern could result from a change in a backend dependency, so the test cannot identify which part of the path changed.

## Baseline sampling under sustained load

Sustained demand can prevent the controller from observing the very condition it uses as a reference. Each time a reply frees a credit, another request can occupy it before the number of outstanding packets falls to two. After ten seconds without a low-occupancy sample, a subsequent reply can trigger a brief measurement period called `ProbeRtt`. The controller saves the working window and temporarily restricts new-session traffic to two credits. Figure 3 shows how this restriction allows existing work to drain without cancelling any exchange. The measurement applies to TACACS+ exchanges; TCP continues to control transmission of the underlying byte stream.

```mermaid
sequenceDiagram
    participant C as Controller
    participant W as Writer
    participant S as Server
    C->>W: Save current window and limit new work to two
    S-->>W: Earlier replies drain outstanding work
    W->>S: Send at low occupancy
    S-->>W: Return a qualifying sample
    W-->>C: Report timing and occupancy at send
    Note over C,W: Two qualifying samples or the probe deadline
    C->>W: Restore saved window and wake waiting work
```

*Figure 3. Earlier work drains naturally. The controller never cancels packets to force the outstanding count down to two.*

The probe seeks two samples dispatched at an occupancy of two or less. Each sample updates the same mean and deviation as a natural low-load reply. Expiry does not replace the baseline with the fastest sample or a lone delayed reply. The deadline is three times the low-load mean, bounded to 50–250 ms. The writer can observe that deadline and restore capacity even if no new reply arrives. The pool uses the saved window for its packing threshold so that the measurement itself does not look like a reason to open more sockets.

An existing reservation survives window shrinkage. If two packets are outstanding and a third session has already been reserved when the window falls to two, the third remains active and the writer holds its packet. A new caller must respect the smaller window. The reservation does not become a second queued request or a reason to replay the packet on another server.

## Passive sizing for least-outstanding

Balancing outstanding work across sockets cannot prevent a queue from forming when every socket has more credits than the server has processing slots. For example, three sockets with 48 ordinary credits each can commit 144 requests. If the server processes eight per socket, only 24 can run at once. A further 120 may already be waiting beyond the agent's control.

`least-outstanding` starts each socket at 16 ordinary credits or its configured ordinary ceiling, whichever is smaller. It does not drain the socket for periodic measurements. A busy connection can therefore go for a long time without another low-load sample after single-connect negotiation. If that first reply happens to take 50 ms on a path that normally takes 25 ms, the controller can mistake another 25 ms of waiting for normal service time.

To limit that effect, the controller samples the next exchanges sent while at most half the starting window is occupied, up to eight outstanding requests. If the first cohort is busy, contains at least four such samples, and shows out-of-order completion among them, the controller uses their mean as its reference, capped at the mean RTT of the whole cohort. For an ordered stream it retains the low-load estimate because even the first few requests may be waiting behind one another. The same learning period follows an idle reset. Pooled connections in this mode also enable `TCP_NODELAY` so the client can send small requests without waiting for an acknowledgment of an earlier write.

The controller measures four windows of replies, with a minimum of 128 samples. It estimates delivery rate by dividing the sum of the completion counts during each exchange by the sum of the exchange durations. These intervals overlap, so this is a weighted rate estimate rather than a count of distinct completions per wall-clock second. Multiplying the estimate by the baseline RTT and rounding up gives the estimated useful occupancy. If the cohort mean is below the baseline, the controller moves the baseline a quarter of the way toward that mean for subsequent estimates.

A brief run of fast replies can empty a queue even when the server has no spare processing capacity over a longer interval. To avoid increasing the backlog after such a run, the controller requires at least half the samples to have used three quarters of the window or more. Estimated useful occupancy must also reach five sixths of the window, unless the entire mean RTT is at most 5 ms. On such short paths a small timing difference can distort the ratio. When these conditions hold and the extra delay stays within the noise allowance, the controller adds one eighth of the window, rounded up. This smaller step slows growth on uncongested paths.

The noise allowance is the largest of 5 ms, 20% of baseline RTT and one quarter of the smoothed absolute deviation. When the mean RTT exceeds the baseline by more than this allowance and at least half the samples used half the window or more, the controller moves halfway toward estimated useful occupancy plus one credit. The same reduction floor and configured ceiling apply as in adaptive mode.

Once one or more consecutive reductions have cut the window by at least 20%, the controller compares the next cohort against the one before the first cut. On a busy socket it restores the earlier window if the rate falls by more than 15% and the fractional loss in rate exceeds the fractional improvement in mean RTT. For example, losing 25% of the rate to save 5% of the delay suggests the previous window was doing useful work. The controller limits the upward correction of the baseline to 25% so one slow cohort cannot normalize a large queue. A uniform path change or a rollback with a mean RTT above four times the old baseline allows a fresh estimate.

## Comparing scheduling modes

The [performance case study](performance.md) compares all three modes on the same arrival schedule. It shows how to distinguish work waiting at the agent from work already committed to a connection.

`fixed` keeps the ordinary window at its ceiling and ranks sockets by latency. `adaptive` retains latency ranking and periodically samples low-load RTT under sustained demand. `least-outstanding` uses [committed load and round-robin tie-breaking](connections.md#connection-ranking-behind-a-load-balancer). All three retain credit accounting, headroom for continuations, the pool limit and the agent's rate controls.

The relevant comparison holds the workload, connection limit, hard window, and token rates constant while varying the control mode. A reduction in outstanding packets accompanied by shorter exchange times and unchanged throughput is consistent with the removal of queueing delay. If throughput also falls, the smaller window may have left capacity unused. The [operations guide](operations.md#controlled-comparisons-of-scheduling-policy) describes how to evaluate these outcomes alongside abandoned requests and connection churn. The numerical thresholds in the [controller implementation and tests](../../libraries/tacacsrs_networking/src/congestion.rs) are implementation choices rather than additional configuration settings.
