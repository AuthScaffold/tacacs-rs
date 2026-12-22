# Where requests wait under load

The [policy comparison](#separating-ranking-window-control-and-tcp-buffering) varies connection ranking and window control independently. The earlier trials use three historical preset names. In the current configuration, `adaptive` means `latency-preferred` with `active-probing`, `fixed` means `latency-preferred` with `fixed`, and `least-outstanding` means `least-outstanding` with `passive`. The lab accepts these shorthand names for replay. Use the [two independent settings](../scheduler.md#connection-selection-and-window-sizing) in server configuration.

An agent can have an empty admission queue while requests take hundreds of milliseconds to finish. A packet leaves that queue when the scheduler finds capacity for it. The packet may still have to cross a network, wait for the server to read from its socket, occupy a processing slot, and travel back as a reply. The time a caller measures includes all of those stages.

In a controlled replay of 1,024 requests per second, the agent reported zero queued requests at every sample. All three scheduling modes completed every request. Yet the median response time in the first set of trials was 153 ms with `fixed`, 52 ms with `adaptive`, and 67 ms with `least-outstanding`. The useful measurement was how much work the agent had already committed to each connection.

This case study follows the requests through a simulated service with limited processing capacity. It first establishes the expected behavior of one connection, then compares that calculation with observations from a pool. A second workload shows why the result changes when the service has ample capacity. The [trial data](../_static/scheduling/processing-trials.csv) and [reproduction procedure](#reproducing-the-comparison) accompany the figures.

## Three counts that describe different work

Consider an upstream that processes at most eight requests on each TCP connection. When all eight slots are occupied, the server stops reading from that connection. TCP can still acknowledge bytes that have reached the receiving system. A successful write therefore gives the client no assurance that the server has started processing the request.

| Observation | What it counts | What releases it |
|---|---|---|
| Agent admission queue | Requests waiting for a scheduling opportunity | A grant, cancellation, expiry or rejection |
| Outstanding wire requests | Packets the writer has claimed that still need a reply | A matching reply or connection closure |
| Active server processing | Requests the server has read and is currently processing | Completion of the processing step |

The counts overlap. A request being processed on the server normally still occupies a wire credit on the client. Adding those two counts would count the request twice. An ASCII login waiting at a password prompt illustrates a different distinction: the server retains the session, but the delivered prompt releases the processing slot and the corresponding wire credit. The measurements below use only one-packet authorization and accounting exchanges so that interactive delays do not enter the comparison.

### A worked example on one connection

Suppose the agent submits 48 requests together. Each takes exactly 25 ms to process. Ignore transmission time and assume that the server starts the next eight requests as soon as the preceding eight finish. Figure 1 shows the resulting six groups.

![Six groups of eight requests use the same eight slots in succession. The last group waits 125 ms and finishes at 150 ms.](../_static/scheduling/processing-waves.svg)

*Figure 1. An illustrative burst with fixed service time. The shaded intervals represent waiting before processing, without assigning the wait to a particular buffer.*

The first eight requests finish in 25 ms. The last eight finish after six service intervals, or 150 ms. The mean for this one burst is 87.5 ms, the average of 25, 50, 75, 100, 125 and 150 ms. After the last group finishes, the connection is idle.

Continuous demand produces a different result. If the agent replaces every completed request immediately, a replacement joins the back of a busy pipeline. Eight completions every 25 ms give a nominal rate of 320/s. With 48 requests continuously outstanding, [Little's law](congestion.md#relationship-between-occupancy-and-throughput) gives a mean residence time of 48 / 320 = 0.150 seconds. Under these assumptions, the **mean under sustained load** equals the time of the **last completion in the isolated burst**. Using the burst average to size the continuously busy connection would underestimate its delay.

## Measuring a pool behind a load balancer

The lab ran one single-worker agent with three ordered virtual IP addresses (VIPs). Each VIP had three TLS servers behind a round-robin load balancer. The first two paths each added 1 ms in each direction. The third added 45 ± 8 ms in each direction. A connection stayed on one backend for its lifetime. The pool could open up to three connections per VIP, each with a hard limit of 56 unanswered packets. Eight credits were reserved for continuations, leaving at most 48 ordinary credits per connection.

The constrained experiment used eight processing slots per connection and an independent simulated service delay of 5–45 ms per request. The server could complete requests out of order. Its reader paused at the processing limit while a separate writer delivered completed replies. With three busy connections, the preferred VIP had 24 processing slots and a nominal capacity of 24 / 0.025 = 960 requests/s. Timer scheduling, transport overhead and service-time variation affect the rate actually achieved.

The driver scheduled 1,024 arrivals/s for 22 seconds without waiting for previous replies. It opened a dedicated downstream connection for each request. Every twentieth request was accounting and the others were authorization. The agent multiplexed these exchanges upstream. The experiment raised both packet rate limits to 1,000,000/s and kept the normal per-operation waiting limit of 256. Otherwise, local pacing would have limited the traffic reaching the servers.

Figure 2 plots the sum of `wire-in-flight` across the first VIP's connections. Each point is the mean of the agent samples in one second. The three traces use the first trial of each mode, including startup. The horizontal reference marks the processing capacity of three established connections. Fewer slots were available while the pool was opening.

![The fixed window reaches about 141 outstanding packets. Least-outstanding settles near 63 and adaptive near 46. The server can process at most 24 at a time across three connections.](../_static/scheduling/outstanding-traces.svg)

*Figure 2. Measured outstanding packets at the preferred VIP. The processing limit applies independently to each connection. No individual server needs to know the size of the client pool.*

The fixed window kept almost all 144 ordinary credits occupied. Even if every processing slot was busy, about 117 of the 141 outstanding requests were outside the processing step. Some were in transit, some may have been waiting for a read, and some replies may already have been on the way back. The gauges cannot locate each packet. The server counters provide independent evidence of pressure: during the first fixed trial, the three preferred connections accumulated 65.4 connection-seconds of paused reads. Three simultaneous one-second pauses contribute three connection-seconds.

### Estimating the time spent upstream

For the following calculation, use only samples from seconds 4 through 21 of the first trial for each mode. This excludes the initial connection setup and the final drain. Divide the change in the preferred VIP's session counter by the elapsed time between the first and last retained samples. For these successful single-exchange requests, the session start rate approximates the completion rate once the outstanding count is stable.

| Mode | Mean outstanding at VIP 1 | VIP 1 sessions/s | Estimated mean residence at VIP 1 |
|---|---:|---:|---:|
| `fixed` | 141.43 | 916.12 | 154.38 ms |
| `adaptive` | 45.94 | 900.68 | 51.00 ms |
| `least-outstanding` | 63.44 | 918.73 | 69.05 ms |

For `fixed`, the estimate is 1,000 × 141.43 / 916.12 ≈ 154 ms. The preferred VIP served almost the same rate under `least-outstanding`, with less than half as much work committed to it. The estimate falls to about 69 ms. This is the effect expected when a reduction in outstanding work removes waiting time while preserving useful processing.

These estimates are means for one VIP. The driver measures individual end-to-end durations across **all** VIPs, including local submission delay, setup and the responses from other regions. The estimates help explain the scale of those durations. They cannot predict the 99th percentile, and a mean residence time is not a median.

### Checking the lock-contention hypothesis

In an earlier diagnostic run with the same eight-slot service and offered rate, temporary instrumentation measured the original fixed-credit implementation of least-outstanding selection. Across 22,525 preferred-pool selection calls, the elapsed time around the tie-break lock averaged 87 ns. The whole ranking and reservation path, including the pool read lock, averaged 3.16 μs and took at most 0.81 ms. These are nested measurements; adding them would count the tie-break time twice.

Keeping that implementation and reducing only the hard limit from 56 to 16 changed the ordinary ceiling from 48 to 14. Mean outstanding work at the first VIP fell from 141.0 to 39.5, and the end-to-end 99th percentile fell from 189.1 to 75.4 ms. The preferred VIP also served slightly less traffic, about 905/s rather than 921/s. The measurements support upstream waiting as the principal explanation for this run. They do not establish a bound on lock contention with more runtime workers, or show that a hard limit of 16 is appropriate on a long network path. The temporary timing code is not part of the regular lab.

### Why the first replies mattered

In a later investigation we repeated the eight-slot workload with the same arrival schedule and different sequences of server processing times. The emulator normally chooses a sequence by connection number, which also advances on load-balancer health checks. Repeating the arrival schedule alone therefore does not reproduce the first few service times. For these trials we fixed the service seed on every connection. This deliberately correlates the peers and makes the experiment a sensitivity test rather than an estimate of production latency.

The table shows two runs per seed and implementation. The original implementation here is `482902ad`. The revised implementation uses the [startup and delivery checks](congestion.md#passive-window-sizing) and `TCP_NODELAY` on least-outstanding pooled connections. Each run offered 22,528 requests at 1,024/s. All 270,336 requests succeeded, and backend counts reconciled in every run.

| Service seed | First service time | Original p99 (ms) | Revised p99 (ms) | Original median window at VIP 1 | Revised median window at VIP 1 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 26 ms | 116.3, 138.5 | 93.9, 82.7 | 20, 23 | 15, 14 |
| 9 | 44 ms | 162.4, 122.3 | 89.0, 95.4 | 27, 24 | 16, 15 |
| 13 | 10 ms | 73.1, 73.9 | 90.2, 97.6 | 12, 12 | 15, 16 |

The median of the six run p99s fell from 119.3 to 92.0 ms. The fastest original sequence became slower, while the other two sequences improved. The revised client sent 88.5% of requests to the preferred VIP, compared with 87.8% originally. The lower median therefore did not depend on diverting more traffic to the backup. Changing the seed changes the entire sequence, not just the first reply. The [controller simulation](../../libraries/tacacsrs_networking/src/congestion/tests/comparison.rs) varies the negotiation delay separately while holding the subsequent service sequence constant.

Two additional instrumented runs of the original policy gave a scale for local costs. Across the first 25,000 pool scans in each run, the mean elapsed time around the rotation lock was 53–65 ns. Ranking and reservation together averaged 3.5–4.7 μs and recorded 40–57 allocation events in total. The broader dispatch poll averaged 13–15 μs and 5.6–6.0 allocations per poll over the first 20,000 polls. These measurements overlap and include instrumentation overhead. They do not cover the full lifetime of a request. In the slower run, VIP 1 averaged 76 unanswered requests at about 910 completions/s, corresponding to about 84 ms of residence. This explains why the investigation focused on the size of the outstanding queue rather than removing the lock.

To repeat the sensitivity test, follow the [arrival replay setup](../../lde/labs/README.md#replay-device-arrival-rates) with the constrained settings below. Set `LAB_DELAY_SEED` before starting the emulator overlay and recreate the peers after changing it. Use `--mode least-outstanding` for each seed. Leave `LAB_DELAY_SEED` unset for independent connection sequences.

### Limiting growth after a fast group of replies

The startup correction reduced sensitivity to a slow first reply, but a half-full window could still grow by 25% after a fast group of replies. A slower group could then leave more work waiting at the server. We repeated the eight-slot experiment with `331de2a4` as the baseline and the [revised passive growth rule](congestion.md#passive-window-sizing). Both versions used the same limit of 56, the same arrival schedule and a fresh agent per run. Each row ran in the order baseline, revised, revised, baseline to reduce the influence of changes in host load.

| Service seed | Baseline p99 (ms) | Revised p99 (ms) | Baseline median window at VIP 1 | Revised median window at VIP 1 |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 81.9, 82.4 | 73.9, 73.6 | 14, 15 | 13, 13 |
| 13 | 89.9, 109.2 | 69.7, 73.1 | 16, 17 | 13, 13 |
| 9 | 95.1, 84.2 | 70.6, 76.0 | 16, 15 | 12, 14 |

All 270,336 requests succeeded and backend counts reconciled. The median of the six run p99s fell from 87.1 to 73.4 ms. Using the same seconds 4 through 21 as above, the median of the run means at VIP 1 fell from 44.1 to 36.7 outstanding requests. VIP 1 received 120,182 requests before and 119,839 after the change. The remote VIP received six in each group.

End-to-end latency matters for a caller waiting for a reply before sending another request. The driver allowed requests to overlap, so taking the reciprocal of p99 would understate throughput. Counting completions across all regions during the same steady interval gave a median of 1,024/s for both versions. This measures the offered workload, not maximum sustainable capacity.

With 1,000 processing slots, 1 ms service time and 1 ms jitter, two runs per version at the same arrival rate gave p99s of 11.0–12.4 ms before and 11.2–12.7 ms after the change. These ranges overlap. Smaller growth steps take more replies to fill a long, uncongested path. The [controller tests](../../libraries/tacacsrs_networking/src/congestion/tests/passive.rs) check recovery to the configured ceiling under sustained demand. The lab results do not establish a latency bound for other workloads.

## Comparing the tail and the traffic distribution

The original three-mode comparison predates the startup changes above. Each run started a fresh agent and scheduled 22,528 requests. The modes took turns running first, second and third. All 202,752 requests completed successfully, and the backend reply totals matched the agent's regional session counts in every run. The generator's 99th-percentile delay in starting requests ranged from 1.95 to 2.12 ms.

Figure 3 shows each run separately. For example, in the first least-outstanding trial, 99% of requests completed within about 125 ms of their scheduled arrival. In another run of the same schedule that threshold was about 100 ms. Reporting only the fastest run would conceal this variation.

![Three p99 observations per mode. Fixed spans 189.0–191.6 ms, adaptive 111.6–117.6 ms and least-outstanding 100.5–125.4 ms.](../_static/scheduling/tail-latency.svg)

*Figure 3. Each horizontal position represents a run's p99. The vertical offsets separate nearby points. The filled points and right-hand labels show the median of each mode's three p99 values.*

| Mode | Median of run p50s | Median of run p99s | Median of run p99.9s | Sessions at VIP 2 across three runs | Sessions at VIP 3 |
|---|---:|---:|---:|---:|---:|
| `fixed` | 153.2 ms | 190.2 ms | 199.6 ms | 7,164 | 3 |
| `adaptive` | 53.6 ms | 114.1 ms | 173.5 ms | 8,044 | 3 |
| `least-outstanding` | 58.3 ms | 108.5 ms | 122.0 ms | 7,281 | 15 |

The preferred pool alone could not sustain the offered rate. All modes used the second local VIP. `adaptive` sent about 12% of its requests there, compared with roughly 11% for the other modes. This matters when the alternate path is much longer or has less available capacity. A mode can reduce delay at the preferred VIP by transferring work to another pool. Always compare latency with the distribution of requests.

Both adjusting modes reduced p99 compared with `fixed` in all three groups of trials. The ranges for `adaptive` and `least-outstanding` overlap. Three observations per mode do not establish which will produce the lower tail on another system. The apparent difference at p99.9 also rests on only about 23 requests in the slowest tenth of a percent of each trial.

## A control with spare processing capacity

The control used three independent agents offering 133, 129 and 84 requests/s. Arrival times were randomized within each second using seed 69. The servers allowed 1,000 active requests per connection and added 0–2 ms of simulated processing time. This experiment retained the default packet rates. It changed several conditions together to represent a different workload, so the comparison with the constrained experiment cannot isolate any one of those changes.

| Mode | Successes / scheduled | End-to-end p50 | End-to-end p99 | Peak processing on any connection |
|---|---:|---:|---:|---:|
| `fixed` | 7,612 / 7,612 | 9.17 ms | 16.26 ms | 7 |
| `adaptive` | 7,612 / 7,612 | 9.10 ms | 16.65 ms | 7 |
| `least-outstanding` | 7,612 / 7,612 | 9.08 ms | 16.15 ms | 5 |

No server paused reads for lack of processing capacity. The spread between p99 values was about half a millisecond in this single trial per mode. There was little upstream queueing for a smaller window to remove. On such a path, an unnecessarily low limit can instead prevent the client from keeping enough requests in transit.

## Separating ranking, window control and TCP buffering

The early presets changed more than one variable at a time. To isolate their effects, we crossed two rankings with three window policies and tested each pair with `TCP_NODELAY` off and on. Enabling this socket option lets TCP send small writes without waiting for an earlier acknowledgment. The comparison used a temporary switch in the release build. The production client enables the option for single-connect endpoints using `passive` with either ranking. There is no operator flag.

The [84 trial records](../_static/scheduling/policy-trials.csv) include arrival delay, response percentiles, completion rate, regional distribution, CPU time and packet counts. A single-worker agent sent traffic through two local regional paths and one remote fallback. Each region allowed three sockets with a hard limit of 56. A fresh agent ran each trial. Within each profile the driver replayed a byte-identical arrival schedule, and the agent reported both expected policies for every server. We shuffled the six pairs for each service seed and alternated which transport setting ran first.

### Sustained load

The driver scheduled 1,024 requests/s for 22 seconds against eight processing slots per socket with 5–45 ms service times. The rate limits were raised to isolate upstream capacity. Each cell shows the median of three runs with service seeds 9, 13 and 1. Each pair of numbers is **off / on** for `TCP_NODELAY`.

| Selection | Window | p99 (ms) | Agent CPU (µs/success) | Transmitted packets/success |
| --- | --- | ---: | ---: | ---: |
| `latency-preferred` | `active-probing` | 132.3 / 127.1 | 377 / 434 | 0.78 / 1.16 |
| `latency-preferred` | `passive` | 88.2 / 73.0 | 372 / 457 | 0.81 / 1.15 |
| `latency-preferred` | `fixed` | 192.1 / 193.1 | 394 / 481 | 0.79 / 1.15 |
| `least-outstanding` | `active-probing` | 127.4 / 127.5 | 372 / 455 | 0.82 / 1.15 |
| `least-outstanding` | `passive` | 104.6 / 76.0 | 396 / 456 | 0.82 / 1.14 |
| `least-outstanding` | `fixed` | 191.5 / 189.8 | 384 / 431 | 0.82 / 1.14 |

All 811,008 requests succeeded. Median completion rates over seconds 4 through 21 were about 1,024/s in every cell. At this offered rate the window policy explained more of the difference in p99 than the ranking. With `TCP_NODELAY` enabled, switching from active probing to passive control reduced median p99 by about 52–54 ms under either ranking. Changing only the ranking under passive control moved the median by about 3 ms. These observations apply to the simulated peers, which shared the same processing distribution.

With passive control, disabling TCP coalescing improved p99 in five of six matched comparisons. The cost was measurable: across the 18 sustained trials per transport setting, median agent CPU rose from 382 to 450 µs per success and transmitted packets rose from 0.81 to 1.15 per success. Active probing and fixed windows showed smaller, inconsistent p99 changes. This is why the client applies `TCP_NODELAY` to passive control rather than to every pooled socket.

CPU time is the change in the agent process's user and system ticks divided by successful requests. Packet counts come from the meter container's `eth0` counters over the replay, including setup and acknowledgments. They exclude the loopback client and can reflect virtual network offloading. They do not measure physical wire frames or bytes. The temporary counters and transport switch were removed after the experiment.

### Burst and spare-capacity controls

With normal admission rates, the burst profile grouped arrivals at 100 ms boundaries and raised demand from 133/s to 366/s for one second between two five-second periods at 133/s. All 20,352 requests succeeded. With passive control, p99 fell from 113.2 to 85.5 ms for latency ranking and from 128.8 to 85.5 ms for least outstanding when `TCP_NODELAY` was enabled. Each combination ran only once with service seed 1.

The spare-capacity profile retained the 1,024/s schedule and raised rate limits, but used 1,000 processing slots per socket and 1 ms service time with 1 ms jitter. The shared host introduced substantial variability. In trials 61 and 66, the driver's p99 submission delay reached 368.5 and 53.4 ms respectively. The agent rejected 187 and 32 authorization requests because the queue was full. Trial 49 completed every request but recorded a p99 of 542.2 ms. We retained these trials and cannot attribute the outliers to either policy. Across all 84 trials, 1,642,149 of 1,642,368 requests succeeded and all backend reply totals reconciled.

To compare the six production combinations, follow the [lab setup](../../lde/labs/README.md#replay-device-arrival-rates) with the desired processing and delay settings and run the following command. The production transport setting follows the window policy, so this command cannot independently reproduce the experimental on/off comparison.

```sh
python3 ../../runner/rates.py --rates 1024 --seconds 22 --raised --region-rtt two-local \
  --mode latency-preferred+passive least-outstanding+active-probing latency-preferred+fixed \
         least-outstanding+passive latency-preferred+active-probing least-outstanding+fixed
```

## Reproducing the comparison

The measurements used Linux under WSL, Rust 1.100.0 release builds, Docker Compose 5.5.0 and the TLS emulator in `tacacsrs-testkit`. The Rust sources were at `6b2e3851`; the reorganized runner used for these experiments is in `1a875499`. The driver and servers shared a host. The results describe that lab, not a production capacity guarantee.

Follow the [arrival replay setup](../../lde/labs/README.md#replay-device-arrival-rates) through the Compose startup step. Before startup, set `LAB_PROCESSING=8`, `LAB_SESSIONS=4096`, `LAB_DELAY_MS=25` and `LAB_JITTER_MS=20`. In the same shell, run the three orders below. Do not run the chaos controller, a second workload or a build during measurement.

```sh
python3 ../../runner/rates.py --rates 1024 --seconds 22 --raised --region-rtt two-local \
  --mode least-outstanding adaptive fixed
python3 ../../runner/rates.py --rates 1024 --seconds 22 --raised --region-rtt two-local \
  --mode adaptive fixed least-outstanding fixed least-outstanding adaptive
```

For the control, set `LAB_PROCESSING=1000`, `LAB_DELAY_MS=1` and `LAB_JITTER_MS=1`. Recreate the backends with the new settings before replaying the fleet workload. The short stop timeout below is for the isolated lab after the previous driver has finished; it deliberately skips waiting through the full graceful shutdown period.

```sh
docker compose up -d --timeout 2 --wait lb-region-1 lb-region-2 lb-region-3 crl
python3 ../../runner/rates.py --rates 133 129 84 --seconds 22 --shape random --region-rtt two-local
docker compose down --volumes --timeout 2
```

Each invocation writes a comparison report and a directory per trial under `target/labs/`. Compare `schedule.csv` between modes, check outcomes and driver delay in `summary.json`, then inspect the connection samples in `agent.jsonl`. To calculate a percentile, sort successful `finished_us − scheduled_us` values and take the value at the one-based rank `ceil(fraction × count)`. Include failures in the outcome totals even though failed exchanges have no successful reply duration.

The [downloadable trial table](../_static/scheduling/processing-trials.csv) lists the execution order within each workload, whole-run percentiles and regional session counts. Its final three columns cover only the preferred VIP during the settled interval of the single-agent experiment. The fleet rows leave those columns empty because the three agents maintain separate pools. For an investigation on a different system, first identify which limit is active, then vary one control while holding the arrival schedule constant.
