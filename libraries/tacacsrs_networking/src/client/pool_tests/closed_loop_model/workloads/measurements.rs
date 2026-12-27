//! Open-loop offered demand, closed-loop grant and service decisions.
//! These are simulated durations, never pass/fail latency targets.

use super::*;

fn p99(mut values: Vec<u128>) -> Option<u128> {
    values.sort_unstable();
    values
        .get((values.len() * 99).div_ceil(100).checked_sub(1)?)
        .copied()
}

#[derive(Clone, Copy, Debug)]
enum Disruption {
    Primary,
    All,
    Burst,
}

fn compare(mix: Mix, disruption: Disruption, hard: u16) {
    let mut trace = Vec::new();
    load(&mut trace, mix, 130, 2);
    load(&mut trace, mix, 366, 3);
    match disruption {
        Disruption::Primary => trace.push(Delay(500)),
        Disruption::All => trace.push(AllSlow(300)),
        Disruption::Burst => load(&mut trace, mix, 512, 4),
    }
    let burst = matches!(disruption, Disruption::Burst);
    let from = if burst {
        9000
    } else {
        5000
    };
    load(
        &mut trace,
        mix,
        if burst {
            1024
        } else {
            366
        },
        8,
    );
    if !burst {
        trace.push(Resume);
    }
    load(&mut trace, mix, 130, 10);
    for policy in POLICIES {
        let report = run(
            Scenario {
                policy,
                hard,
                sockets: 4,
                destinations: 3,
                workers: 8,
                buffer: 8192,
                think_ms: 0,
            },
            &trace,
        );
        let begin = report.start + ms(from);
        let end = begin + ms(8000);
        let mut destinations = [0; 3];
        for read in &report.peer.reads {
            if (begin..end).contains(&read.at) {
                destinations[read.endpoint] += 1;
            }
        }
        let wire = report.wire;
        println!("{mix:?}/{disruption:?}/{hard}/{policy:?} packets={destinations:?} peak_queue={:?} window={:?}..{} cuts={} peak_pending={} claim_to_read_p99_ms={:?} service_p99_ms={:?}",
            report.peak_queue, wire.min_window, wire.max_window, wire.cuts, wire.peak,
            p99(wire.transport_ms),p99(report.peer.service_ms));
        for op in OperationKind::ALL {
            let samples: Vec<_> = report
                .samples
                .iter()
                .filter(|s| s.op == op && (begin..end).contains(&s.arrival))
                .collect();
            let successes: Vec<_> = samples
                .iter()
                .filter(|s| s.outcome == Outcome::Success)
                .map(|s| (s.finish - s.arrival).as_millis())
                .collect();
            let waits = samples
                .iter()
                .filter_map(|s| s.grant.map(|g| (g - s.arrival).as_millis()))
                .collect();
            let tail = report
                .samples
                .iter()
                .filter(|s| s.op == op && s.arrival < end)
                .map(|s| s.finish.saturating_duration_since(end).as_millis())
                .max()
                .unwrap_or(0);
            let recovered = (0..9).find(|&n| {
                let start = end + ms(n * 1000);
                let stop = start + ms(2000);
                let eligible = report
                    .samples
                    .iter()
                    .filter(|s| s.op == op && (start..stop).contains(&s.arrival))
                    .count();
                let completed = report
                    .samples
                    .iter()
                    .filter(|s| {
                        s.op == op
                            && s.arrival >= end
                            && s.outcome == Outcome::Success
                            && (start..stop).contains(&s.finish)
                    })
                    .count();
                eligible > 0 && completed >= eligible
            });
            println!("  {op:?} ok={}/{} latency_p99_ms={:?} grant_p99_ms={:?} backlog_tail_ms={tail} baseline_rate_s={recovered:?}",
                successes.len(),samples.len(),p99(successes),p99(waits));
        }
    }
}

#[test]
#[ignore = "on-demand policy comparison; reports simulated timings"]
fn compare_closed_loop_policies() {
    for hard in [8, 16, 56] {
        compare(Mix::Fleet, Disruption::Primary, hard);
    }
    compare(Mix::Fleet, Disruption::All, 56);
    for mix in [Mix::Fleet, Mix::Commands, Mix::Logins] {
        compare(mix, Disruption::Burst, 56);
    }
}
