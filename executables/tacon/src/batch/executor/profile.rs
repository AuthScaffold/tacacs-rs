use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::time::Duration;

use tokio::sync::watch;

use crate::backend::Backend;

use super::super::metrics::{WindowProgress, per_second, percentage};
use super::super::report::print_window_metrics;
use super::super::types::{BatchFile, BatchResult, LoadTestResult, ProfileConfig};
use super::common::run_backend_window;
use super::dashboard::{Dashboard, LiveView};
use super::upstreams::{LiveUpstreams, Snapshot, Upstreams};

pub(super) fn levels(
    profile: &ProfileConfig<'_>,
    planned: usize,
) -> anyhow::Result<Vec<NonZeroUsize>> {
    anyhow::ensure!(planned > 0, "Profiling requires a non-empty workload");
    let mut levels = profile.levels.to_vec();
    levels.sort_unstable();
    levels.dedup();
    anyhow::ensure!(
        levels.last().is_some_and(|level| level.get() <= planned),
        "Profile concurrency levels must be between 1 and the planned request count ({planned})"
    );
    Ok(levels)
}

pub(super) struct Row {
    pub(super) level: NonZeroUsize,
    pub(super) peak: usize,
    pub(super) rate: f64,
    pub(super) p95: Option<f64>,
    pub(super) errors: f64,
}

impl Row {
    pub(super) fn p95_label(&self) -> String {
        self.p95
            .map_or_else(|| "n/a".to_owned(), |value| format!("{value:.3}"))
    }
}

#[derive(Default)]
struct Summary {
    rounds: usize,
    first_error: Option<String>,
    last_winner: Option<(NonZeroUsize, f64)>,
    last_rows: Vec<Row>,
}

impl Summary {
    fn record(&mut self, result: &LoadTestResult) {
        self.rounds += 1;
        if self.first_error.is_none() {
            self.first_error.clone_from(&result.first_failure);
        }
    }
}

pub(super) async fn run(
    backend: &Backend,
    batch: &BatchFile,
    planned: usize,
    config: &ProfileConfig<'_>,
    levels: &[NonZeroUsize],
    upstreams: Option<Upstreams>,
) -> anyhow::Result<BatchResult> {
    let runner = Runner {
        backend,
        batch,
        repetitions: batch
            .metadata
            .load_test
            .as_ref()
            .map_or(1, |load| load.repetitions),
        planned,
        upstreams,
    };
    let mut dashboard = config.tui.then(Dashboard::open).transpose()?;
    let mut summary = Summary::default();
    let outcome = runner
        .sweep(config.sweeps, levels, dashboard.as_mut(), &mut summary)
        .await;
    if let Some(dashboard) = dashboard {
        dashboard.close()?;
        if let Ok(finished) = &outcome {
            let status = if *finished {
                "finished"
            } else {
                "stopped"
            };
            println!("Profile {status}: {} completed measurement windows", summary.rounds);
            if !summary.last_rows.is_empty() {
                println!("Last completed sweep:");
                print_comparison(&summary.last_rows, summary.last_winner);
            }
        }
    }
    outcome?;
    if let Some(error) = summary.first_error {
        anyhow::bail!("Profiling recorded execution errors: {error}");
    }
    Ok(BatchResult::Reported)
}

struct Runner<'a> {
    backend: &'a Backend,
    batch: &'a BatchFile,
    repetitions: usize,
    planned: usize,
    upstreams: Option<Upstreams>,
}

impl Runner<'_> {
    async fn sweep(
        &self,
        sweeps: usize,
        levels: &[NonZeroUsize],
        mut dashboard: Option<&mut Dashboard>,
        summary: &mut Summary,
    ) -> anyhow::Result<bool> {
        let mut sweep = 1;
        loop {
            let ascending = sweep % 2 == 1;
            let direction = if ascending {
                "up"
            } else {
                "down"
            };
            let title = format!("Profile sweep {sweep} ({direction})");
            if dashboard.is_none() {
                println!("\n=== {title} ===");
            }
            let mut best = None;
            let mut rows = Vec::with_capacity(levels.len());
            for index in 0..levels.len() {
                let level = levels[if ascending {
                    index
                } else {
                    levels.len() - 1 - index
                }];
                let view = LiveView::new(
                    &title,
                    level,
                    self.planned,
                    levels,
                    &rows,
                    &summary.last_rows,
                    best,
                );
                let Some(result) = self.measure(dashboard.as_deref_mut(), &view).await? else {
                    return Ok(false);
                };
                summary.record(&result);
                let replies = result.successful_requests + result.denied_requests;
                let rate = per_second(replies, result.duration);
                rows.push(Row {
                    level,
                    peak: result.peak,
                    rate,
                    p95: result.latency.p95_ms(),
                    errors: percentage(result.execution_errors, replies + result.execution_errors),
                });
                if replies > 0
                    && best.is_none_or(|(best_level, best_rate)| {
                        rate > best_rate || (rate == best_rate && level < best_level)
                    })
                {
                    best = Some((level, rate));
                }
            }
            summary.last_winner = best;
            if dashboard.is_none() {
                print_comparison(&rows, best);
            }
            let previous = std::mem::replace(&mut summary.last_rows, rows);
            if sweep == sweeps {
                if let Some(dashboard) = dashboard {
                    let view = LiveView::new(
                        "Profile complete",
                        levels[0],
                        self.planned,
                        levels,
                        &summary.last_rows,
                        &previous,
                        best,
                    );
                    self.observe_idle(dashboard, &view).await?;
                }
                return Ok(true);
            }
            if let Some((level, _)) = best {
                let title = "Hold at best observed concurrency";
                if dashboard.is_none() {
                    println!("\n=== {title} ===");
                }
                let view = LiveView::new(
                    title,
                    level,
                    self.planned,
                    levels,
                    &summary.last_rows,
                    &previous,
                    best,
                );
                let Some(result) = self.measure(dashboard.as_deref_mut(), &view).await? else {
                    return Ok(false);
                };
                summary.record(&result);
            }
            sweep += 1;
        }
    }

    async fn measure(
        &self,
        dashboard: Option<&mut Dashboard>,
        view: &LiveView<'_>,
    ) -> anyhow::Result<Option<LoadTestResult>> {
        let progress = WindowProgress::default();
        let Some(dashboard) = dashboard else {
            println!("\nConcurrency {} | {} requests", view.level, self.planned);
            let (result, upstreams) = self.window(view.level, &progress).await;
            println!("Duration:               {:.2?}", result.duration);
            print_window_metrics(&result);
            if let Some(message) = &result.first_failure {
                println!("First execution error: {message}");
            }
            for line in upstreams {
                println!("{line}");
            }
            return Ok(Some(result));
        };
        let (updates, upstreams) = channel();
        let work = async {
            let requests = self.workload(view.level, &progress);
            let Some(source) = &self.upstreams else {
                updates.send_replace(LiveUpstreams::Message(
                    "Upstream diagnostics unavailable".to_owned(),
                ));
                return requests.await;
            };
            let first = source.snapshot(self.backend).await;
            tokio::select! {
                biased;
                never = self.sample(source, first, &updates) => match never {},
                result = requests => result,
            }
        };
        let result = tokio::select! {
            biased;
            stopped = dashboard.observe(view, Some(&progress), &upstreams) => {
                stopped?;
                return Ok(None);
            }
            result = work => result,
        };
        dashboard.finish_window(&result);
        Ok(Some(result))
    }

    async fn observe_idle(
        &self,
        dashboard: &mut Dashboard,
        view: &LiveView<'_>,
    ) -> anyhow::Result<()> {
        let (updates, upstreams) = channel();
        let sampling = async {
            if let Some(source) = &self.upstreams {
                let first = source.snapshot(self.backend).await;
                self.sample(source, first, &updates).await
            } else {
                updates.send_replace(LiveUpstreams::Message(
                    "Upstream diagnostics unavailable".to_owned(),
                ));
                std::future::pending::<Infallible>().await
            }
        };
        tokio::select! {
            biased;
            done = dashboard.observe(view, None, &upstreams) => Ok(done?),
            never = sampling => match never {},
        }
    }

    async fn sample(
        &self,
        source: &Upstreams,
        mut sample: anyhow::Result<Snapshot>,
        updates: &watch::Sender<LiveUpstreams>,
    ) -> Infallible {
        let mut baseline = None;
        loop {
            updates.send_replace(match sample {
                Ok(after) => {
                    let live = source.live(baseline.as_ref().unwrap_or(&after), &after);
                    baseline.get_or_insert(after);
                    live
                }
                Err(error) => {
                    LiveUpstreams::Message(format!("Upstream diagnostics unavailable: {error:#}"))
                }
            });
            tokio::time::sleep(Duration::from_secs(1)).await;
            sample = source.snapshot(self.backend).await;
        }
    }

    async fn workload(&self, level: NonZeroUsize, progress: &WindowProgress) -> LoadTestResult {
        run_backend_window(
            self.backend,
            &self.batch.requests,
            self.repetitions,
            self.planned,
            level,
            Some(progress),
        )
        .await
    }

    async fn window(
        &self,
        level: NonZeroUsize,
        progress: &WindowProgress,
    ) -> (LoadTestResult, Vec<String>) {
        let mut lines = Vec::new();
        let before = match &self.upstreams {
            Some(source) => match source.snapshot(self.backend).await {
                Ok(snapshot) => Some(snapshot),
                Err(error) => {
                    lines.push(format!("Upstream diagnostics unavailable: {error:#}"));
                    None
                }
            },
            None => None,
        };
        let result = self.workload(level, progress).await;
        if let (Some(source), Some(before)) = (&self.upstreams, before) {
            match source.snapshot(self.backend).await {
                Ok(after) => lines = source.report(&before, &after),
                Err(error) => lines.push(format!("Upstream diagnostics unavailable: {error:#}")),
            }
        }
        (result, lines)
    }
}

fn channel() -> (watch::Sender<LiveUpstreams>, watch::Receiver<LiveUpstreams>) {
    watch::channel(LiveUpstreams::Message("Waiting for first sample".to_owned()))
}

fn print_comparison(rows: &[Row], best: Option<(NonZeroUsize, f64)>) {
    println!("\n  Level    Peak     Replies/s     p95 RTT (ms)    Error %");
    for row in rows {
        let Row {
            level,
            peak,
            rate,
            errors,
            ..
        } = row;
        let p95 = row.p95_label();
        println!("  {level:>5}   {peak:>5}   {rate:>11.2}   {p95:>14}   {errors:>8.2}");
    }
    if let Some((level, rate)) = best {
        println!("Best observed this sweep: concurrency {level} | {rate:.2} replies/s");
    } else {
        println!("No eligible level this sweep (no pass or deny replies)");
    }
}
