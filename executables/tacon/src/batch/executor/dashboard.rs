use std::io::{self, Stdout};
use std::num::NonZeroUsize;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{self, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{cursor, execute};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Gauge, Paragraph, Row as TableRow, Sparkline, Table, Wrap};
use ratatui::{Frame, Terminal};
use tokio::sync::watch;

use super::super::metrics::{WindowProgress, per_second};
use super::super::types::LoadTestResult;
use super::profile::Row;
use super::upstreams::LiveUpstreams;

pub(super) struct LiveView<'a> {
    title: &'a str,
    pub(super) level: NonZeroUsize,
    planned: usize,
    levels: &'a [NonZeroUsize],
    rows: &'a [Row],
    previous: &'a [Row],
    leader: Option<(NonZeroUsize, f64)>,
}

impl<'a> LiveView<'a> {
    pub(super) fn new(
        title: &'a str,
        level: NonZeroUsize,
        planned: usize,
        levels: &'a [NonZeroUsize],
        rows: &'a [Row],
        previous: &'a [Row],
        leader: Option<(NonZeroUsize, f64)>,
    ) -> Self {
        Self {
            title,
            level,
            planned,
            levels,
            rows,
            previous,
            leader,
        }
    }
}

// Keep terminal restoration independent of the renderer so initialization failures unwind safely.
struct Screen(bool);

impl Screen {
    fn close() -> io::Result<()> {
        let screen = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
        terminal::disable_raw_mode().and(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        if self.0 {
            let _ = Self::close();
        }
    }
}

pub(super) struct Dashboard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    screen: Screen,
    refresh: tokio::time::Interval,
    last_error: Option<String>,
    finished_replies: u128,
    previous_replies: u128,
    samples: Vec<u64>,
}

impl Dashboard {
    pub(super) const REFRESH: Duration = Duration::from_millis(250);

    pub(super) fn open() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let screen = Screen(true);
        execute!(io::stdout(), EnterAlternateScreen)?;
        let terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
        let mut refresh = tokio::time::interval(Self::REFRESH);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Ok(Self {
            terminal,
            screen,
            refresh,
            last_error: None,
            finished_replies: 0,
            previous_replies: 0,
            samples: Vec::new(),
        })
    }

    pub(super) fn close(mut self) -> io::Result<()> {
        Screen::close()?;
        self.screen.0 = false;
        Ok(())
    }

    pub(super) async fn observe(
        &mut self,
        view: &LiveView<'_>,
        progress: Option<&WindowProgress>,
        upstreams: &watch::Receiver<LiveUpstreams>,
    ) -> io::Result<()> {
        loop {
            self.refresh.tick().await;
            if self.quit_requested()? {
                return Ok(());
            }
            self.draw(view, progress, &upstreams.borrow())?;
        }
    }

    fn quit_requested(&self) -> io::Result<bool> {
        for _ in 0..32 {
            if !event::poll(Duration::ZERO)? {
                break;
            }
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Release
                    && (matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                        || (key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL)))
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(super) fn finish_window(&mut self, result: &LoadTestResult) {
        self.finished_replies += (result.successful_requests + result.denied_requests) as u128;
        if let Some(error) = &result.first_failure {
            self.last_error = Some(error.clone());
        }
    }

    fn draw(
        &mut self,
        view: &LiveView<'_>,
        progress: Option<&WindowProgress>,
        upstreams: &LiveUpstreams,
    ) -> io::Result<()> {
        let replies = progress.map_or(0, |progress| {
            let (pass, deny, _) = progress.counts();
            pass + deny
        });
        let total = self.finished_replies + replies as u128;
        const HISTORY: usize = 120;
        if self.samples.len() == HISTORY {
            self.samples.remove(0);
        }
        self.samples
            .push(u64::try_from(total - self.previous_replies).unwrap_or(u64::MAX));
        self.previous_replies = total;
        self.terminal.draw(|frame| {
            render(frame, view, progress, &self.samples, upstreams, self.last_error.as_deref())
        })?;
        Ok(())
    }
}

fn render(
    frame: &mut Frame<'_>,
    view: &LiveView<'_>,
    progress: Option<&WindowProgress>,
    samples: &[u64],
    upstreams: &LiveUpstreams,
    last_error: Option<&str>,
) {
    let area = frame.area();
    if area.height < 19 || area.width < 58 {
        frame.render_widget(
            Paragraph::new("TACON / PROFILE — resize to at least 58 × 19 · q quits")
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }

    use Constraint::{Length, Min, Percentage};
    let plot_height = if area.height < 22 {
        0
    } else {
        4
    };
    let [header, live, plot, body, footer] = Layout::vertical([
        Length(1),
        Length(2),
        Length(plot_height),
        Min(10),
        Length(2),
    ])
    .areas(area);
    let title = if progress.is_some() {
        format!(" TACON / PROFILE   ·   {}   ·   concurrency {}", view.title, view.level)
    } else {
        format!(" TACON / PROFILE   ·   {}   ·   idle", view.title)
    };
    frame.render_widget(
        Paragraph::new(title).style(
            Style::new()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        header,
    );
    if let Some(progress) = progress {
        let (pass, deny, errors) = progress.counts();
        let (active, peak, elapsed) = progress.live();
        let completed = pass + deny + errors;
        let status = elapsed.map_or_else(
            || "Waiting for upstream snapshot".to_owned(),
            |elapsed| {
                format!(
                    " {:.1} replies/s   |   {active} active, {peak} peak   |   {:.1}s",
                    per_second(pass + deny, elapsed),
                    elapsed.as_secs_f64()
                )
            },
        );
        let [live_stats, gauge] = Layout::vertical([Length(1), Length(1)]).areas(live);
        frame.render_widget(Paragraph::new(status), live_stats);
        #[allow(clippy::cast_precision_loss)]
        let ratio = completed as f64 / view.planned as f64;
        frame.render_widget(
            Gauge::default()
                .ratio(ratio)
                .gauge_style(Style::new().fg(Color::LightCyan))
                .label(format!(
                    "{completed}/{}   ·   {pass} pass   {deny} deny   {errors} error",
                    view.planned
                )),
            gauge,
        );
    } else {
        frame.render_widget(
            Paragraph::new(" No batch traffic · watching for connection cleanup\n Upstream counter changes are relative to the idle start."),
            live,
        );
    }
    if plot_height > 0 {
        let width = usize::from(plot.width.saturating_sub(2));
        frame.render_widget(
            Sparkline::default()
                .block(panel(" Reply activity / sample "))
                .style(Style::new().fg(Color::LightGreen))
                .data(&samples[samples.len().saturating_sub(width)..]),
            plot,
        );
    }

    let [table_area, upstream_area] = if area.width >= 116 {
        Layout::horizontal([Length(57), Min(0)]).areas(body)
    } else {
        Layout::vertical([Percentage(57), Percentage(43)]).areas(body)
    };
    let row_limit = usize::from(table_area.height.saturating_sub(3));
    let active = view.levels.partition_point(|level| *level < view.level);
    let first = active
        .saturating_sub(row_limit / 2)
        .min(view.levels.len().saturating_sub(row_limit));
    let rows = view
        .levels
        .iter()
        .skip(first)
        .take(row_limit)
        .map(|&level| {
            let current = view.rows.iter().find(|row| row.level == level);
            let previous = view.previous.iter().find(|row| row.level == level);
            let leader = current.is_some() && view.leader.is_some_and(|(best, _)| best == level);
            let marker = match (leader, progress.is_some() && level == view.level) {
                (true, _) => "*",
                (false, true) => ">",
                _ => "",
            };
            let style = if leader {
                Style::new().fg(Color::LightGreen).bold()
            } else {
                Style::default()
            };
            TableRow::new([
                format!("{marker}{level}"),
                cell(previous, |row| format!("{:.1}", row.rate)),
                cell(current, |row| format!("{:.1}", row.rate)),
                cell(previous, Row::p95_label),
                cell(current, Row::p95_label),
                cell(current, |row| row.peak.to_string()),
                cell(current, |row| format!("{:.2}", row.errors)),
            ])
            .style(style)
        });
    frame.render_widget(
        Table::new(
            rows,
            [
                Length(6),
                Length(8),
                Length(8),
                Length(8),
                Length(8),
                Length(4),
                Length(7),
            ],
        )
        .header(
            TableRow::new([
                "Level", "Prev/s", "Now/s", "Prev p95", "Now p95", "Peak", "Error %",
            ])
            .cyan(),
        )
        .block(panel(" Sweep comparison · replies/s and p95 ms ")),
        table_area,
    );
    render_upstreams(frame, upstream_area, upstreams);

    let leader = view.leader.map_or_else(
        || "No ranked level yet".to_owned(),
        |(level, rate)| format!("Lead: {level} @ {rate:.1} replies/s"),
    );
    let mut lines = vec![Line::styled(
        format!(" {leader}   ·   q / Esc / Ctrl+C stop"),
        Style::new().fg(Color::Cyan),
    )];
    if let Some(error) = last_error {
        lines.push(Line::styled(
            format!(" Last error: {}", sanitize(error)),
            Style::new().fg(Color::LightRed),
        ));
    }
    frame.render_widget(Paragraph::new(lines), footer);
}

fn render_upstreams(frame: &mut Frame<'_>, area: ratatui::layout::Rect, upstreams: &LiveUpstreams) {
    use Constraint::{Length, Max};
    let (title, rows) = match upstreams {
        LiveUpstreams::Sample { agent, rows } => {
            let title = if *agent {
                " Live upstreams · agent-wide "
            } else {
                " Live upstreams · direct "
            };
            (title, rows)
        }
        LiveUpstreams::Message(message) => {
            frame.render_widget(
                Paragraph::new(sanitize(message))
                    .block(panel(" Live upstreams "))
                    .wrap(Wrap { trim: true }),
                area,
            );
            return;
        }
    };
    if rows.is_empty() {
        frame.render_widget(Paragraph::new("No upstreams reported").block(panel(title)), area);
        return;
    }

    let show_in_flight = area.width >= 66;
    let mut headers = vec!["Server", "Up", "Pool", "+Sess", "+Open", "+Close", "+Err"];
    let mut stat_widths = vec![
        Length(3),
        Length(4),
        Length(6),
        Length(5),
        Length(6),
        Length(4),
    ];
    if show_in_flight {
        headers.insert(3, "In flight");
        stat_widths.insert(2, Length(9));
    }
    let value =
        |value: Option<u64>| value.map_or_else(|| "-".to_owned(), |value| value.to_string());
    let mut name_width = headers[0].len();
    let rows = rows
        .iter()
        .map(|row| {
            let name = sanitize(&row.name);
            name_width = name_width.max(Line::raw(name.as_str()).width());
            let mut cells = vec![
                name,
                value(row.connected),
                value(row.pooled),
                value(row.sessions),
                value(row.opened),
                value(row.closed),
                value(row.errors),
            ];
            if show_in_flight {
                cells.insert(3, value(row.expected_replies));
            }
            TableRow::new(cells)
        })
        .collect::<Vec<_>>();
    let widths =
        std::iter::once(Max(u16::try_from(name_width).unwrap_or(u16::MAX))).chain(stat_widths);
    frame.render_widget(
        Table::new(rows, widths)
            .header(TableRow::new(headers).cyan())
            .block(panel(title)),
        area,
    );
}

fn cell(row: Option<&Row>, format: impl FnOnce(&Row) -> String) -> String {
    row.map_or_else(|| "-".to_owned(), format)
}

fn panel(title: &'static str) -> Block<'static> {
    Block::bordered()
        .title(title)
        .border_style(Style::new().fg(Color::DarkGray))
}

fn sanitize(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if ch.is_control() {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ratatui::backend::TestBackend;

    use super::super::upstreams::LiveRow;
    use super::*;

    #[test]
    fn dashboard_compares_matching_levels_with_live_upstreams() {
        let level = NonZeroUsize::new(4).unwrap();
        let next = NonZeroUsize::new(8).unwrap();
        let levels = [level, next];
        let rows = [Row {
            level,
            peak: 4,
            rate: 42.0,
            p95: Some(12.5),
            errors: 0.0,
        }];
        let previous = [
            Row {
                level: next,
                peak: 8,
                rate: 63.0,
                p95: Some(31.0),
                errors: 0.0,
            },
            Row {
                level,
                peak: 4,
                rate: 37.0,
                p95: Some(10.0),
                errors: 0.0,
            },
        ];
        let view = LiveView::new(
            "Profile sweep 2 (down)",
            next,
            10,
            &levels,
            &rows,
            &previous,
            Some((level, 42.0)),
        );
        let progress = WindowProgress::default();
        progress.start();
        progress.record(&Ok(()));
        let _active = progress.in_flight.enter();
        let server = "containers-tacplus-3-1";
        let upstreams = LiveUpstreams::Sample {
            agent: true,
            rows: vec![LiveRow {
                name: server.to_owned(),
                connected: Some(3),
                pooled: Some(2),
                expected_replies: Some(0),
                sessions: Some(125),
                opened: Some(4),
                closed: Some(1),
                errors: Some(0),
            }],
        };
        for (width, height) in [(58, 19), (120, 26), (160, 26)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal
                .draw(|frame| render(frame, &view, Some(&progress), &[1, 2], &upstreams, None))
                .unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect();
            for expected in [
                "Sweep comparison",
                "Prev/s",
                "Now/s",
                "Live upstreams · agent-wide",
                server,
                "+Close",
                "1/10",
                "1 active",
                "*4",
                "12.500",
                "Lead: 4",
            ] {
                assert!(text.contains(expected), "missing {expected:?} at width {width}: {text}");
            }
            let headers = &text[text.find("Server").unwrap()..];
            assert_eq!(headers.find("Up "), Some(server.len() + 1), "width {width}");
            assert_eq!(headers.contains("In flight"), width == 160);
            let completed = text.find("*4").unwrap();
            let pending = text.find(">8").unwrap();
            let completed = &text[completed..pending];
            assert!(completed.contains("37.0") && completed.contains("42.0"));
            assert!(completed.contains("10.000") && completed.contains("12.500"));
            let pending = &text[pending..pending + 40];
            assert!(pending.contains("63.0") && pending.contains('-'));

            terminal
                .draw(|frame| render(frame, &view, None, &[], &upstreams, None))
                .unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect();
            assert!(text.contains("No batch traffic"));
            assert!(text.contains(server));
            assert!(text.contains("125"));
            assert!(!text.contains("1/10"));
        }
    }
}
