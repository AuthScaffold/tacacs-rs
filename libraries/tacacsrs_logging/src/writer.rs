//! Non-blocking bounded output queue for structured JSON log lines.
//!
//! Daemons in this workspace run on a single Tokio worker thread by default, so
//! synchronous writes to a stalled stderr or journald pipe would block active
//! TACACS+ connections. [`NonBlockingWriter`] enqueues complete formatted lines
//! onto a bounded channel consumed by a dedicated OS thread. If the queue fills,
//! records are dropped without blocking and the next successful write is
//! preceded by a valid `v: 1` JSON `logging.queue.dropped` warning record.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use crate::device::DeviceMetadataSlot;
use crate::timestamp::format_rfc3339_millis;

/// Default bounded capacity (in formatted log lines) before non-blocking drops occur.
pub const DEFAULT_LOG_QUEUE_CAPACITY: usize = 1024;

enum Message {
    Record(Vec<u8>),
    Shutdown(Box<dyn FnOnce() + Send>),
}

/// Envelope context used by the writer thread when synthesizing queue-overflow JSON records.
#[derive(Clone)]
pub struct OverflowEnvelope {
    preformatted_identity: Arc<[u8]>,
    device: DeviceMetadataSlot,
}

impl OverflowEnvelope {
    /// Builds an overflow envelope for `service` and optional `profile`.
    #[must_use]
    pub fn new(service: &str, profile: Option<&str>, device: DeviceMetadataSlot) -> Self {
        let mut identity = Vec::with_capacity(64);
        identity.extend_from_slice(b"\"service\":");
        let _ = serde_json::to_writer(&mut identity, service);
        if let Some(profile) = profile {
            identity.extend_from_slice(b",\"profile\":");
            let _ = serde_json::to_writer(&mut identity, profile);
        }
        Self {
            preformatted_identity: identity.into(),
            device,
        }
    }

    pub(crate) fn preformatted_identity(&self) -> &[u8] {
        &self.preformatted_identity
    }

    pub(crate) fn device_slot(&self) -> &DeviceMetadataSlot {
        &self.device
    }

    fn format_overflow_line(&self, dropped: u64) -> Vec<u8> {
        let ts = format_rfc3339_millis(SystemTime::now());
        let device = self.device.snapshot();
        let mut count_buf = itoa::Buffer::new();
        let dropped_str = count_buf.format(dropped);

        let mut line = Vec::with_capacity(256);
        line.extend_from_slice(b"{\"v\":1,\"ts\":\"");
        line.extend_from_slice(&ts);
        line.extend_from_slice(
            b"\",\"level\":\"WARN\",\"event\":\"logging.queue.dropped\",\"code\":\"LOG_QUEUE_OVERFLOW\",\"msg\":\"Dropped log records because the non-blocking output queue was full\",",
        );
        line.extend_from_slice(&self.preformatted_identity);
        line.push(b',');
        line.extend_from_slice(&device.json_property);
        line.extend_from_slice(b",\"dropped\":");
        line.extend_from_slice(dropped_str.as_bytes());
        line.extend_from_slice(b"}\n");
        line
    }
}

/// Non-blocking [`Write`] handle cloning a bounded sender to the dedicated output thread.
#[derive(Clone)]
pub struct NonBlockingWriter {
    sender: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
    accepting: Arc<Mutex<bool>>,
}

/// Owns the lifetime of the background `log-writer` thread.
///
/// Dropping the guard stops accepting new records and signals the output thread
/// to flush queued lines. Use [`Self::try_enqueue_shutdown`] or
/// [`Self::shutdown_timeout`] for deadline-bounded orderly process exit.
pub struct LogWriterGuard {
    sender: SyncSender<Message>,
    thread: Option<JoinHandle<()>>,
    accepting: Arc<Mutex<bool>>,
}

/// Spawns a dedicated `log-writer` thread writing into `output`.
///
/// # Errors
/// Returns an error if the operating system fails to spawn the writer thread.
pub fn spawn_writer<W>(
    output: W,
    capacity: usize,
    overflow_envelope: OverflowEnvelope,
) -> io::Result<(NonBlockingWriter, LogWriterGuard)>
where
    W: Write + Send + 'static,
{
    let (sender, receiver) = mpsc::sync_channel(capacity);
    let dropped = Arc::new(AtomicU64::new(0));
    let accepting = Arc::new(Mutex::new(true));
    let thread_dropped = Arc::clone(&dropped);
    let thread_accepting = Arc::clone(&accepting);
    let thread = std::thread::Builder::new()
        .name("log-writer".to_owned())
        .spawn(move || {
            drain(&receiver, output, &thread_dropped, &thread_accepting, &overflow_envelope)
        })?;
    Ok((
        NonBlockingWriter {
            sender: sender.clone(),
            dropped,
            accepting: Arc::clone(&accepting),
        },
        LogWriterGuard {
            sender,
            thread: Some(thread),
            accepting,
        },
    ))
}

fn drain(
    receiver: &Receiver<Message>,
    mut output: impl Write,
    dropped: &AtomicU64,
    accepting: &Mutex<bool>,
    overflow: &OverflowEnvelope,
) {
    while let Ok(message) = receiver.recv() {
        match message {
            Message::Record(record) => write_record(&mut output, dropped, overflow, &record),
            Message::Shutdown(acknowledge) => {
                flush_dropped(&mut output, dropped, overflow);
                let _ = output.flush();
                acknowledge();
                return;
            }
        }
        if !*accepting.lock().unwrap_or_else(PoisonError::into_inner) {
            loop {
                match receiver.try_recv() {
                    Ok(Message::Record(record)) => {
                        write_record(&mut output, dropped, overflow, &record);
                    }
                    Ok(Message::Shutdown(acknowledge)) => {
                        flush_dropped(&mut output, dropped, overflow);
                        let _ = output.flush();
                        acknowledge();
                        return;
                    }
                    Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => {
                        flush_dropped(&mut output, dropped, overflow);
                        let _ = output.flush();
                        return;
                    }
                }
            }
        }
    }
}

fn flush_dropped(output: &mut impl Write, dropped: &AtomicU64, overflow: &OverflowEnvelope) {
    let lost = dropped.swap(0, Ordering::Relaxed);
    if lost > 0 {
        let notice = overflow.format_overflow_line(lost);
        let _ = output.write_all(&notice);
    }
}

fn write_record(
    output: &mut impl Write,
    dropped: &AtomicU64,
    overflow: &OverflowEnvelope,
    record: &[u8],
) {
    flush_dropped(output, dropped, overflow);
    let _ = output.write_all(record);
    let _ = output.flush();
}

/// Thread-safe sink receiving complete single-line NDJSON records (ending in `\n`).
pub trait LogSink: Send + Sync + 'static {
    /// Writes one complete formatted NDJSON record.
    fn write_record(&self, record: &[u8]);
}

impl LogSink for NonBlockingWriter {
    fn write_record(&self, buf: &[u8]) {
        let accepting = self
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *accepting {
            match self.sender.try_send(Message::Record(buf.to_vec())) {
                Ok(()) => {}
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

impl Write for NonBlockingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_record(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LogWriterGuard {
    fn drop(&mut self) {
        *self
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = false;
        if self
            .thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
        {
            let _ = self.sender.try_send(Message::Shutdown(Box::new(|| {})));
        }
    }
}

impl LogWriterGuard {
    /// Stops accepting new log records immediately.
    pub fn stop_accepting(&self) {
        *self
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = false;
    }

    /// Tries to enqueue a shutdown acknowledgment callback onto the writer queue.
    ///
    /// Returns `Ok(())` when queued or when the writer thread already exited, or
    /// `Err(callback)` when the queue is currently full so an async caller can
    /// sleep briefly before retrying under its own deadline.
    ///
    /// # Errors
    /// Returns the unqueued `acknowledge` callback when the bounded channel is full.
    pub fn try_enqueue_shutdown(
        &mut self,
        acknowledge: Box<dyn FnOnce() + Send>,
    ) -> Result<bool, Box<dyn FnOnce() + Send>> {
        self.stop_accepting();
        match self.sender.try_send(Message::Shutdown(acknowledge)) {
            Ok(()) => {
                self.thread.take();
                Ok(true)
            }
            Err(TrySendError::Disconnected(_)) => {
                self.thread.take();
                Ok(false)
            }
            Err(TrySendError::Full(Message::Shutdown(callback))) => Err(callback),
            Err(TrySendError::Full(Message::Record(_))) => unreachable!("sent Shutdown variant"),
        }
    }

    /// Synchronous bounded drain for CLI tools and process exit paths.
    pub fn shutdown_timeout(mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
        let mut callback: Box<dyn FnOnce() + Send> = Box::new(move || {
            let _ = done_tx.try_send(());
        });
        loop {
            match self.try_enqueue_shutdown(callback) {
                Ok(true) => break,
                Ok(false) => return,
                Err(returned) => {
                    callback = returned;
                    if Instant::now() >= deadline {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let _ = done_rx.recv_timeout(remaining);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;
    use crate::device::DeviceIdentity;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Stalled {
        entered: mpsc::Sender<()>,
        release: Arc<Barrier>,
        stalled: bool,
        inner: Capture,
    }

    impl Write for Stalled {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.stalled {
                self.stalled = true;
                self.entered.send(()).unwrap();
                self.release.wait();
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_envelope() -> OverflowEnvelope {
        let slot = DeviceMetadataSlot::new(DeviceIdentity {
            host: "sonic-test-01".to_owned(),
            ..DeviceIdentity::default()
        });
        OverflowEnvelope::new("tacacsrs-agentd", Some("sonic"), slot)
    }

    #[test]
    fn stalled_output_emits_valid_json_overflow_record() {
        let capture = Capture::default();
        let release = Arc::new(Barrier::new(2));
        let (entered, entered_rx) = mpsc::channel();
        let stalled = Stalled {
            entered,
            release: Arc::clone(&release),
            stalled: false,
            inner: capture.clone(),
        };
        let (mut writer, guard) = spawn_writer(stalled, 1, test_envelope()).unwrap();

        writer.write_all(b"{\"first\":1}\n").unwrap();
        entered_rx.recv().unwrap();
        writer.write_all(b"{\"queued\":2}\n").unwrap();
        for _ in 0..5 {
            writer.write_all(b"{\"lost\":true}\n").unwrap();
        }
        release.wait();
        guard.shutdown_timeout(Duration::from_secs(1));

        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("every line must be valid JSON"))
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["first"], 1);
        assert_eq!(lines[1]["v"], 1);
        assert_eq!(lines[1]["event"], "logging.queue.dropped");
        assert_eq!(lines[1]["code"], "LOG_QUEUE_OVERFLOW");
        assert_eq!(lines[1]["dropped"], 5);
        assert_eq!(lines[1]["device"]["host"], "sonic-test-01");
        assert_eq!(lines[2]["queued"], 2);
    }

    #[test]
    fn shutdown_timeout_returns_promptly_when_sink_stays_blocked() {
        let release = Arc::new(Barrier::new(2));
        let (entered, entered_rx) = mpsc::channel();
        let stalled = Stalled {
            entered,
            release: Arc::clone(&release),
            stalled: false,
            inner: Capture::default(),
        };
        let (mut writer, guard) = spawn_writer(stalled, 1, test_envelope()).unwrap();
        writer.write_all(b"{\"held\":1}\n").unwrap();
        entered_rx.recv().unwrap();
        writer.write_all(b"{\"queued\":2}\n").unwrap();

        let started = Instant::now();
        guard.shutdown_timeout(Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_millis(250));
        release.wait();
    }
}
