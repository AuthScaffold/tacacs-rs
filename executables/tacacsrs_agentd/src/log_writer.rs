//! Non-blocking log output for the process logger.
//!
//! The daemon runs one Tokio worker by default, so a synchronous write to a
//! slow stderr consumer (a full journald pipe or a stopped terminal) stalls
//! every connection. [`NonBlockingWriter`] copies each formatted record into a
//! bounded queue and returns at once. A dedicated thread writes the queued
//! records to the output. When the queue is full, the writer drops the record
//! and counts the drop. The thread reports the count with the next record that
//! it writes.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

/// Formatted records that can wait for the output thread.
///
/// One record is one formatted log line, so this bound is roughly 1024 lines
/// of burst output before the writer drops records.
pub(crate) const LOG_QUEUE_RECORDS: usize = 1024;

enum Message {
    Record(Vec<u8>),
    Shutdown(oneshot::Sender<()>),
}

/// Queues formatted log records for the output thread without blocking.
pub(crate) struct NonBlockingWriter {
    sender: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
    accepting: Arc<Mutex<bool>>,
}

/// Stops the output thread after it writes every queued record.
///
/// Keep the guard alive until the process starts shutting down. Use
/// [`Self::shutdown_until`] to drain queued records within the process shutdown
/// deadline.
pub(crate) struct LogWriterGuard {
    sender: SyncSender<Message>,
    thread: Option<JoinHandle<()>>,
    accepting: Arc<Mutex<bool>>,
}

/// Starts the output thread and returns the writer and its guard.
pub(crate) fn spawn<W>(
    output: W,
    capacity: usize,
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
        .spawn(move || drain(&receiver, output, &thread_dropped, &thread_accepting))?;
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
) {
    while let Ok(message) = receiver.recv() {
        match message {
            Message::Record(record) => write_record(&mut output, dropped, &record),
            Message::Shutdown(acknowledge) => {
                let _ = output.flush();
                let _ = acknowledge.send(());
                return;
            }
        }
        if !*accepting.lock().unwrap_or_else(PoisonError::into_inner) {
            loop {
                match receiver.try_recv() {
                    Ok(Message::Record(record)) => write_record(&mut output, dropped, &record),
                    Ok(Message::Shutdown(acknowledge)) => {
                        let _ = output.flush();
                        let _ = acknowledge.send(());
                        return;
                    }
                    Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => return,
                }
            }
        }
    }
}

fn write_record(output: &mut impl Write, dropped: &AtomicU64, record: &[u8]) {
    let lost = dropped.swap(0, Ordering::Relaxed);
    if lost > 0 {
        let _ = writeln!(
            output,
            "tacacsrs-agentd: dropped {lost} log records because the log queue was full"
        );
    }
    // A failed log write has nowhere to be reported.
    let _ = output.write_all(record);
    let _ = output.flush();
}

impl Write for NonBlockingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        {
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
            let (acknowledge, _received) = oneshot::channel();
            let _ = self.sender.try_send(Message::Shutdown(acknowledge));
        }
    }
}

impl LogWriterGuard {
    /// Stops accepting records and waits for queued output until `deadline`.
    ///
    /// If the output blocks, this method returns when the daemon's shutdown
    /// deadline expires. The output thread is detached when it cannot finish
    /// within that deadline.
    pub(crate) async fn shutdown_until(mut self, deadline: Instant) {
        *self
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = false;
        let (acknowledge, acknowledged) = oneshot::channel();
        let mut shutdown = Message::Shutdown(acknowledge);
        loop {
            match self.sender.try_send(shutdown) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return,
                Err(TrySendError::Full(message)) => {
                    shutdown = message;
                    if Instant::now() >= deadline {
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = tokio::time::sleep_until(deadline) => return,
                        _ = tokio::time::sleep(Duration::from_millis(1)) => {}
                    }
                }
            }
        }
        let _ = tokio::time::timeout_at(deadline, acknowledged).await;
        self.thread.take();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Blocks on its first write until the test releases it.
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

    fn text(capture: &Capture) -> String {
        String::from_utf8(capture.0.lock().unwrap().clone()).unwrap()
    }

    #[tokio::test]
    async fn shutdown_writes_every_queued_record() {
        let capture = Capture::default();
        let (mut writer, guard) = spawn(capture.clone(), 8).unwrap();
        writer.write_all(b"first\n").unwrap();
        writer.write_all(b"second\n").unwrap();
        guard
            .shutdown_until(Instant::now() + Duration::from_secs(1))
            .await;
        assert_eq!(text(&capture), "first\nsecond\n");
    }

    #[tokio::test]
    async fn stalled_output_drops_records_without_blocking_and_reports_the_count() {
        let capture = Capture::default();
        let release = Arc::new(Barrier::new(2));
        let (entered, entered_signal) = mpsc::channel();
        let output = Stalled {
            entered,
            release: Arc::clone(&release),
            stalled: false,
            inner: capture.clone(),
        };
        let (mut writer, guard) = spawn(output, 1).unwrap();

        writer.write_all(b"held\n").unwrap();
        entered_signal.recv().unwrap();
        writer.write_all(b"queued\n").unwrap();
        for _ in 0..5 {
            writer.write_all(b"lost\n").unwrap();
        }
        release.wait();
        guard
            .shutdown_until(Instant::now() + Duration::from_secs(1))
            .await;

        assert_eq!(
            text(&capture),
            "held\ntacacsrs-agentd: dropped 5 log records because the log queue was full\nqueued\n"
        );
    }

    #[tokio::test]
    async fn shutdown_stops_waiting_when_output_does_not_resume() {
        let release = Arc::new(Barrier::new(2));
        let (entered, entered_signal) = mpsc::channel();
        let output = Stalled {
            entered,
            release: Arc::clone(&release),
            stalled: false,
            inner: Capture::default(),
        };
        let (mut writer, guard) = spawn(output, 1).unwrap();
        writer.write_all(b"held\n").unwrap();
        entered_signal.recv().unwrap();
        writer.write_all(b"queued\n").unwrap();

        let deadline = Instant::now() + Duration::from_millis(20);
        tokio::time::timeout(Duration::from_millis(100), guard.shutdown_until(deadline))
            .await
            .expect("shutdown must not wait for blocked stderr");
        release.wait();
    }
}
