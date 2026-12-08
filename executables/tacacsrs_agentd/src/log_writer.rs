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
use std::sync::Arc;
use std::thread::JoinHandle;

/// Formatted records that can wait for the output thread.
///
/// One record is one formatted log line, so this bound is roughly 1024 lines
/// of burst output before the writer drops records.
pub(crate) const LOG_QUEUE_RECORDS: usize = 1024;

enum Message {
    Record(Vec<u8>),
    Shutdown,
}

/// Queues formatted log records for the output thread without blocking.
pub(crate) struct NonBlockingWriter {
    sender: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
}

/// Stops the output thread after it writes every queued record.
///
/// Keep the guard alive for the life of the process. Records logged after the
/// guard drops are discarded.
pub(crate) struct LogWriterGuard {
    sender: SyncSender<Message>,
    thread: Option<JoinHandle<()>>,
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
    let thread_dropped = Arc::clone(&dropped);
    let thread = std::thread::Builder::new()
        .name("log-writer".to_owned())
        .spawn(move || drain(&receiver, output, &thread_dropped))?;
    Ok((
        NonBlockingWriter {
            sender: sender.clone(),
            dropped,
        },
        LogWriterGuard {
            sender,
            thread: Some(thread),
        },
    ))
}

fn drain(receiver: &Receiver<Message>, mut output: impl Write, dropped: &AtomicU64) {
    while let Ok(Message::Record(record)) = receiver.recv() {
        let lost = dropped.swap(0, Ordering::Relaxed);
        if lost > 0 {
            let _ = writeln!(
                output,
                "tacacsrs-agentd: dropped {lost} log records because the log queue was full"
            );
        }
        // A failed log write has nowhere to be reported.
        let _ = output.write_all(&record);
        let _ = output.flush();
    }
}

impl Write for NonBlockingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.sender.try_send(Message::Record(buf.to_vec())) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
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
        // The logger keeps its own sender, so the channel never disconnects.
        // A blocking send places the stop message behind every queued record.
        if self.sender.send(Message::Shutdown).is_ok() {
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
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

    #[test]
    fn guard_drop_writes_every_queued_record() {
        let capture = Capture::default();
        let (mut writer, guard) = spawn(capture.clone(), 8).unwrap();
        writer.write_all(b"first\n").unwrap();
        writer.write_all(b"second\n").unwrap();
        drop(guard);
        assert_eq!(text(&capture), "first\nsecond\n");
    }

    #[test]
    fn stalled_output_drops_records_without_blocking_and_reports_the_count() {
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
        drop(guard);

        assert_eq!(
            text(&capture),
            "held\ntacacsrs-agentd: dropped 5 log records because the log queue was full\nqueued\n"
        );
    }
}
