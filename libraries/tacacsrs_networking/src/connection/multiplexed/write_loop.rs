use std::time::Duration;

use anyhow::Context;
use tacacsrs_logging::{FaultCode, ResultFaultExt};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::codec::{PacketWriteResult, PacketWriter};
use crate::session::{ActiveWriteGuard, OutboundPoll, PulledOutbound, SessionManager};

/// Bounded grace window to emit TLS `close_notify` or TCP FIN without stalling teardown.
pub(crate) const CLEAN_WRITER_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

async fn shutdown_writer_bounded(writer: &mut (dyn AsyncWrite + Unpin + Send)) {
    let _ = tokio::time::timeout(CLEAN_WRITER_SHUTDOWN_TIMEOUT, writer.shutdown()).await;
}

pub(super) async fn run_write_loop<'a>(
    packet_writer: &PacketWriter,
    abort_written: &mut Option<oneshot::Sender<()>>,
    active_write: &mut Option<ActiveWriteGuard<'a>>,
    writer: &mut (dyn AsyncWrite + Unpin + Send),
    connection: &'a SessionManager,
    mut send_single_connect_on_first_packet: bool,
) -> anyhow::Result<()> {
    loop {
        let (outbound, guard) = loop {
            let notified = connection.write_notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match connection.poll_next_outbound() {
                OutboundPoll::Ready(pulled, guard) => break (pulled, guard),
                OutboundPoll::Close => {
                    tracing::debug!("Write loop received close signal; shutting down writer");
                    shutdown_writer_bounded(writer).await;
                    return Ok(());
                }
                OutboundPoll::Pending => {
                    if let Some(probe_deadline) = connection.probe_rtt_deadline() {
                        tokio::select! {
                            () = &mut notified => {}
                            () = tokio::time::sleep_until(probe_deadline) => {}
                        }
                    } else {
                        notified.await;
                    }
                }
            }
        };

        *active_write = Some(guard);
        let PulledOutbound {
            packet,
            abort_written: completion,
        } = outbound;
        *abort_written = completion;
        let packet = if std::mem::take(&mut send_single_connect_on_first_packet) {
            let mut header = packet.header().clone();
            header.flags |=
                tacacsrs_protocol::enumerations::TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
            Packet::new(header, packet.body().to_vec())
                .context("failed to set single-connect flag on initial packet")?
        } else {
            packet
        };

        let session_id = packet.header().session_id;
        if tracing::enabled!(tracing::Level::TRACE) {
            let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
            tracing::trace!(session_id = %correlation, "Sending TACACS+ packet on multiplexed connection");
        }

        let stall_timeout = connection.write_stall_timeout();
        let write_outcome = tokio::time::timeout(stall_timeout, async {
            match packet_writer.write_packet(writer, packet).await {
                PacketWriteResult::Success => {
                    if let Err(error) = writer.flush().await {
                        if let Some(counters) = packet_writer.counters() {
                            counters.io_error(&error, true);
                        }
                        return Err(error).fault_context(
                            FaultCode::ConnWriteFailed,
                            "failed to flush TACACS+ packet",
                        );
                    }
                    Ok(())
                }
                PacketWriteResult::WriteError(error) => Err(error)
                    .fault_context(FaultCode::ConnWriteFailed, "failed to write TACACS+ packet"),
            }
        })
        .await;

        match write_outcome {
            Ok(Ok(())) => {
                drop(active_write.take());
                if let Some(completion) = abort_written.take() {
                    let _ = completion.send(());
                }
                if tracing::enabled!(tracing::Level::TRACE) {
                    let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
                    tracing::trace!(session_id = %correlation, "Sent TACACS+ packet");
                }
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                if let Some(counters) = packet_writer.counters() {
                    counters.io_error(&std::io::ErrorKind::TimedOut.into(), true);
                }
                return Err(FaultCode::ConnWriteFailed
                    .error("timed out writing TACACS+ packet to stalled upstream peer"));
            }
        }
    }
}
