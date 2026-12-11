use anyhow::Context;
use tacacsrs_logging::{FaultCode, ResultFaultExt};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::codec::{PacketWriteResult, PacketWriter};

use crate::session::{OutboundPacket, SessionManager};

pub(super) async fn run_write_loop(
    packet_writer: &PacketWriter,
    receiver: &mut mpsc::Receiver<OutboundPacket>,
    abort_written: &mut Option<oneshot::Sender<()>>,
    writer: &mut (dyn AsyncWrite + Unpin + Send),
    connection: &SessionManager,
    mut send_single_connect_on_first_packet: bool,
) -> anyhow::Result<()> {
    loop {
        let outbound = tokio::select! {
            biased;
            () = connection.wait_for_close() => {
                tracing::debug!("Write loop received close signal; shutting down writer");
                let _ = writer.shutdown().await;
                return Ok(());
            }

            packet = receiver.recv() => {
                if let Some(packet) = packet { packet } else {
                    tracing::debug!("Outbound channel closed; shutting down writer");
                    let _ = writer.shutdown().await;
                    return Ok(());
                }
            }
        };

        let OutboundPacket {
            packet,
            abort_written: completion,
        } = outbound;
        if completion.as_ref().is_some_and(oneshot::Sender::is_closed) {
            continue;
        }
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

        match packet_writer.write_packet(writer, packet).await {
            PacketWriteResult::Success => {
                if let Some(completion) = abort_written.take() {
                    let _ = completion.send(());
                }
                if tracing::enabled!(tracing::Level::TRACE) {
                    let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
                    tracing::trace!(session_id = %correlation, "Sent TACACS+ packet");
                }
            }
            PacketWriteResult::WriteError(error) => {
                return Err(error)
                    .fault_context(FaultCode::ConnWriteFailed, "failed to write TACACS+ packet");
            }
        }
    }
}
