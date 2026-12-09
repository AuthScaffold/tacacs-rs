//! Single-packet handoff from the downstream read loop to one proxy session.
//!
//! A TACACS+ client and server take turns within a session: after the client
//! sends a packet, the client waits for the reply before it sends the next
//! packet. The proxy enforces this order instead of buffering packets.
//!
//! The read loop delivers the first packet of a session when it spawns the
//! session task, so a new turn starts closed. The session opens the next client
//! turn just before it queues a reply that asks the client for more input, such
//! as an authentication prompt. Opening the turn before the reply leaves the
//! connection means that a fast client cannot reach the read loop before the
//! turn is ready. The read loop then hands exactly one packet into the open
//! turn. A packet that arrives while no turn is open breaks the turn order, and
//! the read loop closes the client connection.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::oneshot;

use super::session::SessionPacket;

/// Creates the read-loop and session halves of one session's client turn.
pub(super) fn client_turn() -> (ClientTurnSender, ClientTurnReceiver) {
    let shared = Arc::new(Mutex::new(TurnState::Closed));
    (
        ClientTurnSender {
            shared: Arc::clone(&shared),
        },
        ClientTurnReceiver {
            shared,
            opened: None,
        },
    )
}

enum TurnState {
    /// The session is not waiting for the client.
    Closed,
    /// The session is waiting for exactly one client packet.
    Open(oneshot::Sender<SessionPacket>),
    /// The session stopped waiting and is cleaning up.
    SessionEnded,
    /// The read loop stopped, so no further packet can arrive.
    ReadLoopStopped,
}

/// Reports why the read loop could not hand a packet to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TurnError {
    /// The client sent a packet while the session was not waiting for one.
    OutOfTurn,
    /// The session stopped waiting, for example after its prompt idle timeout.
    SessionEnded,
}

impl std::fmt::Display for TurnError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::OutOfTurn => "sent a packet before the proxy replied to its previous packet",
            Self::SessionEnded => "sent a packet after the proxy session stopped waiting",
        })
    }
}

/// Read-loop half that hands one client packet to an open turn.
pub(super) struct ClientTurnSender {
    shared: Arc<Mutex<TurnState>>,
}

impl ClientTurnSender {
    /// Hands `packet` to the session and closes the turn.
    ///
    /// This call never waits, so one session cannot stall the read loop.
    ///
    /// # Errors
    /// Returns [`TurnError::OutOfTurn`] if the session has no open turn, or
    /// [`TurnError::SessionEnded`] if the session stopped waiting.
    pub(super) fn deliver(&self, packet: SessionPacket) -> Result<(), TurnError> {
        let mut state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        match std::mem::replace(&mut *state, TurnState::Closed) {
            TurnState::Open(turn) => {
                if turn.send(packet).is_err() {
                    *state = TurnState::SessionEnded;
                    return Err(TurnError::SessionEnded);
                }
                Ok(())
            }
            TurnState::Closed => Err(TurnError::OutOfTurn),
            TurnState::SessionEnded => {
                *state = TurnState::SessionEnded;
                Err(TurnError::SessionEnded)
            }
            TurnState::ReadLoopStopped => {
                *state = TurnState::ReadLoopStopped;
                Err(TurnError::SessionEnded)
            }
        }
    }
}

impl Drop for ClientTurnSender {
    fn drop(&mut self) {
        // Dropping an open turn wakes the waiting session with no packet.
        *self.shared.lock().unwrap_or_else(PoisonError::into_inner) = TurnState::ReadLoopStopped;
    }
}

/// Session half that opens a client turn and waits for its packet.
pub(super) struct ClientTurnReceiver {
    shared: Arc<Mutex<TurnState>>,
    opened: Option<oneshot::Receiver<SessionPacket>>,
}

impl ClientTurnReceiver {
    /// Opens the next client turn.
    ///
    /// Call this before queuing the reply that asks the client for input.
    pub(super) fn open(&mut self) {
        let mut state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*state, TurnState::SessionEnded | TurnState::ReadLoopStopped) {
            return;
        }
        let (sender, receiver) = oneshot::channel();
        *state = TurnState::Open(sender);
        self.opened = Some(receiver);
    }

    /// Waits for the packet of the open turn.
    ///
    /// Returns `None` if no turn is open or the read loop stopped.
    pub(super) async fn next(&mut self) -> Option<SessionPacket> {
        self.opened.take()?.await.ok()
    }

    pub(super) fn end(&mut self) {
        let mut state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if !matches!(*state, TurnState::ReadLoopStopped) {
            *state = TurnState::SessionEnded;
        }
        self.opened = None;
    }
}

#[cfg(test)]
mod tests {
    use tacacsrs_protocol::enumerations::{TacacsFlags, TacacsType};
    use tacacsrs_protocol::header::Header;
    use tacacsrs_protocol::packet::Packet;

    use super::*;
    use crate::services::tacacs_proxy::upstream_bridge::packet_io::DownstreamObfuscation;

    fn packet() -> SessionPacket {
        let header = Header {
            major_version: tacacsrs_protocol::enumerations::TacacsMajorVersion::TacacsPlusMajor1,
            minor_version:
                tacacsrs_protocol::enumerations::TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAuthentication,
            seq_no: 3,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id: 1,
            length: 0,
        };
        SessionPacket {
            packet: Packet::new(header, Vec::new()).unwrap(),
            reply_obfuscation: DownstreamObfuscation::Unobfuscated,
            advertise_single_connect: false,
        }
    }

    #[tokio::test]
    async fn open_turn_accepts_exactly_one_packet() {
        let (sender, mut receiver) = client_turn();
        assert_eq!(sender.deliver(packet()), Err(TurnError::OutOfTurn));
        receiver.open();
        sender.deliver(packet()).unwrap();
        assert_eq!(sender.deliver(packet()), Err(TurnError::OutOfTurn));
        assert!(receiver.next().await.is_some());
        assert!(receiver.next().await.is_none());
    }

    #[tokio::test]
    async fn abandoned_turn_reports_ended_session() {
        let (sender, mut receiver) = client_turn();
        receiver.open();
        drop(receiver);
        assert_eq!(sender.deliver(packet()), Err(TurnError::SessionEnded));
    }

    #[tokio::test]
    async fn stopped_read_loop_wakes_waiting_session() {
        let (sender, mut receiver) = client_turn();
        receiver.open();
        drop(sender);
        assert!(receiver.next().await.is_none());
        receiver.open();
        assert!(receiver.next().await.is_none());
    }
}
