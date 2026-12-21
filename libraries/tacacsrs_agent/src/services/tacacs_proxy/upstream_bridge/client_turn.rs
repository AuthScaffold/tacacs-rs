//! Single-packet handoff from the downstream read loop to one proxy session.
//!
//! A TACACS+ client and server take turns within a session: after the client
//! sends a packet, the client waits for the reply before it sends the next
//! packet. The proxy enforces this order instead of buffering packets.
//!
//! The read loop delivers the first packet of a session when it spawns the
//! session task, so a new turn starts closed. The downstream writer opens the
//! next client turn after it writes a full authentication prompt. The same
//! connection task drives reads and writes, so the read loop cannot dispatch a
//! continuation between writing the prompt and opening the turn. The read loop
//! hands exactly one packet into the open turn. If a packet arrives while no
//! turn is open, the read loop closes the client connection.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tacacsrs_protocol::operations::OperationOutcome;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::session::SessionPacket;
use crate::upstream::ingress::IngressRequest;

pub(super) struct Continuation {
    pub(super) packet: SessionPacket,
    pub(super) received_at: Instant,
}

/// Creates the read-loop and session halves of one session's client turn.
pub(super) fn client_turn(idle_timeout: Duration) -> (ClientTurnSender, ClientTurnReceiver) {
    let shared = Arc::new(Mutex::new(SharedTurn {
        state: TurnState::Closed,
        ingress: None,
        receiver_dropped: false,
        claimed_writes: 0,
    }));
    (
        ClientTurnSender {
            shared: Arc::clone(&shared),
        },
        ClientTurnReceiver {
            shared,
            opened: None,
            idle_timeout,
        },
    )
}

struct SharedTurn {
    state: TurnState,
    ingress: Option<IngressRequest>,
    receiver_dropped: bool,
    claimed_writes: usize,
}

enum TurnState {
    /// The session is not waiting for the client.
    Closed,
    /// The session is waiting for exactly one client packet.
    Open {
        sender: oneshot::Sender<Continuation>,
        expected: Option<u8>,
        expires: Instant,
    },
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
    shared: Arc<Mutex<SharedTurn>>,
}

impl ClientTurnSender {
    /// Claims an open prompt turn so the read loop can answer an oversized continuation.
    pub(super) fn claim_open_for_error(
        &self,
        sequence: u8,
    ) -> Result<(Option<IngressRequest>, bool), TurnError> {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        match &shared.state {
            TurnState::Open {
                sender,
                expected,
                expires,
            } if !sender.is_closed() && Instant::now() < *expires => {
                let matches = *expected == Some(sequence);
                shared.state = TurnState::SessionEnded;
                Ok((shared.ingress.take(), matches))
            }
            TurnState::Closed => Err(TurnError::OutOfTurn),
            TurnState::Open { .. } | TurnState::SessionEnded | TurnState::ReadLoopStopped => {
                Err(TurnError::SessionEnded)
            }
        }
    }

    #[cfg(test)]
    pub(super) fn check_open(&self) -> Result<(), TurnError> {
        match &self
            .shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state
        {
            TurnState::Open {
                sender, expires, ..
            } if !sender.is_closed() && Instant::now() < *expires => Ok(()),
            TurnState::Closed => Err(TurnError::OutOfTurn),
            TurnState::Open { .. } | TurnState::SessionEnded | TurnState::ReadLoopStopped => {
                Err(TurnError::SessionEnded)
            }
        }
    }

    /// Hands `packet` to the session and closes the turn.
    ///
    /// This call never waits, so one session cannot stall the read loop.
    ///
    /// # Errors
    /// Returns [`TurnError::OutOfTurn`] if the session has no open turn, or
    /// [`TurnError::SessionEnded`] if the session stopped waiting.
    pub(super) fn deliver(&self, packet: SessionPacket) -> Result<(), TurnError> {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        match std::mem::replace(&mut shared.state, TurnState::Closed) {
            TurnState::Open {
                sender, expires, ..
            } => {
                let received_at = Instant::now();
                if received_at >= expires
                    || sender
                        .send(Continuation {
                            packet,
                            received_at,
                        })
                        .is_err()
                {
                    shared.state = TurnState::SessionEnded;
                    return Err(TurnError::SessionEnded);
                }
                Ok(())
            }
            TurnState::Closed => Err(TurnError::OutOfTurn),
            TurnState::SessionEnded => {
                shared.state = TurnState::SessionEnded;
                Err(TurnError::SessionEnded)
            }
            TurnState::ReadLoopStopped => {
                shared.state = TurnState::ReadLoopStopped;
                Err(TurnError::SessionEnded)
            }
        }
    }
}

impl Drop for ClientTurnSender {
    fn drop(&mut self) {
        // Dropping an open turn wakes the waiting session with no packet.
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state = TurnState::ReadLoopStopped;
    }
}

/// Session half that opens a client turn and waits for its packet.
pub(super) struct ClientTurnReceiver {
    shared: Arc<Mutex<SharedTurn>>,
    opened: Option<oneshot::Receiver<Continuation>>,
    pub(super) idle_timeout: Duration,
}

impl ClientTurnReceiver {
    pub(super) fn set_ingress(&mut self, ingress: Option<IngressRequest>) {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ingress = ingress;
    }

    pub(super) fn fail_ingress(&self, local_error_written: bool, downstream_write_failed: bool) {
        let ingress = self
            .shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ingress
            .take();
        if let Some(ingress) = ingress {
            ingress.fail(local_error_written, downstream_write_failed);
        }
    }

    /// Prepares the next client turn without accepting any packets yet.
    ///
    /// The writer opens this turn after delivering the prompt.
    pub(super) fn prepare(&mut self, prompt_sequence: u8) -> ClientTurnOpener {
        let (sender, receiver) = oneshot::channel();
        self.opened = Some(receiver);
        ClientTurnOpener {
            shared: Arc::clone(&self.shared),
            sender,
            expected: prompt_sequence.checked_add(1).filter(|seq| *seq < u8::MAX),
            idle_timeout: self.idle_timeout,
        }
    }

    /// Waits for the packet of the open turn.
    ///
    /// Returns `None` if no turn is open or the read loop stopped.
    pub(super) async fn next(&mut self) -> Option<Continuation> {
        let receiver = self.opened.take()?;
        let expires = match self
            .shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state
        {
            TurnState::Open { expires, .. } => Some(expires),
            _ => None,
        };
        // A timely answer may already have closed the turn before this task resumes.
        let Some(expires) = expires else {
            return receiver.await.ok();
        };
        match tokio::time::timeout_at(expires, receiver).await {
            Ok(packet) => packet.ok(),
            Err(_) => {
                self.end();
                tracing::debug!(
                    timeout_ms = u64::try_from(self.idle_timeout.as_millis()).unwrap_or(u64::MAX),
                    "Ended idle TACACS+ proxy authentication session waiting for client input"
                );
                None
            }
        }
    }

    pub(super) fn end(&mut self) {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if !matches!(shared.state, TurnState::ReadLoopStopped) {
            shared.state = TurnState::SessionEnded;
        }
        self.opened = None;
    }

    pub(super) fn ingress_observer(&self) -> TurnIngressObserver {
        TurnIngressObserver {
            shared: Arc::clone(&self.shared),
        }
    }
}

/// Zero-allocation handle reusing the session's turn state for writer-side outcome recording.
pub(super) struct TurnIngressObserver {
    shared: Arc<Mutex<SharedTurn>>,
}

impl TurnIngressObserver {
    pub(super) fn claim_write(self) -> Option<ClaimedTurnWrite> {
        {
            let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            if shared.receiver_dropped {
                return None;
            }
            shared.claimed_writes += 1;
        }
        Some(ClaimedTurnWrite {
            shared: Some(self.shared),
        })
    }

    pub(super) fn fail_unclaimed(self, local_error_written: bool, downstream_write_failed: bool) {
        let ingress = self
            .shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ingress
            .take();
        if let Some(ingress) = ingress {
            ingress.fail(local_error_written, downstream_write_failed);
        }
    }
}

/// Retains a session's ingress handle until a claimed downstream write finishes.
pub(super) struct ClaimedTurnWrite {
    shared: Option<Arc<Mutex<SharedTurn>>>,
}

impl ClaimedTurnWrite {
    pub(super) fn complete(mut self, outcome: OperationOutcome) {
        let Some(shared) = self.shared.take() else {
            return;
        };
        let ingress = {
            let mut shared = shared.lock().unwrap_or_else(PoisonError::into_inner);
            shared.claimed_writes -= 1;
            shared.ingress.take()
        };
        if let Some(ingress) = ingress {
            ingress.complete(outcome);
        }
    }

    pub(super) fn fail(mut self, local_error_written: bool, downstream_write_failed: bool) {
        let Some(shared) = self.shared.take() else {
            return;
        };
        let ingress = {
            let mut shared = shared.lock().unwrap_or_else(PoisonError::into_inner);
            shared.claimed_writes -= 1;
            shared.ingress.take()
        };
        if let Some(ingress) = ingress {
            ingress.fail(local_error_written, downstream_write_failed);
        }
    }

    pub(super) fn release_non_terminal(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        let Some(shared) = self.shared.take() else {
            return;
        };
        let cancelled = {
            let mut shared = shared.lock().unwrap_or_else(PoisonError::into_inner);
            shared.claimed_writes -= 1;
            (shared.receiver_dropped && shared.claimed_writes == 0)
                .then(|| shared.ingress.take())
                .flatten()
        };
        drop(cancelled);
    }
}

impl Drop for ClaimedTurnWrite {
    fn drop(&mut self) {
        self.release_inner();
    }
}

impl Drop for ClientTurnReceiver {
    fn drop(&mut self) {
        let ingress = {
            let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            if !matches!(shared.state, TurnState::ReadLoopStopped) {
                shared.state = TurnState::SessionEnded;
            }
            self.opened = None;
            shared.receiver_dropped = true;
            (shared.claimed_writes == 0)
                .then(|| shared.ingress.take())
                .flatten()
        };
        drop(ingress);
    }
}

/// Opens the client turn for a prompt that was fully written.
pub(super) struct ClientTurnOpener {
    shared: Arc<Mutex<SharedTurn>>,
    sender: oneshot::Sender<Continuation>,
    expected: Option<u8>,
    idle_timeout: Duration,
}

impl ClientTurnOpener {
    pub(super) fn read_loop_stopped(&self) -> bool {
        matches!(
            self.shared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .state,
            TurnState::ReadLoopStopped
        )
    }

    pub(super) fn open(self) {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(shared.state, TurnState::Closed) {
            shared.state = TurnState::Open {
                sender: self.sender,
                expected: self.expected,
                expires: Instant::now() + self.idle_timeout,
            };
        }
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
        let (sender, mut receiver) = client_turn(Duration::from_secs(1));
        assert_eq!(sender.check_open(), Err(TurnError::OutOfTurn));
        assert_eq!(sender.deliver(packet()), Err(TurnError::OutOfTurn));
        let prompt = receiver.prepare(2);
        assert_eq!(sender.deliver(packet()), Err(TurnError::OutOfTurn));
        prompt.open();
        assert_eq!(sender.check_open(), Ok(()));
        sender.deliver(packet()).unwrap();
        assert_eq!(sender.check_open(), Err(TurnError::OutOfTurn));
        assert_eq!(sender.deliver(packet()), Err(TurnError::OutOfTurn));
        assert!(receiver.next().await.is_some());
        assert!(receiver.next().await.is_none());
    }

    #[tokio::test]
    async fn abandoned_turn_reports_ended_session() {
        let (sender, mut receiver) = client_turn(Duration::from_secs(1));
        let prompt = receiver.prepare(2);
        drop(receiver);
        prompt.open();
        assert_eq!(sender.check_open(), Err(TurnError::SessionEnded));
        assert_eq!(sender.deliver(packet()), Err(TurnError::SessionEnded));
    }

    #[tokio::test]
    async fn stopped_read_loop_wakes_waiting_session() {
        let (sender, mut receiver) = client_turn(Duration::from_secs(1));
        receiver.prepare(2).open();
        drop(sender);
        assert!(receiver.next().await.is_none());
        receiver.prepare(2).open();
        assert!(receiver.next().await.is_none());
    }
}
