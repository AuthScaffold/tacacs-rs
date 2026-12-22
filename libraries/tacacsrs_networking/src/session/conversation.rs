//! Mutable TACACS+ client conversations.

use anyhow::Context;
use tacacsrs_logging::{FaultClassified, FaultCode};
use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
use tacacsrs_protocol::conversation::ConversationState;
use tacacsrs_protocol::enumerations::TacacsFlags;
use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::exchange_error::protocol_reply_failure;

use super::ClientSession;

/// A request the conversation rejected before submitting it to the transport.
#[derive(Debug)]
pub struct InvalidConversationRequest(anyhow::Error);

impl FaultClassified for InvalidConversationRequest {
    fn fault_code(&self) -> FaultCode {
        FaultCode::InvalidClientRequest
    }
}

impl std::fmt::Display for InvalidConversationRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TACACS+ conversation rejected the request before transmission")
    }
}

impl std::error::Error for InvalidConversationRequest {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// A sequential TACACS+ conversation over a dedicated or shared connection.
///
/// Each call to [`round_trip`](Self::round_trip) sends one odd-sequence client
/// packet and waits for the corresponding even-sequence server reply. The
/// conversation enforces one session identifier, packet type, protocol
/// version, and monotonically increasing sequence numbers.
///
/// Supply cleartext bodies with only [`TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG`]
/// set. The transport handles single-connect negotiation and applies configured
/// obfuscation. A rejected request leaves the current turn available.
///
/// Use [`send_abort`](Self::send_abort) for authentication aborts. Neither
/// round-trip method accepts an abort because the server sends no reply.
/// Cancelling either method after request validation ends the conversation.
///
/// Keep the originating [`crate::TacacsClient`] alive while using a conversation.
/// Dropping that client closes its transports. Terminal client shutdown can also
/// force a retained conversation closed when its drain deadline expires.
pub struct ClientConversation {
    session: Option<ClientSession>,
    state: ConversationState,
}

impl ClientConversation {
    pub(crate) fn new(session: ClientSession) -> Self {
        Self {
            state: ConversationState::new(session.session_id()),
            session: Some(session),
        }
    }

    /// Returns the active session identifier, or `None` after completion.
    #[must_use]
    pub fn session_id(&self) -> Option<u32> {
        self.session.as_ref().map(ClientSession::session_id)
    }

    /// Sends one request and receives its matching reply.
    ///
    /// The client automatically completes the conversation when packet I/O or
    /// response validation fails. A caller can explicitly complete a successful
    /// conversation after receiving a terminal protocol reply.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidConversationRequest`] for an inactive conversation or
    /// invalid request metadata. A packet rejected before queue admission on a
    /// shared connection returns [`crate::PacketNotSent`]. Other packet I/O
    /// failures and mismatched replies return separate errors.
    pub async fn round_trip(&mut self, request: Packet) -> anyhow::Result<Packet> {
        self.validate_round_trip(&request)?;
        let result = self.round_trip_inner(request, None).await;
        if result.is_err() {
            self.complete().await;
        }
        result
    }

    /// Sends an RFC 8907 authentication `CONTINUE` abort packet and completes the conversation.
    ///
    /// Per RFC 8907 Section 5.3, setting `TAC_PLUS_CONTINUE_FLAG_ABORT` terminates
    /// the session without a server `REPLY`. This call waits for the transport
    /// write. Once the abort passes validation, cancelling this call also ends
    /// the conversation, but does not establish whether the abort was sent.
    /// A shared writer keeps an accepted abort queued for best-effort cleanup
    /// on the original connection. It never retries it on another connection.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidConversationRequest`] for an inactive conversation or
    /// invalid request metadata. A packet rejected before queue admission on a
    /// shared connection returns [`crate::PacketNotSent`]. If the transport
    /// cannot confirm an accepted write, this call returns a separate error.
    pub async fn send_abort(&mut self, request: Packet) -> anyhow::Result<()> {
        if !Self::is_abort(&request)? {
            return Err(InvalidConversationRequest(anyhow::anyhow!(
                "Only an authentication CONTINUE with the ABORT flag can use the no-reply lane"
            ))
            .into());
        }
        self.state
            .validate_request(request.header())
            .map_err(InvalidConversationRequest)?;
        let session = self
            .session
            .take()
            .context("TACACS+ conversation is complete")?;
        self.state.complete();
        // The confirmed write completes this no-reply turn. Dedicated
        // transport shutdown belongs to the session's bounded drop guard.
        session.send_abort(request).await
    }

    /// Rejects a reply that the caller could not accept and completes the conversation.
    ///
    /// Use this method when [`round_trip`](Self::round_trip) returned a reply
    /// whose body or status fails the caller's validation. The server
    /// statistics count one invalid reply for the reply's operation. A
    /// dedicated connection closes, and a shared connection stays available to
    /// other sessions.
    pub async fn reject_reply(&mut self, reply: &Packet) {
        if let Some(session) = self.session.as_ref() {
            session.reject_reply(reply.header().tacacs_type).await;
        }
        self.complete().await;
    }

    /// Completes the conversation and releases its session route.
    pub async fn complete(&mut self) {
        self.state.complete();
        if let Some(session) = self.session.take() {
            session.complete().await;
        }
    }

    /// Sends one request and receives its matching reply within an [`crate::ExchangeDeadline`].
    ///
    /// If `deadline` expires before the packet is pulled by the connection writer,
    /// returns [`crate::PacketNotSent`] so the caller can safely fail over.
    ///
    /// # Errors
    /// Returns [`InvalidConversationRequest`], [`crate::PacketNotSent`], [`crate::DeadlineElapsed`],
    /// or packet I/O and validation errors.
    pub async fn round_trip_until(
        &mut self,
        request: Packet,
        deadline: impl Into<crate::ExchangeDeadline>,
    ) -> anyhow::Result<Packet> {
        self.validate_round_trip(&request)?;
        let deadline = deadline.into();
        if let Err(elapsed) = deadline.check() {
            self.state.complete();
            drop(self.session.take());
            return Err(crate::PacketNotSent::from_source(elapsed.fault_code(), elapsed).into());
        }
        let result = self.round_trip_inner(request, Some(deadline)).await;
        if result.is_err() {
            if let Some(elapsed) = result
                .as_ref()
                .err()
                .filter(|err| !err.is::<crate::PacketNotSent>())
                .and_then(|err| {
                    err.chain()
                        .find_map(|c| c.downcast_ref::<crate::DeadlineElapsed>())
                })
            {
                if elapsed.is_server_authoritative() {
                    if let Some(session) = self.session.as_ref() {
                        session.record_timeout();
                    }
                }
            }
            // Dedicated teardown runs under its own drop guard. Awaiting it here
            // could replace a classified exchange failure with an outer timeout.
            self.state.complete();
            drop(self.session.take());
        }
        result
    }

    fn is_abort(request: &Packet) -> Result<bool, InvalidConversationRequest> {
        if request.header().flags != TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG {
            return Err(InvalidConversationRequest(anyhow::anyhow!(
                "Supply a cleartext packet with only TAC_PLUS_UNENCRYPTED_FLAG set"
            )));
        }
        Ok(AuthenticationContinue::is_abort(request.header(), request.body()))
    }

    fn validate_round_trip(&mut self, request: &Packet) -> anyhow::Result<()> {
        if Self::is_abort(request)? {
            return Err(InvalidConversationRequest(anyhow::anyhow!(
                "Use send_abort for an authentication CONTINUE with the ABORT flag"
            ))
            .into());
        }
        self.state
            .validate_request(request.header())
            .map_err(InvalidConversationRequest)?;
        Ok(())
    }

    async fn round_trip_inner(
        &mut self,
        request: Packet,
        deadline: Option<crate::ExchangeDeadline>,
    ) -> anyhow::Result<Packet> {
        // The future owns the session during I/O so cancellation releases it
        // even if the caller retains the conversation. Restore it on ordinary
        // errors so the caller can attribute the failure before teardown.
        let session = self
            .session
            .take()
            .context("TACACS+ conversation is complete")?;
        let result = async {
            let response = session.round_trip_until(request, deadline).await?;
            if let Err(error) = self.state.validate_response(response.header()) {
                session.reject_reply_header().await;
                return Err(protocol_reply_failure(error));
            }
            session.record_terminal_reply(&response);
            Ok(response)
        }
        .await;
        self.session = Some(session);
        result
    }
}
