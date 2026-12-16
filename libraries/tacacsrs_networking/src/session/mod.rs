//! Session scope: per-operation session handles over a packet connection.
//!
//! A session is one TACACS+ exchange identity (a session ID and its packet
//! routing) over a [`connection`](crate::connection) runtime. The internal
//! [`ClientSession`] facade hides whether an operation runs over a dedicated or a
//! shared transport:
//!
//! - [`DedicatedSession`] owns its own single-exchange connection.
//! - [`SharedSession`] borrows a
//!   [`MultiplexedConnection`](crate::connection::MultiplexedConnection) route.
//!   Each request arms a one-shot reply slot, so the connection read loop
//!   never waits for a session.
//!
//! [`SessionManager`] and [`SessionIdAllocator`] own packet dispatch and session
//! ID reservation. [`ClientConversation`] is the public, sequential packet
//! conversation built on a session.

mod conversation;
mod dedicated;
mod handle;
mod id;
mod manager;
mod ticket_queue;
mod shared;

pub use conversation::{ClientConversation, InvalidConversationRequest};
pub(crate) use handle::ClientSession;
pub(crate) use dedicated::DedicatedSession;
pub(crate) use id::{ReservedSessionId, SessionIdAllocator, random_nonzero_session_id};
#[cfg(test)]
pub(crate) use manager::ExpectedResponseHeader;
pub(crate) use manager::{
    ActiveWriteGuard, OutboundPoll, PacketDispatchError, PoolSelectionMetrics, PulledOutbound,
    SessionManager,
};
pub(crate) use shared::SharedSession;
