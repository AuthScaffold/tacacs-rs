//! First-reply publication for single-connection negotiation.
//!
//! [`FirstReplyPublication`] settles a negotiating [`MultiplexedConnection`] as
//! soon as its first validated server reply arrives.
//!
//! - When `TAC_PLUS_SINGLE_CONNECT_FLAG` is set, the connection is published
//!   immediately into [`SharedConnectionCache`] under the captured generation
//!   fence and all gated callers wake to multiplex onto it, even while the
//!   initial session continues a multi-round authentication conversation.
//! - When `TAC_PLUS_SINGLE_CONNECT_FLAG` is absent, [`NegotiationState`] moves
//!   to terminal [`SingleConnectionState::NotSupported`] and gated callers wake
//!   immediately to open dedicated connections while the initial session finishes
//!   and closes its connection on completion.
//! - If the connection or initial session ends before a valid first reply
//!   arrives, dropping [`FirstReplyPublication`] resets [`NegotiationState`] to
//!   [`SingleConnectionState::Initial`] and wakes the next waiter to probe.
//!
//! [`SingleConnectionState::Initial`]: crate::single_connect::SingleConnectionState::Initial
//! [`SingleConnectionState::NotSupported`]: crate::single_connect::SingleConnectionState::NotSupported

use std::sync::{Arc, Weak};

use crate::connection::MultiplexedConnection;
use crate::single_connect::cache::{ReplacementDialGuard, SharedConnectionCache};
use crate::single_connect::{NegotiationState, SingleConnectFlag};

/// One-shot capability publication owned by a negotiating [`MultiplexedConnection`].
pub(crate) struct FirstReplyPublication {
    shared_connection: Weak<SharedConnectionCache>,
    cache_generation: u64,
    state: Arc<NegotiationState>,
    epoch: u64,
    _replacement_dial: Option<ReplacementDialGuard>,
}

impl std::fmt::Debug for FirstReplyPublication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FirstReplyPublication")
            .field("cache_generation", &self.cache_generation)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl FirstReplyPublication {
    /// Captures the cache epoch so a later retirement or close blocks publication.
    pub(crate) fn begin(
        shared_connection: Arc<SharedConnectionCache>,
        state: Arc<NegotiationState>,
        origin: crate::TransportOrigin,
    ) -> Option<Self> {
        let epoch = state.begin(origin)?;
        Some(Self {
            cache_generation: shared_connection.generation(),
            shared_connection: Arc::downgrade(&shared_connection),
            state,
            epoch,
            _replacement_dial: None,
        })
    }

    pub(crate) fn with_replacement_dial(
        mut self,
        replacement_dial: Option<ReplacementDialGuard>,
    ) -> Self {
        self._replacement_dial = replacement_dial;
        self
    }

    /// Settles capability from the first validated reply on `connection`.
    pub(crate) async fn settle(
        self,
        connection: &Arc<MultiplexedConnection>,
        flag: SingleConnectFlag,
    ) {
        let supported = flag == SingleConnectFlag::Set;

        let Some(cache) = self.shared_connection.upgrade() else {
            return;
        };
        let accepted = cache
            .publish_if_current(self.cache_generation, connection, || {
                let mut settled = false;
                self.state.settle(self.epoch, supported, || settled = true);
                settled.then_some(supported)
            })
            .await;
        if !accepted {
            self.state.abandon(self.epoch);
        } else if !supported {
            // Only the current pool's discovery can switch all callers to
            // dedicated connections. A scale-out member negotiates locally.
            connection.notify_pool_unavailable();
        }
    }
}

impl Drop for FirstReplyPublication {
    fn drop(&mut self) {
        self.state.abandon(self.epoch);
    }
}
