//! Per-server limits and composition of connection selection and wire admission.
//!
//! [`PoolOptions`] defines client-side limits for a single-connect pool:
//! `max_connections` bounds pooled connections and `max_in_flight_per_connection`
//! bounds unanswered requests per connection, including orphaned requests.
//! A bounded share of request credits is reserved for pinned `CONTINUE` packets.
//! `ABORT` packets expect no reply and consume no reply credit.
//!
//! Open conversations waiting for downstream input after a challenge consume
//! no unanswered-request credit. Server output queues are a separate resource:
//! tac_plus-ng's `MAXIMUM_QUEUED_PACKETS` bounds queued output and delayed replies.
//! The client window is configurable admission policy, not a discovered server capacity.

use std::num::{NonZeroU8, NonZeroU16};

/// Default maximum concurrent connections per upstream server.
pub const DEFAULT_MAX_CONNECTIONS_PER_SERVER: u16 = 4;

/// Maximum configurable concurrent connections per upstream server.
pub const MAX_CONNECTIONS_PER_SERVER_LIMIT: u16 = 256;

/// Conservative client default: `56` unanswered requests (`48` new + `8` continuation credits).
///
/// This policy bounds outstanding work without imposing a limit on parked login
/// conversations. It is not derived from a universal TACACS+ server in-flight limit.
pub const DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION: u8 = 56;

/// Maximum express continuation slots reserved on a single connection.
const MAX_EXPRESS_RESERVED_SLOTS: usize = 8;

/// How a pool ranks connections that can accept a new session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectionSelection {
    /// Prefer fast connections with packing headroom.
    #[default]
    LatencyPreferred,
    /// Minimize committed load and rotate ties.
    LeastOutstanding,
}

impl ConnectionSelection {
    /// Returns the configured YANG identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LatencyPreferred => "latency-preferred",
            Self::LeastOutstanding => "least-outstanding",
        }
    }
}

/// How each socket adjusts its ordinary request window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControl {
    /// Refresh the delay baseline with bounded low-load probes when needed.
    #[default]
    ActiveProbing,
    /// Always allow up to the full configured new-session wire limit.
    Fixed,
    /// Size credits from normal traffic without forcing low-load intervals.
    Passive,
}

impl CongestionControl {
    /// Operational identifier matching the YANG `congestion-control-mode` enumeration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveProbing => "active-probing",
            Self::Fixed => "fixed",
            Self::Passive => "passive",
        }
    }
}

/// Validated connection-pool and per-connection wire-window bounds for one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolOptions {
    max_connections: NonZeroU16,
    max_in_flight_per_connection: NonZeroU8,
    connection_selection: ConnectionSelection,
    congestion_control: CongestionControl,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            max_connections: NonZeroU16::new(DEFAULT_MAX_CONNECTIONS_PER_SERVER)
                .expect("default max connections is non-zero"),
            max_in_flight_per_connection: NonZeroU8::new(DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION)
                .expect("default max in-flight per connection is non-zero"),
            connection_selection: ConnectionSelection::default(),
            congestion_control: CongestionControl::default(),
        }
    }
}

impl PoolOptions {
    /// Chooses the pool ranking independently of the per-socket window.
    #[must_use]
    pub const fn with_connection_selection(mut self, selection: ConnectionSelection) -> Self {
        self.connection_selection = selection;
        self
    }

    /// Creates validated pool options.
    ///
    /// # Errors
    /// Returns an error when `max_connections` is outside `1..=256` or
    /// `max_in_flight_per_connection` is `0` or exceeds `255`.
    pub fn new(
        max_connections: u16,
        max_in_flight_per_connection: u16,
        congestion_control: CongestionControl,
    ) -> anyhow::Result<Self> {
        let max_connections_nz = NonZeroU16::new(max_connections)
            .filter(|n| n.get() <= MAX_CONNECTIONS_PER_SERVER_LIMIT)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "max-connections must be in 1..={MAX_CONNECTIONS_PER_SERVER_LIMIT} (got {max_connections})"
                )
            })?;
        let in_flight_u8 = u8::try_from(max_in_flight_per_connection)
            .ok()
            .and_then(NonZeroU8::new)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "max-in-flight-per-connection must be in 1..=255 (got {max_in_flight_per_connection})"
                )
            })?;
        Ok(Self {
            max_connections: max_connections_nz,
            max_in_flight_per_connection: in_flight_u8,
            connection_selection: ConnectionSelection::default(),
            congestion_control,
        })
    }

    /// Configured upper limit on concurrent connections to this server.
    #[must_use]
    pub const fn max_connections(self) -> NonZeroU16 {
        self.max_connections
    }

    /// Configured hard upper limit on unanswered wire packets per connection.
    #[must_use]
    pub const fn max_in_flight_per_connection(self) -> NonZeroU8 {
        self.max_in_flight_per_connection
    }

    /// Configured connection ranking.
    #[must_use]
    pub const fn connection_selection(self) -> ConnectionSelection {
        self.connection_selection
    }

    /// Configured per-socket window policy.
    #[must_use]
    pub const fn congestion_control(self) -> CongestionControl {
        self.congestion_control
    }

    /// Hard ceiling on total unanswered wire requests (`new + express + orphaned`) on one connection.
    #[must_use]
    pub const fn hard_in_flight_limit(self) -> usize {
        self.max_in_flight_per_connection.get() as usize
    }

    /// Express slots reserved exclusively for pinned authentication continuations (`seq_no >= 3`).
    #[must_use]
    pub fn express_reserved_slots(self) -> usize {
        let hard = self.hard_in_flight_limit();
        if hard <= 1 {
            0
        } else {
            (hard / 7)
                .clamp(1, MAX_EXPRESS_RESERVED_SLOTS)
                .min(hard - 1)
        }
    }

    /// Maximum concurrent unanswered new-session (`seq_no == 1`) requests on one connection.
    #[must_use]
    pub fn new_session_in_flight_limit(self) -> usize {
        let hard = self.hard_in_flight_limit();
        hard.saturating_sub(self.express_reserved_slots()).max(1)
    }

    /// Load at which a socket can contribute to a pool expansion decision.
    #[must_use]
    pub fn soft_pack_limit(current_window: usize) -> usize {
        (current_window.saturating_mul(3) / 4).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_options_reserve_express_headroom_and_enforce_ranges() {
        let defaults = PoolOptions::default();
        assert_eq!(defaults.max_connections().get(), 4);
        assert_eq!(defaults.hard_in_flight_limit(), 56);
        assert_eq!(defaults.express_reserved_slots(), 8);
        assert_eq!(defaults.new_session_in_flight_limit(), 48);
        assert_eq!(PoolOptions::soft_pack_limit(48), 36);

        let one = PoolOptions::new(1, 1, CongestionControl::Fixed).unwrap();
        assert_eq!(one.hard_in_flight_limit(), 1);
        assert_eq!(one.express_reserved_slots(), 0);
        assert_eq!(one.new_session_in_flight_limit(), 1);

        let two = PoolOptions::new(2, 2, CongestionControl::ActiveProbing).unwrap();
        assert_eq!(two.express_reserved_slots(), 1);
        assert_eq!(two.new_session_in_flight_limit(), 1);

        assert!(PoolOptions::new(0, 56, CongestionControl::ActiveProbing).is_err());
        assert!(PoolOptions::new(257, 56, CongestionControl::ActiveProbing).is_err());
        assert!(PoolOptions::new(4, 0, CongestionControl::ActiveProbing).is_err());
        assert!(PoolOptions::new(4, 256, CongestionControl::ActiveProbing).is_err());
    }
}
