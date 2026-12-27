//! External arrivals and service changes drive real client I/O on a paused clock.
//! The peer never supplies RTT samples or sets a production window.

use std::sync::Arc;

use tokio::time::Instant;

use crate::{CongestionControl, ConnectionSelection, PoolOptions};
use crate::model_check;
use super::*;

mod upstream;
mod replay;
mod bounded;
mod workloads;

#[derive(Clone, Copy, Debug)]
enum Policy {
    Preferred,
    Default,
    Control,
}

const POLICIES: [Policy; 3] = [Policy::Preferred, Policy::Default, Policy::Control];

impl Policy {
    fn options(self, sockets: u16, hard: u16) -> PoolOptions {
        let (control, selection) = match self {
            Self::Preferred => (CongestionControl::Passive, ConnectionSelection::LeastOutstanding),
            Self::Default => {
                (CongestionControl::ActiveProbing, ConnectionSelection::LatencyPreferred)
            }
            Self::Control => (CongestionControl::Fixed, ConnectionSelection::LeastOutstanding),
        };
        PoolOptions::new(sockets, hard, control)
            .unwrap()
            .with_connection_selection(selection)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Action {
    Arrive(OperationKind),
    Cancel(usize),
    Workers(usize),
    Delay(u64),
    AllSlow(u64),
    Propagation(u64),
    Pause,
    Resume,
    Reset,
    Advance(u64),
}

use Action::*;
use OperationKind::{Accounting, Authentication, Authorization};

#[derive(Clone, Copy, Debug)]
struct Scenario {
    policy: Policy,
    destinations: usize,
    sockets: u16,
    hard: u16,
    buffer: usize,
    workers: usize,
    think_ms: u64,
}

impl Scenario {
    fn small(policy: Policy) -> Self {
        Self {
            policy,
            destinations: 1,
            sockets: 1,
            hard: 16,
            buffer: 128,
            workers: 2,
            think_ms: 10,
        }
    }
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}
