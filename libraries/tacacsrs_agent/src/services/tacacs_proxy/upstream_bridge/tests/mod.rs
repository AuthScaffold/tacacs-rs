//! Tests for the raw TACACS+ proxy bridge, grouped by behavior.
//!
//! `fixtures` holds the fakes and packet builders that the topic modules share. The
//! `native_admission` module runs admission, spillover, and `ABORT` scenarios against real TCP
//! upstream listeners instead of fakes.

mod admission;
mod connection_modes;
mod continuations;
mod delivery;
mod failover;
mod fixtures;
mod multiplexing;
mod native_admission;
mod obfuscation;
mod oversized_frames;
mod request_capture;
mod statistics;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use tacacsrs_networking::retry::FailoverPlan;
use tacacsrs_networking::{FrameDecoder, FramePolicy, PacketWriter};
use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingStatus, TacacsAuthenticationReplyFlags, TacacsAuthenticationStatus,
    TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::config::{FailoverStrategy, OperationPolicies, PolicyService, RuntimePolicy};
use crate::upstream::{AdmissionError, AdmissionPermit, OperationKind};
use super::conversation::ProxyConversation;
use super::packet_io::write_downstream_packet;
use super::session_mapping::{prepare_upstream_packet, rewrite_session_id};
use super::*;

pub(super) use self::fixtures::FakeProxySession;
use self::fixtures::*;
