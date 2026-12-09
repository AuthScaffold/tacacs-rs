//! TACACS+ packet framing and obfuscation.
//!
//! The codec module converts asynchronous byte streams to and from
//! structured [`Packet`](tacacsrs_protocol::packet::Packet) values. Transport
//! modules provide bytes; session and connection modules work in packets.

mod frame;
mod reader;
mod writer;

pub use frame::{DecodedFrame, FrameBodyLengthExceeded, FrameDecoder, FramePolicy, WireObfuscation};
pub use reader::{PacketBodyLimit, PacketReadResult, PacketReader};
pub use writer::{PacketWriteResult, PacketWriter};
