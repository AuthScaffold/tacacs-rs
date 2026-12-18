#![no_main]

use libfuzzer_sys::fuzz_target;

use tacacsrs_protocol::accounting::{reply::AccountingReply, request::AccountingRequest};
use tacacsrs_protocol::authentication::{
    continue_packet::AuthenticationContinue, reply::AuthenticationReply, start::AuthenticationStart,
};
use tacacsrs_protocol::authorization::{reply::AuthorizationReply, request::AuthorizationRequest};
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::proxy_session::{ProxySessionState, classify_reply_packet};

fuzz_target!(|data: &[u8]| {
    let _ = Packet::from_bytes(data);
    let _ = AccountingRequest::from_bytes(data);
    let _ = AccountingReply::from_bytes(data);
    let _ = AuthenticationStart::from_bytes(data);
    let _ = AuthenticationContinue::from_bytes(data);
    let _ = AuthenticationReply::from_bytes(data);
    let _ = AuthorizationRequest::from_bytes(data);
    let _ = AuthorizationReply::from_bytes(data);
    for (kind, minor_version) in [
        (TacacsType::TacPlusAuthentication, TacacsMinorVersion::TacacsPlusMinorVerDefault),
        (TacacsType::TacPlusAuthentication, TacacsMinorVersion::TacacsPlusMinorVerOne),
        (TacacsType::TacPlusAuthorisation, TacacsMinorVersion::TacacsPlusMinorVerDefault),
        (TacacsType::TacPlusAccounting, TacacsMinorVersion::TacacsPlusMinorVerDefault),
    ] {
        let Ok(length) = u32::try_from(data.len()) else {
            return;
        };
        let header = Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version,
            tacacs_type: kind,
            seq_no: 1,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id: 1,
            length,
        };
        if let Ok(request) = Packet::new(header.clone(), data.to_vec()) {
            let _ = ProxySessionState::start(&request);
            let wire = request.to_obfuscated(b"fixture-key");
            let length = data.len().min(17);
            let mut prefix = wire.body()[..length].to_vec();
            Packet::deobfuscate_prefix(wire.header(), &mut prefix, b"fixture-key").unwrap();
            assert_eq!(prefix, data[..length]);
        }
        if kind == TacacsType::TacPlusAuthentication
            && minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault
        {
            let mut start_header = header.clone();
            start_header.length = 8;
            if let Ok(start) = Packet::new(start_header, vec![1, 1, 1, 1, 0, 0, 0, 0]) {
                let mut state = ProxySessionState::start(&start).expect("fixed ASCII START");
                let mut reply_header = header.clone();
                reply_header.seq_no = 2;
                reply_header.length = 6;
                if let Ok(reply) = Packet::new(reply_header, vec![5, 0, 0, 0, 0, 0]) {
                    if state.on_reply(&reply).is_ok() {
                        let mut continuation_header = header.clone();
                        continuation_header.seq_no = 3;
                        if let Ok(continuation) = Packet::new(continuation_header, data.to_vec()) {
                            let _ = state.on_continue(&continuation);
                        }
                    }
                }
            }
        }
        let mut reply_header = header;
        reply_header.seq_no = 2;
        if let Ok(reply) = Packet::new(reply_header, data.to_vec()) {
            let _ = classify_reply_packet(&reply);
        }
    }
});
