use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::time::{advance, timeout};

use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authentication::start::AuthenticationStart;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::enumerations::{
    TacacsAuthenticationAction, TacacsAuthenticationContinueFlags, TacacsAuthenticationService,
    TacacsAuthenticationStatus as Status, TacacsAuthenticationType, TacacsMajorVersion,
    TacacsMinorVersion, TacacsType,
};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::privilege::PrivilegeLevel;

use super::*;

fn login(id: u32, seq: u8, user: &str, abort: bool) -> Packet {
    let body = if seq == 1 {
        AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: user.to_owned(),
            port: String::new(),
            rem_address: String::new(),
            data: Vec::new(),
        }
        .to_bytes()
    } else {
        AuthenticationContinue {
            user_msg: user.to_owned(),
            data: Vec::new(),
            flags: if abort {
                TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT
            } else {
                TacacsAuthenticationContinueFlags::empty()
            },
        }
        .to_bytes()
    }
    .unwrap();
    Packet::new(
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAuthentication,
            seq_no: seq,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            session_id: id,
            length: body.len().try_into().unwrap(),
        },
        body,
    )
    .unwrap()
}

fn connect(buffer: usize, sessions: usize, drain: &CancellationToken) -> DuplexStream {
    let (client, server) = tokio::io::duplex(buffer);
    let profile = Profile {
        processing: NonZeroUsize::MIN,
        sessions: NonZeroUsize::new(sessions).unwrap(),
        delay_ms: 100,
        jitter_ms: 0,
    };
    tokio::spawn(serve(server, profile, drain.clone(), 1));
    client
}

async fn receive(client: &mut DuplexStream, id: u32, status: Status) {
    let read = PacketReader::new(None);
    let PacketReadResult::Success(reply) =
        timeout(Duration::from_secs(1), read.read_packet(client))
            .await
            .unwrap()
    else {
        panic!("missing reply")
    };
    assert_eq!(reply.header().session_id, id);
    assert_eq!(AuthenticationReply::from_packet(&reply).unwrap().status, status);
}

async fn exchange(client: &mut DuplexStream, packet: Packet, expected: Status) {
    client.write_all(&packet.to_bytes()).await.unwrap();
    receive(client, packet.header().session_id, expected).await;
}

#[tokio::test(start_paused = true)]
async fn processing_sessions_count_toward_the_limit_and_can_finish_out_of_order() {
    let (mut client, server) = tokio::io::duplex(512);
    let profile = Profile {
        processing: NonZeroUsize::new(4).unwrap(),
        sessions: NonZeroUsize::new(2).unwrap(),
        delay_ms: 25,
        jitter_ms: 20,
    };
    // Seed 5 gives the first request a longer service time than the second.
    tokio::spawn(serve(server, profile, CancellationToken::new(), 5));
    for id in 1..=3 {
        client
            .write_all(&login(id, 1, "a", false).to_bytes())
            .await
            .unwrap();
    }
    receive(&mut client, 3, Status::TacPlusAuthenStatusError).await;
    receive(&mut client, 2, Status::TacPlusAuthenStatusGetpass).await;
    receive(&mut client, 1, Status::TacPlusAuthenStatusGetpass).await;
}

#[tokio::test(start_paused = true)]
async fn blocked_reply_write_does_not_stop_reads_or_processing() {
    // A single byte of output cannot hold even the first reply header.
    let mut client = connect(1, 4, &CancellationToken::new());
    timeout(Duration::from_millis(350), async {
        for id in 1..=4 {
            client
                .write_all(&login(id, 1, "a", false).to_bytes())
                .await
                .unwrap();
        }
    })
    .await
    .expect("three processing slots should have been released while output was blocked");
    for id in 1..=4 {
        receive(&mut client, id, Status::TacPlusAuthenStatusGetpass).await;
    }
}

#[tokio::test(start_paused = true)]
async fn processing_pauses_reads_but_a_parked_prompt_does_not() {
    let start = login(1, 1, "a", false).to_bytes();
    let mut client = connect(start.len(), 2, &CancellationToken::new());
    client.write_all(&start).await.unwrap();
    client
        .write_all(&login(2, 1, "b", false).to_bytes())
        .await
        .unwrap();
    let third = login(3, 1, "c", false).to_bytes();
    assert!(timeout(Duration::from_millis(50), client.write(&third))
        .await
        .is_err());
    receive(&mut client, 1, Status::TacPlusAuthenStatusGetpass).await;
    receive(&mut client, 2, Status::TacPlusAuthenStatusGetpass).await;
    exchange(&mut client, login(3, 1, "c", false), Status::TacPlusAuthenStatusError).await;
    exchange(&mut client, login(1, 3, "", false), Status::TacPlusAuthenStatusPass).await;
    exchange(&mut client, login(4, 1, "d", false), Status::TacPlusAuthenStatusGetpass).await;
}

#[tokio::test(start_paused = true)]
async fn session_limits_are_local_and_drain_allows_existing_continuations() {
    let drain = CancellationToken::new();
    let mut first = connect(256, 1, &drain);
    let mut second = connect(256, 1, &drain);
    for client in [&mut first, &mut second] {
        exchange(client, login(1, 1, "a", false), Status::TacPlusAuthenStatusGetpass).await;
    }
    first
        .write_all(&login(1, 3, "", true).to_bytes())
        .await
        .unwrap();
    exchange(&mut first, login(2, 1, "b", false), Status::TacPlusAuthenStatusGetpass).await;
    drain.cancel();
    exchange(&mut second, login(1, 3, "", false), Status::TacPlusAuthenStatusPass).await;
    exchange(&mut second, login(3, 1, "c", false), Status::TacPlusAuthenStatusError).await;
}

#[tokio::test(start_paused = true)]
async fn a_continuation_refreshes_the_prompt_deadline() {
    let mut client = connect(256, 1, &CancellationToken::new());
    exchange(&mut client, login(1, 1, "", false), Status::TacPlusAuthenStatusGetuser).await;
    advance(Duration::from_secs(90)).await;
    exchange(&mut client, login(1, 3, "a", false), Status::TacPlusAuthenStatusGetpass).await;
    advance(Duration::from_secs(90)).await;
    exchange(&mut client, login(2, 1, "b", false), Status::TacPlusAuthenStatusError).await;
    advance(Duration::from_secs(31)).await;
    exchange(&mut client, login(3, 1, "c", false), Status::TacPlusAuthenStatusGetpass).await;
}
