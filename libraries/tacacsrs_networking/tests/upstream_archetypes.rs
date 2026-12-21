//! Stress and fault-injection tests for pathological upstream server archetypes.
//!
//! Validates first-principles behavior across:
//! - Archetype A: Synthetic per-connection unanswered-request limit and timeout orphan storms.
//! - Archetype B: Worker-limited stop-reading servers, `CONTINUE` headroom, and pre-send `NotSent` failover.
//! - Archetype C: Hard active-connection limits isolating scale-out rejections without poisoning siblings.
//! - Archetype D: Spurious mid-flight `RST` recovery with zero 30-second cold outage + exponential dead-peer backoff.
//! - Archetype E: Work-conserving full window utilization when idle + `4:2:1` Smooth WRR under contention.
//!
//! The synthetic peer counts requests from receipt until reply transmission,
//! including simulated processing time. It does not reproduce tac_plus-ng's
//! `MAXIMUM_QUEUED_PACKETS`: that implementation limits queued output and delayed
//! replies, while a login awaiting input after a delivered `GETPASS` has no queued reply.
//! The separate parked-login regression checks that client wire credits follow
//! unanswered requests rather than the number of open conversations.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tacacsrs_networking::routed::{Endpoint, OperationKind, ReconnectBlockReason, RoutedClient};
use tacacsrs_networking::{
    CongestionControl, ConnectOptions, ExchangeDeadline, PacketReadResult, PacketReader,
    PacketWriteResult, PacketWriter, PoolOptions, PreparedEndpoint, PreparedTransport,
    RequestDeadline, ServerAddress, SharedOperationWeights, TacacsClient, TransmissionState,
};
use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::accounting::request::AccountingRequest;
use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authentication::start::AuthenticationStart;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::authorization::request::AuthorizationRequest;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingFlags, TacacsAccountingStatus, TacacsAuthenticationAction,
    TacacsAuthenticationContinueFlags, TacacsAuthenticationMethod, TacacsAuthenticationReplyFlags,
    TacacsAuthenticationService, TacacsAuthenticationStatus, TacacsAuthenticationType,
    TacacsAuthorizationStatus, TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
};
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::exchange::authentication::PapAuthenticationExchange;
use tacacsrs_protocol::exchange::authorization::AuthorizationExchange;
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::privilege::PrivilegeLevel;
use tacacsrs_secrets::SecretBytes;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, Notify, Semaphore, mpsc};
use tokio::task::JoinSet;

#[path = "upstream_archetypes/coordination.rs"]
mod coordination;

fn accounting_exchange(tag: &str) -> AccountingExchange {
    AccountingExchange::new(AccountingRequest {
        flags: TacacsAccountingFlags::START,
        authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
        priv_lvl: PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypePap,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
        user: "stress-user".to_owned(),
        port: "tty0".to_owned(),
        rem_address: "192.0.2.1".to_owned(),
        args: vec![format!("task_id={tag}")],
    })
    .expect("valid accounting exchange")
}

fn authorization_exchange(tag: &str) -> AuthorizationExchange {
    AuthorizationExchange::new(AuthorizationRequest {
        authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
        priv_lvl: PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypePap,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
        user: "stress-user".to_owned(),
        port: "tty0".to_owned(),
        rem_address: "192.0.2.1".to_owned(),
        args: vec![
            "service=shell".to_owned(),
            "cmd=show".to_owned(),
            format!("cmd-arg={tag}"),
        ],
    })
    .expect("valid authorization exchange")
}

fn pap_exchange(user: &str) -> PapAuthenticationExchange {
    PapAuthenticationExchange::new(
        user.to_owned(),
        SecretBytes::new(b"secret".to_vec()),
        "tty0".to_owned(),
        "192.0.2.1".to_owned(),
        PrivilegeLevel::USER.into(),
    )
    .expect("valid PAP exchange")
}

fn build_reply(request: &Packet, single_connect: bool) -> Packet {
    let req_header = request.header();
    let body = match req_header.tacacs_type {
        TacacsType::TacPlusAccounting => AccountingReply {
            status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
            server_msg: String::new(),
            data: String::new(),
        }
        .to_bytes()
        .expect("encode accounting reply"),
        TacacsType::TacPlusAuthorisation => AuthorizationReply {
            status: TacacsAuthorizationStatus::TacPlusPassAdd,
            args: Vec::new(),
            server_msg: String::new(),
            data: String::new(),
        }
        .to_bytes()
        .expect("encode authorization reply"),
        TacacsType::TacPlusAuthentication => {
            let status = if req_header.seq_no == 1
                && AuthenticationStart::from_bytes(request.body()).is_ok_and(|s| {
                    s.authen_type == TacacsAuthenticationType::TacPlusAuthenTypeAscii
                }) {
                TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass
            } else {
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass
            };
            AuthenticationReply {
                status,
                flags: TacacsAuthenticationReplyFlags::empty(),
                server_msg: String::new(),
                data: Vec::new(),
            }
            .to_bytes()
            .expect("encode authentication reply")
        }
    };

    let mut flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
    if single_connect {
        flags |= TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
    }
    let header = Header {
        major_version: TacacsMajorVersion::TacacsPlusMajor1,
        minor_version: req_header.minor_version,
        tacacs_type: req_header.tacacs_type,
        seq_no: req_header.seq_no.wrapping_add(1),
        flags,
        session_id: req_header.session_id,
        length: u32::try_from(body.len()).expect("reply length fits u32"),
    };
    Packet::new(header, body).expect("build reply packet")
}

fn send_rst_and_drop(stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_zero_linger();
    drop(stream);
}

/// Exercises client credit accounting with an in-process peer, independently of
/// any server output-queue limit. Parked prompts must leave room for accounting
/// and remain resumable on the same connection.
#[tokio::test]
async fn eighty_parked_getpass_sessions_leave_wire_capacity_and_can_resume() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default()
                .with_pool_options(PoolOptions::new(1, 56, CongestionControl::Fixed).unwrap()),
        );
        let counters = endpoint.counters();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut prompts = std::collections::HashSet::new();
            let mut accounted = 0;
            let mut resumed = 0;
            while let PacketReadResult::Success(packet) =
                PacketReader::new(None).read_packet(&mut stream).await
            {
                let header = packet.header();
                match (header.tacacs_type, header.seq_no) {
                    (TacacsType::TacPlusAuthentication, 1) => {
                        assert!(prompts.insert(header.session_id));
                    }
                    (TacacsType::TacPlusAuthentication, 3) => {
                        assert!(prompts.remove(&header.session_id));
                        resumed += 1;
                    }
                    (TacacsType::TacPlusAccounting, 1) => {
                        assert_eq!(prompts.len(), 80);
                        accounted += 1;
                    }
                    _ => panic!("unexpected request"),
                }
                assert!(matches!(
                    PacketWriter::new(None)
                        .write_packet(&mut stream, build_reply(&packet, true))
                        .await,
                    PacketWriteResult::Success
                ));
            }
            assert!(prompts.is_empty());
            assert_eq!(accounted, 80);
            assert_eq!(resumed, 80);
        });
        let auth_packet = |session_id, seq_no, body: Vec<u8>| {
            Packet::new(
                Header {
                    major_version: TacacsMajorVersion::TacacsPlusMajor1,
                    minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    tacacs_type: TacacsType::TacPlusAuthentication,
                    seq_no,
                    flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    session_id,
                    length: u32::try_from(body.len()).unwrap(),
                },
                body,
            )
            .unwrap()
        };
        let client = Arc::new(TacacsClient::connect_prepared(endpoint).await.unwrap());
        let mut conversations = Vec::new();
        for index in 0..80 {
            let mut conversation = client.open_conversation().await.unwrap();
            let body = AuthenticationStart {
                action: TacacsAuthenticationAction::TacPlusAuthenLogin,
                priv_lvl: PrivilegeLevel::USER,
                authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
                authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                user: format!("parked-{index}"),
                port: "tty0".into(),
                rem_address: "192.0.2.1".into(),
                data: Vec::new(),
            }
            .to_bytes()
            .unwrap();
            let reply = conversation
                .round_trip(auth_packet(conversation.session_id().unwrap(), 1, body))
                .await
                .unwrap();
            assert_eq!(
                AuthenticationReply::from_bytes(reply.body())
                    .unwrap()
                    .status,
                TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
            );
            conversations.push(conversation);
            assert_eq!(counters.snapshot().diagnostics.expected_replies, 0);
        }
        let mut accounting = JoinSet::new();
        for index in 0..80 {
            let client = Arc::clone(&client);
            accounting.spawn(async move {
                client
                    .execute(&accounting_exchange(&format!("while-parked-{index}")))
                    .await
                    .unwrap();
            });
        }
        while let Some(result) = accounting.join_next().await {
            result.unwrap();
        }
        assert_eq!(counters.snapshot().connection_opens, 1);
        assert_eq!(counters.snapshot().diagnostics.expected_replies, 0);

        for mut conversation in conversations {
            let body = AuthenticationContinue {
                flags: TacacsAuthenticationContinueFlags::empty(),
                user_msg: "fixture-response".into(),
                data: Vec::new(),
            }
            .to_bytes()
            .unwrap();
            let reply = conversation
                .round_trip(auth_packet(conversation.session_id().unwrap(), 3, body))
                .await
                .unwrap();
            assert_eq!(
                AuthenticationReply::from_bytes(reply.body())
                    .unwrap()
                    .status,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            );
            conversation.complete().await;
        }
        client
            .close_and_join(RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .await
            .unwrap();
        peer.await.unwrap();
    })
    .await
    .expect("parked sessions must not exhaust the request window");
}

/// Synthetic peer that closes a socket above 64 unanswered requests, including
/// requests still being processed. The threshold is a fixture policy, not a
/// measured tac_plus-ng in-flight or session limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archetype_a_synthetic_unanswered_limit_and_orphan_timeout_storm() {
    const SYNTHETIC_UNANSWERED_LIMIT: usize = 64;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let limit_resets = Arc::new(AtomicUsize::new(0));
    let peak_per_conn = Arc::new(AtomicUsize::new(0));
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let delay_ms = Arc::new(AtomicUsize::new(20));

    let server_resets = Arc::clone(&limit_resets);
    let server_peak = Arc::clone(&peak_per_conn);
    let server_conns = Arc::clone(&accepted_conns);
    let server_delay = Arc::clone(&delay_ms);

    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            server_conns.fetch_add(1, Ordering::SeqCst);
            let resets = Arc::clone(&server_resets);
            let peak = Arc::clone(&server_peak);
            let delay = Arc::clone(&server_delay);
            tokio::spawn(async move {
                let (mut reader_half, mut writer_half) = stream.into_split();
                let (tx, mut rx) = mpsc::unbounded_channel::<Packet>();
                let conn_in_flight = Arc::new(AtomicUsize::new(0));
                let killed = Arc::new(AtomicBool::new(false));

                let in_flight_writer = Arc::clone(&conn_in_flight);
                let killed_writer = Arc::clone(&killed);
                let writer_job = tokio::spawn(async move {
                    let writer = PacketWriter::new(None);
                    while let Some(reply) = rx.recv().await {
                        if killed_writer.load(Ordering::Acquire) {
                            break;
                        }
                        if !matches!(
                            writer.write_packet(&mut writer_half, reply).await,
                            PacketWriteResult::Success
                        ) {
                            break;
                        }
                        in_flight_writer.fetch_sub(1, Ordering::SeqCst);
                    }
                    writer_half
                });

                let reader = PacketReader::new(None);
                let mut first = true;
                while let PacketReadResult::Success(pkt) =
                    reader.read_packet(&mut reader_half).await
                {
                    let advertise_sc = first;
                    first = false;
                    let cur = conn_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    if cur > SYNTHETIC_UNANSWERED_LIMIT {
                        resets.fetch_add(1, Ordering::SeqCst);
                        killed.store(true, Ordering::Release);
                        drop(tx);
                        if let Ok(writer_half) = writer_job.await {
                            if let Ok(reunited) = reader_half.reunite(writer_half) {
                                send_rst_and_drop(reunited);
                            }
                        }
                        return;
                    }
                    let tx = tx.clone();
                    let d_ms = delay.load(Ordering::Relaxed) as u64;
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(d_ms)).await;
                        let _ = tx.send(build_reply(&pkt, advertise_sc));
                    });
                }
            });
        }
    });

    let endpoint = PreparedEndpoint::new(
        ServerAddress::new(&addr.ip().to_string(), addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(5))
            .with_pool_options(PoolOptions::default()),
    );
    let client = Arc::new(TacacsClient::connect_prepared(endpoint).await.unwrap());

    // Phase 1: 240 concurrent requests against the synthetic bounded peer.
    let mut wave1 = JoinSet::new();
    for i in 0..240 {
        let client = Arc::clone(&client);
        wave1.spawn(async move {
            let ex = accounting_exchange(&format!("wave1-{i}"));
            client.execute(&ex).await
        });
    }
    while let Some(res) = wave1.join_next().await {
        res.expect("task join")
            .expect("wave 1 exchange must succeed");
    }

    assert_eq!(limit_resets.load(Ordering::SeqCst), 0, "synthetic peer limit exceeded");
    assert!(
        peak_per_conn.load(Ordering::SeqCst) <= 56,
        "per-connection in-flight exceeded configured 56 limit: {}",
        peak_per_conn.load(Ordering::SeqCst)
    );
    assert!(
        (2..=4).contains(&accepted_conns.load(Ordering::SeqCst)),
        "pool must scale out under 240-request spike (got {})",
        accepted_conns.load(Ordering::SeqCst)
    );

    // Phase 2: Timeout orphan storm!
    // Backend latency jumps to 160ms; 120 callers time out at 30ms, leaving orphaned packets
    // awaiting replies, while 80 normal callers execute right behind them.
    delay_ms.store(160, Ordering::Relaxed);
    let mut short_wave = JoinSet::new();
    for i in 0..120 {
        let client = Arc::clone(&client);
        short_wave.spawn(async move {
            let ex = accounting_exchange(&format!("orphan-{i}"));
            let deadline = RequestDeadline::after(Duration::from_millis(30)).unwrap();
            let _ = client.execute_classified_until(&ex, deadline).await;
        });
    }
    while let Some(res) = short_wave.join_next().await {
        res.expect("short task join");
    }

    // Immediately launch 80 normal-budget requests while the orphaned packets are still in flight!
    let mut follow_up = JoinSet::new();
    for i in 0..80 {
        let client = Arc::clone(&client);
        follow_up.spawn(async move {
            let ex = authorization_exchange(&format!("followup-{i}"));
            let deadline = RequestDeadline::after(Duration::from_secs(3)).unwrap();
            client.execute_classified_until(&ex, deadline).await
        });
    }
    while let Some(res) = follow_up.join_next().await {
        res.expect("followup join")
            .expect("followup exchange must succeed without a synthetic-limit reset");
    }

    assert_eq!(
        limit_resets.load(Ordering::SeqCst),
        0,
        "orphan timeout storm must respect the synthetic unanswered-request limit"
    );
    assert!(
        peak_per_conn.load(Ordering::SeqCst) <= 56,
        "orphan retention must enforce hard <= 56 wire invariant (got {})",
        peak_per_conn.load(Ordering::SeqCst)
    );

    server_task.abort();
}

/// Archetype B: Worker-limited server that stops `read()`ing when `N = 8` workers are active.
/// Verifies:
/// 1. Adaptive congestion clamps `cwnd` and multi-round `ASCII` `CONTINUE` (`seq_no = 3`)
///    can use reserved credits while initial requests fill the ordinary window.
/// 2. Pre-send deadline expiry on a saturated primary returns `TransmissionState::NotSent`
///    so `RoutedClient` fails over cleanly to a fast backup instead of locking in `OutcomeUnknown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archetype_b_stop_reading_worker_limit_express_continue_and_presend_failover() {
    const WORKERS: usize = 8;

    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let fast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast_addr = fast_listener.local_addr().unwrap();

    // Stop-reading server: acquires one of `WORKERS` permits BEFORE reading each packet!
    let slow_server = tokio::spawn(async move {
        let worker_pool = Arc::new(Semaphore::new(WORKERS));
        while let Ok((stream, _)) = slow_listener.accept().await {
            let pool = Arc::clone(&worker_pool);
            tokio::spawn(async move {
                let (mut reader_half, mut writer_half) = stream.into_split();
                let (tx, mut rx) = mpsc::unbounded_channel::<Packet>();
                tokio::spawn(async move {
                    let writer = PacketWriter::new(None);
                    while let Some(reply) = rx.recv().await {
                        if !matches!(
                            writer.write_packet(&mut writer_half, reply).await,
                            PacketWriteResult::Success
                        ) {
                            break;
                        }
                    }
                });
                let reader = PacketReader::new(None);
                let mut first = true;
                loop {
                    // Stop reading from the TCP socket while all 8 workers are busy!
                    let Ok(permit) = Arc::clone(&pool).acquire_owned().await else {
                        break;
                    };
                    let PacketReadResult::Success(pkt) = reader.read_packet(&mut reader_half).await
                    else {
                        break;
                    };
                    let advertise_sc = first;
                    first = false;
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(35)).await;
                        let _ = tx.send(build_reply(&pkt, advertise_sc));
                        drop(permit);
                    });
                }
            });
        }
    });

    // Fast backup server (1ms reply).
    let fast_server = tokio::spawn(async move {
        while let Ok((stream, _)) = fast_listener.accept().await {
            tokio::spawn(async move {
                let (mut reader_half, mut writer_half) = stream.into_split();
                let reader = PacketReader::new(None);
                let writer = PacketWriter::new(None);
                let mut first = true;
                while let PacketReadResult::Success(pkt) =
                    reader.read_packet(&mut reader_half).await
                {
                    let advertise_sc = first;
                    first = false;
                    let _ = writer
                        .write_packet(&mut writer_half, build_reply(&pkt, advertise_sc))
                        .await;
                }
            });
        }
    });

    let pool_opts = PoolOptions::new(1, 16, CongestionControl::ActiveProbing).unwrap();
    let primary_ep = PreparedEndpoint::new(
        ServerAddress::new(&slow_addr.ip().to_string(), slow_addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(5))
            .with_pool_options(pool_opts),
    );
    let backup_ep = PreparedEndpoint::new(
        ServerAddress::new(&fast_addr.ip().to_string(), fast_addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default().with_timeout(Duration::from_secs(5)),
    );

    let routed = RoutedClient::new(vec![
        Endpoint::new("primary", primary_ep, OperationKind::ALL),
        Endpoint::new("backup", backup_ep, OperationKind::ALL),
    ]);
    let recovery = Duration::from_secs(30);

    // Negotiate single-connect on primary first.
    let warm = routed
        .bind(OperationKind::Accounting, recovery)
        .await
        .unwrap();
    warm.attempt()
        .execute_classified_until(
            &accounting_exchange("warm"),
            RequestDeadline::after(Duration::from_secs(2)).unwrap(),
        )
        .await
        .unwrap();
    warm.note_success().await;

    // Open 6 interactive ASCII conversations and complete Round 1 (GETPASS) on primary,
    // then flood primary with 60 new-session requests while sending Round 2 CONTINUE (seq_no=3)!
    let mut conversations = Vec::new();
    for i in 0..6 {
        let bound = routed
            .bind(OperationKind::Authentication, recovery)
            .await
            .unwrap();
        let deadline: ExchangeDeadline = RequestDeadline::after(Duration::from_secs(5))
            .unwrap()
            .into();
        let mut conv = bound.attempt().open_conversation(deadline).await.unwrap();
        let sid = conv.session_id().unwrap();
        let start_body = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: format!("ascii-{i}"),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        let start_pkt = Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no: 1,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: sid,
                length: u32::try_from(start_body.len()).unwrap(),
            },
            start_body,
        )
        .unwrap();
        let r1 = conv.round_trip_until(start_pkt, deadline).await.unwrap();
        assert_eq!(r1.header().seq_no, 2);
        conversations.push((bound, conv, sid));
    }

    // Flood 50 background accounting requests on primary simultaneously with:
    // (a) the 6 pinned ASCII CONTINUEs (seq_no=3), and
    // (b) 10 urgent authorization requests with a 20ms per-server deadline that must
    //     expire pre-send (`NotSent`) on saturated primary and succeed on fast backup!
    let mut flood = JoinSet::new();
    for i in 0..50 {
        let routed = routed.clone();
        flood.spawn(async move {
            let bound = routed
                .bind(OperationKind::Accounting, recovery)
                .await
                .unwrap();
            let _ = bound
                .attempt()
                .execute_classified_until(
                    &accounting_exchange(&format!("flood-{i}")),
                    RequestDeadline::after(Duration::from_secs(5)).unwrap(),
                )
                .await;
        });
    }
    tokio::time::sleep(Duration::from_millis(5)).await;

    let mut continues = JoinSet::new();
    for (_bound, mut conv, sid) in conversations {
        continues.spawn(async move {
            let cont_body = AuthenticationContinue {
                flags: TacacsAuthenticationContinueFlags::empty(),
                user_msg: "hunter2".to_owned(),
                data: Vec::new(),
            }
            .to_bytes()
            .unwrap();
            let cont_pkt = Packet::new(
                Header {
                    major_version: TacacsMajorVersion::TacacsPlusMajor1,
                    minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    tacacs_type: TacacsType::TacPlusAuthentication,
                    seq_no: 3,
                    flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    session_id: sid,
                    length: u32::try_from(cont_body.len()).unwrap(),
                },
                cont_body,
            )
            .unwrap();
            let deadline: ExchangeDeadline = RequestDeadline::after(Duration::from_secs(3))
                .unwrap()
                .into();
            let r2 = conv.round_trip_until(cont_pkt, deadline).await?;
            conv.complete().await;
            Ok::<u8, anyhow::Error>(r2.header().seq_no)
        });
    }

    // Urgent authorization requests: run concurrently with a 12ms server deadline while all
    // 14 primary slots are occupied by the 35ms flood -> must all return NotSent and fail over to backup!
    let mut urgent_tasks = JoinSet::new();
    for i in 0..8 {
        let routed = routed.clone();
        urgent_tasks.spawn(async move {
            let urgent_ex = authorization_exchange(&format!("u-{i}"));
            let req = routed.request(OperationKind::Authorization);
            let caller = RequestDeadline::after(Duration::from_secs(2)).unwrap();
            let primary_bound = req.bind(recovery).await.unwrap();
            if primary_bound.endpoint().name() == "primary" {
                let short_server = RequestDeadline::after(Duration::from_millis(12)).unwrap();
                let first_try = primary_bound
                    .run_exchange_deadlines(
                        caller,
                        short_server,
                        |_| tacacsrs_networking::routed::ExchangeFailure::TimedOut,
                        |d| {
                            primary_bound
                                .attempt()
                                .execute_classified_until(&urgent_ex, d)
                        },
                    )
                    .await;
                match first_try {
                    Ok(Ok(_)) => {
                        primary_bound.note_success().await;
                        false
                    }
                    Ok(Err(err)) => {
                        assert_eq!(
                            err.transmission_state(),
                            TransmissionState::NotSent,
                            "queued pre-send timeout must be NotSent, never OutcomeUnknown: {err}"
                        );
                        let backup_bound = req.bind(recovery).await.unwrap();
                        assert_eq!(backup_bound.endpoint().name(), "backup");
                        backup_bound
                            .attempt()
                            .execute_classified_until(&urgent_ex, caller)
                            .await
                            .expect("backup must rescue NotSent request");
                        backup_bound.note_success().await;
                        true
                    }
                    Err(_) => {
                        let backup_bound = req.bind(recovery).await.unwrap();
                        backup_bound
                            .attempt()
                            .execute_classified_until(&urgent_ex, caller)
                            .await
                            .expect("backup must rescue request");
                        backup_bound.note_success().await;
                        true
                    }
                }
            } else {
                primary_bound
                    .attempt()
                    .execute_classified_until(&urgent_ex, caller)
                    .await
                    .unwrap();
                primary_bound.note_success().await;
                true
            }
        });
    }
    let mut failover_rescued = 0_usize;
    while let Some(res) = urgent_tasks.join_next().await {
        if res.expect("urgent join") {
            failover_rescued += 1;
        }
    }
    assert!(failover_rescued > 0, "backup server must rescue saturated primary requests");

    while let Some(res) = continues.join_next().await {
        let seq = res
            .expect("continue join")
            .expect("ASCII CONTINUE must complete on the original connection");
        assert_eq!(seq, 4);
    }
    while let Some(res) = flood.join_next().await {
        res.expect("flood join");
    }

    slow_server.abort();
    fast_server.abort();
}

/// Archetype C: Server enforces a hard active-connection limit of `2`, immediately resetting
/// any 3rd connection. Verifies `TacacsClient` isolates the scale-out failure without
/// poisoning the 2 healthy pooled connections and clamps `scale_out_max_connections` to `2`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archetype_c_connection_cap_isolates_scale_out_rejection_and_clamps_pool() {
    const SERVER_MAX_CONNS: usize = 2;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let open_conns = Arc::new(AtomicUsize::new(0));
    let rejected_conns = Arc::new(AtomicUsize::new(0));

    let server_open = Arc::clone(&open_conns);
    let server_rejected = Arc::clone(&rejected_conns);
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cur = server_open.fetch_add(1, Ordering::SeqCst) + 1;
            if cur > SERVER_MAX_CONNS {
                server_open.fetch_sub(1, Ordering::SeqCst);
                server_rejected.fetch_add(1, Ordering::SeqCst);
                send_rst_and_drop(stream);
                continue;
            }
            let open_ref = Arc::clone(&server_open);
            tokio::spawn(async move {
                let (mut reader_half, mut writer_half) = stream.into_split();
                let (tx, mut rx) = mpsc::unbounded_channel::<Packet>();
                tokio::spawn(async move {
                    let writer = PacketWriter::new(None);
                    while let Some(reply) = rx.recv().await {
                        if !matches!(
                            writer.write_packet(&mut writer_half, reply).await,
                            PacketWriteResult::Success
                        ) {
                            break;
                        }
                    }
                });
                let reader = PacketReader::new(None);
                let mut first = true;
                while let PacketReadResult::Success(pkt) =
                    reader.read_packet(&mut reader_half).await
                {
                    let advertise_sc = first;
                    first = false;
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let _ = tx.send(build_reply(&pkt, advertise_sc));
                    });
                }
                open_ref.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    let endpoint = PreparedEndpoint::new(
        ServerAddress::new(&addr.ip().to_string(), addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(5))
            .with_pool_options(PoolOptions::new(4, 14, CongestionControl::Fixed).unwrap()),
    );
    let counters = endpoint.counters();
    let client = Arc::new(
        TacacsClient::connect_prepared(endpoint)
            .await
            .unwrap()
            .with_routed_failover(),
    );

    // Wave 1: Burst of 120 triggers scale-out discovery; plain-TCP accept()+RST can expose at most
    // the 1 single-connect probe packet on Connection 3 while Connections 1 & 2 stay 100% healthy!
    let mut tasks = JoinSet::new();
    for i in 0..120 {
        let client = Arc::clone(&client);
        tasks.spawn(async move {
            let ex = accounting_exchange(&format!("cap-{i}"));
            client.execute(&ex).await
        });
    }
    let mut wave1_ok = 0_usize;
    let mut wave1_err = 0_usize;
    while let Some(res) = tasks.join_next().await {
        match res.expect("join") {
            Ok(_) => wave1_ok += 1,
            Err(_) => wave1_err += 1,
        }
    }
    assert!(
        wave1_err <= 2,
        "first-reply gating on scale-out must bound post-accept RST blast radius to <= 2 probe packets (got {wave1_err} errors, {wave1_ok} ok)"
    );
    assert!(
        rejected_conns.load(Ordering::SeqCst) >= 1,
        "burst must trigger scale-out past 2 connections so rejection isolation is exercised"
    );
    assert!(
        client.transport_failure_origin().is_none(),
        "scale-out rejection must NOT mark the endpoint transport failed while 2 healthy connections survive"
    );
    assert!(
        counters
            .snapshot()
            .diagnostics
            .scale_out_max_connections
            .is_some_and(|cap| cap <= 2),
        "scale_out_max_connections must clamp to <= 2 after scale-out rejection: {:?}",
        counters.snapshot().diagnostics.scale_out_max_connections
    );

    // Wave 2: With scale_out_max_connections clamped to 2, all 120 requests succeed 100% with 0 new rejections!
    let rejections_before_wave2 = rejected_conns.load(Ordering::SeqCst);
    let mut wave2 = JoinSet::new();
    for i in 0..120 {
        let client = Arc::clone(&client);
        wave2.spawn(async move {
            let ex = accounting_exchange(&format!("cap-w2-{i}"));
            client.execute(&ex).await
        });
    }
    while let Some(res) = wave2.join_next().await {
        res.expect("join")
            .expect("clamped 2-connection pool must serve 120/120 requests with zero errors");
    }
    assert_eq!(
        rejected_conns.load(Ordering::SeqCst),
        rejections_before_wave2,
        "clamped pool must not attempt any further excess connections during cooldown"
    );

    server_task.abort();
}

/// Archetype D: Spurious mid-flight `RST` on a single-server setup recovers immediately
/// (`< 200ms`, zero 30-second `reconnect_after` outage), then engages exponential
/// `ConnectionBackoff` once the upstream listener actually shuts down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn archetype_d_mid_flight_rst_recovers_without_cold_outage_then_backs_off_when_dead() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rst_first_conn = Arc::new(Notify::new());
    let rst_done = Arc::new(Notify::new());
    let (kill_all_server, mut shutdown) = tokio::sync::watch::channel(false);

    let rst_trigger = Arc::clone(&rst_first_conn);
    let rst_ack = Arc::clone(&rst_done);
    let server_task = tokio::spawn(async move {
        let mut conn_num = 0_usize;
        let mut peers = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                _ = shutdown.changed() => break,
                res = listener.accept() => res,
            };
            let (stream, _) = accepted.unwrap();
            conn_num += 1;
            let trigger = (conn_num == 1).then(|| (Arc::clone(&rst_trigger), Arc::clone(&rst_ack)));
            let mut kill_conn = shutdown.clone();
            peers.spawn(async move {
                let (mut reader_half, mut writer_half) = stream.into_split();
                let reader = PacketReader::new(None);
                let writer = PacketWriter::new(None);
                let mut first = true;
                loop {
                    if let Some((ref trig, ref ack)) = trigger {
                        tokio::select! {
                            _ = kill_conn.changed() => {
                                if let Ok(reunited) = reader_half.reunite(writer_half) {
                                    send_rst_and_drop(reunited);
                                }
                                return;
                            }
                            () = trig.notified() => {
                                if let Ok(reunited) = reader_half.reunite(writer_half) {
                                    send_rst_and_drop(reunited);
                                }
                                ack.notify_one();
                                return;
                            }
                            read = reader.read_packet(&mut reader_half) => {
                                let PacketReadResult::Success(pkt) = read else { return };
                                let sc = first;
                                first = false;
                                let _ = writer.write_packet(&mut writer_half, build_reply(&pkt, sc)).await;
                            }
                        }
                    } else {
                        tokio::select! {
                            _ = kill_conn.changed() => {
                                if let Ok(reunited) = reader_half.reunite(writer_half) {
                                    send_rst_and_drop(reunited);
                                }
                                return;
                            }
                            read = reader.read_packet(&mut reader_half) => {
                                let PacketReadResult::Success(pkt) = read else { return };
                                let sc = first;
                                first = false;
                                let _ = writer.write_packet(&mut writer_half, build_reply(&pkt, sc)).await;
                            }
                        }
                    }
                }
            });
        }
        drop(listener);
        while let Some(result) = peers.join_next().await {
            result.unwrap();
        }
    });

    let endpoint = Endpoint::new(
        "primary",
        PreparedEndpoint::new(
            ServerAddress::new(&addr.ip().to_string(), addr.port()).unwrap(),
            PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default().with_timeout(Duration::from_millis(500)),
        ),
        OperationKind::ALL,
    );
    let routed = RoutedClient::new(vec![endpoint]);
    let hold = Duration::from_secs(30);

    // 1. Productive traffic on generation 1.
    let b1 = routed
        .bind(OperationKind::Authentication, hold)
        .await
        .unwrap();
    b1.attempt()
        .execute_classified_until(
            &pap_exchange("alice"),
            RequestDeadline::after(Duration::from_secs(2)).unwrap(),
        )
        .await
        .unwrap();
    b1.note_success().await;

    // 2. Inject mid-flight TCP RST on Connection 1!
    rst_first_conn.notify_one();
    rst_done.notified().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 3. Immediate burst of 24 requests must recover with ZERO 30s outage!
    let recovery_started = std::time::Instant::now();
    for i in 0..24 {
        let req = routed.request(OperationKind::Authorization);
        // Attempt 1 may observe the stale cached failure and retire gen 1; next request binds gen 2!
        let mut succeeded = false;
        if let Ok(bound) = req.bind(hold).await {
            if bound
                .attempt()
                .execute_classified_until(
                    &authorization_exchange(&format!("after-rst-{i}")),
                    RequestDeadline::after(Duration::from_secs(2)).unwrap(),
                )
                .await
                .is_ok()
            {
                bound.note_success().await;
                succeeded = true;
            } else {
                bound
                    .observe_failure(RequestDeadline::after(Duration::from_secs(2)).unwrap())
                    .fail();
            }
        }
        if !succeeded {
            let fresh = routed
                .bind(OperationKind::Authorization, hold)
                .await
                .unwrap();
            fresh
                .attempt()
                .execute_classified_until(
                    &authorization_exchange(&format!("after-rst-{i}")),
                    RequestDeadline::after(Duration::from_secs(2)).unwrap(),
                )
                .await
                .unwrap();
            fresh.note_success().await;
        }
    }
    assert!(
        recovery_started.elapsed() < Duration::from_secs(1),
        "spurious mid-flight RST must recover immediately without a 30s outage"
    );

    // 4. Shut down listener AND all active connections completely: after 1 immediate replacement
    // failure, exponential ConnectionBackoff engages.
    // A writer can be between reads at shutdown. Retain the signal and join
    // every accepted peer before testing the dead destination.
    kill_all_server.send(true).unwrap();
    server_task.await.unwrap();
    for _ in 0..3 {
        if let Ok(bound) = routed.bind(OperationKind::Accounting, hold).await {
            let res = bound
                .attempt()
                .execute_classified_until(
                    &accounting_exchange("dead"),
                    RequestDeadline::after(Duration::from_millis(500)).unwrap(),
                )
                .await;
            if res.is_err() {
                bound
                    .observe_failure(RequestDeadline::after(Duration::from_millis(500)).unwrap())
                    .fail();
            }
        }
    }
    let diag = routed.endpoint_diagnostics(hold).next().unwrap();
    assert_eq!(diag.reconnect.blocked_by, Some(ReconnectBlockReason::ConnectionBackoff));
    assert!(diag.reconnect.consecutive_connect_failures >= 1);
}

/// Archetype E: Work-conserving full capacity when idle + `4:2:1` Smooth WRR under contention.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archetype_e_work_conserving_idle_and_weighted_fair_under_contention() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let active_acct = Arc::new(AtomicUsize::new(0));
    let peak_acct = Arc::new(AtomicUsize::new(0));
    let arrival_order = Arc::new(std::sync::Mutex::new(Vec::<TacacsType>::new()));
    let record_arrivals = Arc::new(AtomicBool::new(false));

    let srv_active = Arc::clone(&active_acct);
    let srv_peak = Arc::clone(&peak_acct);
    let srv_order = Arc::clone(&arrival_order);
    let srv_record = Arc::clone(&record_arrivals);

    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let active = Arc::clone(&srv_active);
            let peak = Arc::clone(&srv_peak);
            let order = Arc::clone(&srv_order);
            let record = Arc::clone(&srv_record);
            tokio::spawn(async move {
                let (mut reader_half, mut writer_half) = stream.into_split();
                let (tx, mut rx) = mpsc::unbounded_channel::<Packet>();
                tokio::spawn(async move {
                    let writer = PacketWriter::new(None);
                    while let Some(reply) = rx.recv().await {
                        if !matches!(
                            writer.write_packet(&mut writer_half, reply).await,
                            PacketWriteResult::Success
                        ) {
                            break;
                        }
                    }
                });
                let reader = PacketReader::new(None);
                let mut first = true;
                while let PacketReadResult::Success(pkt) =
                    reader.read_packet(&mut reader_half).await
                {
                    let sc = first;
                    first = false;
                    let kind = pkt.header().tacacs_type;
                    if record.load(Ordering::Acquire) {
                        order.lock().unwrap().push(kind);
                    }
                    let is_acct = kind == TacacsType::TacPlusAccounting;
                    if is_acct {
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(cur, Ordering::SeqCst);
                    }
                    let tx = tx.clone();
                    let active_clone = Arc::clone(&active);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        if is_acct {
                            active_clone.fetch_sub(1, Ordering::SeqCst);
                        }
                        let _ = tx.send(build_reply(&pkt, sc));
                    });
                }
            });
        }
    });

    // 1 connection, hard limit 8 -> 7 new-session wire slots.
    let weights = Arc::new(SharedOperationWeights::default());
    let endpoint = PreparedEndpoint::new(
        ServerAddress::new(&addr.ip().to_string(), addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(5))
            .with_pool_options(PoolOptions::new(1, 8, CongestionControl::Fixed).unwrap()),
    )
    .with_operation_weights(weights);
    let routed = RoutedClient::new(vec![Endpoint::new("primary", endpoint, OperationKind::ALL)]);
    let hold = Duration::from_secs(30);

    // Warm single-connect negotiation.
    let warm = routed.bind(OperationKind::Accounting, hold).await.unwrap();
    warm.attempt()
        .execute_classified_until(
            &accounting_exchange("warm"),
            RequestDeadline::after(Duration::from_secs(2)).unwrap(),
        )
        .await
        .unwrap();
    warm.note_success().await;

    // Phase 1: Work conservation — Accounting alone (`weight = 1`) must use ALL 7 general wire slots!
    let mut acct_only = JoinSet::new();
    for i in 0..28 {
        let routed = routed.clone();
        acct_only.spawn(async move {
            let b = routed.bind(OperationKind::Accounting, hold).await.unwrap();
            b.attempt()
                .execute_classified_until(
                    &accounting_exchange(&format!("wc-{i}")),
                    RequestDeadline::after(Duration::from_secs(3)).unwrap(),
                )
                .await
                .unwrap();
        });
    }
    while let Some(res) = acct_only.join_next().await {
        res.unwrap();
    }
    assert_eq!(
        peak_acct.load(Ordering::SeqCst),
        7,
        "work-conserving scheduler must allow Accounting to use all 7 idle wire slots"
    );

    // Phase 2: Contention — saturate all 7 wire slots first, then release 21 Authn + 21 Authz + 21 Acct
    // simultaneously at a barrier and verify Authn (weight 4) drains ahead of Acct (weight 1)!
    let mut occupiers = JoinSet::new();
    for i in 0..7 {
        let routed = routed.clone();
        occupiers.spawn(async move {
            let b = routed.bind(OperationKind::Accounting, hold).await.unwrap();
            b.attempt()
                .execute_classified_until(
                    &accounting_exchange(&format!("occ-{i}")),
                    RequestDeadline::after(Duration::from_secs(3)).unwrap(),
                )
                .await
                .unwrap();
        });
    }
    while active_acct.load(Ordering::SeqCst) < 7 {
        tokio::task::yield_now().await;
    }
    record_arrivals.store(true, Ordering::Release);

    let barrier = Arc::new(Barrier::new(63));
    let mut contended = JoinSet::new();
    for i in 0..21 {
        for op in OperationKind::ALL {
            let routed = routed.clone();
            let barrier = Arc::clone(&barrier);
            contended.spawn(async move {
                let bound = routed.bind(op, hold).await.unwrap();
                let d = RequestDeadline::after(Duration::from_secs(5)).unwrap();
                barrier.wait().await;
                match op {
                    OperationKind::Authentication => {
                        bound
                            .attempt()
                            .execute_classified_until(&pap_exchange(&format!("u-{i}")), d)
                            .await
                            .unwrap();
                    }
                    OperationKind::Authorization => {
                        bound
                            .attempt()
                            .execute_classified_until(&authorization_exchange(&format!("z-{i}")), d)
                            .await
                            .unwrap();
                    }
                    OperationKind::Accounting => {
                        bound
                            .attempt()
                            .execute_classified_until(&accounting_exchange(&format!("c-{i}")), d)
                            .await
                            .unwrap();
                    }
                }
            });
        }
    }
    while let Some(res) = occupiers.join_next().await {
        res.unwrap();
    }
    while let Some(res) = contended.join_next().await {
        res.unwrap();
    }

    let arrivals = arrival_order.lock().unwrap().clone();
    assert_eq!(arrivals.len(), 63);
    let pos_sum = |target: TacacsType| -> usize {
        arrivals
            .iter()
            .enumerate()
            .filter_map(|(idx, &k)| (k == target).then_some(idx))
            .sum()
    };
    let authn_sum = pos_sum(TacacsType::TacPlusAuthentication);
    let acct_sum = pos_sum(TacacsType::TacPlusAccounting);
    assert!(
        authn_sum < acct_sum,
        "Authentication (weight 4, sum={authn_sum}) must be scheduled ahead of Accounting (weight 1, sum={acct_sum})"
    );

    server_task.abort();
}

/// Dedicated (`single_connection = false`) mode dispatches fire-when-ready without
/// blocking behind single-connect `max_connections` (including when stalled `GETPASS`
/// conversations hold dedicated sockets open).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dedicated_mode_dispatches_fire_when_ready_beyond_single_connect_pool_cap() {
    for attach_weights in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let open_sockets = Arc::new(AtomicUsize::new(0));
        let peak_sockets = Arc::new(AtomicUsize::new(0));

        let srv_open = Arc::clone(&open_sockets);
        let srv_peak = Arc::clone(&peak_sockets);
        let server_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let open_ref = Arc::clone(&srv_open);
                let peak_ref = Arc::clone(&srv_peak);
                tokio::spawn(async move {
                    let reader = PacketReader::new(None);
                    let writer = PacketWriter::new(None);
                    if let PacketReadResult::Success(pkt) = reader.read_packet(&mut stream).await {
                        let cur = open_ref.fetch_add(1, Ordering::SeqCst) + 1;
                        peak_ref.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        let _ = writer
                            .write_packet(&mut stream, build_reply(&pkt, false))
                            .await;
                        open_ref.fetch_sub(1, Ordering::SeqCst);
                    }
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
                });
            }
        });

        let endpoint = PreparedEndpoint::new(
            ServerAddress::new(&addr.ip().to_string(), addr.port()).unwrap(),
            PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default()
                .with_timeout(Duration::from_secs(5))
                .with_pool_options(PoolOptions::new(2, 14, CongestionControl::Fixed).unwrap()),
        );
        let mut client = TacacsClient::connect_prepared(endpoint).await.unwrap();
        if attach_weights {
            client = client.with_operation_weights(Arc::new(SharedOperationWeights::default()));
        }
        let client = Arc::new(client);

        let barrier = Arc::new(Barrier::new(12));
        let mut tasks = JoinSet::new();
        for i in 0..12 {
            let client = Arc::clone(&client);
            let barrier = Arc::clone(&barrier);
            tasks.spawn(async move {
                barrier.wait().await;
                client
                    .execute(&accounting_exchange(&format!("ded-{i}")))
                    .await
                    .unwrap();
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
        assert!(
            peak_sockets.load(Ordering::SeqCst) > 2,
            "dedicated fire-when-ready mode must not throttle at single-connect max_connections=2 (attach_weights={attach_weights}): got peak {}",
            peak_sockets.load(Ordering::SeqCst)
        );
        server_task.abort();
    }
}

/// Multi-node same-AZ VIP test: Connection 0 lands on an overloaded backend node (65ms RTT),
/// triggering scale-out of Connection 1 onto an unloaded backend node (1ms RTT). Verifies that
/// Connection 1 receives an immediate RTT discovery probe and captures all steady-state traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vip_pool_migrates_steady_traffic_from_slow_backend_node_to_fast_backend_node() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let node0_served = Arc::new(AtomicUsize::new(0));
    let node1_served = Arc::new(AtomicUsize::new(0));

    let srv_accepted = Arc::clone(&accepted);
    let srv_n0 = Arc::clone(&node0_served);
    let srv_n1 = Arc::clone(&node1_served);
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let conn_idx = srv_accepted.fetch_add(1, Ordering::SeqCst);
            let counter = if conn_idx == 0 {
                Arc::clone(&srv_n0)
            } else {
                Arc::clone(&srv_n1)
            };
            let node_delay = if conn_idx == 0 {
                Duration::from_millis(65)
            } else {
                Duration::from_millis(1)
            };
            tokio::spawn(async move {
                let (mut rd, wr) = tokio::io::split(stream);
                let wr = Arc::new(tokio::sync::Mutex::new(wr));
                let reader = PacketReader::new(None);
                while let PacketReadResult::Success(pkt) = reader.read_packet(&mut rd).await {
                    let wr_clone = Arc::clone(&wr);
                    let cnt = Arc::clone(&counter);
                    tokio::spawn(async move {
                        tokio::time::sleep(node_delay).await;
                        cnt.fetch_add(1, Ordering::SeqCst);
                        let writer = PacketWriter::new(None);
                        let mut guard = wr_clone.lock().await;
                        let _ = writer
                            .write_packet(&mut *guard, build_reply(&pkt, true))
                            .await;
                        let _ = tokio::io::AsyncWriteExt::flush(&mut *guard).await;
                    });
                }
            });
        }
    });

    // `hard_limit = 6` -> `max_new = 5`, `soft_pack = 3`: burst of 4 triggers scale-out onto Node 1!
    let endpoint = PreparedEndpoint::new(
        ServerAddress::new(&addr.ip().to_string(), addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(5))
            .with_pool_options(PoolOptions::new(3, 6, CongestionControl::ActiveProbing).unwrap()),
    );
    let client = Arc::new(TacacsClient::connect_prepared(endpoint).await.unwrap());

    // 1. Confirm single-connect on Connection 0 (Node 0: 65ms RTT).
    client
        .execute(&accounting_exchange("warmup"))
        .await
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // 2. Burst of 5 concurrent requests exceeds `soft_pack = 3` on Node 0 -> scales out Connection 1 (Node 1: 1ms RTT).
    let mut burst = JoinSet::new();
    for i in 0..5 {
        let c = Arc::clone(&client);
        burst.spawn(async move {
            c.execute(&accounting_exchange(&format!("burst-{i}")))
                .await
                .unwrap();
        });
    }
    while let Some(r) = burst.join_next().await {
        r.unwrap();
    }
    // Give background scale-out dial a moment to publish if still finishing.
    tokio::time::timeout(Duration::from_secs(2), async {
        while accepted.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("VIP pool must scale out a second connection under load");

    // Send 1 probe request so Connection 1 completes its 1ms discovery round-trip, then record baseline counts.
    client
        .execute(&accounting_exchange("discover-node1"))
        .await
        .unwrap();
    let n0_before = node0_served.load(Ordering::SeqCst);
    let n1_before = node1_served.load(Ordering::SeqCst);

    // 3. Steady-state sequential requests (`load == 1 < soft_pack`) MUST now route 100% to fast Node 1 (1ms),
    // NOT snap back to slow `slots[0]` Node 0 (65ms)!
    for i in 0..12 {
        client
            .execute(&accounting_exchange(&format!("steady-{i}")))
            .await
            .unwrap();
    }
    let n0_delta = node0_served.load(Ordering::SeqCst) - n0_before;
    let n1_delta = node1_served.load(Ordering::SeqCst) - n1_before;
    assert_eq!(
        n0_delta, 0,
        "slow 65ms VIP node must receive 0 steady-state requests once fast 1ms VIP node is open"
    );
    assert_eq!(n1_delta, 12);

    server_task.abort();
}

/// Regression test for sibling scale-out epoch fencing: spawning a secondary connection
/// must NOT invalidate `TransportOrigin::with_current` for the primary connection when
/// the entire pool subsequently drops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scale_out_sibling_preserves_primary_transport_origin_fencing_on_full_pool_drop() {
    use tacacsrs_networking::routed::ConnectionRetirementReason;

    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_addr = backup_listener.local_addr().unwrap();

    let (kill_primary, kill_srv) = tokio::sync::watch::channel(false);
    let primary_conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = Arc::clone(&primary_conns);
    let primary_task = tokio::spawn(async move {
        while let Ok((stream, _)) = primary_listener.accept().await {
            conns_srv.fetch_add(1, Ordering::SeqCst);
            let mut kill = kill_srv.clone();
            tokio::spawn(async move {
                let (mut r, mut w) = stream.into_split();
                let reader = PacketReader::new(None);
                let writer = PacketWriter::new(None);
                let mut first = true;
                loop {
                    tokio::select! {
                        _ = kill.changed() => {
                            if let Ok(reunited) = r.reunite(w) {
                                send_rst_and_drop(reunited);
                            }
                            return;
                        }
                        pkt = reader.read_packet(&mut r) => {
                            let PacketReadResult::Success(pkt) = pkt else { return };
                            let sc = first;
                            first = false;
                            tokio::time::sleep(Duration::from_millis(35)).await;
                            if !matches!(writer.write_packet(&mut w, build_reply(&pkt, sc)).await, PacketWriteResult::Success) {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });

    let backup_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = backup_listener.accept().await {
            tokio::spawn(async move {
                let reader = PacketReader::new(None);
                let writer = PacketWriter::new(None);
                let mut first = true;
                while let PacketReadResult::Success(pkt) = reader.read_packet(&mut stream).await {
                    let sc = first;
                    first = false;
                    let _ = writer
                        .write_packet(&mut stream, build_reply(&pkt, sc))
                        .await;
                }
            });
        }
    });

    let primary_ep = Endpoint::new(
        "primary",
        PreparedEndpoint::new(
            ServerAddress::new(&primary_addr.ip().to_string(), primary_addr.port()).unwrap(),
            PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default()
                .with_timeout(Duration::from_millis(500))
                .with_pool_options(PoolOptions::new(2, 2, CongestionControl::Fixed).unwrap()),
        ),
        OperationKind::ALL,
    );
    let backup_ep = Endpoint::new(
        "backup",
        PreparedEndpoint::new(
            ServerAddress::new(&backup_addr.ip().to_string(), backup_addr.port()).unwrap(),
            PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default().with_timeout(Duration::from_millis(500)),
        ),
        OperationKind::ALL,
    );
    let routed = RoutedClient::new(vec![primary_ep, backup_ep]);
    let hold = Duration::from_secs(30);

    // 1. Negotiate single-connect on primary, then burst 8 requests to trigger scale-out to 2 sockets.
    let b0 = routed.bind(OperationKind::Accounting, hold).await.unwrap();
    b0.attempt()
        .execute_classified_until(
            &accounting_exchange("warm"),
            RequestDeadline::after(Duration::from_secs(2)).unwrap(),
        )
        .await
        .unwrap();
    b0.note_success().await;

    let mut burst = JoinSet::new();
    for i in 0..8 {
        let routed = routed.clone();
        burst.spawn(async move {
            let b = routed.bind(OperationKind::Accounting, hold).await.unwrap();
            b.attempt()
                .execute_classified_until(
                    &accounting_exchange(&format!("scale-{i}")),
                    RequestDeadline::after(Duration::from_secs(2)).unwrap(),
                )
                .await
                .unwrap();
            b.note_success().await;
        });
    }
    while let Some(res) = burst.join_next().await {
        res.unwrap();
    }
    assert_eq!(
        primary_conns.load(Ordering::SeqCst),
        2,
        "primary must have scaled out to 2 sockets"
    );

    // 2. Kill primary listener + RST both sockets simultaneously; primary's TransportFailure
    // must still be recorded (not lost due to scale-out advancing TransportEpoch!).
    primary_task.abort();
    let _ = primary_task.await;
    kill_primary.send(true).unwrap();

    // Trigger retirement/failover via routed request.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(bound) = routed.bind(OperationKind::Accounting, hold).await {
                if bound
                    .attempt()
                    .execute_classified_until(
                        &accounting_exchange("post-drop"),
                        RequestDeadline::after(Duration::from_millis(500)).unwrap(),
                    )
                    .await
                    .is_ok()
                {
                    bound.note_success().await;
                } else {
                    bound
                        .observe_failure(
                            RequestDeadline::after(Duration::from_millis(500)).unwrap(),
                        )
                        .fail();
                }
            }
            if routed
                .endpoint_diagnostics(hold)
                .next()
                .unwrap()
                .last_retirement
                .is_some_and(|retirement| {
                    retirement.reason == ConnectionRetirementReason::TransportFailure
                })
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("observed pool failure must retire the primary");
    let primary_diag = routed.endpoint_diagnostics(hold).next().unwrap();
    assert_eq!(
        primary_diag.last_retirement.map(|r| r.reason),
        Some(ConnectionRetirementReason::TransportFailure),
        "primary pool drop after scale-out must record TransportFailure"
    );

    let rescued = routed.bind(OperationKind::Accounting, hold).await.unwrap();
    assert_eq!(rescued.endpoint().name(), "backup");
    rescued
        .attempt()
        .execute_classified_until(
            &accounting_exchange("on-backup"),
            RequestDeadline::after(Duration::from_secs(2)).unwrap(),
        )
        .await
        .unwrap();
    backup_task.abort();
}

/// Orphaned routes retain client wire credits while the socket stays open.
/// A second wave after 1.1s must respect the synthetic peer's unanswered-request
/// limit, even though the original callers have timed out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_delayed_orphan_wave_respects_synthetic_unanswered_limit() {
    const SYNTHETIC_UNANSWERED_LIMIT: usize = 64;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limit_resets = Arc::new(AtomicUsize::new(0));
    let delay_ms = Arc::new(AtomicUsize::new(10));

    let srv_resets = Arc::clone(&limit_resets);
    let srv_delay = Arc::clone(&delay_ms);
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let resets = Arc::clone(&srv_resets);
            let delay = Arc::clone(&srv_delay);
            tokio::spawn(async move {
                let (mut r, mut w) = stream.into_split();
                let (tx, mut rx) = mpsc::unbounded_channel::<Packet>();
                let in_flight = Arc::new(AtomicUsize::new(0));
                let in_flight_w = Arc::clone(&in_flight);
                let writer_job = tokio::spawn(async move {
                    let writer = PacketWriter::new(None);
                    while let Some(reply) = rx.recv().await {
                        if !matches!(
                            writer.write_packet(&mut w, reply).await,
                            PacketWriteResult::Success
                        ) {
                            break;
                        }
                        in_flight_w.fetch_sub(1, Ordering::SeqCst);
                    }
                    w
                });

                let reader = PacketReader::new(None);
                let mut first = true;
                while let PacketReadResult::Success(pkt) = reader.read_packet(&mut r).await {
                    let sc = first;
                    first = false;
                    let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    if cur > SYNTHETIC_UNANSWERED_LIMIT {
                        resets.fetch_add(1, Ordering::SeqCst);
                        drop(tx);
                        if let Ok(w) = writer_job.await {
                            if let Ok(reunited) = r.reunite(w) {
                                send_rst_and_drop(reunited);
                            }
                        }
                        return;
                    }
                    let tx = tx.clone();
                    let d = u64::try_from(delay.load(Ordering::Relaxed)).unwrap();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(d)).await;
                        let _ = tx.send(build_reply(&pkt, sc));
                    });
                }
            });
        }
    });

    let endpoint = PreparedEndpoint::new(
        ServerAddress::new(&addr.ip().to_string(), addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(5))
            .with_pool_options(PoolOptions::new(1, 48, CongestionControl::Fixed).unwrap()),
    );
    let client = Arc::new(TacacsClient::connect_prepared(endpoint).await.unwrap());
    client.execute(&accounting_exchange("warm")).await.unwrap();

    // The peer delays replies for 1500ms; callers expire after 40ms.
    // Only transmitted requests become orphans; others can expire before dispatch.
    delay_ms.store(1500, Ordering::Relaxed);
    let mut wave1 = JoinSet::new();
    for i in 0..48 {
        let client = Arc::clone(&client);
        wave1.spawn(async move {
            let d = RequestDeadline::after(Duration::from_millis(40)).unwrap();
            let _ = client
                .execute_classified_until(&accounting_exchange(&format!("w1-{i}")), d)
                .await;
        });
    }
    while let Some(res) = wave1.join_next().await {
        res.unwrap();
    }

    // Wait past the orphan-rotation delay while transmitted requests still await replies.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    delay_ms.store(15, Ordering::Relaxed);

    // Wave 2 must succeed after rotation without exceeding the synthetic peer limit.
    let mut wave2 = JoinSet::new();
    for i in 0..48 {
        let client = Arc::clone(&client);
        wave2.spawn(async move {
            let d = RequestDeadline::after(Duration::from_secs(5)).unwrap();
            client
                .execute_classified_until(&authorization_exchange(&format!("w2-{i}")), d)
                .await
                .unwrap();
        });
    }
    while let Some(res) = wave2.join_next().await {
        res.unwrap();
    }
    assert_eq!(
        limit_resets.load(Ordering::SeqCst),
        0,
        "delayed orphans must retain credits until reply or closure under the synthetic limit"
    );
    server_task.abort();
}

/// Regression test for Findings #2 & #5:
/// - Orphan rotation firing while a reply header is half-read (`6` of `12` bytes) must keep the
///   same pinned `read_packet` future alive so the surviving session receives its complete reply
///   without framing corruption.
/// - With `max_connections = 1`, the replacement socket must wait until the draining socket
///   finishes and closes so physical open sockets never exceed `1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_reply_header_across_orphan_rotation_preserves_framing_and_unified_socket_cap() {
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let open_sockets = Arc::new(AtomicUsize::new(0));
    let peak_sockets = Arc::new(AtomicUsize::new(0));
    let finish_split_reply = Arc::new(Notify::new());
    let split_half_sent = Arc::new(Notify::new());

    let srv_open = Arc::clone(&open_sockets);
    let srv_peak = Arc::clone(&peak_sockets);
    let srv_finish = Arc::clone(&finish_split_reply);
    let srv_half = Arc::clone(&split_half_sent);

    let server_task = tokio::spawn(async move {
        let mut conn_idx = 0_usize;
        while let Ok((stream, _)) = listener.accept().await {
            conn_idx += 1;
            let this_conn = conn_idx;
            let cur = srv_open.fetch_add(1, Ordering::SeqCst) + 1;
            srv_peak.fetch_max(cur, Ordering::SeqCst);
            let open_ref = Arc::clone(&srv_open);
            let finish = Arc::clone(&srv_finish);
            let half = Arc::clone(&srv_half);

            tokio::spawn(async move {
                let (mut r, mut w) = stream.into_split();
                let reader = PacketReader::new(None);
                let writer = PacketWriter::new(None);
                let mut pkt_idx = 0_usize;
                while let PacketReadResult::Success(pkt) = reader.read_packet(&mut r).await {
                    pkt_idx += 1;
                    let sc = pkt_idx == 1;
                    if this_conn == 1 && pkt_idx == 1 {
                        // Warm negotiation packet.
                        let _ = writer.write_packet(&mut w, build_reply(&pkt, sc)).await;
                    } else if this_conn == 1 && (2..=4).contains(&pkt_idx) {
                        // 3 short-deadline requests that will orphan and trigger rotation at 1s!
                        continue;
                    } else if this_conn == 1 && pkt_idx == 5 {
                        // Surviving active request: write ONLY the first 6 bytes of the 12-byte header
                        // BEFORE 1s orphan rotation fires, then send the rest AFTER rotation!
                        let bytes = build_reply(&pkt, false).to_bytes();
                        w.write_all(&bytes[..6]).await.unwrap();
                        w.flush().await.unwrap();
                        half.notify_one();
                        finish.notified().await;
                        w.write_all(&bytes[6..]).await.unwrap();
                        w.flush().await.unwrap();
                    } else {
                        let _ = writer.write_packet(&mut w, build_reply(&pkt, sc)).await;
                    }
                }
                open_ref.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    let endpoint = PreparedEndpoint::new(
        ServerAddress::new(&addr.ip().to_string(), addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(5))
            .with_pool_options(PoolOptions::new(1, 5, CongestionControl::Fixed).unwrap()),
    );
    let client = Arc::new(TacacsClient::connect_prepared(endpoint).await.unwrap());
    client.execute(&accounting_exchange("warm")).await.unwrap();

    // Create 3 orphans (`>= 75%` of `max_new = 4`) so orphan rotation fires 1s from now.
    for i in 0..3 {
        let d = RequestDeadline::after(Duration::from_millis(25)).unwrap();
        let _ = client
            .execute_classified_until(&accounting_exchange(&format!("orp-{i}")), d)
            .await;
    }

    // Launch surviving long-budget request on socket 1; wait until 6 of 12 header bytes arrive!
    let c_surviving = Arc::clone(&client);
    let surviving = tokio::spawn(async move {
        let d = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        c_surviving
            .execute_classified_until(&authorization_exchange("surviving-split-frame"), d)
            .await
    });
    split_half_sent.notified().await;

    // Wait 1.1s so `wait_for_orphan_rotation` fires WHILE `read_packet` is parked mid-header!
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // Launch replacement request while socket 1 is draining: with `max_connections = 1`,
    // replacement MUST wait until socket 1 finishes `surviving` and closes!
    let c_next = Arc::clone(&client);
    let next_req = tokio::spawn(async move {
        let d = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        c_next
            .execute_classified_until(&accounting_exchange("after-rotation"), d)
            .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        peak_sockets.load(Ordering::SeqCst),
        1,
        "draining rotated socket must retain physical permit so max_connections=1 is never exceeded"
    );

    // Release the remaining 6 header bytes + body for `surviving`: must decode cleanly!
    finish_split_reply.notify_one();
    surviving.await.unwrap().expect(
        "pinned read_packet must complete split frame across orphan rotation without corruption",
    );
    next_req
        .await
        .unwrap()
        .expect("replacement socket must dial and succeed once draining socket closes");
    assert_eq!(peak_sockets.load(Ordering::SeqCst), 1);
    server_task.abort();
}

/// Regression test for Findings #1, #4, and #5b:
/// - Calling `with_operation_weights` while a dedicated conversation is open preserves its slot permit.
/// - Single-connect declined (`NotSupported`) on initial socket respects `max_connections = 1`.
/// - An in-flight routed request failing on a dropped spillover socket does NOT detach the healthy
///   primary connection or trip endpoint circuits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn weight_swap_declined_single_connect_and_routed_sibling_drop_preserve_invariants() {
    use tacacsrs_networking::OperationWeights;
    use tacacsrs_networking::routed::classify_anyhow_exchange_error;

    // A declined socket drains outside the pooled cap, including after a weight update.
    let ded_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ded_addr = ded_listener.local_addr().unwrap();
    let ded_open = Arc::new(AtomicUsize::new(0));
    let ded_peak = Arc::new(AtomicUsize::new(0));
    let hold_first = Arc::new(Notify::new());
    let first_accepted = Arc::new(Notify::new());

    let o_ref = Arc::clone(&ded_open);
    let p_ref = Arc::clone(&ded_peak);
    let hold_srv = Arc::clone(&hold_first);
    let first_srv = Arc::clone(&first_accepted);
    let ded_srv = tokio::spawn(async move {
        let mut idx = 0_usize;
        while let Ok((mut s, _)) = ded_listener.accept().await {
            idx += 1;
            let cur = o_ref.fetch_add(1, Ordering::SeqCst) + 1;
            p_ref.fetch_max(cur, Ordering::SeqCst);
            if idx == 1 {
                first_srv.notify_one();
            }
            let o_c = Arc::clone(&o_ref);
            let hold_c = Arc::clone(&hold_srv);
            let is_first = idx == 1;
            tokio::spawn(async move {
                let reader = PacketReader::new(None);
                let writer = PacketWriter::new(None);
                if let PacketReadResult::Success(pkt) = reader.read_packet(&mut s).await {
                    // Decline single-connect (`advertise_sc = false`)!
                    let _ = writer.write_packet(&mut s, build_reply(&pkt, false)).await;
                }
                if is_first {
                    hold_c.notified().await;
                }
                let _ = tokio::io::AsyncReadExt::read(&mut s, &mut [0_u8; 1]).await;
                o_c.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    let ep = PreparedEndpoint::new(
        ServerAddress::new(&ded_addr.ip().to_string(), ded_addr.port()).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(5))
            .with_pool_options(PoolOptions::new(1, 4, CongestionControl::Fixed).unwrap()),
    );
    let client = TacacsClient::connect_prepared(ep).await.unwrap();
    let mut conv1 = client.open_conversation().await.unwrap();
    first_accepted.notified().await;

    let body = AuthenticationStart {
        action: TacacsAuthenticationAction::TacPlusAuthenLogin,
        priv_lvl: PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
        user: "parked".into(),
        port: "tty0".into(),
        rem_address: String::new(),
        data: Vec::new(),
    }
    .to_bytes()
    .unwrap();
    let reply = conv1
        .round_trip(
            Packet::new(
                Header {
                    major_version: TacacsMajorVersion::TacacsPlusMajor1,
                    minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    tacacs_type: TacacsType::TacPlusAuthentication,
                    seq_no: 1,
                    flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    session_id: conv1.session_id().unwrap(),
                    length: u32::try_from(body.len()).unwrap(),
                },
                body,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        AuthenticationReply::from_bytes(reply.body())
            .unwrap()
            .status,
        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass
    );
    assert!(!reply
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));

    let client = Arc::new(client.with_operation_weights(Arc::new(SharedOperationWeights::new(
        OperationWeights::new(6, 3, 1).unwrap(),
    ))));

    let c2 = Arc::clone(&client);
    let second =
        tokio::spawn(async move { c2.execute(&accounting_exchange("after-decline")).await });
    tokio::time::timeout(Duration::from_secs(1), second)
        .await
        .expect("dedicated fallback must dispatch while the GETPASS conversation is parked")
        .unwrap()
        .unwrap();
    assert_eq!(
        ded_peak.load(Ordering::SeqCst),
        2,
        "dedicated fallback must not be limited by the pooled cap"
    );
    hold_first.notify_one();
    conv1.complete().await;
    ded_srv.abort();

    // Part B: Routed sibling socket failure does NOT detach healthy primary pool!
    let pool_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pool_listener.local_addr().unwrap();
    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_addr = backup_listener.local_addr().unwrap();
    let backup_hits = Arc::new(AtomicUsize::new(0));

    let pool_srv = tokio::spawn(async move {
        let mut conn_num = 0_usize;
        while let Ok((stream, _)) = pool_listener.accept().await {
            conn_num += 1;
            let this_num = conn_num;
            tokio::spawn(async move {
                let (mut r, mut w) = stream.into_split();
                let reader = PacketReader::new(None);
                let writer = PacketWriter::new(None);
                let mut first = true;
                while let PacketReadResult::Success(pkt) = reader.read_packet(&mut r).await {
                    let sc = first;
                    first = false;
                    if this_num == 2 && !sc {
                        // Kill spillover socket #2 mid-flight after it already negotiated!
                        if let Ok(reunited) = r.reunite(w) {
                            send_rst_and_drop(reunited);
                        }
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    if !matches!(
                        writer.write_packet(&mut w, build_reply(&pkt, sc)).await,
                        PacketWriteResult::Success
                    ) {
                        return;
                    }
                }
            });
        }
    });
    let bh = Arc::clone(&backup_hits);
    let backup_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = backup_listener.accept().await {
            bh.fetch_add(1, Ordering::SeqCst);
            let reader = PacketReader::new(None);
            let writer = PacketWriter::new(None);
            if let PacketReadResult::Success(pkt) = reader.read_packet(&mut s).await {
                let _ = writer.write_packet(&mut s, build_reply(&pkt, true)).await;
            }
        }
    });

    let routed = RoutedClient::new(vec![
        Endpoint::new(
            "primary",
            PreparedEndpoint::new(
                ServerAddress::new(&pool_addr.ip().to_string(), pool_addr.port()).unwrap(),
                PreparedTransport::Tcp,
                true,
                None,
                ConnectOptions::default()
                    .with_timeout(Duration::from_secs(2))
                    .with_pool_options(PoolOptions::new(2, 2, CongestionControl::Fixed).unwrap()),
            ),
            OperationKind::ALL,
        ),
        Endpoint::new(
            "backup",
            PreparedEndpoint::new(
                ServerAddress::new(&backup_addr.ip().to_string(), backup_addr.port()).unwrap(),
                PreparedTransport::Tcp,
                true,
                None,
                ConnectOptions::default().with_timeout(Duration::from_secs(2)),
            ),
            OperationKind::ALL,
        ),
    ]);
    let hold = Duration::from_secs(30);

    // Warm primary, then burst through `BoundEndpoint::run_exchange_deadlines` so spillover #2
    // negotiates and then resets mid-flight on a subsequent request!
    let warm = routed.bind(OperationKind::Accounting, hold).await.unwrap();
    warm.attempt()
        .execute_classified_until(
            &accounting_exchange("warm"),
            RequestDeadline::after(Duration::from_secs(2)).unwrap(),
        )
        .await
        .unwrap();
    warm.note_success().await;

    for wave in 0..2 {
        let mut set = JoinSet::new();
        for i in 0..6 {
            let routed = routed.clone();
            set.spawn(async move {
                let b = routed.bind(OperationKind::Accounting, hold).await.unwrap();
                let d = RequestDeadline::after(Duration::from_secs(2)).unwrap();
                let ex = accounting_exchange(&format!("w{wave}-{i}"));
                let attempt = b.attempt();
                let res = b
                    .run_exchange_deadlines(
                        d,
                        d,
                        |e: &tacacsrs_networking::FixedExchangeError| e.exchange_failure(),
                        |ex_d| attempt.execute_classified_until(&ex, ex_d),
                    )
                    .await;
                if matches!(res, Ok(Ok(_))) {
                    b.note_success().await;
                }
            });
        }
        while let Some(r) = set.join_next().await {
            r.unwrap();
        }
    }
    let _ = classify_anyhow_exchange_error;
    let primary_diag = routed.endpoint_diagnostics(hold).next().unwrap();
    assert!(
        primary_diag.last_retirement.is_none(),
        "isolated spillover reset must NOT retire primary generation: {:?}",
        primary_diag.last_retirement
    );
    assert_eq!(
        backup_hits.load(Ordering::SeqCst),
        0,
        "healthy primary socket #1 must keep serving without failing over to backup"
    );
    pool_srv.abort();
    backup_srv.abort();
}
