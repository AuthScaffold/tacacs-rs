use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
use tacacsrs_protocol::enumerations::TacacsAuthenticationContinueFlags;

use super::*;
use crate::config::RequestLimits;
use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
use crate::upstream::NetworkUpstreamConnector;
use crate::EnabledServices;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Continuation {
    Normal,
    Abort,
    OperationOversizeAbort,
    FrameOversizeAbort,
    FrameOversizeContinue,
}

#[tokio::test(start_paused = true)]
async fn review_round7_native_abort_bypasses_rates_while_continue_remains_paced() {
    for aggregate in [false, true] {
        for continuation in [Continuation::Normal, Continuation::Abort] {
            native_continuation(continuation, aggregate, false).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn review_round7_native_oversized_aborts_never_receive_error_replies() {
    for obfuscated in [false, true] {
        for continuation in [
            Continuation::OperationOversizeAbort,
            Continuation::FrameOversizeAbort,
            Continuation::FrameOversizeContinue,
        ] {
            native_continuation(continuation, false, obfuscated).await;
        }
    }
}

async fn native_continuation(continuation: Continuation, aggregate: bool, obfuscated: bool) {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let manager = Arc::new(UpstreamManager::new(
        vec![native_server(&upstream)],
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    let limits = RequestLimits::new(64, 1)
        .unwrap()
        .with_max_packets_per_second(if aggregate {
            128
        } else {
            1
        })
        .unwrap()
        .with_request_timeout(Duration::from_secs(30))
        .unwrap();
    let frame_oversize = matches!(
        continuation,
        Continuation::FrameOversizeAbort | Continuation::FrameOversizeContinue
    );
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap()
        .with_max_upstream_packets_per_second(if aggregate {
            1
        } else {
            128
        })
        .unwrap()
        .with_max_packet_body_length(if frame_oversize {
            64
        } else {
            256
        })
        .unwrap(),
    );
    let router = OperationRouter::new(manager.clone(), PolicyService::TacacsProxy);
    let provider = Arc::new(UpstreamConversationProvider::new(router.clone()));
    let key = obfuscated.then(|| SecretBytes::new(b"fixture-key".to_vec()));
    let encode = |packet: Packet| match &key {
        Some(key) => packet.to_obfuscated(key.expose_secret()),
        None => packet,
    };
    let decode = |packet: Packet| match &key {
        Some(key) => packet.to_deobfuscated(key.expose_secret()),
        None => packet,
    };
    let (proxy_stream, mut client_stream) = tokio::io::duplex(2048);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(30),
        key.clone(),
        provider,
    ));
    write_packet(
        &mut client_stream,
        &encode(test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        )),
    )
    .await;
    let (mut peer, _) = upstream.accept().await.unwrap();
    let start = read_packet(&mut peer).await;
    write_authentication_reply(
        &mut peer,
        &start,
        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
    )
    .await;
    let prompt = decode(read_packet(&mut client_stream).await);
    assert_eq!(
        AuthenticationReply::from_packet(&prompt).unwrap().status,
        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass
    );

    // Charge the real limiter immediately before the next downstream turn.
    let lease = router.capture_request(OperationKind::Authentication);
    drop(lease.admit(1).await.unwrap());
    let started = tokio::time::Instant::now();
    let abort = !matches!(continuation, Continuation::Normal | Continuation::FrameOversizeContinue);
    let oversized = !matches!(continuation, Continuation::Normal | Continuation::Abort);
    let body = AuthenticationContinue {
        user_msg: String::new(),
        data: vec![
            b'x';
            if oversized {
                128
            } else {
                1
            }
        ],
        flags: if abort {
            TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT
        } else {
            TacacsAuthenticationContinueFlags::empty()
        },
    }
    .to_bytes()
    .unwrap();
    write_packet(
        &mut client_stream,
        &encode(test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            3,
            TacacsFlags::empty(),
            body,
        )),
    )
    .await;

    if !oversized {
        let forwarded = read_packet(&mut peer).await;
        let flags = AuthenticationContinue::from_packet(&forwarded)
            .unwrap()
            .flags;
        assert_eq!(
            flags.contains(TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT),
            abort
        );
        if !abort {
            assert!(
                started.elapsed() >= Duration::from_secs(1),
                "ordinary CONTINUE bypassed rate pacing"
            );
            write_authentication_reply(
                &mut peer,
                &forwarded,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            )
            .await;
            let reply = decode(read_packet(&mut client_stream).await);
            assert_eq!(
                AuthenticationReply::from_packet(&reply).unwrap().status,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass
            );
        }
    } else if !abort {
        let reply = decode(read_packet(&mut client_stream).await);
        assert_eq!(
            AuthenticationReply::from_packet(&reply).unwrap().status,
            TacacsAuthenticationStatus::TacPlusAuthenStatusError
        );
    }
    proxy_task.await.unwrap().unwrap();
    if continuation != Continuation::Normal {
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "control or size rejection entered rate pacing"
        );
    }
    assert_eq!(
        client_stream.read(&mut [0; 1]).await.unwrap(),
        0,
        "ABORT received a downstream reply"
    );
    if oversized {
        match peer.try_read(&mut [0; 1]) {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("oversized request reached the upstream: {other:?}"),
        }
    }
    manager
        .close_and_join(
            tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap(),
        )
        .await
        .unwrap();
}
