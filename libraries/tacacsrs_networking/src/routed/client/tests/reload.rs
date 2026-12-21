use super::*;

#[tokio::test]
async fn recovered_preferred_endpoint_retires_backup_connection() {
    let client = failover_pair();
    client.set_idle_timeout(Duration::ZERO).unwrap();
    let operation = OperationKind::Accounting;
    let primary = client.bind(operation, HOLD).await.unwrap();
    primary.note_operation_failure().await;
    let backup = client.bind(operation, HOLD).await.unwrap();
    assert_eq!(backup.endpoint().name(), "secondary");
    backup.note_success().await;
    // The other operations still use the primary connection.
    assert!(client.catalog.endpoints[0].state().connection.is_some());

    let trial = client.bind(operation, Duration::ZERO).await.unwrap();
    assert_eq!(trial.endpoint().name(), "primary");
    assert!(Arc::ptr_eq(trial.cached_connection(), primary.cached_connection()));
    trial.note_success().await;
    // The backup stays cached while a binding still holds it.
    tokio::task::yield_now().await;
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    assert!(client.catalog.endpoints[1].state().connection.is_some());
    drop(backup);
    wait_for_retired(&client, 1).await;

    assert!(client.catalog.endpoints[1].state().connection.is_none());
    let next = client.bind(operation, HOLD).await.unwrap();
    assert_eq!(next.endpoint().name(), "primary");
    assert!(Arc::ptr_eq(next.cached_connection(), trial.cached_connection()));
}

#[tokio::test]
async fn reload_retires_the_connection_of_an_endpoint_that_no_operation_routes_to() {
    let endpoint = |name: &str, port: u16| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::parse(&format!("127.0.0.1:{port}"), port).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    };
    let retained = endpoint("b", 50);
    let client =
        RoutedClient::with_connector(vec![retained.clone()], ControlledConnector::default());
    client.set_idle_timeout(Duration::ZERO).unwrap();
    let held = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    for operation in OperationKind::ALL {
        let binding = client.bind(operation, HOLD).await.unwrap();
        assert!(Arc::ptr_eq(binding.cached_connection(), held.cached_connection()));
    }

    let replacement = client
        .with_endpoints(vec![endpoint("a", 49), retained])
        .await;
    client.retire_replaced(&replacement).await;
    // The old catalog still routes to "b", but its binding must not keep the connection.
    tokio::task::yield_now().await;
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    drop(held);
    wait_for_retired(&client, 1).await;
    assert!(replacement.catalog.endpoints[1]
        .state()
        .connection
        .is_none());
    let next = replacement
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap();
    assert_eq!(next.endpoint().name(), "a");
}

#[tokio::test(start_paused = true)]
async fn retained_recovery_wins_over_a_prepared_fallback_before_or_after_publication() {
    for published_before_reply in [false, true] {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let trial = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(trial.endpoint().name(), "primary");
        trial.note_intermediate_reply();
        let replacement = client
            .with_endpoints(
                client
                    .catalog
                    .endpoints
                    .iter()
                    .map(|slot| slot.endpoint.clone())
                    .collect(),
            )
            .await;
        assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "secondary");

        if published_before_reply {
            client.retire_replaced(&replacement).await;
        }
        trial.note_success().await;
        if !published_before_reply {
            client.retire_replaced(&replacement).await;
        }

        assert_eq!(replacement.circuit_open("primary", operation), Some(false));
        assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "primary");
        assert_eq!(
            replacement
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            "secondary"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn current_recovery_closes_its_circuit_after_the_route_revision_changes() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    client
        .bind(operation, HOLD)
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    let trial = client.bind(operation, Duration::ZERO).await.unwrap();
    assert_eq!(trial.endpoint().name(), "primary");
    let backup = client.bind(operation, HOLD).await.unwrap();
    assert_eq!(backup.endpoint().name(), "secondary");
    backup.note_operation_failure().await;

    trial.note_success().await;

    assert_eq!(client.circuit_open("primary", operation), Some(false));
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
}

#[tokio::test(start_paused = true)]
async fn retained_recovery_does_not_apply_rejections_from_the_old_catalog() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    client
        .bind_excluding(operation, HOLD, &[0])
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    let request = client.request(operation);
    let initial = request.bind(HOLD).await.unwrap();
    assert_eq!(initial.endpoint().name(), "primary");
    initial.note_server_error().await;
    let trial = request.bind(HOLD).await.unwrap();
    assert_eq!(trial.endpoint().name(), "secondary");
    let replacement = client
        .with_endpoints(
            client
                .catalog
                .endpoints
                .iter()
                .map(|slot| slot.endpoint.clone())
                .collect(),
        )
        .await;
    client.retire_replaced(&replacement).await;

    trial.note_success().await;

    assert_eq!(replacement.circuit_open("primary", operation), Some(false));
    assert_eq!(replacement.circuit_open("secondary", operation), Some(false));
    assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "primary");
}

#[tokio::test(start_paused = true)]
async fn removed_fallback_cannot_apply_old_rejections_to_retained_primary() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    let request = client.request(operation);
    request.bind(HOLD).await.unwrap().note_server_error().await;
    let fallback = request.bind(HOLD).await.unwrap();
    assert_eq!(fallback.endpoint().name(), "secondary");
    let primary = client.catalog.endpoints[0].endpoint.clone();
    let replacement = client.with_endpoints(vec![primary]).await;
    client.retire_replaced_until(&replacement, crate::RequestDeadline::after(HOLD).unwrap());

    fallback.note_success().await;

    assert_eq!(replacement.circuit_open("primary", operation), Some(false));
    assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "primary");
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
}

#[tokio::test(start_paused = true)]
async fn retained_recovery_with_a_stale_transport_cannot_reconcile_preference() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    client
        .bind(operation, HOLD)
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    let trial = client.bind(operation, Duration::ZERO).await.unwrap();
    let replacement = client
        .with_endpoints(
            client
                .catalog
                .endpoints
                .iter()
                .map(|slot| slot.endpoint.clone())
                .collect(),
        )
        .await;
    client.retire_replaced(&replacement).await;
    let _new_transport = client.connector.transport_source.advance();

    trial.note_success().await;

    assert_eq!(replacement.circuit_open("primary", operation), Some(true));
    assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "secondary");
}

#[tokio::test]
async fn backup_recovery_does_not_displace_healthy_preferred_endpoint() {
    let client = failover_pair();
    client.set_idle_timeout(Duration::ZERO).unwrap();
    let operation = OperationKind::Accounting;
    let primary = client.bind(operation, HOLD).await.unwrap();
    primary.note_operation_failure().await;
    let backup = client.bind(operation, HOLD).await.unwrap();
    backup.note_operation_failure().await;
    // Both circuits are open. The primary recovers through its trial first.
    let primary_trial = client.bind(operation, Duration::ZERO).await.unwrap();
    assert_eq!(primary_trial.endpoint().name(), "primary");
    primary_trial.note_success().await;
    let backup_trial = client.bind(operation, Duration::ZERO).await.unwrap();
    assert_eq!(backup_trial.endpoint().name(), "secondary");
    backup_trial.note_success().await;

    let next = client.bind(operation, HOLD).await.unwrap();
    assert_eq!(next.endpoint().name(), "primary");
    assert!(Arc::ptr_eq(next.cached_connection(), primary.cached_connection()));
    drop(backup);
    drop(backup_trial);
    wait_for_retired(&client, 1).await;
    assert!(client.catalog.endpoints[1].state().connection.is_none());
}

#[tokio::test(start_paused = true)]
async fn recovered_trial_rechecks_closed_revision_and_generation_under_route_lock() {
    use crate::routed::AttemptOutcome;

    #[derive(Debug, Clone, Copy)]
    enum WindowChange {
        ReopenedByConcurrentFailover,
        ReopenedAndReclosedAtNewRevision,
        GenerationRetiredBeforeCircuitLoop,
    }

    for change in [
        WindowChange::ReopenedByConcurrentFailover,
        WindowChange::ReopenedAndReclosedAtNewRevision,
        WindowChange::GenerationRetiredBeforeCircuitLoop,
    ] {
        let endpoint = |name: &str, port: u16| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::parse(&format!("127.0.0.1:{port}"), port).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        let first = endpoint("first", 48);
        let primary = endpoint("primary", 49);
        let secondary = endpoint("secondary", 50);
        let third = endpoint("third", 51);
        let operation = OperationKind::Authorization;

        // Dedicated sessions have no shared origin tracker lock (`fixed_origin: true`).
        let original = RoutedClient::with_connector(
            vec![primary.clone(), secondary.clone(), third.clone()],
            ControlledConnector {
                fixed_origin: std::sync::atomic::AtomicBool::new(true),
                ..Default::default()
            },
        );
        original
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        assert_eq!(original.active_endpoint(operation).await.unwrap().name(), "secondary");

        let current = original
            .with_endpoints(vec![
                first.clone(),
                primary.clone(),
                secondary.clone(),
                third.clone(),
            ])
            .await;
        original.retire_replaced_until(
            &current,
            crate::RequestDeadline::after(Duration::from_secs(300)).unwrap(),
        );
        assert_eq!(current.active_endpoint(operation).await.unwrap().name(), "first");

        // On the current catalog, record a provisional ERROR on `first`, then advance to due
        // recovery so the same request claims the recovery trial on `primary`.
        let trial_request = current.request(operation);
        let first_attempt = trial_request.bind(HOLD).await.unwrap();
        assert_eq!(first_attempt.endpoint().name(), "first");
        first_attempt.note_server_error().await;

        tokio::time::advance(HOLD).await;
        let trial = trial_request.bind(HOLD).await.unwrap();
        assert_eq!(trial.endpoint().name(), "primary");
        let generation = trial.connection_generation();

        let primary_slot = Arc::clone(&original.catalog.endpoints[0]);
        let circuit_closed = primary_slot.circuit(operation).trial_changed();
        tokio::pin!(circuit_closed);
        circuit_closed.as_mut().enable();

        // Hold original's route lock on a helper thread so `commit_recovered_preference` pauses
        // right after `permit.succeed()` closes `primary` and before acquiring either route lock.
        let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel(0);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        let locked_original = original.clone();
        let lock_thread = std::thread::spawn(move || {
            let _guard = locked_original.catalog.route(operation).state();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();
        let recover_thread = std::thread::spawn(move || {
            trial.report_outcome(AttemptOutcome::Completed);
        });
        circuit_closed.await;

        match change {
            WindowChange::ReopenedByConcurrentFailover => {
                let concurrent = current.request(operation);
                concurrent.state.lock().unwrap().attempted.push(0);
                let reopened_primary = concurrent.bind(HOLD).await.unwrap();
                assert_eq!(reopened_primary.endpoint().name(), "primary");
                reopened_primary.note_server_error().await;
                let settled_secondary = concurrent.bind(HOLD).await.unwrap();
                assert_eq!(settled_secondary.endpoint().name(), "secondary");
                settled_secondary.note_success().await;
            }
            WindowChange::ReopenedAndReclosedAtNewRevision => {
                let concurrent = current.request(operation);
                concurrent.state.lock().unwrap().attempted.push(0);
                let reopened_primary = concurrent.bind(HOLD).await.unwrap();
                assert_eq!(reopened_primary.endpoint().name(), "primary");
                reopened_primary.note_server_error().await;
                let settled_secondary = concurrent.bind(HOLD).await.unwrap();
                assert_eq!(settled_secondary.endpoint().name(), "secondary");
                settled_secondary.note_success().await;

                // A newer trial closes `primary` at a later revision without route promotion,
                // while `current` moves on to `third`. Stale `trial` must not match the new closed revision.
                let newer_permit = primary_slot
                    .circuit(operation)
                    .try_begin_recovery(Duration::ZERO)
                    .unwrap();
                let move_to_third = current.request(operation);
                move_to_third.state.lock().unwrap().attempted.extend([0, 1]);
                let rej_secondary = move_to_third.bind(HOLD).await.unwrap();
                assert_eq!(rej_secondary.endpoint().name(), "secondary");
                rej_secondary.note_server_error().await;
                let settled_third = move_to_third.bind(HOLD).await.unwrap();
                assert_eq!(settled_third.endpoint().name(), "third");
                settled_third.note_success().await;
                assert!(newer_permit.succeed().is_some());
            }
            WindowChange::GenerationRetiredBeforeCircuitLoop => {
                let mut state = primary_slot.state();
                let _detached = primary_slot.detach_failed(
                    &mut state,
                    generation,
                    crate::routed::ConnectionRetirementReason::TransportFailure,
                );
            }
        }

        release_tx.send(()).unwrap();
        lock_thread.join().unwrap();
        recover_thread.join().unwrap();

        assert_eq!(
            original.active_endpoint(operation).await.unwrap().name(),
            "secondary",
            "stale recovery completion must not promote primary in the retaining older catalog ({change:?})"
        );
        match change {
            WindowChange::ReopenedByConcurrentFailover => {
                assert_eq!(current.circuit_open("primary", operation), Some(true));
                assert_eq!(current.circuit_open("first", operation), Some(false));
                assert_eq!(current.active_endpoint(operation).await.unwrap().name(), "secondary");
                assert_eq!(
                    current
                        .bind(operation, HOLD)
                        .await
                        .unwrap()
                        .endpoint()
                        .name(),
                    "secondary"
                );
            }
            WindowChange::ReopenedAndReclosedAtNewRevision => {
                assert_eq!(current.circuit_open("primary", operation), Some(false));
                assert_eq!(current.circuit_open("first", operation), Some(false));
                assert_eq!(current.active_endpoint(operation).await.unwrap().name(), "third");
                assert_eq!(
                    current
                        .bind(operation, HOLD)
                        .await
                        .unwrap()
                        .endpoint()
                        .name(),
                    "third"
                );
            }
            WindowChange::GenerationRetiredBeforeCircuitLoop => {
                assert_eq!(current.circuit_open("first", operation), Some(false));
                assert_eq!(current.active_endpoint(operation).await.unwrap().name(), "first");
                assert_eq!(
                    current
                        .bind(operation, HOLD)
                        .await
                        .unwrap()
                        .endpoint()
                        .name(),
                    "first"
                );
            }
        }
    }
}

#[tokio::test]
async fn direct_retirement_does_not_park_the_fifo_behind_a_live_prompt() {
    use tacacsrs_protocol::enumerations::{TacacsFlags, TacacsType};
    use tacacsrs_protocol::packet::Packet;
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        crate::PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default().with_pool_options(
            crate::PoolOptions::new(1, 8, crate::CongestionControl::Fixed).unwrap(),
        ),
    );
    let client =
        RoutedClient::new(vec![Endpoint::new("old", prepared.clone(), OperationKind::ALL)]);
    let auth = OperationKind::Authentication;
    let bound = client.bind(auth, HOLD).await.unwrap();
    let mut conversation = bound
        .attempt()
        .open_conversation(test_setup_deadline())
        .await
        .unwrap();
    let bound_session = conversation.session_id().unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let packet = |seq_no, body: Vec<u8>| {
        Packet::new(
            tacacsrs_protocol::header::Header {
                major_version:
                    tacacsrs_protocol::enumerations::TacacsMajorVersion::TacacsPlusMajor1,
                minor_version:
                    tacacsrs_protocol::enumerations::TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no,
                flags: if seq_no == 2 {
                    TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG
                        | TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                } else {
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                },
                session_id: bound_session,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap()
    };
    let mut start = Box::pin(conversation.round_trip(packet(1, vec![1, 15, 1, 1, 0, 0, 0, 0])));
    if let Poll::Ready(result) = futures::poll!(&mut start) {
        panic!("unexpected early START result: {result:?}");
    }
    let reader = crate::PacketReader::new(None);
    assert!(matches!(reader.read_packet(&mut peer).await, crate::PacketReadResult::Success(_)));
    peer.write_all(&packet(2, vec![5, 0, 0, 0, 0, 0]).to_bytes())
        .await
        .unwrap();
    start.await.unwrap();

    let next = client
        .with_endpoints(vec![Endpoint::new("new", prepared, OperationKind::ALL)])
        .await;
    client.retire_replaced(&next).await;
    let rate = std::num::NonZeroU32::new(10).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    scheduler.queue(auth).update(2);
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let permit = scheduler
        .queue(auth)
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        permit.scope_wire_activation(scheduler.dispatch(
            auth,
            deadline,
            true,
            next.bind(auth, HOLD),
        )),
    )
    .await;
    assert!(matches!(result, Ok(Ok(Err(_)))), "START waited on a prompt without a drain deadline");
    drop(permit);
    conversation
        .send_abort(packet(3, vec![0, 0, 0, 0, 1]))
        .await
        .unwrap();
}

#[tokio::test]
async fn routed_generation_replacement_shares_endpoint_max_connections_with_draining_getpass() {
    replace_generation_with_prompt(true).await;
}

#[tokio::test]
async fn aggregate_failure_releases_socket_while_getpass_is_parked() {
    replace_generation_with_prompt(false).await;
}

async fn replace_generation_with_prompt(finish_prompt: bool) {
    use std::sync::atomic::AtomicUsize;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tacacsrs_protocol::enumerations::{
        TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
    };
    use tacacsrs_protocol::header::Header;
    use tacacsrs_protocol::packet::{Packet, PacketTrait};

    let make_pkt = |tacacs_type, seq_no, flags, session_id, body: Vec<u8>| {
        Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type,
                seq_no,
                flags,
                session_id,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let open_sockets = Arc::new(AtomicUsize::new(0));
    let peak_sockets = Arc::new(AtomicUsize::new(0));

    let open_clone = Arc::clone(&open_sockets);
    let peak_clone = Arc::clone(&peak_sockets);
    let server_task = tokio::spawn(async move {
        for idx in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let cur = open_clone.fetch_add(1, Ordering::AcqRel) + 1;
            peak_clone.fetch_max(cur, Ordering::AcqRel);

            let open_conn = Arc::clone(&open_clone);
            tokio::spawn(async move {
                let mut hdr_buf = [0_u8; 12];
                while stream.read_exact(&mut hdr_buf).await.is_ok() {
                    let hdr = Header::from_bytes(&hdr_buf).unwrap();
                    let mut body = vec![0_u8; hdr.length as usize];
                    stream.read_exact(&mut body).await.unwrap();
                    let reply_body = match hdr.tacacs_type {
                        TacacsType::TacPlusAuthentication => {
                            if hdr.seq_no == 1 && body.first() == Some(&1) {
                                vec![0x05, 0x00, 0x00, 0x00, 0x00, 0x00]
                            } else if hdr.seq_no == 1 && idx == 0 {
                                // Second AuthN session on Generation A returns ERROR!
                                vec![0x07, 0x00, 0x00, 0x00, 0x00, 0x00]
                            } else {
                                vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
                            }
                        }
                        TacacsType::TacPlusAuthorisation => {
                            if idx == 0 {
                                vec![0x11, 0x00, 0x00, 0x00, 0x00, 0x00]
                            } else {
                                vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
                            }
                        }
                        TacacsType::TacPlusAccounting => {
                            if idx == 0 {
                                vec![0x00, 0x00, 0x00, 0x00, 0x11]
                            } else {
                                vec![0x00, 0x00, 0x00, 0x00, 0x01]
                            }
                        }
                    };
                    let reply_hdr = Header {
                        major_version: hdr.major_version,
                        minor_version: hdr.minor_version,
                        tacacs_type: hdr.tacacs_type,
                        seq_no: hdr.seq_no + 1,
                        flags: TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG
                            | TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                        session_id: hdr.session_id,
                        length: u32::try_from(reply_body.len()).unwrap(),
                    };
                    stream.write_all(&reply_hdr.to_bytes()).await.unwrap();
                    stream.write_all(&reply_body).await.unwrap();
                }
                open_conn.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });

    let pool = crate::PoolOptions::new(1, 8, crate::CongestionControl::Fixed).unwrap();
    let prepared = PreparedEndpoint::new(
        addr.try_into().unwrap(),
        crate::PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default().with_pool_options(pool),
    );
    let client = RoutedClient::new(vec![Endpoint::new("sole", prepared, OperationKind::ALL)]);

    let dl = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    // 1. Open an ASCII login conversation on Generation A and hold it at `GETPASS`.
    let bound_auth = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    let mut conv = bound_auth
        .attempt()
        .open_conversation(dl.into())
        .await
        .unwrap();
    let start_pkt = make_pkt(
        TacacsType::TacPlusAuthentication,
        1,
        TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
        conv.session_id().unwrap(),
        vec![1, 15, 1, 1, 0, 0, 0, 0],
    );
    let getpass_reply = conv.round_trip_until(start_pkt, dl).await.unwrap();
    assert_eq!(getpass_reply.body()[0], 0x05);

    // 2. Trigger aggregate retirement on Generation A across ALL 3 supported operations!
    for (op, ptype, body) in [
        (
            OperationKind::Authentication,
            TacacsType::TacPlusAuthentication,
            vec![2, 15, 1, 1, 0, 0, 0, 0],
        ),
        (
            OperationKind::Authorization,
            TacacsType::TacPlusAuthorisation,
            vec![6, 15, 1, 1, 0, 0, 0, 0],
        ),
        (
            OperationKind::Accounting,
            TacacsType::TacPlusAccounting,
            vec![0x02, 6, 15, 1, 1, 0, 0, 0, 0],
        ),
    ] {
        let b = client.bind(op, HOLD).await.unwrap();
        let mut c = b.attempt().open_conversation(dl.into()).await.unwrap();
        let pkt = make_pkt(
            ptype,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            c.session_id().unwrap(),
            body,
        );
        let _ = c.round_trip_until(pkt, dl).await.unwrap();
        b.note_server_error().await;
    }
    assert_eq!(
        client
            .endpoint_diagnostics(HOLD)
            .next()
            .unwrap()
            .last_retirement
            .map(|r| r.reason),
        Some(crate::routed::ConnectionRetirementReason::AggregateFailure),
        "Generation A must be detached by aggregate failure"
    );

    // Generation A is now detached into retirement, while `conv` STILL holds Generation A's socket!
    // 3. Spawn a request on Generation B: it MUST block waiting for Generation A's `max_connections = 1` permit!
    let gen_b_task = {
        let client = client.clone();
        tokio::spawn(async move {
            let b = client
                .bind(OperationKind::Authorization, HOLD)
                .await
                .unwrap();
            assert_eq!(b.connection_generation(), 2);
            let mut c = b.attempt().open_conversation(dl.into()).await.unwrap();
            let pkt = make_pkt(
                TacacsType::TacPlusAuthorisation,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                c.session_id().unwrap(),
                vec![6, 15, 1, 1, 0, 0, 0, 0],
            );
            c.round_trip_until(pkt, dl).await.unwrap()
        })
    };
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !gen_b_task.is_finished(),
        "Generation B must wait for Generation A's physical socket permit when max_connections=1"
    );
    assert_eq!(peak_sockets.load(Ordering::Acquire), 1);

    let cont_pkt = make_pkt(
        TacacsType::TacPlusAuthentication,
        3,
        TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
        conv.session_id().unwrap(),
        vec![0, 0, 0, 0, 0],
    );
    let parked = if finish_prompt {
        let pass_reply = conv.round_trip_until(cont_pkt, dl).await.unwrap();
        assert_eq!(pass_reply.body()[0], 0x01);
        drop(conv);
        drop(bound_auth);
        None
    } else {
        Some((conv, cont_pkt))
    };

    let gen_b_reply = tokio::time::timeout(Duration::from_secs(2), gen_b_task)
        .await
        .expect("Generation B must proceed once Generation A releases its socket permit")
        .unwrap();
    assert_eq!(gen_b_reply.body()[0], 0x01);
    if let Some((mut conv, cont_pkt)) = parked {
        assert!(conv.round_trip_until(cont_pkt, dl).await.is_err());
    }
    assert_eq!(
        peak_sockets.load(Ordering::Acquire),
        1,
        "peer must NEVER observe > max_connections (1) simultaneous sockets across routed generations"
    );
    server_task.await.unwrap();
}
