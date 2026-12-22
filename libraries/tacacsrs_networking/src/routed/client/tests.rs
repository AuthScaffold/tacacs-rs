use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use async_trait::async_trait;
use tokio::sync::Notify;

use crate::{ConnectOptions, PreparedEndpoint};
use super::*;

#[tokio::test(start_paused = true)]
async fn blocked_rescan_cost() {
    use std::task::{Context, Waker};

    use crate::routed::request::RESCAN_PROBES;
    use crate::scheduler::TurnScheduler;

    const WAKES: usize = 4;
    let mut within_budget = true;
    for count in [1, 3, 64, 129] {
        let mut occupied = Vec::new();
        let mut schedulers = Vec::new();
        let endpoints = (0..count)
            .map(|i| {
                let endpoint = PreparedEndpoint::new(
                    crate::ServerAddress::new("127.0.0.1", 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    true,
                    None,
                    ConnectOptions::default().with_pool_options(
                        crate::PoolOptions::new(1, 1, crate::CongestionControl::Fixed).unwrap(),
                    ),
                );
                let scheduler =
                    TurnScheduler::with_budget(endpoint.socket_budget(), Arc::default());
                occupied.push(scheduler.claim_test_permit().unwrap());
                schedulers.push(scheduler);
                Endpoint::new(i.to_string(), endpoint, OperationKind::ALL)
            })
            .collect();
        let client = RoutedClient::new(endpoints);
        let op = OperationKind::Accounting;
        // Keep each pool leased so idle eviction tasks do not enter the measurement.
        let mut leases = Vec::new();
        let mut excluded = Vec::new();
        for i in 0..count {
            leases.push(client.bind_excluding(op, HOLD, &excluded).await.unwrap());
            excluded.push(i);
        }
        let deadline = crate::RequestDeadline::after(HOLD).unwrap();
        let rate = std::num::NonZeroU32::new(1).unwrap();
        let dispatcher = crate::admission::DispatchScheduler::new([rate; 3], rate);
        let permit = crate::admission::OperationQueueBudget::new(1)
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let mut bind = Box::pin(permit.scope_wire_activation(dispatcher.dispatch(
            op,
            deadline,
            true,
            client.bind(op, HOLD),
        )));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(bind.as_mut().poll(&mut cx).is_pending());
        RESCAN_PROBES.set(0);
        let measured = allocation_counter::measure(|| {
            for _ in 0..WAKES {
                schedulers[count - 1].notify_socket_idle();
                assert!(bind.as_mut().poll(&mut cx).is_pending());
            }
        });
        let probes = RESCAN_PROBES.get();
        eprintln!(
            "destinations={count} wakes={WAKES} attempted_probes={probes} allocations={} bytes={}",
            measured.count_total, measured.bytes_total
        );
        // NativeAttempt and its TransportObservation each own one Arc.
        within_budget &= (count * WAKES..=3 * count * WAKES).contains(&probes)
            && measured.count_total <= (2 * count * WAKES) as u64;
        drop(occupied.pop());
        assert_eq!(bind.await.unwrap().unwrap().index(), count - 1);
    }
    assert!(within_budget);
}

fn test_setup_deadline() -> crate::ExchangeDeadline {
    crate::RequestDeadline::after(Duration::from_secs(60))
        .unwrap()
        .into()
}

#[derive(Default)]
struct ControlledConnector {
    preflight_eligible: std::sync::atomic::AtomicBool,
    dial_source: std::sync::Mutex<Option<PreparedEndpoint>>,
    attempts: AtomicUsize,
    retired: AtomicUsize,
    entered: Notify,
    release: Notify,
    block_first: bool,
    fail_first: bool,
    transport_failure: std::sync::Mutex<Option<crate::TransportOrigin>>,
    refused_host: std::sync::Mutex<Option<String>>,
    transport_epoch: std::sync::atomic::AtomicU64,
    transport_source: crate::TransportEpoch,
    connecting: std::sync::atomic::AtomicBool,
    fixed_origin: std::sync::atomic::AtomicBool,
}

struct ControlledAttempt {
    origin: crate::TransportOrigin,
    override_origin: std::sync::Mutex<Option<crate::TransportOrigin>>,
    connecting: bool,
}

impl ControlledAttempt {
    fn set_origin_override(&self, origin: crate::TransportOrigin) {
        *self.override_origin.lock().unwrap() = Some(origin);
    }
}

impl ControlledConnector {
    fn set_transport_failed(&self, failed: bool) {
        let origin = failed.then(|| self.transport_source.current_origin());
        *self.transport_failure.lock().unwrap() = origin;
    }
}

impl super::super::EndpointAttempt for ControlledAttempt {
    fn observed_transport(&self) -> Option<crate::ObservedTransport> {
        let origin = self
            .override_origin
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| self.origin.clone());
        let phase = if self.connecting {
            crate::TransportPhase::Connecting
        } else if origin.has_setup_stamp() {
            origin.setup_phase()
        } else {
            crate::TransportPhase::Session
        };
        Some(crate::ObservedTransport { origin, phase })
    }
}

#[async_trait]
impl EndpointConnector for ControlledConnector {
    type Connection = usize;
    type Attempt = ControlledAttempt;

    async fn connect(
        &self,
        endpoint: PreparedEndpoint,
        _operation: OperationKind,
    ) -> anyhow::Result<Arc<usize>> {
        self.preflight_eligible
            .store(endpoint.supports_accounting(), Ordering::Release);
        *self.dial_source.lock().unwrap() = Some(endpoint.clone());
        let attempt = self.attempts.fetch_add(1, Ordering::AcqRel) + 1;
        if self.refused_host.lock().unwrap().as_deref() == Some(&*endpoint.address().host()) {
            bail!("injected connection refusal");
        }
        if attempt == 1 {
            if self.block_first {
                self.entered.notify_one();
                self.release.notified().await;
            }
            if self.fail_first {
                bail!("injected connection failure");
            }
        }
        Ok(Arc::new(attempt))
    }

    async fn retire(&self, _connection: &usize) {
        self.retired.fetch_add(1, Ordering::AcqRel);
    }

    fn transport_failure_origin(&self, _connection: &usize) -> Option<crate::TransportOrigin> {
        self.transport_failure.lock().unwrap().clone()
    }

    fn shared_transport_epoch(&self, _connection: &usize) -> Option<u64> {
        Some(self.transport_epoch.load(Ordering::Acquire))
    }

    fn start_attempt(&self, _connection: &Arc<usize>) -> Arc<Self::Attempt> {
        let origin = if self.fixed_origin.load(Ordering::Acquire) {
            crate::TransportOrigin::fixed(Some(self.transport_epoch.load(Ordering::Acquire)))
        } else {
            let origin = self.transport_source.current_origin();
            origin.confirm_shared();
            origin
        };
        let connecting = self.connecting.load(Ordering::Acquire);
        Arc::new(ControlledAttempt {
            origin,
            override_origin: std::sync::Mutex::new(None),
            connecting,
        })
    }

    fn close(&self, _connection: &usize) {}

    async fn close_and_join(
        &self,
        _connection: &usize,
        _deadline: crate::RequestDeadline,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

fn controlled_client(connector: ControlledConnector) -> RoutedClient<ControlledConnector> {
    RoutedClient::with_connector(
        vec![Endpoint::new(
            "primary",
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )],
        connector,
    )
}

fn blocked_factory_pair() -> RoutedClient<ControlledConnector> {
    let pair = distinct_pair();
    RoutedClient::with_connector(
        pair.catalog
            .endpoints
            .iter()
            .map(|slot| slot.endpoint.clone())
            .collect(),
        ControlledConnector {
            block_first: true,
            ..Default::default()
        },
    )
}

async fn background_factory(fail_first: bool) {
    let endpoints = ["primary", "backup"].map(|name| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::new(name, 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    });
    let client = RoutedClient::with_connector(
        endpoints.into(),
        ControlledConnector {
            block_first: true,
            fail_first,
            ..Default::default()
        },
    );
    let rate = std::num::NonZeroU32::new(1).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    let op = OperationKind::Accounting;
    let deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
    {
        let request = client.request(op);
        let backup = scheduler
            .dispatch(op, deadline, true, request.bind(HOLD))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(backup.index(), 1);
    }
    client.connector.release.notify_one();
    if fail_first {
        deadline
            .run(async {
                while !client.catalog.endpoints[0].circuit(op).is_open() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        for kind in OperationKind::ALL {
            assert_eq!(client.active_endpoint(kind).await.unwrap().name(), "backup");
        }
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
        return;
    }
    // The primary must publish without the first request, even though
    // the backup just spent the last aggregate token.
    let preferred = deadline.run(client.bind(op, HOLD)).await.unwrap().unwrap();
    assert_eq!(preferred.index(), 0);
    assert_eq!(*preferred.cached_connection().as_ref(), 1);
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
}

#[derive(Debug)]
struct DisposalLedger {
    bytes: Arc<std::sync::atomic::AtomicU64>,
}

impl crate::PreparationPayloadLedger for DisposalLedger {
    fn reserve(&self, bytes: u64) -> anyhow::Result<()> {
        self.bytes.fetch_add(bytes, Ordering::SeqCst);
        Ok(())
    }

    fn release(&self, bytes: u64) {
        self.bytes.fetch_sub(bytes, Ordering::SeqCst);
    }
}

async fn assert_concurrent_disposal(shared_catalog: bool) {
    let bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let ledger = Arc::new(DisposalLedger {
        bytes: bytes.clone(),
    });
    let weak_ledger = Arc::downgrade(&ledger);
    let payload = crate::PreparationPayload::new(ledger);
    let name = "discarded";
    payload.retain(name.len() * 2).unwrap();
    let mut prepared = PreparedEndpoint::new(
        crate::ServerAddress::new("127.0.0.1", 49).unwrap(),
        crate::PreparedTransport::Tcp,
        false,
        None,
        ConnectOptions::default(),
    );
    prepared.preparation_payload = payload;
    let endpoint = Endpoint::new(name, prepared, OperationKind::ALL);
    let observer = RoutedClient::with_connector(Vec::new(), ControlledConnector::default());
    let mut first = observer.with_endpoints(vec![endpoint.clone()]).await;
    let mut second = if shared_catalog {
        first.clone()
    } else {
        first.with_endpoints(vec![endpoint.clone()]).await
    };
    assert_eq!(Arc::ptr_eq(&first.catalog, &second.catalog), shared_catalog);
    assert!(Arc::ptr_eq(&first.catalog.endpoints[0], &second.catalog.endpoints[0]));
    let lifecycle = Arc::downgrade(&first.catalog.endpoints[0].lifecycle);
    let slot = Arc::downgrade(&first.catalog.endpoints[0]);
    let checkpoint = Arc::new(std::sync::Barrier::new(3));
    first.drop_checkpoint = Some(checkpoint.clone());
    second.drop_checkpoint = Some(checkpoint.clone());

    let (retained_during_drop, charged_during_drop) = std::thread::scope(|scope| {
        scope.spawn(move || drop(first));
        scope.spawn(move || drop(second));
        checkpoint.wait();
        let retained = observer.retains_endpoint(&endpoint)
            && lifecycle.upgrade().is_some()
            && slot.upgrade().is_some()
            && weak_ledger.upgrade().is_some();
        let charged = bytes.load(Ordering::SeqCst);
        checkpoint.wait();
        (retained, charged)
    });

    assert!(retained_during_drop);
    assert_eq!(charged_during_drop, u64::try_from(name.len() * 2).unwrap());
    assert!(slot.upgrade().is_none());
    assert!(
        !observer.retains_endpoint(&endpoint),
        "the final slot owner must unregister its unused lifecycle"
    );
    assert!(lifecycle.upgrade().is_none(), "the lifecycle name owner must drop");
    assert!(weak_ledger.upgrade().is_some());
    assert_eq!(bytes.load(Ordering::SeqCst), charged_during_drop);
    drop(endpoint);
    assert_eq!(bytes.load(Ordering::SeqCst), 0);
    assert!(weak_ledger.upgrade().is_none());
}

fn failover_pair() -> RoutedClient<ControlledConnector> {
    let endpoint = |name| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    };
    RoutedClient::with_connector(
        vec![endpoint("primary"), endpoint("secondary")],
        ControlledConnector::default(),
    )
}

const HOLD: Duration = Duration::from_secs(30);

async fn error_each_operation(client: &RoutedClient<ControlledConnector>) {
    for operation in OperationKind::ALL {
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
    }
}

fn split_roles() -> RoutedClient<ControlledConnector> {
    let pair = distinct_pair();
    let primary = &pair.catalog.endpoints[0].endpoint;
    let auth = primary.pool_alias("auth", [OperationKind::Authentication]);
    let acct = primary.pool_alias("acct", [OperationKind::Accounting]);
    RoutedClient::with_connector(
        vec![auth, acct, pair.catalog.endpoints[1].endpoint.clone()],
        ControlledConnector::default(),
    )
}

fn distinct_pair() -> RoutedClient<ControlledConnector> {
    let endpoint = |name, host| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::new(host, 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    };
    RoutedClient::with_connector(
        vec![
            endpoint("primary", "127.0.0.1"),
            endpoint("secondary", "127.0.0.2"),
        ],
        ControlledConnector::default(),
    )
}

async fn wait_for_retired(client: &RoutedClient<ControlledConnector>, expected: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.connector.retired.load(Ordering::Acquire) < expected {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("retirement did not run");
}

mod admission;
mod aliases;
mod catalog;
mod deadlines;
mod deadline_model;
mod factory_model;
mod diagnostics;
mod evidence;
mod failover;
mod lifecycle;
mod preference;
mod recovery;
mod report_model;
mod retry_model;
mod reload;
mod setup;
mod transport;
