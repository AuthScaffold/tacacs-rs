//! Canonical SONiC configuration observation and one-shot loading.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use futures_util::{FutureExt, StreamExt};
use tacacsrs_config::local_services::LocalServicesPatch;
use tacacsrs_config::{TacacsPlus, ValidationOptions, ValidationRelaxation};
use tacacsrs_config::source::{
    ChangeNotificationMode, ConfigChangeEvent, ConfigDatastore, ConfigObservation,
    ObservationSchedule, ObservedSnapshot, SignalObservation, SourceBehavior,
};

use crate::mapping::{MappedSnapshot, bootstrap_services, map_snapshot};
use crate::{SonicConnection, map_sonic_tables_to_tacacs_plus, read_tacacs_tables};

/// SONiC ConfigDB-backed [`ConfigDatastore`] implementation.
///
/// This datastore reads TACACS+ compatibility, TLS server, and agent tables
/// from CONFIG_DB. It emits a [`tacacsrs_config::source::ConfigChange`] after a
/// debounced change to a `TACPLUS` key.
///
/// The datastore stores connection configuration instead of a live client.
/// [`load`](Self::load) and [`observe`](Self::observe) open Redis
/// connections only when required. Thus, the daemon can continue after SONiC
/// restarts `database.service`.
pub struct SonicConfigDb {
    settings: SonicConnection,
    listener_patch: Option<LocalServicesPatch>,
}

impl SonicConfigDb {
    /// Creates a datastore with the supplied connection configuration.
    ///
    /// The datastore does not own the local services. Each change keeps the
    /// local services of the runtime.
    #[must_use]
    pub fn new(settings: SonicConnection) -> Self {
        Self {
            settings,
            listener_patch: None,
        }
    }

    /// Creates a datastore that owns the local services.
    ///
    /// Each change contains the local services of `TACPLUS_AGENT|global`, with
    /// the host socket overrides in `patch` applied.
    #[must_use]
    pub fn with_listener_patch(settings: SonicConnection, patch: LocalServicesPatch) -> Self {
        Self {
            settings,
            listener_patch: Some(patch),
        }
    }

    /// Connection settings used to open Redis connections.
    #[must_use]
    pub fn settings(&self) -> &SonicConnection {
        &self.settings
    }
}

#[async_trait]
impl ConfigDatastore for SonicConfigDb {
    async fn observe(&self) -> anyhow::Result<Box<dyn ConfigObservation>> {
        Ok(Box::new(
            SonicObservation::open(self.settings.clone(), self.listener_patch.clone()).await?,
        ))
    }

    fn behavior(&self) -> SourceBehavior {
        SourceBehavior::new(ChangeNotificationMode::Continuous)
    }

    fn validation_options(&self) -> ValidationOptions {
        ValidationOptions::new()
            .with_relaxation(ValidationRelaxation::AllowPlainTcpWithoutSharedSecret)
    }

    async fn load(&self) -> anyhow::Result<TacacsPlus> {
        let mut conn = self
            .settings
            .connect()
            .await
            .context("connect to SONiC ConfigDB for initial load")?;
        let snapshot = read_tacacs_tables(&mut conn)
            .await
            .context("read complete TACACS+ tables from ConfigDB")?;
        map_sonic_tables_to_tacacs_plus(&snapshot)
            .context("map SONiC ConfigDB tables to YANG TACACS+ configuration")
    }

    fn label(&self) -> &'static str {
        "sonic-configdb"
    }
}

const fn observation_schedule(settings: &SonicConnection) -> ObservationSchedule {
    ObservationSchedule {
        debounce: settings.debounce,
        max_delay: None,
        reconcile_interval: Some(settings.reconcile_interval),
        retry_interval: Some(settings.retry_interval),
    }
}

struct SonicObservation {
    inner: SignalObservation,
}

impl SonicObservation {
    async fn open(
        settings: SonicConnection,
        listener_patch: Option<LocalServicesPatch>,
    ) -> anyhow::Result<Self> {
        let client = redis::Client::open(settings.url.as_str())
            .context("invalid ConfigDB connection string")?;
        let mut pubsub = client
            .get_async_pubsub()
            .await
            .context("open ConfigDB observation")?;
        pubsub
            .psubscribe(settings.keyspace_patterns().as_slice())
            .await
            .context("subscribe to ConfigDB changes")?;
        let schedule = observation_schedule(&settings);
        let notifications = pubsub.into_on_message().map(|_| ());
        let inner = SignalObservation::spawn(
            notifications,
            schedule,
            "ConfigDB observation disconnected",
            move || {
                let settings = settings.clone();
                let listener_patch = listener_patch.clone();
                async move {
                    load_observed_snapshot(&settings, listener_patch.as_ref())
                        .await
                        .map_err(|error| {
                            tracing::warn!(
                                event = "config.candidate.rejected",
                                code = tacacsrs_logging::FaultCode::ConfigCandidateInvalid.as_str(),
                                datastore.name = "sonic-configdb",
                                error = %format_args!("{error:#}"),
                                "Rejected SONiC ConfigDB candidate; keeping previous configuration"
                            );
                        })
                }
                .boxed()
            },
        );
        Ok(Self { inner })
    }
}

#[async_trait]
impl ConfigObservation for SonicObservation {
    async fn next(&mut self) -> anyhow::Result<Option<ConfigChangeEvent>> {
        self.inner.next().await
    }

    fn record_rejection(&mut self) {
        self.inner.record_rejection();
    }
}

async fn load_observed_snapshot(
    settings: &SonicConnection,
    listener_patch: Option<&LocalServicesPatch>,
) -> anyhow::Result<ObservedSnapshot> {
    let candidate = reload_with_retry(settings).await?;
    candidate_to_observed(candidate, listener_patch)
}

fn candidate_to_observed(
    candidate: MappedSnapshot,
    listener_patch: Option<&LocalServicesPatch>,
) -> anyhow::Result<ObservedSnapshot> {
    let local_services = listener_patch
        .map(|patch| {
            bootstrap_services(patch)?;
            patch.apply(candidate.services)
        })
        .transpose()?
        .map(Arc::new);
    Ok(ObservedSnapshot {
        config: Arc::new(candidate.config),
        local_services,
        runtime_policy: Some(Arc::new(candidate.policy)),
    })
}

async fn reload_with_retry(settings: &SonicConnection) -> anyhow::Result<MappedSnapshot> {
    const MAX_ATTEMPTS: usize = 3;
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=MAX_ATTEMPTS {
        match try_reload(settings).await {
            Ok(snapshot) => return Ok(snapshot),
            Err(err) => {
                tracing::warn!(
                    event = "config.datastore.reload_retry",
                    code = tacacsrs_logging::FaultCode::DatastoreUnavailable.as_str(),
                    datastore.name = "sonic-configdb",
                    attempt,
                    max_attempts = MAX_ATTEMPTS,
                    error = %format_args!("{err:#}"),
                    "SONiC ConfigDB reload attempt failed"
                );
                last_err = Some(err);
                if attempt < MAX_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(200 * attempt as u64)).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("SONiC ConfigDB reload exhausted retries")))
}

async fn try_reload(settings: &SonicConnection) -> anyhow::Result<MappedSnapshot> {
    let mut conn = settings.connect().await?;
    let snapshot = read_tacacs_tables(&mut conn).await?;
    map_snapshot(&snapshot)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use redis::AsyncCommands;
    use tacacsrs_config::source::ConfigChange;
    use tokio::time::timeout;

    use super::*;
    use crate::sonic_server_name;

    async fn next_event(
        events: &mut Box<dyn ConfigObservation>,
        context: &str,
    ) -> ConfigChangeEvent {
        timeout(Duration::from_secs(5), events.next())
            .await
            .unwrap_or_else(|_| panic!("{context} timeout"))
            .unwrap_or_else(|_| panic!("{context} observation failed"))
            .unwrap_or_else(|| panic!("{context} missing"))
    }

    async fn seed_redis(connection: &mut redis::aio::MultiplexedConnection) {
        redis::cmd("FLUSHDB")
            .query_async::<()>(connection)
            .await
            .expect("flush test database");
        redis::cmd("CONFIG")
            .arg("SET")
            .arg("notify-keyspace-events")
            .arg("Kgh")
            .query_async::<()>(connection)
            .await
            .expect("enable keyspace notifications");
        connection
            .hset_multiple::<_, _, _, ()>(
                "TACPLUS_AGENT|global",
                &[
                    ("transport_mode", "both"),
                    ("local_listen_address", "127.0.0.1"),
                    ("local_listen_port", "49"),
                ],
            )
            .await
            .expect("seed agent");
        connection
            .hset_multiple::<_, _, _, ()>(
                "TACPLUS_SERVER|192.0.2.10",
                &[("priority", "1"), ("passkey", "x")],
            )
            .await
            .expect("seed server");
        connection
            .hset_multiple::<_, _, _, ()>(
                "TACPLUS_SERVER_TLS|192.0.2.20",
                &[
                    ("priority", "3"),
                    ("psk_identity", "client"),
                    ("psk_secret_ref", "epsk-object"),
                ],
            )
            .await
            .expect("seed TLS server");
    }

    async fn set_field(
        connection: &mut redis::aio::MultiplexedConnection,
        key: &str,
        field: &str,
        value: &str,
    ) {
        connection
            .hset::<_, _, _, ()>(key, field, value)
            .await
            .expect("set Redis field");
    }

    async fn assert_rejected_agent_recovery(
        connection: &mut redis::aio::MultiplexedConnection,
        events: &mut Box<dyn ConfigObservation>,
    ) {
        set_field(connection, "TACPLUS_AGENT|global", "local_listen_port", "0").await;
        assert!(matches!(
            next_event(events, "rejected candidate").await,
            ConfigChangeEvent::CandidateRejected
        ));
        set_field(connection, "TACPLUS_AGENT|global", "local_listen_port", "49").await;
        let ConfigChangeEvent::Changed(recovered) =
            next_event(events, "rejected candidate recovery").await
        else {
            panic!("recovery change expected");
        };
        assert!(recovered.delta.is_empty());
        assert_eq!(recovered.config.server.len(), 2);
    }

    #[test]
    fn bootstrap_serves_client_api_while_waiting_for_agent_snapshot() {
        let waiting = bootstrap_services(&LocalServicesPatch::default()).unwrap();
        assert!(waiting.client_api_enabled);
        assert!(waiting.tacacs_proxy_enabled);
        assert_eq!(waiting.tacacs_proxy_endpoint, None);
    }

    #[test]
    fn runtime_policy_retries_and_maintains_continuous_notifications() {
        let settings = SonicConnection::default();
        let schedule = observation_schedule(&settings);
        assert_eq!(schedule.debounce, Duration::from_millis(250));
        assert_eq!(schedule.retry_interval, Some(Duration::from_secs(5)));
        assert_eq!(schedule.reconcile_interval, Some(Duration::from_secs(60)));

        let datastore = SonicConfigDb::new(settings);

        assert_eq!(datastore.behavior(), SourceBehavior::new(ChangeNotificationMode::Continuous));
    }

    fn test_settings(url: String, debounce: Duration) -> SonicConnection {
        SonicConnection {
            url,
            db_index: 15,
            debounce,
            credential_watch_root: None,
            ..SonicConnection::default()
        }
    }

    #[tokio::test]
    async fn redis_drop_during_native_reload_closes_all_observation_connections() {
        let Ok(url) = std::env::var("TACACSRS_SONIC_TEST_REDIS_URL") else {
            return;
        };
        let settings = test_settings(url, Duration::ZERO);
        let mut connection = settings.connect().await.unwrap();
        seed_redis(&mut connection).await;
        let mut observation = SonicObservation::open(settings, None).await.unwrap();
        let _: () = redis::cmd("CLIENT")
            .arg("PAUSE")
            .arg(5000)
            .arg("WRITE")
            .query_async(&mut connection)
            .await
            .unwrap();
        {
            let reload = observation.next();
            tokio::pin!(reload);
            tokio::select! {
                result = &mut reload => panic!("native reload must remain pending: {result:?}"),
                result = timeout(Duration::from_secs(1), async {
                    loop {
                        let clients: String = redis::cmd("CLIENT").arg("LIST").query_async(&mut connection).await.unwrap();
                        if clients.lines().count() >= 3 { break; }
                        tokio::task::yield_now().await;
                    }
                }) => result.expect("native reload connection must open"),
            }
        }
        drop(observation);
        let closed = timeout(Duration::from_secs(1), async {
            loop {
                let clients: String = redis::cmd("CLIENT")
                    .arg("LIST")
                    .query_async(&mut connection)
                    .await
                    .unwrap();
                if clients.lines().count() == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        let _: () = redis::cmd("CLIENT")
            .arg("UNPAUSE")
            .query_async(&mut connection)
            .await
            .unwrap();
        closed.expect("drop must close both Pub/Sub and pending snapshot connections");
    }

    #[tokio::test]
    async fn redis_cancelled_reload_retains_invalidation_and_reconciles_latest_snapshot() {
        let Ok(url) = std::env::var("TACACSRS_SONIC_TEST_REDIS_URL") else {
            return;
        };
        let settings = test_settings(url, Duration::ZERO);
        let mut connection = settings.connect().await.unwrap();
        seed_redis(&mut connection).await;
        let mut observation = SonicObservation::open(settings.clone(), None)
            .await
            .unwrap();
        let baseline = candidate_to_observed(try_reload(&settings).await.unwrap(), None).unwrap();
        let (release, pending) = tokio::sync::oneshot::channel::<()>();
        observation.inner.replace_pending_read(
            async move {
                pending.await.unwrap();
                Ok(baseline)
            }
            .boxed(),
        );
        {
            let next = observation.next();
            tokio::pin!(next);
            std::future::poll_fn(|context| {
                assert!(std::future::Future::poll(next.as_mut(), context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        set_field(&mut connection, "TACPLUS_SERVER|192.0.2.10", "timeout", "9").await;
        timeout(Duration::from_secs(1), async {
            while !observation.inner.has_pending_signal().unwrap() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        release.send(()).unwrap();
        let Some(ConfigChangeEvent::Changed(first)) = observation.next().await.unwrap() else {
            panic!("baseline expected");
        };
        assert_ne!(
            first
                .config
                .server
                .iter()
                .find(|server| server.address == "192.0.2.10")
                .unwrap()
                .timeout,
            9
        );
        let Some(ConfigChangeEvent::Changed(latest)) = observation.next().await.unwrap() else {
            panic!("replacement expected");
        };
        assert_eq!(
            latest
                .config
                .server
                .iter()
                .find(|server| server.address == "192.0.2.10")
                .unwrap()
                .timeout,
            9
        );
        let pump = observation.inner.pump_abort_handle();
        drop(observation);
        timeout(Duration::from_secs(1), async {
            while !pump.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("notification pump must stop");
    }

    #[tokio::test]
    async fn redis_disconnect_interrupts_pending_reload_and_reopen_reads_fresh_baseline() {
        let Ok(url) = std::env::var("TACACSRS_SONIC_TEST_REDIS_URL") else {
            return;
        };
        let settings = test_settings(url, Duration::ZERO);
        let mut connection = settings.connect().await.unwrap();
        seed_redis(&mut connection).await;
        let mut observation = SonicObservation::open(settings.clone(), None)
            .await
            .unwrap();
        observation
            .inner
            .replace_pending_read(std::future::pending().boxed());
        let _: i64 = redis::cmd("CLIENT")
            .arg("KILL")
            .arg("TYPE")
            .arg("PUBSUB")
            .query_async(&mut connection)
            .await
            .unwrap();
        assert!(timeout(Duration::from_secs(1), observation.next())
            .await
            .unwrap()
            .is_err());
        drop(observation);
        set_field(&mut connection, "TACPLUS_SERVER|192.0.2.10", "timeout", "12").await;
        let mut observation = SonicObservation::open(settings, None).await.unwrap();
        let Some(ConfigChangeEvent::Changed(baseline)) = observation.next().await.unwrap() else {
            panic!("fresh baseline expected");
        };
        assert_eq!(
            baseline
                .config
                .server
                .iter()
                .find(|server| server.address == "192.0.2.10")
                .unwrap()
                .timeout,
            12
        );
    }

    #[tokio::test]
    async fn redis_idle_subscription_drop_closes_pubsub_connection() {
        let Ok(url) = std::env::var("TACACSRS_SONIC_TEST_REDIS_URL") else {
            return;
        };
        let settings = test_settings(url, Duration::ZERO);
        let mut connection = settings.connect().await.unwrap();
        seed_redis(&mut connection).await;
        let datastore = SonicConfigDb::new(settings);
        let mut events = datastore.observe().await.unwrap();
        next_event(&mut events, "baseline").await;
        drop(events);
        timeout(Duration::from_secs(1), async {
            loop {
                let clients: String = redis::cmd("CLIENT")
                    .arg("LIST")
                    .arg("TYPE")
                    .arg("PUBSUB")
                    .query_async(&mut connection)
                    .await
                    .unwrap();
                if clients.trim().is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropping an idle subscription must close its Redis connection");
    }

    fn changed(event: ConfigChangeEvent) -> ConfigChange {
        let ConfigChangeEvent::Changed(change) = event else {
            panic!("changed event expected");
        };
        change
    }

    fn changed_proxy_endpoint(change: &ConfigChange) -> Option<&str> {
        change
            .local_services
            .as_deref()
            .expect("local services expected")
            .tacacs_proxy_endpoint
            .as_deref()
    }

    #[tokio::test]
    async fn redis_reads_only_selected_server_tables() {
        let Ok(url) = std::env::var("TACACSRS_SONIC_TEST_REDIS_URL") else {
            return;
        };
        let settings = test_settings(url, Duration::from_millis(20));
        let mut connection = settings.connect().await.unwrap();
        for (mode, inactive, expected) in [
            ("tls", "TACPLUS_SERVER", "192.0.2.20"),
            ("tcp", "TACPLUS_SERVER_TLS", "192.0.2.10"),
        ] {
            seed_redis(&mut connection).await;
            set_field(&mut connection, "TACPLUS_AGENT|global", "transport_mode", mode).await;
            let key = format!("{inactive}|192.0.2.30");
            connection
                .set::<_, _, ()>(&key, "not a hash")
                .await
                .unwrap();
            let mapped = try_reload(&settings).await.unwrap();
            assert_eq!(mapped.config.server.len(), 1);
            assert_eq!(mapped.config.server[0].address, expected);
            connection.del::<_, ()>(&key).await.unwrap();
            connection
                .hset::<_, _, _, ()>(&key, "priority", &[0xff_u8][..])
                .await
                .unwrap();
            assert!(try_reload(&settings).await.is_ok());
            set_field(&mut connection, "TACPLUS_AGENT|global", "transport_mode", "both").await;
            assert!(read_tacacs_tables(&mut connection).await.is_err());
        }
    }

    #[tokio::test]
    async fn redis_missing_agent_rejects_then_recovers_with_transport_and_policy_changes() {
        let Ok(url) = std::env::var("TACACSRS_SONIC_TEST_REDIS_URL") else {
            return;
        };
        let settings = test_settings(url, Duration::from_millis(20));
        let mut connection = settings.connect().await.expect("connect test Redis");
        seed_redis(&mut connection).await;
        connection
            .del::<_, ()>("TACPLUS_AGENT|global")
            .await
            .expect("delete agent");

        let datastore = SonicConfigDb::with_listener_patch(settings, LocalServicesPatch::default());
        let mut events = datastore.observe().await.expect("subscribe");
        assert!(matches!(
            next_event(&mut events, "missing agent").await,
            ConfigChangeEvent::CandidateRejected
        ));

        connection
            .hset_multiple::<_, _, _, ()>(
                "TACPLUS_AGENT|global",
                &[
                    ("transport_mode", "tls"),
                    ("local_listen_address", "127.0.0.1"),
                    ("local_listen_port", "4949"),
                ],
            )
            .await
            .expect("add agent");
        let bound = changed(next_event(&mut events, "agent arrives").await);
        assert_eq!(bound.config.server.len(), 1);
        assert_eq!(bound.config.server[0].address, "192.0.2.20");
        assert_eq!(changed_proxy_endpoint(&bound), Some("127.0.0.1:4949"));
        set_field(
            &mut connection,
            "TACPLUS_AGENT|global",
            "credential_refresh_interval_seconds",
            "8",
        )
        .await;
        let refresh = changed(next_event(&mut events, "policy only").await);
        assert!(refresh.delta.is_empty());
        assert_eq!(
            refresh
                .runtime_policy
                .unwrap()
                .credential_refresh_interval_seconds,
            8
        );
        set_field(&mut connection, "TACPLUS_AGENT|authorization", "max_body_length", "32768").await;
        let limits = changed(next_event(&mut events, "authorization limits").await);
        assert!(limits.delta.is_empty());
        assert_eq!(
            limits
                .runtime_policy
                .unwrap()
                .authorization
                .as_ref()
                .unwrap()
                .max_body_length,
            32768
        );
        connection
            .del::<_, ()>("TACPLUS_AGENT|authorization")
            .await
            .unwrap();
        let reset = changed(next_event(&mut events, "restore authorization defaults").await);
        assert!(reset.runtime_policy.unwrap().authorization.is_none());
        set_field(
            &mut connection,
            "TACPLUS_AGENT|certificate_revocation",
            "allowed_distribution_point@",
            "http://pki.example.net/crl/*",
        )
        .await;
        let revocation = changed(next_event(&mut events, "revocation policy only").await);
        assert!(revocation.delta.root_metadata_changed);
        assert_eq!(
            revocation
                .config
                .certificate_revocation
                .as_ref()
                .unwrap()
                .enforcement,
            tacacsrs_config::tacacsrs::Enforcement::HardFail
        );
        connection
            .del::<_, ()>("TACPLUS_SERVER_TLS|192.0.2.20")
            .await
            .unwrap();
        let no_tls = changed(next_event(&mut events, "remove TLS peer").await);
        assert!(no_tls.config.server.is_empty());
        set_field(&mut connection, "TACPLUS_AGENT|global", "transport_mode", "tcp").await;
        let tcp = changed(next_event(&mut events, "tcp only").await);
        assert_eq!(tcp.config.server.len(), 1);
        assert_eq!(tcp.config.server[0].address, "192.0.2.10");
    }

    #[tokio::test]
    async fn redis_agent_changes_move_the_proxy_with_server_reload() {
        let Ok(url) = std::env::var("TACACSRS_SONIC_TEST_REDIS_URL") else {
            return;
        };
        let settings = test_settings(url, Duration::from_millis(20));
        let mut connection = settings.connect().await.expect("connect test Redis");
        seed_redis(&mut connection).await;

        let datastore = SonicConfigDb::with_listener_patch(settings, LocalServicesPatch::default());
        let initial = datastore.load().await.expect("initial complete snapshot");
        assert_eq!(initial.server.len(), 2);
        assert!(initial.server.iter().any(|server| {
            server
                .client_identity
                .as_ref()
                .and_then(|identity| identity.tls13_epsk.as_ref())
                .is_some()
        }));
        let mut events = datastore.observe().await.expect("subscribe");

        // observe() establishes the subscription before it emits the baseline.
        let baseline = changed(next_event(&mut events, "initial baseline change").await);
        assert_eq!(changed_proxy_endpoint(&baseline), Some("127.0.0.1:49"));

        set_field(&mut connection, "TACPLUS_AGENT|global", "local_listen_port", "50").await;
        set_field(&mut connection, "TACPLUS_SERVER|192.0.2.10", "timeout", "6").await;
        set_field(&mut connection, "TACPLUS_SERVER_TLS|192.0.2.20", "timeout", "7").await;
        let changed_event = changed(next_event(&mut events, "changed event").await);
        assert_eq!(changed_proxy_endpoint(&changed_event), Some("127.0.0.1:50"));
        assert_eq!(changed_event.config.server.len(), 2);
        assert_eq!(changed_event.config.server[0].address, "192.0.2.20");
        assert_eq!(changed_event.config.server[0].timeout, 7);
        assert_eq!(changed_event.config.server[1].name, sonic_server_name("192.0.2.10"));
        assert_eq!(changed_event.config.server[1].timeout, 6);
        assert!(changed_event
            .delta
            .modified_servers
            .contains(&sonic_server_name("192.0.2.10")));
        assert!(changed_event
            .delta
            .modified_servers
            .contains(&sonic_server_name("192.0.2.20")));

        connection
            .del::<_, ()>("TACPLUS_AGENT|global")
            .await
            .expect("delete agent");
        assert!(matches!(
            next_event(&mut events, "agent deletion").await,
            ConfigChangeEvent::CandidateRejected
        ));

        connection
            .hset_multiple::<_, _, _, ()>(
                "TACPLUS_AGENT|global",
                &[
                    ("transport_mode", "both"),
                    ("local_listen_address", "127.0.0.1"),
                    ("local_listen_port", "49"),
                ],
            )
            .await
            .expect("restore agent");
        let restored = changed(next_event(&mut events, "agent restore").await);
        assert_eq!(changed_proxy_endpoint(&restored), Some("127.0.0.1:49"));

        assert_rejected_agent_recovery(&mut connection, &mut events).await;

        connection
            .del::<_, ()>(&["TACPLUS_SERVER|192.0.2.10", "TACPLUS_SERVER_TLS|192.0.2.20"])
            .await
            .unwrap();
        let empty = changed(next_event(&mut events, "remove final servers").await);
        assert_eq!(empty.config.server.len(), 0);
        assert_eq!(empty.delta.removed_servers.len(), 2);
    }
}
