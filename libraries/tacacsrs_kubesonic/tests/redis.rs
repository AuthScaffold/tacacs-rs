//! Isolated Redis tests. No host ConfigDB instance is used.

use std::collections::BTreeMap;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use redis::IntoConnectionInfo;
use tacacsrs_config::source::{ConfigChangeEvent, ConfigDatastore};
use tacacsrs_kubesonic::datastore::KubeSonicConfigDb;
use tacacsrs_kubesonic::environment::{Environment, SourceSettings};
use tacacsrs_kubesonic::registration::{
    registration_settings, LoopbackRegistrar, LoopbackRegistration, RegistrationState,
    RegistrationStatus, REGISTRATION_READINESS_GROUP,
};
use tacacsrs_lifecycle::{
    async_trait, BoxError, HealthCheck, HealthCheckContext, HealthCheckResult, HealthRegistration,
    HealthRegistry, HostedService, ShutdownRequester,
};

struct Flag(Arc<AtomicBool>);

#[async_trait]
impl HealthCheck for Flag {
    async fn check(&self, _: &HealthCheckContext) -> Result<HealthCheckResult, BoxError> {
        Ok(if self.0.load(Ordering::Acquire) {
            HealthCheckResult::healthy()
        } else {
            HealthCheckResult::unhealthy()
        })
    }
}

fn registrar(
    input: &Environment,
    ready: Arc<AtomicBool>,
    status: Arc<RegistrationStatus>,
) -> Arc<LoopbackRegistrar> {
    let settings = Arc::new(registration_settings(input).unwrap().unwrap());
    let readiness = Arc::new(
        HealthRegistry::new(vec![
            HealthRegistration::new("flag", Flag(ready)).with_group(REGISTRATION_READINESS_GROUP)
        ])
        .unwrap(),
    );
    Arc::new(LoopbackRegistrar::new(settings, readiness, status))
}

struct Redis {
    child: Child,
    _directory: tempfile::TempDir,
    settings: SourceSettings,
}

impl Drop for Redis {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Redis {
    async fn start() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("redis.sock");
        let child = Command::new("redis-server")
            .args([
                "--port",
                "0",
                "--save",
                "",
                "--appendonly",
                "no",
                "--unixsocket",
            ])
            .arg(&socket)
            .args(["--notify-keyspace-events", ""])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("Redis is required");
        let mut settings = Environment::parse(BTreeMap::new()).unwrap().source;
        settings.socket = socket;
        settings.reconcile_interval = Duration::from_millis(50);
        settings.retry_interval = Duration::from_millis(25);
        let server = Self {
            child,
            _directory: directory,
            settings,
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if server.connect().await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Redis startup deadline");
        server
    }

    async fn connect(&self) -> redis::RedisResult<redis::aio::MultiplexedConnection> {
        let info = redis::ConnectionAddr::Unix(self.settings.socket.clone())
            .into_connection_info()?
            .set_redis_settings(
                redis::RedisConnectionInfo::default().set_db(self.settings.database),
            );
        redis::Client::open(info)?
            .get_multiplexed_async_connection()
            .await
    }

    async fn command<T: redis::FromRedisValue>(&self, command: &redis::Cmd) -> T {
        command
            .query_async(&mut self.connect().await.unwrap())
            .await
            .unwrap()
    }
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn observes_complete_snapshots_and_final_removal_without_notifications() {
    let redis = Redis::start().await;
    redis
        .command::<()>(
            redis::cmd("HSET")
                .arg("TACPLUS_SERVER|192.0.2.1")
                .arg("priority")
                .arg(2),
        )
        .await;
    let datastore = KubeSonicConfigDb::new(redis.settings.clone()).unwrap();
    let mut observation = datastore.observe().await.unwrap();
    let next = tokio::time::timeout(Duration::from_secs(2), observation.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(next, ConfigChangeEvent::Changed(change) if change.config.server.len() == 1));
    redis
        .command::<()>(
            redis::cmd("HSET")
                .arg("TACPLUS_SERVER|192.0.2.1")
                .arg("priority")
                .arg(65),
        )
        .await;
    let next = tokio::time::timeout(Duration::from_secs(2), observation.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(next, ConfigChangeEvent::CandidateRejected));
    redis
        .command::<()>(redis::cmd("DEL").arg("TACPLUS_SERVER|192.0.2.1"))
        .await;
    let next = tokio::time::timeout(Duration::from_secs(2), observation.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(next, ConfigChangeEvent::Changed(change) if change.config.server.is_empty()));
    assert!(datastore.load().await.unwrap().server.is_empty());
}

async fn next(
    observation: &mut Box<dyn tacacsrs_config::source::ConfigObservation>,
) -> Result<ConfigChangeEvent, tokio::time::error::Elapsed> {
    tokio::time::timeout(Duration::from_millis(500), observation.next())
        .await
        .map(|event| event.unwrap().unwrap())
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn unchanged_snapshots_emit_only_after_a_rejection() {
    let redis = Redis::start().await;
    let key = "TACPLUS_SERVER|192.0.2.1";
    redis
        .command::<()>(redis::cmd("HSET").arg(key).arg("priority").arg(2))
        .await;
    let datastore = KubeSonicConfigDb::new(redis.settings.clone()).unwrap();
    let mut observation = datastore.observe().await.unwrap();
    assert!(matches!(next(&mut observation).await, Ok(ConfigChangeEvent::Changed(_))));
    assert!(next(&mut observation).await.is_err(), "An unchanged snapshot emitted a candidate");
    redis
        .command::<()>(
            redis::cmd("HSET")
                .arg(key)
                .arg("priority")
                .arg("x".repeat(17)),
        )
        .await;
    assert!(matches!(next(&mut observation).await, Ok(ConfigChangeEvent::CandidateRejected)));
    redis
        .command::<()>(redis::cmd("HSET").arg(key).arg("priority").arg(2))
        .await;
    assert!(matches!(next(&mut observation).await, Ok(ConfigChangeEvent::Changed(_))));
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn registration_owns_only_complete_unchanged_rows() {
    let redis = Redis::start().await;
    let key = "TACPLUS_SERVER|127.0.0.1";
    let mut registration = LoopbackRegistration::new(redis.settings.clone(), 32, 5049);
    registration.remove_stale().await.unwrap();
    assert_eq!(
        registration.reconcile(false).await.unwrap(),
        RegistrationState::WaitingForReadiness
    );
    assert!(!redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await);
    assert_eq!(registration.reconcile(true).await.unwrap(), RegistrationState::Registered);
    let values: Vec<String> = redis
        .command(redis::cmd("HMGET").arg(key).arg("tcp_port").arg("priority"))
        .await;
    assert_eq!(values, ["5049", "32"]);
    redis
        .command::<()>(redis::cmd("HSET").arg(key).arg("owner").arg("external"))
        .await;
    registration.cleanup().await.unwrap();
    assert!(redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await);
    redis.command::<()>(redis::cmd("DEL").arg(key)).await;
    registration.reconcile(true).await.unwrap();
    registration.cleanup().await.unwrap();
    assert!(!redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await);
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn a_different_row_is_a_conflict_and_is_preserved() {
    let redis = Redis::start().await;
    let key = "TACPLUS_SERVER|127.0.0.1";
    redis
        .command::<()>(
            redis::cmd("HSET")
                .arg(key)
                .arg("tcp_port")
                .arg(49)
                .arg("priority")
                .arg(32),
        )
        .await;
    let mut registration = LoopbackRegistration::new(redis.settings.clone(), 32, 5049);
    assert_eq!(registration.reconcile(true).await.unwrap(), RegistrationState::Conflict);
    registration.cleanup().await.unwrap();
    let port: String = redis
        .command(redis::cmd("HGET").arg(key).arg("tcp_port"))
        .await;
    assert_eq!(port, "49");
    redis.command::<()>(redis::cmd("DEL").arg(key)).await;
    redis
        .command::<()>(redis::cmd("SET").arg(key).arg("text"))
        .await;
    assert_eq!(registration.reconcile(true).await.unwrap(), RegistrationState::Conflict);
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn uncertain_registration_cannot_report_successful_cleanup() {
    let redis = Redis::start().await;
    let mut settings = redis.settings.clone();
    settings.command_timeout = Duration::from_millis(20);
    let mut registration = LoopbackRegistration::new(settings, 32, 5049);
    redis
        .command::<()>(redis::cmd("CLIENT").arg("PAUSE").arg(500).arg("WRITE"))
        .await;
    assert!(registration.reconcile(true).await.is_err());
    assert!(registration.cleanup().await.is_err());
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn registrar_waits_for_readiness_and_cleans_up_its_row() {
    let redis = Redis::start().await;
    let key = "TACPLUS_SERVER|127.0.0.1";
    redis
        .command::<()>(redis::cmd("HSET").arg(key).arg("old").arg("value"))
        .await;
    let mut input = Environment::parse(BTreeMap::new()).unwrap();
    input.source = redis.settings.clone();
    input.loopback.enabled = true;
    input.loopback.retry_interval = Duration::from_millis(25);
    let ready = Arc::new(AtomicBool::new(false));
    let status = Arc::new(RegistrationStatus::default());
    let registrar = registrar(&input, ready.clone(), status.clone());
    assert!(redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await);
    assert_eq!(status.state(), RegistrationState::Starting);
    let shutdown = ShutdownRequester::new();
    let handle = tokio::spawn(registrar.run(shutdown.signal()));
    tokio::time::timeout(Duration::from_secs(2), async {
        while redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while status.state() != RegistrationState::WaitingForReadiness {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    ready.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    ready.store(false, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert!(redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await);
    assert_eq!(status.state(), RegistrationState::Registered);
    shutdown.request();
    handle.await.unwrap().unwrap();
    assert!(!redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await);
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn stopped_registrar_does_not_remove_stale_row() {
    let redis = Redis::start().await;
    let key = "TACPLUS_SERVER|127.0.0.1";
    redis
        .command::<()>(redis::cmd("HSET").arg(key).arg("old").arg("value"))
        .await;
    let mut input = Environment::parse(BTreeMap::new()).unwrap();
    input.source = redis.settings.clone();
    input.loopback.enabled = true;
    let shutdown = ShutdownRequester::new();
    shutdown.request();
    registrar(&input, Arc::new(AtomicBool::new(true)), Arc::default())
        .run(shutdown.signal())
        .await
        .unwrap();
    assert!(redis.command::<bool>(redis::cmd("EXISTS").arg(key)).await);
}
