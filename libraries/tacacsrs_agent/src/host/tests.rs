//! Acceptance tests for [`HostApplicationBuilder`] and [`AgentHost`].

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use dill::component;
use tokio_util::sync::CancellationToken;

use crate::DiagnosticsHandle;
use tacacsrs_config::source::StaticDatastore;
use tacacsrs_config::tacacsrs::LocalServices;
use tacacsrs_config::{
    EpskSupportedHash, TacacsPlusBuilder, TacacsPlusServerBuilder, TacacsPlusServerType, Tls13Epsk,
    TlsClientClientIdentity,
};
use tacacsrs_lifecycle::{ApplicationReadiness, HealthRegistry, HostedService, ShutdownSignal};
use tacacsrs_provider::{CredentialProvider, SourceBundle};

use super::{run_until, HostApplicationBuilder};

const READINESS_GROUP: &str = "fixture-readiness";

fn fixture_source() -> SourceBundle {
    let config = TacacsPlusBuilder::new()
        .with_server_builder(
            TacacsPlusServerBuilder::new("fixture", TacacsPlusServerType::all(), "127.0.0.1", 49)
                .with_shared_secret("test-key"),
        )
        .build()
        .unwrap();
    SourceBundle {
        datastore: Arc::new(StaticDatastore::new(config)),
        credentials: CredentialProvider::none(),
        local_services: LocalServices {
            client_api_enabled: false,
            tacacs_proxy_enabled: true,
            tacacs_proxy_endpoint: Some("127.0.0.1:0".to_owned()),
            ..LocalServices::default()
        },
    }
}

fn proxy_builder() -> HostApplicationBuilder {
    let mut builder = HostApplicationBuilder::new();
    builder
        .with_source_bundle(fixture_source())
        .add_tacacs_proxy();
    builder
}

#[derive(Default)]
struct FixtureState {
    constructed: AtomicUsize,
    runs: AtomicUsize,
    healthy_runs: AtomicUsize,
}

struct FixtureService {
    state: Arc<FixtureState>,
    registry: Arc<HealthRegistry>,
    diagnostics: Arc<DiagnosticsHandle>,
}

#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn HostedService)]
impl FixtureService {
    fn new(
        state: Arc<FixtureState>,
        registry: Arc<HealthRegistry>,
        diagnostics: Arc<DiagnosticsHandle>,
    ) -> Self {
        state.constructed.fetch_add(1, Ordering::AcqRel);
        Self {
            state,
            registry,
            diagnostics,
        }
    }
}

#[async_trait]
impl HostedService for FixtureService {
    fn name(&self) -> &'static str {
        "Fixture"
    }

    async fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> anyhow::Result<()> {
        self.diagnostics.statistics()?;
        self.state.runs.fetch_add(1, Ordering::AcqRel);
        if self
            .registry
            .wait_until_group_healthy(READINESS_GROUP, &shutdown)
            .await
        {
            self.state.healthy_runs.fetch_add(1, Ordering::AcqRel);
        }
        shutdown.requested().await;
        Ok(())
    }
}

#[tokio::test]
async fn registered_service_injects_runtime_singletons_and_observes_readiness() {
    let state = Arc::new(FixtureState::default());
    let mut builder = proxy_builder();
    builder
        .services()
        .add_shared(state.clone())
        .add_health_check_service_in_group::<ApplicationReadiness>(
            READINESS_GROUP,
            ApplicationReadiness::NAME,
        )
        .add_hosted_service::<FixtureService>();

    let host = builder.build().await.unwrap();
    assert_eq!(state.constructed.load(Ordering::Acquire), 1);
    assert_eq!(state.runs.load(Ordering::Acquire), 0, "Build must not start services");

    let cancellation = CancellationToken::new();
    let stop = cancellation.clone();
    let task = tokio::spawn(async move { host.run_until(stop.cancelled_owned()).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.healthy_runs.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("The service must observe application readiness");
    cancellation.cancel();
    task.await.unwrap().unwrap();
    assert_eq!(state.runs.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn invalid_static_source_stops_the_application_with_an_error() {
    let mut config = TacacsPlusBuilder::new()
        .with_server_builder(
            TacacsPlusServerBuilder::new("fixture", TacacsPlusServerType::all(), "127.0.0.1", 449)
                .with_shared_secret("test-key"),
        )
        .build()
        .unwrap();
    let server = &mut config.server[0];
    server.shared_secret = None;
    server.client_identity = Some(TlsClientClientIdentity {
        credentials_reference: None,
        certificate: None,
        tls13_epsk: Some(Tls13Epsk {
            inline_definition: None,
            central_keystore_reference: Some("missing".to_owned()),
            external_identity: "client".to_owned(),
            hash: EpskSupportedHash::Sha256,
            context: None,
            target_protocol: None,
            target_kdf: None,
            psk_dhe_ke_groups: Vec::new(),
        }),
    });
    let mut builder = HostApplicationBuilder::new();
    builder
        .with_source_bundle(SourceBundle {
            datastore: Arc::new(StaticDatastore::new(config)),
            credentials: CredentialProvider::none(),
            local_services: LocalServices {
                client_api_enabled: false,
                tacacs_proxy_enabled: true,
                tacacs_proxy_endpoint: Some("127.0.0.1:0".to_owned()),
                ..LocalServices::default()
            },
        })
        .add_tacacs_proxy()
        .add_invalid_source_shutdown();

    let result =
        tokio::time::timeout(Duration::from_secs(5), run_until(builder, std::future::pending()))
            .await
            .expect("The invalid source must stop the application");
    let error = result.expect_err("The application must stop with an error");
    assert!(
        error
            .to_string()
            .contains("source configuration is invalid"),
        "{error:#}"
    );
}

#[tokio::test]
async fn enabled_service_without_a_listener_fails_build() {
    let mut builder = HostApplicationBuilder::new();
    builder.with_source_bundle(fixture_source());
    let Err(error) = builder.build().await else {
        panic!("An enabled proxy without a listener registration must fail build");
    };
    assert!(
        format!("{error:#}")
            .contains("enables the TACACS+ proxy, and no service supplies its listener"),
        "{error:#}"
    );
}

#[tokio::test]
async fn lifetime_stop_ends_the_application_successfully() {
    let host = proxy_builder().build().await.unwrap();
    let lifetime = host.lifetime().clone();
    let task = tokio::spawn(host.run_until(std::future::pending()));
    lifetime.stop();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("A lifetime stop must stop the application")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn missing_source_bundle_fails_build() {
    let mut builder = HostApplicationBuilder::new();
    builder.add_tacacs_proxy();
    let Err(error) = builder.build().await else {
        panic!("Missing SourceBundle must fail build");
    };
    assert!(format!("{error:#}").contains("SourceBundle"), "{error:#}");
}

#[test]
fn host_futures_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&HostApplicationBuilder::new().build());
    assert_send(&super::run_until(HostApplicationBuilder::new(), async { Ok(()) }));
}

struct ChangeObservation(tokio::sync::mpsc::Receiver<tacacsrs_config::source::ConfigChangeEvent>);

#[async_trait]
impl tacacsrs_config::source::ConfigObservation for ChangeObservation {
    async fn next(&mut self) -> anyhow::Result<Option<tacacsrs_config::source::ConfigChangeEvent>> {
        Ok(self.0.recv().await)
    }
}

struct ChangeDatastore(
    tokio::sync::Mutex<
        Option<tokio::sync::mpsc::Receiver<tacacsrs_config::source::ConfigChangeEvent>>,
    >,
);

#[async_trait]
impl tacacsrs_config::source::ConfigDatastore for ChangeDatastore {
    fn label(&self) -> &'static str {
        "change fixture"
    }

    fn behavior(&self) -> tacacsrs_config::source::SourceBehavior {
        tacacsrs_config::source::SourceBehavior::new(
            tacacsrs_config::source::ChangeNotificationMode::Continuous,
        )
    }

    async fn load(&self) -> anyhow::Result<tacacsrs_config::TacacsPlus> {
        anyhow::bail!("the fixture only sends changes")
    }

    async fn observe(&self) -> anyhow::Result<Box<dyn tacacsrs_config::source::ConfigObservation>> {
        let receiver = self
            .0
            .lock()
            .await
            .take()
            .expect("the runtime observes once");
        Ok(Box::new(ChangeObservation(receiver)))
    }
}

fn client_api_only(path: &std::path::Path) -> LocalServices {
    LocalServices {
        client_api_endpoint: path.to_str().unwrap().to_owned(),
        ..LocalServices::default()
    }
}

#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn a_datastore_change_moves_the_client_api_socket() {
    let directory = std::env::temp_dir().join(format!(
        "tacacsrs-host-client-api-move-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let (first, second) = (directory.join("first.sock"), directory.join("second.sock"));
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    let mut builder = HostApplicationBuilder::new();
    builder
        .with_source_bundle(SourceBundle {
            datastore: Arc::new(ChangeDatastore(tokio::sync::Mutex::new(Some(receiver)))),
            credentials: CredentialProvider::none(),
            local_services: client_api_only(&first),
        })
        .add_client_api();
    let host = builder.build().await.unwrap();
    let config = Arc::new(
        TacacsPlusBuilder::new()
            .with_server_builder(
                TacacsPlusServerBuilder::new(
                    "fixture",
                    TacacsPlusServerType::all(),
                    "192.0.2.10",
                    49,
                )
                .with_shared_secret("test-key"),
            )
            .build()
            .unwrap(),
    );
    let stop = async {
        let connects = |path: std::path::PathBuf| async move {
            tokio::net::UnixStream::connect(path).await.is_ok()
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while !connects(first.clone()).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the client API must bind the first socket");
        sender
            .send(tacacsrs_config::source::ConfigChangeEvent::Changed(
                tacacsrs_config::source::ConfigChange {
                    runtime_policy: None,
                    local_services: Some(Arc::new(client_api_only(&second))),
                    delta: tacacsrs_config::source::ConfigDelta::diff(None, &config),
                    config: Arc::clone(&config),
                },
            ))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !(connects(second.clone()).await && !first.exists()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the client API must move to the second socket");
    };
    tokio::time::timeout(Duration::from_secs(10), host.run_until(stop))
        .await
        .unwrap()
        .unwrap();
    assert!(!second.exists(), "shutdown must remove the socket");
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn live_local_services_reload_cannot_replace_the_statistics_file() {
    let directory = std::env::temp_dir().join(format!(
        "tacacsrs-host-stats-protect-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let socket = directory.join("tacacs.sock");
    let stats_file = directory.join("statistics.json");
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    let mut builder = HostApplicationBuilder::new();
    builder
        .with_source_bundle(SourceBundle {
            datastore: Arc::new(ChangeDatastore(tokio::sync::Mutex::new(Some(receiver)))),
            credentials: CredentialProvider::none(),
            local_services: client_api_only(&socket),
        })
        .add_client_api()
        .add_statistics_file(stats_file.clone(), Vec::new());
    let host = builder.build().await.unwrap();
    let health = host.runtime().health();
    let config = Arc::new(
        TacacsPlusBuilder::new()
            .with_server_builder(
                TacacsPlusServerBuilder::new(
                    "fixture",
                    TacacsPlusServerType::all(),
                    "192.0.2.10",
                    49,
                )
                .with_shared_secret("test-key"),
            )
            .build()
            .unwrap(),
    );
    let stop = async {
        sender
            .send(tacacsrs_config::source::ConfigChangeEvent::Changed(
                tacacsrs_config::source::ConfigChange {
                    runtime_policy: None,
                    local_services: None,
                    delta: tacacsrs_config::source::ConfigDelta::diff(None, &config),
                    config: Arc::clone(&config),
                },
            ))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while tokio::net::UnixStream::connect(&socket).await.is_err()
                || !health.snapshot().has_applied_configuration()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("baseline socket and configuration must apply");

        sender
            .send(tacacsrs_config::source::ConfigChangeEvent::Changed(
                tacacsrs_config::source::ConfigChange {
                    runtime_policy: None,
                    local_services: Some(Arc::new(client_api_only(&stats_file))),
                    delta: tacacsrs_config::source::ConfigDelta::default(),
                    config: Arc::clone(&config),
                },
            ))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !health
                .snapshot()
                .degradation_reasons()
                .contains(&crate::DegradationReason::CandidateConfigurationRejected)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reloaded listener targeting statistics file must be rejected");
        assert!(tokio::net::UnixStream::connect(&socket).await.is_ok());
    };
    tokio::time::timeout(Duration::from_secs(10), host.run_until(stop))
        .await
        .unwrap()
        .unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}
