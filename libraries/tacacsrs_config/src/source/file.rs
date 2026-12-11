//! File-backed configuration source for CLI and YANG-file inputs.
//!
//! [`CliFileDatastore`] implements the [`ConfigDatastore`]
//! contract over parsed CLI inputs. It rebuilds the canonical
//! [`TacacsPlus`] snapshot from the normalized input model in
//! [`crate::input`], watches the referenced files, and republishes validated
//! snapshots. Raw CLI and credential-file normalization stays in
//! [`crate::input`]; this module owns only the observation backend.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use notify::event::ModifyKind;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::watch;

use crate::input::{tacacs_plus_from_cli_input, CliDatastoreInput};
use crate::TacacsPlus;
#[cfg(windows)]
use super::directory_watch::DirectoryWatch;
use super::file_observation::{FileObservationState, ObservationContext};
use super::{
    ChangeNotificationMode, ConfigChange, ConfigChangeEvent, ConfigDatastore, ConfigDelta,
    ConfigObservation, SourceBehavior,
};

/// File-backed datastore for CLI-supplied TACACS+ configuration inputs.
///
/// The datastore rebuilds the effective [`TacacsPlus`] snapshot after each
/// relevant file event. It publishes a successful rebuild to subscribers. If
/// a reload fails, it logs the error and keeps the active configuration.
/// Subscriptions install observation before publishing an initial snapshot.
/// The observation owns its watcher and pending read. Reads use Tokio's blocking
/// pool, so they do not block the async runtime. A started blocking read can
/// finish after session drop, but it cannot publish into a dropped session.
/// Observation failure interrupts a pending read and prevents candidate publication.
/// Linux observations remain passive while idle. Windows observations check
/// captured directory identities every 100 ms because a native watcher can
/// stop silently. Removal, rename, or replacement fails the observation. No
/// detached monitor is used.
#[derive(Debug, Clone)]
pub struct CliFileDatastore {
    input: CliDatastoreInput,
}

impl CliFileDatastore {
    /// Creates a file-backed datastore from parsed CLI inputs.
    #[must_use]
    pub fn new(input: CliDatastoreInput) -> Self {
        Self { input }
    }

    /// Returns the parsed input model for each configuration snapshot.
    #[must_use]
    pub fn input(&self) -> &CliDatastoreInput {
        &self.input
    }

    async fn open_observation(&self) -> anyhow::Result<FileObservation> {
        let mut input = self.input.clone();
        input.capture_paths().await?;
        let watched_paths = input.watched_paths();
        let (events, invalidations) = watch::channel(None::<Arc<notify::Error>>);
        #[cfg(windows)]
        let mut directory_watch = None;
        let watcher = if watched_paths.is_empty() {
            None
        } else {
            let watch_dirs = watch_directories(&watched_paths);
            #[cfg(windows)]
            let captured_directory_watch = DirectoryWatch::new(watch_dirs.clone())?;
            let directories = watch_dirs.clone();
            let mut watcher = RecommendedWatcher::new(
                move |event: notify::Result<Event>| {
                    let error = match event {
                        Ok(event)
                            if event.paths.iter().any(|path| directories.contains(path))
                                && matches!(
                                    event.kind,
                                    EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_))
                                ) =>
                        {
                            Some(Arc::new(notify::Error::generic(
                                "Configuration directory was removed or renamed",
                            )))
                        }
                        Ok(event) if event_touches_watched_path(&event, &watched_paths) => None,
                        Ok(_) => return,
                        Err(error) => Some(Arc::new(error)),
                    };
                    events.send_modify(|current| {
                        if current.is_none() {
                            *current = error;
                        }
                    });
                },
                Config::default(),
            )
            .context("create configuration watcher")?;
            for directory in watch_dirs {
                watcher
                    .watch(&directory, RecursiveMode::NonRecursive)
                    .with_context(|| {
                        format!("watch configuration directory {}", directory.display())
                    })?;
            }
            #[cfg(windows)]
            {
                captured_directory_watch.ensure_current()?;
                directory_watch = Some(captured_directory_watch);
            }
            Some(watcher)
        };
        Ok(FileObservation {
            observation: FileObservationState::new(
                watcher,
                #[cfg(windows)]
                directory_watch,
                invalidations,
                input.debounce,
                ObservationContext {
                    failure: "Configuration observation failed",
                    stopped: "configuration watcher stopped",
                    reader_stopped: "configuration reader stopped",
                },
            ),
            input,
            previous: None,
        })
    }
}

#[async_trait]
impl ConfigDatastore for CliFileDatastore {
    async fn observe(&self) -> anyhow::Result<Box<dyn ConfigObservation>> {
        Ok(Box::new(self.open_observation().await?))
    }

    fn behavior(&self) -> SourceBehavior {
        let change_notifications = if self.input.watched_paths().is_empty() {
            ChangeNotificationMode::None
        } else {
            ChangeNotificationMode::Continuous
        };

        SourceBehavior::new(change_notifications)
    }

    fn validation_options(&self) -> crate::ValidationOptions {
        self.input.validation_options()
    }

    async fn load(&self) -> anyhow::Result<TacacsPlus> {
        tacacs_plus_from_cli_input(&self.input)
    }

    fn label(&self) -> &'static str {
        self.input.label
    }
}

struct FileObservation {
    observation: FileObservationState<TacacsPlus>,
    input: CliDatastoreInput,
    previous: Option<Arc<TacacsPlus>>,
}

#[async_trait]
impl ConfigObservation for FileObservation {
    async fn next(&mut self) -> anyhow::Result<Option<ConfigChangeEvent>> {
        let input = &self.input;
        let Some(candidate) = self
            .observation
            .next(|| {
                let input = input.clone();
                tokio::task::spawn_blocking(move || tacacs_plus_from_cli_input(&input))
            })
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(match candidate {
            Ok(snapshot) => {
                let snapshot = Arc::new(snapshot);
                let delta = ConfigDelta::diff(self.previous.as_deref(), &snapshot);
                self.previous = Some(snapshot.clone());
                ConfigChangeEvent::Changed(ConfigChange {
                    config: snapshot,
                    delta,
                    runtime_policy: None,
                    local_services: None,
                })
            }
            Err(error) => {
                log_sanitized_candidate_rejection(self.input.label, &error);
                ConfigChangeEvent::CandidateRejected
            }
        }))
    }
}

#[cold]
#[inline(never)]
fn log_sanitized_candidate_rejection(label: &'static str, error: &anyhow::Error) {
    let json_diag = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::parse::JsonParseDiagnostic>());
    if let Some(diag) = json_diag {
        tracing::warn!(
            event = "config.candidate.rejected",
            code = tacacsrs_logging::FaultCode::ConfigCandidateInvalid.as_str(),
            datastore.name = label,
            parse.category = diag.category,
            parse.line = diag.line,
            parse.column = diag.column,
            "Rejected configuration candidate from file datastore"
        );
    } else {
        let is_io = error.chain().any(|cause| cause.is::<std::io::Error>());
        let reason = if is_io {
            "io"
        } else {
            "validation"
        };
        tracing::warn!(
            event = "config.candidate.rejected",
            code = tacacsrs_logging::FaultCode::ConfigCandidateInvalid.as_str(),
            datastore.name = label,
            reason,
            "Rejected configuration candidate from file datastore"
        );
    }
}

fn watch_directories(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs = BTreeSet::new();
    for path in paths {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        dirs.insert(dir.to_path_buf());
    }
    dirs.into_iter().collect()
}

fn event_touches_watched_path(event: &Event, watched_paths: &[PathBuf]) -> bool {
    if event.need_rescan() {
        return true;
    }
    if matches!(event.kind, EventKind::Access(_)) {
        return false;
    }
    if event.paths.is_empty() {
        return true;
    }
    event.paths.iter().any(|event_path| {
        watched_paths
            .iter()
            .any(|watched_path| paths_match(event_path, watched_path))
    })
}

fn paths_match(event_path: &Path, watched_path: &Path) -> bool {
    if event_path == watched_path {
        return true;
    }

    // We watch the parent directory, not the file. After an atomic rename,
    // `notify` can report a noncanonical form of the same path. Compare the
    // parent and file name to match it without watching unrelated files.
    event_path.file_name() == watched_path.file_name()
        && event_path.parent() == watched_path.parent()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use tokio::time::{timeout, Duration};

    use crate::source::ConfigDatastore;
    use crate::input::{
        CliConfigSource, CliDatastoreInput, CliSecurity, CliSecurityInputs, CliServerInput,
    };
    use super::*;

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn observation_filters_access_but_reconciles_rescan_events() {
        use notify::event::{AccessKind, Flag, ModifyKind};
        use notify::EventKind;

        let path = PathBuf::from("/tmp/configuration.json");
        let access = Event::new(EventKind::Access(AccessKind::Read)).add_path(path.clone());
        assert!(!event_touches_watched_path(&access, std::slice::from_ref(&path)));
        let modified = Event::new(EventKind::Modify(ModifyKind::Any)).add_path(path.clone());
        assert!(event_touches_watched_path(&modified, std::slice::from_ref(&path)));
        let rescan = Event::new(EventKind::Other).set_flag(Flag::Rescan);
        assert!(event_touches_watched_path(&rescan, std::slice::from_ref(&path)));
        assert!(event_touches_watched_path(
            &Event::new(EventKind::Any),
            std::slice::from_ref(&path)
        ));
        let unrelated = Event::new(EventKind::Any).add_path(PathBuf::from("/tmp/other.json"));
        assert!(!event_touches_watched_path(&unrelated, std::slice::from_ref(&path)));
        let credential = PathBuf::from("/credentials/key.pem");
        let credential_change = Event::new(EventKind::Any).add_path(credential.clone());
        assert!(event_touches_watched_path(&credential_change, &[path, credential]));
    }

    #[tokio::test]
    async fn atomic_replace_and_delete_recreate_preserve_delta_history() {
        let path = temp_config(&config("192.0.2.10"));
        let datastore = CliFileDatastore::new(
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::ZERO),
        );
        let mut observation = datastore.observe().await.unwrap();
        next_change(&mut observation).await;
        let replacement = path.with_extension("new");
        fs::write(&replacement, config("192.0.2.11")).unwrap();
        fs::rename(replacement, &path).unwrap();
        let replaced = next_change(&mut observation).await;
        assert_eq!(replaced.config.server[0].address, "192.0.2.11");
        assert_eq!(replaced.delta.modified_servers, ["primary"]);

        fs::remove_file(&path).unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(1), observation.next())
                .await
                .unwrap()
                .unwrap(),
            Some(ConfigChangeEvent::CandidateRejected)
        ));
        fs::write(&path, config("192.0.2.12")).unwrap();
        let recreated = next_change(&mut observation).await;
        assert_eq!(recreated.config.server[0].address, "192.0.2.12");
        assert_eq!(recreated.delta.modified_servers, ["primary"]);
        assert!(recreated.delta.added_servers.is_empty());
        drop(observation);
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn inline_observation_yields_one_baseline_then_ends() {
        let datastore = CliFileDatastore::new(CliDatastoreInput::new(
            CliConfigSource::Inline {
                servers: vec![CliServerInput::new("server-0", "192.0.2.10:49")],
                security: CliSecurity::from_cli_inputs(CliSecurityInputs {
                    shared_secret: Some("test-secret".to_owned()),
                    ..CliSecurityInputs::default()
                }),
            },
            "cli",
        ));
        let mut observation = datastore.observe().await.unwrap();
        assert!(matches!(observation.next().await.unwrap(), Some(ConfigChangeEvent::Changed(_))));
        assert!(observation.next().await.unwrap().is_none());
    }

    fn temp_config(contents: &str) -> PathBuf {
        let sequence = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock must be after epoch")
            .as_nanos();
        let path = std::env::temp_dir()
            .join(format!("cli-file-datastore-{}-{time}-{sequence}.json", std::process::id()));
        fs::write(&path, contents).expect("temporary configuration file must be written");
        path
    }

    fn temp_file(prefix: &str, contents: &[u8]) -> PathBuf {
        let sequence = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock must be after epoch")
            .as_nanos();
        let path = std::env::temp_dir()
            .join(format!("cli-file-datastore-{prefix}-{}-{time}-{sequence}", std::process::id()));
        fs::write(&path, contents).expect("temporary file must be written");
        path
    }

    fn sample_credential(file_name: &str) -> Vec<u8> {
        fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join("lde/containers/config/certificates")
                .join(file_name),
        )
        .expect("sample credential exists")
    }

    fn config(address: &str) -> String {
        format!(
            r#"{{
                "ietf-system-tacacs-plus:tacacs-plus": {{
                    "server": [{{
                        "name": "primary",
                        "server-type": "accounting",
                        "address": "{address}",
                        "port": 49,
                        "shared-secret": "secret1"
                    }}]
                }}
            }}"#
        )
    }

    async fn next_change(stream: &mut Box<dyn ConfigObservation>) -> crate::source::ConfigChange {
        let event = timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("change must arrive")
            .expect("observation must succeed")
            .expect("stream must yield a change");
        let crate::source::ConfigChangeEvent::Changed(change) = event else {
            panic!("expected changed event");
        };
        change
    }

    #[tokio::test]
    async fn normalized_input_uses_shared_source_and_preparation_contract() {
        use tacacsrs_networking::TacacsClient;

        use crate::input::{CliPskInputs, PskKeyExchangeMode, PskKeyMaterial};
        use crate::prepare::PrepareOptions;
        use crate::source::StaticDatastore;

        for security in [
            CliSecurityInputs {
                shared_secret: Some("test-secret".to_owned()),
                ..Default::default()
            },
            CliSecurityInputs {
                use_tls: true,
                psk: Some(CliPskInputs {
                    identity: "client".to_owned(),
                    key: PskKeyMaterial::Raw(b"test-psk-with-enough-bytes".to_vec()),
                    exchange: PskKeyExchangeMode::PskOnly,
                    groups: Vec::new(),
                }),
                ..Default::default()
            },
        ] {
            let datastore = CliFileDatastore::new(CliDatastoreInput::new(
                CliConfigSource::Inline {
                    servers: vec![
                        CliServerInput::new("first", "192.0.2.10:49")
                            .with_timeout_seconds(9)
                            .with_single_connection(false),
                        CliServerInput::new("second", "[2001:db8::2]:49").with_timeout_seconds(7),
                    ],
                    security: CliSecurity::from_cli_inputs(security),
                },
                "cli",
            ));
            let snapshot = datastore.load().await.unwrap();
            let static_source = StaticDatastore::new(snapshot.clone());
            for source in [&datastore as &dyn ConfigDatastore, &static_source] {
                let loaded = source.load().await.unwrap();
                assert_eq!(loaded, snapshot);
                assert_eq!(
                    loaded
                        .server
                        .iter()
                        .map(|server| server.name.as_str())
                        .collect::<Vec<_>>(),
                    ["first", "second"]
                );
                assert_eq!(
                    loaded
                        .server
                        .iter()
                        .map(|server| server.timeout)
                        .collect::<Vec<_>>(),
                    [9, 7]
                );
                let endpoint =
                    crate::prepare::prepare_endpoint(&loaded.server[0], PrepareOptions::default())
                        .unwrap();
                assert_eq!(endpoint.address().to_string(), "192.0.2.10:49");
                assert!(!endpoint.single_connection());
                assert_eq!(endpoint.connection_timeout(), Some(Duration::from_secs(9)));
                TacacsClient::connect_prepared(endpoint).await.unwrap();
                assert_eq!(loaded, snapshot);
                let mut observation = source.observe().await.unwrap();
                next_change(&mut observation).await;
                assert!(observation.next().await.unwrap().is_none());
            }
        }
    }

    #[tokio::test]
    async fn subscription_recovers_change_between_load_and_watch() {
        let path = temp_config(&config("192.0.2.10"));
        let datastore = CliFileDatastore::new(CliDatastoreInput::new(
            CliConfigSource::YangFile { path: path.clone() },
            "file",
        ));
        assert_eq!(datastore.load().await.unwrap().server[0].address, "192.0.2.10");
        fs::write(&path, config("192.0.2.11")).unwrap();

        let mut stream = datastore.observe().await.unwrap();
        let change = next_change(&mut stream).await;
        assert_eq!(change.config.server[0].address, "192.0.2.11");
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn owned_observation_reads_after_watch_and_releases_watcher_on_drop() {
        let path = temp_config(&config("192.0.2.10"));
        let datastore = CliFileDatastore::new(CliDatastoreInput::new(
            CliConfigSource::YangFile { path: path.clone() },
            "file",
        ));
        let mut observation = datastore.open_observation().await.unwrap();
        let mut lifetime = observation.observation.invalidations.clone();
        fs::write(&path, config("192.0.2.11")).unwrap();
        let Some(ConfigChangeEvent::Changed(change)) = observation.next().await.unwrap() else {
            panic!("observation must yield the current baseline");
        };
        assert_eq!(change.config.server[0].address, "192.0.2.11");
        drop(observation);
        timeout(Duration::from_secs(1), async { while lifetime.changed().await.is_ok() {} })
            .await
            .expect("dropping the observation must release the native watcher callback");
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn cancelled_debounce_coalesces_bursts_and_preserves_rejected_baseline() {
        let path = temp_config(&config("192.0.2.10"));
        let datastore = CliFileDatastore::new(
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::from_millis(20)),
        );
        let mut observation = datastore.open_observation().await.unwrap();
        observation.next().await.unwrap();
        let (events, invalidations) = watch::channel(None);
        observation.observation.failures = invalidations.clone();
        observation.observation.invalidations = invalidations;
        for _ in 0..10_000 {
            events.send_replace(None);
        }
        {
            let next = observation.next();
            tokio::pin!(next);
            assert!(futures_util::poll!(&mut next).is_pending());
        }
        fs::write(&path, "invalid JSON").unwrap();
        assert!(matches!(
            observation.next().await.unwrap(),
            Some(ConfigChangeEvent::CandidateRejected)
        ));
        fs::write(&path, config("192.0.2.12")).unwrap();
        events.send_replace(None);
        let Some(ConfigChangeEvent::Changed(change)) = observation.next().await.unwrap() else {
            panic!("valid replacement must recover");
        };
        assert_eq!(change.config.server[0].address, "192.0.2.12");
        assert_eq!(change.delta.modified_servers, ["primary"]);
        assert_eq!(change.delta.added_servers.len(), 0);
        drop(observation);
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn rejected_yang_candidate_omits_unquoted_credential_values_from_warning_log() {
        let capture = tacacsrs_logging::MemoryJsonCapture::new();
        let subscriber = tacacsrs_logging::build_subscriber(
            "tacacsrs-agentd",
            Some("file"),
            "warn",
            tacacsrs_logging::DeviceMetadataSlot::default(),
            capture.clone(),
        )
        .unwrap();
        let _guard = tracing::subscriber::set_default(subscriber);

        let path = temp_config(&config("192.0.2.10"));
        let datastore = CliFileDatastore::new(
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::ZERO),
        );
        let mut observation = datastore.open_observation().await.unwrap();
        observation.next().await.unwrap();
        let (events, invalidations) = watch::channel(None);
        observation.observation.failures = invalidations.clone();
        observation.observation.invalidations = invalidations;

        // Unquoted numeric shared-secret triggers a serde_json type error whose Display message
        // contains the raw number; the warning log must sanitize it to category/line/column only.
        let malformed = r#"{
            "ietf-system-tacacs-plus:tacacs-plus": {
                "server": [{
                    "name": "primary",
                    "server-type": "accounting",
                    "address": "192.0.2.10",
                    "port": 49,
                    "shared-secret": 987654321
                }]
            }
        }"#;
        fs::write(&path, malformed).unwrap();
        events.send_replace(None);
        assert!(matches!(
            observation.next().await.unwrap(),
            Some(ConfigChangeEvent::CandidateRejected)
        ));

        let records = capture.records();
        let rejected = records
            .iter()
            .find(|r| r["event"] == "config.candidate.rejected")
            .expect("candidate rejection must be logged");
        assert_eq!(rejected["parse"]["category"], "data");
        assert!(rejected["parse"]["line"].as_u64().unwrap() > 0);
        for rec in &records {
            assert!(
                !rec.to_string().contains("987654321"),
                "unquoted secret literal must never appear in logs: {rec}"
            );
        }
        drop(observation);
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn cancelled_pending_read_is_retained_and_concurrent_invalidation_is_not_lost() {
        let path = temp_config(&config("192.0.2.10"));
        let datastore = CliFileDatastore::new(
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::ZERO),
        );
        let mut observation = datastore.open_observation().await.unwrap();
        let first = tacacs_plus_from_cli_input(&observation.input).unwrap();
        let (release, ready) = tokio::sync::oneshot::channel();
        observation.observation.read = Some(tokio::spawn(async move {
            ready.await.unwrap();
            Ok(first)
        }));
        let (events, invalidations) = watch::channel(None);
        observation.observation.failures = invalidations.clone();
        observation.observation.invalidations = invalidations;
        {
            let next = observation.next();
            tokio::pin!(next);
            assert!(futures_util::poll!(&mut next).is_pending());
        }
        fs::write(&path, config("192.0.2.11")).unwrap();
        events.send_replace(None);
        release.send(()).unwrap();
        let Some(ConfigChangeEvent::Changed(first)) = observation.next().await.unwrap() else {
            panic!("cancelled read must remain owned");
        };
        assert_eq!(first.config.server[0].address, "192.0.2.10");
        let Some(ConfigChangeEvent::Changed(latest)) =
            timeout(Duration::from_secs(1), observation.next())
                .await
                .unwrap()
                .unwrap()
        else {
            panic!("invalidation during the read must trigger reconciliation");
        };
        assert_eq!(latest.config.server[0].address, "192.0.2.11");
        assert!(!observation.observation.invalidations.has_changed().unwrap());
        drop(observation);
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn observation_failure_wins_when_a_read_is_ready() {
        let path = temp_config(&config("192.0.2.10"));
        let datastore = CliFileDatastore::new(
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::ZERO),
        );
        let mut observation = datastore.open_observation().await.unwrap();
        let candidate = tacacs_plus_from_cli_input(&observation.input).unwrap();
        observation.observation.read = Some(tokio::spawn(async move { Ok(candidate) }));
        timeout(Duration::from_secs(1), async {
            while !observation.observation.read.as_ref().unwrap().is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("candidate read must be ready");
        let (events, invalidations) =
            watch::channel(Some(Arc::new(notify::Error::generic("test observation loss"))));
        observation.observation.failures = invalidations.clone();
        observation.observation.invalidations = invalidations;

        let error = observation.next().await.unwrap_err();
        assert!(error.to_string().contains("test observation loss"));
        assert!(observation.previous.is_none());

        drop(events);
        drop(observation);
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn observation_reads_the_same_captured_directory_that_it_watches() {
        let seed = temp_config("");
        let original = seed.with_extension("original");
        let replacement = seed.with_extension("replacement");
        let alias = seed.with_extension("alias");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&replacement).unwrap();
        fs::write(original.join("config.json"), config("192.0.2.10")).unwrap();
        fs::write(replacement.join("config.json"), config("192.0.2.11")).unwrap();
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        let datastore = CliFileDatastore::new(CliDatastoreInput::new(
            CliConfigSource::YangFile {
                path: alias.join("config.json"),
            },
            "file",
        ));
        let mut observation = datastore.observe().await.unwrap();
        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&replacement, &alias).unwrap();
        let Some(ConfigChangeEvent::Changed(change)) = observation.next().await.unwrap() else {
            panic!("observation must retain its watched directory");
        };
        assert_eq!(change.config.server[0].address, "192.0.2.10");
        drop(observation);
        fs::remove_file(alias).unwrap();
        fs::remove_dir_all(original).unwrap();
        fs::remove_dir_all(replacement).unwrap();
        fs::remove_file(seed).unwrap();
    }

    #[tokio::test]
    async fn watched_directory_loss_is_an_observation_error() {
        assert_watched_directory_loss_is_an_observation_error(false).await;
    }

    #[tokio::test]
    async fn watched_directory_rename_is_an_observation_error() {
        assert_watched_directory_loss_is_an_observation_error(true).await;
    }

    #[tokio::test]
    async fn watched_directory_rename_interrupts_a_stalled_read() {
        let directory = temp_config("").with_extension("stalled-directory");
        fs::create_dir(&directory).unwrap();
        let path = directory.join("config.json");
        fs::write(&path, config("192.0.2.10")).unwrap();
        let datastore = CliFileDatastore::new(
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::ZERO),
        );
        let mut observation = datastore.open_observation().await.unwrap();
        let candidate = tacacs_plus_from_cli_input(&observation.input).unwrap();
        let (release, stalled) = tokio::sync::oneshot::channel();
        observation.observation.read = Some(tokio::spawn(async move {
            stalled.await.unwrap();
            Ok(candidate)
        }));
        let renamed = directory.with_extension("stalled-renamed");
        {
            let next = observation.next();
            tokio::pin!(next);
            assert!(futures_util::poll!(&mut next).is_pending());
            fs::rename(&directory, &renamed).unwrap();
            fs::create_dir(&directory).unwrap();
            fs::write(&path, config("192.0.2.11")).unwrap();
            let result = timeout(Duration::from_secs(1), &mut next)
                .await
                .expect("directory loss must interrupt the stalled read");
            assert!(result.is_err());
        }

        release.send(()).unwrap();
        let read = observation.observation.read.take().unwrap();
        read.await.unwrap().unwrap();
        drop(observation);
        fs::remove_dir_all(renamed).unwrap();
        fs::remove_dir_all(&directory).unwrap();
        fs::remove_file(directory.with_extension("json")).unwrap();
    }

    async fn assert_watched_directory_loss_is_an_observation_error(rename: bool) {
        let directory = temp_config("").with_extension("directory");
        fs::create_dir(&directory).unwrap();
        let path = directory.join("config.json");
        fs::write(&path, config("192.0.2.10")).unwrap();
        let datastore = CliFileDatastore::new(
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::ZERO),
        );
        let mut observation = datastore.observe().await.unwrap();
        observation.next().await.unwrap();
        let renamed = directory.with_extension("renamed");
        if rename {
            fs::rename(&directory, &renamed).unwrap();
            fs::create_dir(&directory).unwrap();
            fs::write(&path, config("192.0.2.11")).unwrap();
        } else {
            fs::remove_file(path).unwrap();
            fs::remove_dir(&directory).unwrap();
        }
        timeout(Duration::from_secs(1), async { while observation.next().await.is_ok() {} })
            .await
            .expect("watch loss must be reported");
        if rename {
            fs::remove_dir_all(renamed).unwrap();
            fs::remove_dir_all(&directory).unwrap();
        }
        fs::remove_file(directory.with_extension("json")).unwrap();
    }

    #[tokio::test]
    async fn subscribe_emits_change_after_config_file_update() {
        let path = temp_config(&config("192.0.2.10"));
        let input =
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::from_millis(50));
        let datastore = CliFileDatastore::new(input);
        let mut stream = datastore
            .observe()
            .await
            .expect("subscription must succeed");
        assert_eq!(next_change(&mut stream).await.config.server[0].address, "192.0.2.10");

        fs::write(&path, config("192.0.2.11")).expect("configuration file must update");

        let change = next_change(&mut stream).await;
        fs::remove_file(path).ok();

        assert_eq!(change.config.server[0].address, "192.0.2.11");
    }

    #[tokio::test]
    async fn subscribe_reports_rejected_candidate_after_invalid_file_update() {
        let path = temp_config(&config("192.0.2.10"));
        let input =
            CliDatastoreInput::new(CliConfigSource::YangFile { path: path.clone() }, "file")
                .with_debounce(Duration::from_millis(50));
        let datastore = CliFileDatastore::new(input);
        let mut stream = datastore
            .observe()
            .await
            .expect("subscription must succeed");
        next_change(&mut stream).await;

        fs::write(&path, "not valid JSON").expect("configuration file must update");

        let event = timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("rejection must arrive")
            .expect("observation must succeed")
            .expect("stream must yield a rejection");
        fs::remove_file(path).ok();

        assert!(matches!(event, ConfigChangeEvent::CandidateRejected));
    }

    #[test]
    fn runtime_policy_is_continuous_only_when_files_are_watched() {
        let inline = CliFileDatastore::new(CliDatastoreInput::new(
            CliConfigSource::Inline {
                servers: vec![CliServerInput::new("server-0", "192.0.2.10:49")],
                security: CliSecurity::from_cli_inputs(CliSecurityInputs::default()),
            },
            "cli",
        ));
        assert_eq!(inline.behavior(), SourceBehavior::new(ChangeNotificationMode::None));

        let path = temp_config(&config("192.0.2.10"));
        let file = CliFileDatastore::new(CliDatastoreInput::new(
            CliConfigSource::YangFile { path: path.clone() },
            "file",
        ));
        assert_eq!(file.behavior(), SourceBehavior::new(ChangeNotificationMode::Continuous));
        fs::remove_file(path).ok();
    }

    #[tokio::test]
    async fn subscribe_emits_change_after_certificate_file_update() {
        let cert_path = temp_file("cert", &sample_credential("client.crt"));
        let key_path = temp_file("key", &sample_credential("client.key.der"));
        let input = CliDatastoreInput::new(
            CliConfigSource::Inline {
                servers: vec![CliServerInput::new("server-0", "192.0.2.10:49")],
                security: CliSecurity::from_cli_inputs(CliSecurityInputs {
                    use_tls: true,
                    client_certificate: Some(cert_path.clone()),
                    client_key: Some(key_path.clone()),
                    ..Default::default()
                }),
            },
            "cli",
        )
        .with_debounce(Duration::from_millis(50));
        let datastore = CliFileDatastore::new(input);
        let mut stream = datastore
            .observe()
            .await
            .expect("subscription must succeed");
        next_change(&mut stream).await;

        fs::write(&cert_path, sample_credential("server.crt"))
            .expect("certificate file must update");

        let change = next_change(&mut stream).await;
        fs::remove_file(cert_path).ok();
        fs::remove_file(key_path).ok();

        assert_eq!(change.delta.modified_servers, vec!["server-0".to_owned()]);
    }
}
