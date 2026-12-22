//! Async Redis I/O for SONiC ConfigDB.
//!
//! This module wraps [`redis::aio::MultiplexedConnection`]. It reads the
//! TACACS+ tables in one atomic Redis call. Credential change streams own their
//! native watchers and cancel their workers when dropped.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use futures_util::StreamExt;
use redis::aio::MultiplexedConnection;
use tokio::sync::{Notify, mpsc};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use tacacsrs_credential_resolution::{
    CredentialChangeError, CredentialChangeEvent, CredentialChangeScope, CredentialChangeSource,
    CredentialChangeStream,
};

use crate::mapping::{SonicHash, SonicTacacsTables};

/// Default Redis URL when the operator does not override it.
///
/// SONiC ships Redis with a Unix domain socket at `/var/run/redis/redis.sock`
/// and uses database index `4` for `CONFIG_DB`.
pub const DEFAULT_REDIS_URL: &str = "unix:///var/run/redis/redis.sock?db=4";

/// CONFIG_DB key prefix for the per-server table.
pub const TACPLUS_SERVER_TABLE: &str = "TACPLUS_SERVER";

/// CONFIG_DB key prefix for the global table.
pub const TACPLUS_GLOBAL_TABLE: &str = "TACPLUS";

/// CONFIG_DB key prefix for TLS upstream servers.
pub const TACPLUS_SERVER_TLS_TABLE: &str = "TACPLUS_SERVER_TLS";

/// CONFIG_DB key prefix for central-agent services and policy.
pub const TACPLUS_AGENT_TABLE: &str = "TACPLUS_AGENT";

const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// SONiC credential changes, independent of Redis observations.
#[derive(Clone)]
pub struct SonicCredentialChangeSource {
    roots: Vec<PathBuf>,
    debounce: Duration,
}

impl SonicCredentialChangeSource {
    /// Creates a change source for a protected SSL profile directory.
    #[must_use]
    pub fn new(root: PathBuf, debounce: Duration) -> Self {
        Self {
            roots: vec![root],
            debounce,
        }
    }

    pub(crate) fn with_directories(mut self, additional: &[PathBuf]) -> Self {
        self.roots.extend_from_slice(additional);
        self
    }
}

#[async_trait]
impl CredentialChangeSource for SonicCredentialChangeSource {
    async fn subscribe(&self) -> Result<CredentialChangeStream, CredentialChangeError> {
        let debounce = self.debounce;
        let mut active = 0;
        let mut streams = Vec::new();
        for root in &self.roots {
            let watcher = start_watch(root.clone(), debounce).await;
            active += usize::from(watcher.is_some());
            streams.push(root_changes(root.clone(), debounce, watcher));
        }
        if active == 0 {
            return Err(CredentialChangeError);
        }
        // Unavailable makes the supervisor drop the entire subscription.
        let changes = futures_util::stream::select_all(streams).filter_map(move |event| {
            let event = match event {
                CredentialChangeEvent::Unavailable => {
                    active -= 1;
                    (active == 0).then_some(event)
                }
                CredentialChangeEvent::Recovered => {
                    active += 1;
                    Some(event)
                }
                CredentialChangeEvent::Changed(_) => Some(event),
            };
            std::future::ready(event)
        });
        let stream = tokio_stream::once(CredentialChangeEvent::Recovered).chain(changes);
        Ok(Box::pin(stream))
    }
}

async fn start_watch(root: PathBuf, debounce: Duration) -> Option<CredentialChangeStream> {
    match tokio::task::spawn_blocking(move || watch_credential_changes(root, debounce)).await {
        Ok(Ok(stream)) => Some(stream),
        _ => {
            tracing::warn!(
                event = "credentials.watch.degraded",
                code = tacacsrs_logging::FaultCode::CredentialResolutionFailed.as_str(),
                "Failed to register a SONiC credential directory watch"
            );
            None
        }
    }
}

fn root_changes(
    root: PathBuf,
    debounce: Duration,
    watcher: Option<CredentialChangeStream>,
) -> CredentialChangeStream {
    Box::pin(futures_util::stream::unfold((root, watcher), move |(root, watcher)| async move {
        if let Some(mut stream) = watcher {
            return match stream.next().await {
                None | Some(CredentialChangeEvent::Unavailable) => {
                    Some((CredentialChangeEvent::Unavailable, (root, None)))
                }
                Some(event) => Some((event, (root, Some(stream)))),
            };
        }
        loop {
            tokio::time::sleep(DEFAULT_RETRY_INTERVAL).await;
            if let Some(stream) = start_watch(root.clone(), debounce).await {
                return Some((CredentialChangeEvent::Recovered, (root, Some(stream))));
            }
        }
    }))
}

/// Connection settings for the SONiC ConfigDB Redis instance.
#[derive(Clone)]
pub struct SonicConnection {
    /// Connection string passed to [`redis::Client::open`].
    pub url: String,
    /// Database index that holds CONFIG_DB. SONiC defaults to `4`.
    pub db_index: i64,
    /// Debounce window for keyspace notifications. One reload handles all
    /// changes in this window.
    pub debounce: Duration,
    /// Delay before retrying after a rejected ConfigDB snapshot.
    pub retry_interval: Duration,
    /// Interval between full-read reconciliations without keyspace notifications.
    pub reconcile_interval: Duration,
    /// Host policy for profile and explicit credential files.
    pub credential_roots: crate::SonicCredentialRoots,
    /// Profile directory watched for same-ID atomic replacement.
    pub credential_watch_root: Option<PathBuf>,
}

impl Default for SonicConnection {
    fn default() -> Self {
        Self {
            url: DEFAULT_REDIS_URL.to_string(),
            db_index: 4,
            debounce: Duration::from_millis(250),
            retry_interval: DEFAULT_RETRY_INTERVAL,
            reconcile_interval: Duration::from_secs(60),
            credential_roots: crate::SonicCredentialRoots::default(),
            credential_watch_root: Some(PathBuf::from(
                crate::SonicCredentialRoots::DEFAULT_PROFILE_ROOT,
            )),
        }
    }
}

// The Redis URL can contain credentials. The watch root is a sensitive path.
// Do not include either value in Debug output.
impl fmt::Debug for SonicConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SonicConnection")
            .field("url", &"<redacted>")
            .field("db_index", &self.db_index)
            .field("debounce", &self.debounce)
            .field("retry_interval", &self.retry_interval)
            .field("reconcile_interval", &self.reconcile_interval)
            .field(
                "credential_watch_root",
                &self.credential_watch_root.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl SonicConnection {
    /// Opens a multiplexed asynchronous connection to ConfigDB.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL is invalid or the connection cannot be
    /// established.
    pub async fn connect(&self) -> anyhow::Result<MultiplexedConnection> {
        let client = redis::Client::open(self.url.as_str())
            .context("invalid SONiC ConfigDB Redis connection string")?;
        let mut conn = client
            .get_multiplexed_async_connection()
            .await
            .context("failed to connect to SONiC ConfigDB")?;
        redis::cmd("SELECT")
            .arg(self.db_index)
            .query_async::<()>(&mut conn)
            .await
            .with_context(|| format!("failed to select SONiC ConfigDB index {}", self.db_index))?;
        Ok(conn)
    }

    /// Returns notification patterns for exactly the tables in the snapshot.
    #[must_use]
    pub fn keyspace_patterns(&self) -> [String; 4] {
        [
            TACPLUS_GLOBAL_TABLE,
            TACPLUS_AGENT_TABLE,
            TACPLUS_SERVER_TABLE,
            TACPLUS_SERVER_TLS_TABLE,
        ]
        .map(|table| format!("__keyspace@{}__:{table}|*", self.db_index))
    }
}

/// Reads the supported TACACS+ ConfigDB tables in one atomic Redis operation.
///
/// One Lua script reads the agent settings and only the selected server
/// tables. A concurrent ConfigDB update cannot create a mixed snapshot.
///
/// # Errors
///
/// Returns an error if the script fails or the reply is malformed. Missing
/// tables produce empty sections for the mapper to validate.
pub async fn read_tacacs_tables(
    conn: &mut MultiplexedConnection,
) -> anyhow::Result<SonicTacacsTables> {
    let reply: redis::Value = redis::cmd("EVAL")
        .arg(TACACS_SNAPSHOT_SCRIPT)
        .arg(0)
        .arg(TACPLUS_GLOBAL_TABLE)
        .arg(TACPLUS_AGENT_TABLE)
        .arg(TACPLUS_SERVER_TABLE)
        .arg(TACPLUS_SERVER_TLS_TABLE)
        .query_async(conn)
        .await
        .context("atomic ConfigDB TACACS+ snapshot failed")?;
    let tables = parse_snapshot(reply)?;
    refresh_device_metadata(conn).await;
    Ok(tables)
}

async fn refresh_device_metadata(conn: &mut MultiplexedConnection) {
    let fields: redis::RedisResult<Vec<Option<String>>> = redis::cmd("HMGET")
        .arg("DEVICE_METADATA|localhost")
        .arg("hostname")
        .arg("hwsku")
        .arg("type")
        .arg("deployment_id")
        .arg("subtype")
        .query_async(conn)
        .await;
    if let Ok(values) = fields {
        let bounded = |idx: usize| -> Option<String> {
            values
                .get(idx)
                .and_then(Option::as_ref)
                .filter(|val| val.len() <= 128)
                .cloned()
        };
        tacacsrs_logging::update_device_metadata(tacacsrs_logging::DeviceIdentityPatch {
            hostname: bounded(0),
            hwsku: bounded(1),
            role: bounded(2),
            deployment_id: bounded(3),
            subtype: bounded(4),
        });
    }
}

/// Returns `[global, agent rows, TCP rows, TLS rows]` in one atomic execution.
/// Unselected tables have empty sections so their contents cannot reject a snapshot.
const TACACS_SNAPSHOT_SCRIPT: &str = r"
local function collect(prefix)
    local rows = {}
    local keys = redis.call('KEYS', prefix .. '|*')
    for i = 1, #keys do
        rows[#rows + 1] = keys[i]
        rows[#rows + 1] = redis.call('HGETALL', keys[i])
    end
    return rows
end
local mode = redis.call('HGET', ARGV[2] .. '|global', 'transport_mode')
return {
    redis.call('HGETALL', ARGV[1] .. '|global'),
    collect(ARGV[2]),
    (mode == 'tcp' or mode == 'both') and collect(ARGV[3]) or {},
    (mode == 'tls' or mode == 'both') and collect(ARGV[4]) or {},
}
";

/// Parses the atomic snapshot reply into typed tables.
///
/// Rows can contain secret material such as a `passkey`. Errors do not include
/// ConfigDB values. The parser rejects malformed shapes and skips empty hashes.
fn parse_snapshot(reply: redis::Value) -> anyhow::Result<SonicTacacsTables> {
    let redis::Value::Array(mut sections) = reply else {
        bail!("ConfigDB snapshot reply was not an array");
    };
    if sections.len() != 4 {
        bail!("ConfigDB snapshot reply had an unexpected number of sections");
    }
    let tls_servers =
        parse_keyed_hashes(sections.pop().expect("tls section present"), TACPLUS_SERVER_TLS_TABLE)?;
    let servers =
        parse_keyed_hashes(sections.pop().expect("server section present"), TACPLUS_SERVER_TABLE)?;
    let agent =
        parse_keyed_hashes(sections.pop().expect("agent section present"), TACPLUS_AGENT_TABLE)?;
    let global = parse_hash(sections.pop().expect("global section present"))?;
    Ok(SonicTacacsTables::with_extended_tables(global, servers, tls_servers, agent))
}

/// Parses an `HGETALL` reply (`[field, value, ...]`) into a hash.
fn parse_hash(value: redis::Value) -> anyhow::Result<SonicHash> {
    let items = match value {
        redis::Value::Nil => return Ok(SonicHash::new()),
        redis::Value::Array(items) => items,
        redis::Value::Map(pairs) => {
            let mut hash = SonicHash::new();
            for (field, value) in pairs {
                hash.insert(redis_string(field)?, redis_string(value)?);
            }
            return Ok(hash);
        }
        _ => bail!("ConfigDB hash section had an unexpected shape"),
    };
    if items.len() % 2 != 0 {
        bail!("ConfigDB hash section had an odd number of elements");
    }
    let mut hash = SonicHash::new();
    let mut iter = items.into_iter();
    while let (Some(field), Some(value)) = (iter.next(), iter.next()) {
        hash.insert(redis_string(field)?, redis_string(value)?);
    }
    Ok(hash)
}

/// Parses a `[key, hash, key, hash, ...]` reply by row address.
///
/// The parser skips empty hashes so a removed key does not create a default row.
fn parse_keyed_hashes(
    value: redis::Value,
    prefix: &str,
) -> anyhow::Result<BTreeMap<String, SonicHash>> {
    let items = match value {
        redis::Value::Nil => return Ok(BTreeMap::new()),
        redis::Value::Array(items) => items,
        _ => bail!("ConfigDB server section had an unexpected shape"),
    };
    if items.len() % 2 != 0 {
        bail!("ConfigDB server section had an odd number of elements");
    }
    let key_prefix = format!("{prefix}|");
    let mut rows = BTreeMap::new();
    let mut iter = items.into_iter();
    while let (Some(key), Some(hash)) = (iter.next(), iter.next()) {
        let key = redis_string(key)?;
        let Some(address) = key.strip_prefix(&key_prefix) else {
            continue;
        };
        let fields = parse_hash(hash)?;
        if fields.is_empty() {
            continue;
        }
        rows.insert(address.to_string(), fields);
    }
    Ok(rows)
}

/// Converts a scalar Redis value into an owned string.
///
/// Errors do not include the value because a row can contain secret material.
fn redis_string(value: redis::Value) -> anyhow::Result<String> {
    match value {
        redis::Value::BulkString(bytes) => String::from_utf8(bytes)
            .map_err(|_| anyhow::anyhow!("ConfigDB value was not valid UTF-8")),
        redis::Value::SimpleString(text) => Ok(text),
        redis::Value::Int(value) => Ok(value.to_string()),
        _ => bail!("ConfigDB value had an unexpected type"),
    }
}

/// Watches a credential directory tree and emits debounced reload signals.
///
/// # Panics
/// Panics when called outside a Tokio runtime.
///
/// # Errors
///
/// Returns an error if the root's parent cannot be watched, or if an existing
/// root cannot be watched.
pub fn watch_credential_changes(
    root: PathBuf,
    debounce: Duration,
) -> anyhow::Result<CredentialChangeStream> {
    Ok(Box::pin(credential_changes(root, debounce)?))
}

fn credential_changes(root: PathBuf, debounce: Duration) -> anyhow::Result<CredentialChanges> {
    let (event_tx, mut event_rx) = mpsc::channel(32);
    let lost_events = Arc::new(AtomicBool::new(false));
    let refresh_root_watch = Arc::new(AtomicBool::new(false));
    let reconcile = Arc::new(Notify::new());
    let callback_lost_events = Arc::clone(&lost_events);
    let callback_refresh_root_watch = Arc::clone(&refresh_root_watch);
    let callback_reconcile = Arc::clone(&reconcile);
    let callback_root = root.clone();
    let mut watcher = RecommendedWatcher::new(
        move |event| {
            enqueue_credential_event(
                &event_tx,
                &callback_lost_events,
                &callback_refresh_root_watch,
                &callback_reconcile,
                &callback_root,
                event,
            );
        },
        Config::default().with_follow_symlinks(false),
    )
    .context("create SONiC credential watcher")?;
    if let Some(parent) = root.parent() {
        watcher
            .watch(parent, RecursiveMode::NonRecursive)
            .context("watch SONiC credential parent")?;
    }
    if root.try_exists()? {
        watcher
            .watch(&root, RecursiveMode::Recursive)
            .context("watch SONiC credential root")?;
    }

    let (signal_tx, signal_rx) = mpsc::channel(1);
    let worker = tokio::spawn(async move {
        loop {
            let scope = tokio::select! {
                event = event_rx.recv() => {
                    let Some(event) = event else {
                        break;
                    };
                    credential_change_scope(event, &root)
                }
                () = reconcile.notified() => Some(CredentialChangeScope::Unknown),
            };
            if scope.is_none()
                && !lost_events.load(Ordering::Acquire)
                && !refresh_root_watch.load(Ordering::Acquire)
            {
                continue;
            }
            let mut scope = scope.unwrap_or(CredentialChangeScope::Unknown);
            if debounce > Duration::ZERO {
                tokio::time::sleep(debounce).await;
            }
            while let Ok(event) = event_rx.try_recv() {
                if let Some(next_scope) = credential_change_scope(event, &root) {
                    scope = merge_credential_change_scopes(scope, &next_scope);
                }
            }
            if lost_events.swap(false, Ordering::AcqRel) {
                scope = CredentialChangeScope::Unknown;
            }
            if refresh_root_watch.swap(false, Ordering::AcqRel) {
                let path = root.clone();
                let refreshed = tokio::task::spawn_blocking(move || {
                    let _ = watcher.unwatch(&path);
                    if path.try_exists()? {
                        watcher.watch(&path, RecursiveMode::Recursive)?;
                    }
                    Ok::<_, anyhow::Error>(watcher)
                })
                .await;
                let Ok(Ok(updated)) = refreshed else {
                    tracing::warn!(
                        event = "credentials.watch.degraded",
                        code = tacacsrs_logging::FaultCode::CredentialResolutionFailed.as_str(),
                        "Failed to re-register SONiC credential root directory watch"
                    );
                    let _ = signal_tx.send(CredentialChangeEvent::Unavailable).await;
                    break;
                };
                watcher = updated;
                scope = CredentialChangeScope::Unknown;
            }
            if signal_tx
                .send(CredentialChangeEvent::Changed(scope))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    Ok(CredentialChanges {
        receiver: signal_rx,
        worker,
    })
}

struct CredentialChanges {
    receiver: mpsc::Receiver<CredentialChangeEvent>,
    worker: tokio::task::JoinHandle<()>,
}

impl futures_util::Stream for CredentialChanges {
    type Item = CredentialChangeEvent;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.get_mut().receiver.poll_recv(context)
    }
}

impl Drop for CredentialChanges {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

fn enqueue_credential_event(
    event_tx: &mpsc::Sender<notify::Result<Event>>,
    lost_events: &AtomicBool,
    refresh_root_watch: &AtomicBool,
    reconcile: &Notify,
    root: &Path,
    event: notify::Result<Event>,
) {
    if event_affects_root_watch(&event, root) {
        refresh_root_watch.store(true, Ordering::Release);
    }
    match event_tx.try_send(event) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            lost_events.store(true, Ordering::Release);
            reconcile.notify_one();
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            tracing::debug!("SONiC credential watcher consumer dropped");
        }
    }
}

fn event_affects_root_watch(event: &notify::Result<Event>, root: &Path) -> bool {
    match event {
        Ok(event) if event.need_rescan() => true,
        Ok(event) if matches!(event.kind, EventKind::Access(_)) => false,
        Ok(event) => event.paths.iter().any(|path| path == root),
        Err(_) => true,
    }
}

fn credential_change_scope(
    event: notify::Result<Event>,
    root: &Path,
) -> Option<CredentialChangeScope> {
    let Ok(event) = event else {
        return Some(CredentialChangeScope::Unknown);
    };
    if event.need_rescan() {
        return Some(CredentialChangeScope::Unknown);
    }
    if matches!(event.kind, EventKind::Access(_)) {
        return None;
    }
    for path in &event.paths {
        if path == root || (path.starts_with(root) && path.parent() != Some(root)) {
            return Some(CredentialChangeScope::Unknown);
        }
        if path.parent() != Some(root) {
            continue;
        }
        let Some(reference) = path.file_name().and_then(|name| name.to_str()) else {
            return Some(CredentialChangeScope::Unknown);
        };
        if !reference.starts_with('.') || !reference.ends_with(".tmp") {
            return Some(CredentialChangeScope::Unknown);
        }
    }
    None
}

fn merge_credential_change_scopes(
    current: CredentialChangeScope,
    next: &CredentialChangeScope,
) -> CredentialChangeScope {
    if &current == next {
        current
    } else {
        CredentialChangeScope::Unknown
    }
}

#[cfg(test)]
mod tests {
    use tacacsrs_credential_resolution::{CredentialKind, CredentialReference};
    use notify::event::{AccessKind, EventAttributes, ModifyKind};
    use redis::Value;

    use super::*;

    #[tokio::test]
    async fn unavailable_directory_retries_without_interrupting_healthy_watch() {
        let temp = tempfile::tempdir().unwrap();
        let healthy = temp.path().join("profiles");
        let missing = temp.path().join("vendor/credentials");
        std::fs::create_dir(&healthy).unwrap();
        let source = SonicCredentialChangeSource::new(healthy.clone(), Duration::from_millis(20))
            .with_directories(std::slice::from_ref(&missing));
        let mut changes = source.subscribe().await.unwrap();
        assert!(matches!(changes.next().await, Some(CredentialChangeEvent::Recovered)));
        std::fs::write(healthy.join("key.pem"), b"replacement").unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), changes.next())
                .await
                .unwrap(),
            Some(CredentialChangeEvent::Changed(_))
        ));
        std::fs::create_dir_all(&missing).unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(8), changes.next())
                .await
                .unwrap(),
            Some(CredentialChangeEvent::Recovered)
        ));
        std::fs::write(missing.join("key.pem"), b"replacement").unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), changes.next())
                .await
                .unwrap(),
            Some(CredentialChangeEvent::Changed(_))
        ));
    }

    #[tokio::test]
    async fn dropping_idle_credential_stream_stops_its_watcher_worker() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("epsk");
        std::fs::create_dir(&root).unwrap();
        for _ in 0..8 {
            let changes = credential_changes(root.clone(), Duration::from_secs(30)).unwrap();
            let worker = changes.worker.abort_handle();
            drop(changes);
            tokio::time::timeout(Duration::from_secs(1), async {
                while !worker.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("owned credential watcher must stop even without a file event");
        }
    }

    fn event(kind: EventKind, path: &str) -> Event {
        Event {
            kind,
            paths: vec![PathBuf::from(path)],
            attrs: EventAttributes::default(),
        }
    }

    #[tokio::test]
    async fn saturated_credential_event_queue_requests_unknown_root_reconciliation() {
        let root = PathBuf::from("/reviewed/epsk");
        let (event_tx, _event_rx) = mpsc::channel(1);
        event_tx
            .try_send(Ok(event(EventKind::Modify(ModifyKind::Any), "/reviewed/epsk/object-1")))
            .expect("fill event queue");
        let lost_events = AtomicBool::new(false);
        let refresh_root_watch = AtomicBool::new(false);
        let reconcile = Notify::new();

        enqueue_credential_event(
            &event_tx,
            &lost_events,
            &refresh_root_watch,
            &reconcile,
            &root,
            Ok(event(EventKind::Modify(ModifyKind::Any), "/reviewed/epsk")),
        );

        reconcile.notified().await;
        assert!(lost_events.load(Ordering::Acquire));
        assert!(refresh_root_watch.load(Ordering::Acquire));
    }

    #[test]
    fn credential_rescan_requires_complete_reconciliation_and_watch_refresh() {
        let event = Event::new(EventKind::Other).set_flag(notify::event::Flag::Rescan);
        let root = Path::new("/credentials/epsk");
        assert!(event_affects_root_watch(&Ok(event.clone()), root));
        assert_eq!(credential_change_scope(Ok(event), root), Some(CredentialChangeScope::Unknown));
    }

    #[test]
    fn credential_root_access_does_not_request_watch_refresh() {
        let root = PathBuf::from("/reviewed/epsk");
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let lost_events = AtomicBool::new(false);
        let refresh_root_watch = AtomicBool::new(false);
        let reconcile = Notify::new();

        enqueue_credential_event(
            &event_tx,
            &lost_events,
            &refresh_root_watch,
            &reconcile,
            &root,
            Ok(event(EventKind::Access(AccessKind::Read), "/reviewed/epsk")),
        );

        let queued = event_rx.try_recv().expect("access event queued");
        assert_eq!(credential_change_scope(queued, &root), None);
        assert!(!lost_events.load(Ordering::Acquire));
        assert!(!refresh_root_watch.load(Ordering::Acquire));
    }

    #[test]
    fn profile_files_and_directory_replacement_require_reconciliation() {
        let root = Path::new("/credentials/epsk");
        let known = credential_change_scope(
            Ok(event(
                EventKind::Modify(ModifyKind::Data(notify::event::DataChange::Any)),
                "/credentials/epsk/object-1/key.pem",
            )),
            root,
        );
        assert_eq!(known, Some(CredentialChangeScope::Unknown),);
        assert_eq!(
            credential_change_scope(
                Ok(event(EventKind::Modify(ModifyKind::Any), "/credentials/epsk")),
                root,
            ),
            Some(CredentialChangeScope::Unknown),
        );
        assert_eq!(
            credential_change_scope(
                Ok(event(EventKind::Modify(ModifyKind::Any), "/credentials/epsk/.object-1.tmp",)),
                root,
            ),
            None,
        );
        assert_eq!(
            credential_change_scope(
                Ok(event(EventKind::Access(AccessKind::Any), "/credentials/epsk/object-1",)),
                root,
            ),
            None,
        );
        assert_eq!(
            credential_change_scope(Err(notify::Error::generic("watch failure")), root),
            Some(CredentialChangeScope::Unknown),
        );
        assert_eq!(
            merge_credential_change_scopes(
                CredentialChangeScope::Known {
                    kind: CredentialKind::SymmetricKey,
                    reference: CredentialReference::SymmetricKey("object-1".to_owned()),
                },
                &CredentialChangeScope::Known {
                    kind: CredentialKind::SymmetricKey,
                    reference: CredentialReference::SymmetricKey("object-2".to_owned()),
                },
            ),
            CredentialChangeScope::Unknown,
        );
    }

    #[test]
    fn opaque_object_filter_matches_reviewed_grammar() {
        for valid in ["a", "A1", "object-1", "object_1"] {
            assert!(crate::tls::valid_epsk(valid));
        }
        for invalid in ["", "_object", "-object", ".tmp", "a/b", "../a"] {
            assert!(!crate::tls::valid_epsk(invalid));
        }
    }

    const SENTINEL_USER: &str = "sentineluser";
    const SENTINEL_PASS: &str = "sentinelpassword";
    const SENTINEL_QUERY: &str = "sentinelquery";
    const SENTINEL_WATCH_ROOT: &str = "sentinelwatchroot";

    fn connection_with_url(url: &str) -> SonicConnection {
        SonicConnection {
            url: url.to_owned(),
            db_index: 4,
            debounce: Duration::from_millis(0),
            credential_watch_root: Some(PathBuf::from(format!("/var/lib/{SENTINEL_WATCH_ROOT}"))),
            ..SonicConnection::default()
        }
    }

    fn assert_no_sensitive_material(rendered: &str) {
        for forbidden in [
            SENTINEL_USER,
            SENTINEL_PASS,
            SENTINEL_QUERY,
            SENTINEL_WATCH_ROOT,
        ] {
            assert!(
                !rendered.contains(forbidden),
                "sensitive material '{forbidden}' leaked into: {rendered}"
            );
        }
    }

    fn assert_error_is_sanitized(error: &anyhow::Error) {
        for rendered in [
            format!("{error}"),
            format!("{error:#}"),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert_no_sensitive_material(&rendered);
        }
    }

    #[test]
    fn debug_redacts_url_and_credential_watch_root() {
        let connection = connection_with_url(&format!(
            "redis://{SENTINEL_USER}:{SENTINEL_PASS}@127.0.0.1:6379/0?x={SENTINEL_QUERY}"
        ));
        for rendered in [format!("{connection:?}"), format!("{connection:#?}")] {
            assert_no_sensitive_material(&rendered);
            assert!(rendered.contains("<redacted>"), "expected redaction marker: {rendered}");
            assert!(rendered.contains("db_index"), "expected safe field retained: {rendered}");
        }
    }

    #[tokio::test]
    async fn connect_error_is_sanitized_for_malformed_and_unreachable_urls() {
        let malformed = connection_with_url(&format!(
            "http://{SENTINEL_USER}:{SENTINEL_PASS}@malformed.invalid/?x={SENTINEL_QUERY}"
        ));
        let error = malformed
            .connect()
            .await
            .expect_err("a non-redis scheme must fail to open");
        assert_error_is_sanitized(&error);

        let unreachable =
            connection_with_url(&format!("redis://{SENTINEL_USER}:{SENTINEL_PASS}@127.0.0.1:9/0"));
        let error = unreachable
            .connect()
            .await
            .expect_err("an unreachable endpoint must fail to connect");
        assert_error_is_sanitized(&error);
    }

    #[tokio::test]
    async fn change_notifier_error_is_sanitized_for_malformed_and_unreachable_urls() {
        use tacacsrs_config::source::ConfigDatastore;
        let malformed = connection_with_url(&format!(
            "http://{SENTINEL_USER}:{SENTINEL_PASS}@malformed.invalid/?x={SENTINEL_QUERY}"
        ));
        let error = crate::SonicConfigDb::new(malformed)
            .observe()
            .await
            .err()
            .expect("a non-redis scheme must fail to open");
        assert_error_is_sanitized(&error);

        let unreachable =
            connection_with_url(&format!("redis://{SENTINEL_USER}:{SENTINEL_PASS}@127.0.0.1:9/0"));
        let error = crate::SonicConfigDb::new(unreachable)
            .observe()
            .await
            .err()
            .expect("an unreachable endpoint must fail to subscribe");
        assert_error_is_sanitized(&error);
    }

    fn bulk(text: &str) -> Value {
        Value::BulkString(text.as_bytes().to_vec())
    }

    fn hgetall(pairs: &[(&str, &str)]) -> Value {
        let mut items = Vec::new();
        for (field, value) in pairs {
            items.push(bulk(field));
            items.push(bulk(value));
        }
        Value::Array(items)
    }

    #[test]
    fn parse_snapshot_maps_a_complete_generation() {
        let reply = Value::Array(vec![
            hgetall(&[("passkey", "global-secret"), ("timeout", "5")]),
            Value::Array(vec![
                bulk("TACPLUS_AGENT|global"),
                hgetall(&[("transport_mode", "both")]),
                bulk("TACPLUS_AGENT|certificate_revocation"),
                hgetall(&[("enforcement", "hard-fail")]),
            ]),
            Value::Array(vec![
                bulk("TACPLUS_SERVER|10.0.0.1"),
                hgetall(&[("priority", "1")]),
            ]),
            Value::Array(vec![
                bulk("TACPLUS_SERVER_TLS|10.0.0.2"),
                hgetall(&[("priority", "2"), ("psk_identity", "client")]),
            ]),
        ]);

        let tables = parse_snapshot(reply).expect("well-formed snapshot parses");

        assert_eq!(tables.global.get("timeout").map(String::as_str), Some("5"));
        assert_eq!(tables.agent["global"]["transport_mode"], "both");
        assert_eq!(tables.agent["certificate_revocation"]["enforcement"], "hard-fail");
        assert!(tables.servers.contains_key("10.0.0.1"));
        assert_eq!(
            tables
                .tls_servers
                .get("10.0.0.2")
                .and_then(|row| row.get("psk_identity")),
            Some(&"client".to_owned())
        );
    }

    #[test]
    fn parse_snapshot_skips_a_row_whose_hash_is_empty() {
        // Skip a discovered key with an empty hash.
        let reply = Value::Array(vec![
            Value::Array(vec![]),
            Value::Array(vec![]),
            Value::Array(vec![bulk("TACPLUS_SERVER|10.0.0.9"), Value::Array(vec![])]),
            Value::Array(vec![]),
        ]);

        let tables = parse_snapshot(reply).expect("snapshot parses");

        assert!(tables.servers.is_empty(), "an empty-hash row must be skipped");
        assert!(tables.is_empty());
    }

    #[test]
    fn parse_snapshot_treats_nil_sections_as_empty() {
        let reply = Value::Array(vec![Value::Nil, Value::Nil, Value::Nil, Value::Nil]);

        let tables = parse_snapshot(reply).expect("nil sections parse as empty");

        assert!(tables.is_empty());
    }

    #[test]
    fn parse_snapshot_rejects_malformed_replies() {
        assert!(parse_snapshot(Value::Okay).is_err(), "a non-array reply must be rejected");
        assert!(
            parse_snapshot(Value::Array(vec![Value::Nil, Value::Nil])).is_err(),
            "the wrong number of sections must be rejected"
        );
        let odd_hash = Value::Array(vec![
            Value::Array(vec![bulk("lonely-field")]),
            Value::Array(vec![]),
            Value::Array(vec![]),
            Value::Array(vec![]),
        ]);
        assert!(parse_snapshot(odd_hash).is_err(), "an odd-length hash must be rejected");
    }
}
