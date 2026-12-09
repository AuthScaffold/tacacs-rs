//! Writes operational statistics to a JSON file once each second.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, ensure};
use dill::component;
use tokio::io::AsyncWriteExt;

use tacacsrs_composition::ServiceCollection;
use tacacsrs_lifecycle::{HostedService, ShutdownSignal};

use crate::DiagnosticsHandle;

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

/// Registers periodic operational statistics file publication in `services`.
///
/// [`HostApplicationBuilder`](crate::host::HostApplicationBuilder) also protects
/// [`StatisticsFile::path`] so neither bootstrap nor live-reloaded Unix sockets
/// can overwrite the file.
pub fn add_statistics(
    services: &mut ServiceCollection,
    file: StatisticsFile,
) -> &mut ServiceCollection {
    services
        .add_instance(file)
        .add_hosted_service::<StatisticsService>()
}

/// Publishes operational statistics once each second until shutdown.
#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn HostedService)]
struct StatisticsService {
    file: Arc<StatisticsFile>,
    diagnostics: Arc<DiagnosticsHandle>,
}

impl StatisticsService {
    const NAME: &'static str = "Operational statistics";
}

#[async_trait::async_trait]
impl HostedService for StatisticsService {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    async fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> anyhow::Result<()> {
        self.file.run(&self.diagnostics, &shutdown).await
    }
}

/// Validated destination file for operational statistics publication.
#[derive(Clone, Debug)]
pub struct StatisticsFile {
    path: PathBuf,
}

impl StatisticsFile {
    /// Canonicalizes `path` and verifies that it is a regular file distinct
    /// from every path in `protected`.
    ///
    /// # Errors
    /// Returns an error when `path` has no parent or file name, resolves to a
    /// symlink or non-regular file, or aliases an entry in `protected`.
    pub async fn prepare(path: &Path, protected: &[&Path]) -> anyhow::Result<Self> {
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()?.join(path)
        };
        let parent =
            tokio::fs::canonicalize(absolute.parent().context("Statistics file has no parent")?)
                .await?;
        let path = parent.join(
            absolute
                .file_name()
                .context("Statistics file has no filename")?,
        );
        if let Ok(metadata) = tokio::fs::symlink_metadata(&path).await {
            ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "Statistics destination must be a regular file"
            );
        }
        for input in protected {
            ensure!(
                !refers_to(input, &path).await?,
                "Statistics destination cannot overwrite a configuration input"
            );
        }
        Ok(Self { path })
    }

    async fn publish(
        &self,
        snapshot: &tacacsrs_config::OperationalStatistics,
    ) -> anyhow::Result<()> {
        if let Ok(metadata) = tokio::fs::symlink_metadata(&self.path).await {
            ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "Statistics destination is no longer a regular file"
            );
        }
        let name = self
            .path
            .file_name()
            .context("Statistics filename is missing")?
            .to_string_lossy();
        let temporary = self.path.with_file_name(format!(
            ".{name}.{}-{}.tmp",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .await?;
        let cleanup = TemporaryFile(temporary);
        let data = snapshot.to_yang_json()?;
        file.write_all(data.as_bytes()).await?;
        file.write_all(b"\n").await?;
        file.flush().await?;
        drop(file);
        tokio::fs::rename(&cleanup.0, &self.path).await?;
        Ok(())
    }

    /// Returns the canonical destination path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    async fn run(
        &self,
        diagnostics: &DiagnosticsHandle,
        stop: &ShutdownSignal,
    ) -> anyhow::Result<()> {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = stop.requested() => return Ok(()),
                _ = interval.tick() => {
                    let snapshot = diagnostics.statistics()?;
                    tokio::select! {
                        biased;
                        () = stop.requested() => return Ok(()),
                        result = self.publish(&snapshot) => result.context("Could not publish operational statistics")?,
                    }
                }
            }
        }
    }
}

struct TemporaryFile(PathBuf);
impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Reports whether `input` names the canonical `path`.
///
/// A watched input can be absent at startup. For an absent input, the check
/// uses the canonical parent directory and the file name.
async fn refers_to(input: &Path, path: &Path) -> anyhow::Result<bool> {
    if let Ok(input) = tokio::fs::canonicalize(input).await {
        return Ok(input == path);
    }
    let absolute = if input.is_absolute() {
        input.to_path_buf()
    } else {
        std::env::current_dir()?.join(input)
    };
    let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) else {
        return Ok(false);
    };
    Ok(tokio::fs::canonicalize(parent)
        .await
        .is_ok_and(|parent| parent.join(name) == path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn absent_protected_input_is_still_protected() {
        let directory = std::env::temp_dir().join(format!(
            "agent-statistics-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        tokio::fs::create_dir_all(&directory).await.unwrap();
        let input = directory.join("config.json");
        let error = StatisticsFile::prepare(&input, &[input.as_path()])
            .await
            .expect_err("an absent input is protected");
        assert!(error.to_string().contains("configuration input"));
        let other = directory.join("statistics.json");
        StatisticsFile::prepare(&other, &[input.as_path()])
            .await
            .unwrap();
        tokio::fs::remove_dir_all(&directory).await.unwrap();
    }
}
