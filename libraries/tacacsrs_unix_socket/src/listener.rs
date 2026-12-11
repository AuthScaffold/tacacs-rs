//! Unix domain socket preparation with advisory locking and inode-aware cleanup.
//!
//! This module binds a Unix domain socket, removes only a stale unowned socket,
//! holds an exclusive advisory lock on `<path>.lock`, and returns a guard that
//! cleans up the owned socket path. It is the single socket resource owner
//! shared by cooperating service listeners, such as the central TACACS+ agent
//! proxy listener and the local client API listener.
//!
//! # Security
//!
//! This module assumes a trusted parent directory and cooperating, well-behaved
//! processes. The advisory lock and the `(dev, ino)` identity check coordinate
//! service instances that follow the same protocol. They are not atomic against
//! a hostile actor that can write to the parent directory and replace the path
//! between a check and the next operation. The identity check reduces accidental
//! removal of a successor socket, but it is best-effort. It does not defend
//! against a deliberate time-of-check to time-of-use attack.

use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use rustix::fs::{FlockOperation, flock};

/// Guards an owned Unix domain socket path and removes it on cleanup or drop.
#[derive(Debug)]
pub struct UnixSocketCleanupGuard {
    path: PathBuf,
    identity: (u64, u64),
    // Keep the exclusive lock until the listener or guard is dropped.
    #[allow(dead_code)]
    lock: std::fs::File,
    should_cleanup: bool,
}

impl UnixSocketCleanupGuard {
    fn new(path: &Path, identity: (u64, u64), lock: std::fs::File) -> Self {
        Self {
            path: path.to_owned(),
            identity,
            lock,
            should_cleanup: true,
        }
    }

    /// Removes the owned socket path and releases the advisory lock.
    ///
    /// This consumes the guard. It removes the socket only when the current
    /// path still has the recorded `(dev, ino)` identity, so it never deletes a
    /// successor bound by another instance. It never removes the `<path>.lock`
    /// file; the lock releases when the guard drops.
    ///
    /// # Errors
    /// Returns an error when removing the owned socket path fails for a reason
    /// other than the path already being absent.
    pub async fn cleanup(mut self) -> anyhow::Result<()> {
        if !self.owns_current_path() {
            tracing::debug!(
                socket.path = %self.path.display(),
                "Unix domain socket belongs to a different instance; leaving in place"
            );
            self.disarm();
            return Ok(());
        }
        match tokio::fs::remove_file(&self.path).await {
            Ok(()) => {
                tracing::debug!(
                    socket.path = %self.path.display(),
                    "Removed Unix domain socket"
                );
                self.disarm();
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!(
                    socket.path = %self.path.display(),
                    "Unix domain socket was already removed"
                );
                self.disarm();
                Ok(())
            }
            Err(error) => Err(error).with_context(|| {
                format!("Failed to remove Unix domain socket {}", self.path.display())
            }),
        }
    }

    // A stale or replacement entry has a different (dev, ino). Do not remove it.
    fn owns_current_path(&self) -> bool {
        socket_identity(&self.path).is_ok_and(|identity| identity == self.identity)
    }

    fn disarm(&mut self) {
        self.should_cleanup = false;
    }
}

impl Drop for UnixSocketCleanupGuard {
    fn drop(&mut self) {
        if !self.should_cleanup {
            return;
        }
        if !self.owns_current_path() {
            tracing::debug!(
                socket.path = %self.path.display(),
                "Unix domain socket belongs to a different instance; leaving in place"
            );
            return;
        }
        match std::fs::remove_file(&self.path) {
            Ok(()) => {
                tracing::debug!(
                    socket.path = %self.path.display(),
                    "Removed Unix domain socket during drop cleanup"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!(
                    socket.path = %self.path.display(),
                    "Unix domain socket was already removed"
                );
            }
            Err(error) => {
                tracing::warn!(
                    event = "socket.unix.cleanup_failed",
                    socket.path = %self.path.display(),
                    error = %error,
                    "Failed to remove Unix domain socket during drop cleanup"
                );
            }
        }
    }
}

/// Creates a Unix domain socket listener.
///
/// The returned guard holds an exclusive advisory lock on `<path>.lock`. This
/// lock prevents cooperating service instances from using the same path at the
/// same time. This function removes only a stale Unix domain socket. It does not
/// remove regular files, directories, symbolic links, or devices.
///
/// # Errors
/// Returns an error if the directory, lock, socket path, or bind fails.
///
/// # Security
/// This function assumes a trusted parent directory and cooperating processes.
/// The advisory lock and the later `(dev, ino)` identity check are not atomic
/// against a hostile actor that replaces the path between operations.
pub async fn prepare_unix_listener(
    path: &Path,
    socket_mode: u32,
) -> anyhow::Result<(tokio::net::UnixListener, UnixSocketCleanupGuard)> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.with_context(|| {
            format!("Failed to create the Unix domain socket directory {}", parent.display())
        })?;
    }

    let lock = acquire_instance_lock(path)?;
    reconcile_existing_socket_path(path).await?;

    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("Failed to bind Unix domain socket {}", path.display()))?;
    let identity = socket_identity(path).with_context(|| {
        format!("Failed to record the identity of Unix domain socket {}", path.display())
    })?;
    let socket_guard = UnixSocketCleanupGuard::new(path, identity, lock);

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(socket_mode)).with_context(
        || format!("Failed to set permissions on Unix domain socket {}", path.display()),
    )?;

    tracing::info!(
        event = "socket.unix.bound",
        code = "UNIX_SOCKET_BOUND",
        socket.path = %path.display(),
        socket.mode = format_args!("{socket_mode:o}"),
        "Bound Unix domain socket"
    );
    Ok((listener, socket_guard))
}

/// Returns the advisory-lock path for one Unix domain socket.
fn instance_lock_path(path: &Path) -> PathBuf {
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    PathBuf::from(lock_name)
}

/// Takes the exclusive advisory lock for `path`.
///
/// The caller holds the returned file for the listener lifetime. Dropping the
/// file or stopping the process releases the lock. This function never removes
/// the lock file.
fn acquire_instance_lock(path: &Path) -> anyhow::Result<std::fs::File> {
    let lock_path = instance_lock_path(path);
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .with_context(|| {
            format!("Failed to open Unix domain socket lock {}", lock_path.display())
        })?;
    match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(lock),
        Err(rustix::io::Errno::WOULDBLOCK) => {
            bail!("Unix domain socket {} is locked by another service instance", path.display())
        }
        Err(error) => Err(anyhow::Error::new(error))
            .with_context(|| format!("Failed to lock Unix domain socket {}", path.display())),
    }
}

/// Removes a stale, unowned Unix domain socket at `path`.
///
/// The caller must hold the instance lock. This function does not remove other
/// file types.
async fn reconcile_existing_socket_path(path: &Path) -> anyhow::Result<()> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| {
                format!("Failed to inspect Unix domain socket path {}", path.display())
            });
        }
    };

    if !metadata.file_type().is_socket() {
        bail!("Cannot remove {} because it is not a Unix domain socket", path.display());
    }

    match tokio::net::UnixStream::connect(path).await {
        Ok(_) => bail!(
            "Unix domain socket {} already accepts connections; another service instance can be active",
            path.display()
        ),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            tracing::info!(
                event = "socket.unix.stale_removed",
                code = "UNIX_SOCKET_STALE_REMOVED",
                socket.path = %path.display(),
                "Removing stale unowned Unix domain socket"
            );
            tokio::fs::remove_file(path).await.with_context(|| {
                format!("Failed to remove stale Unix domain socket {}", path.display())
            })
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "Cannot remove Unix domain socket {} because its state is unknown",
                path.display()
            )
        }),
    }
}

/// Returns the `(dev, ino)` identity of a Unix domain socket.
fn socket_identity(path: &Path) -> anyhow::Result<(u64, u64)> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("Failed to inspect Unix domain socket {}", path.display()))?;
    if !metadata.file_type().is_socket() {
        bail!("Path {} is not a Unix domain socket", path.display());
    }
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileTypeExt;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::prepare_unix_listener;

    fn test_socket_path(socket_name: &str) -> PathBuf {
        let unique = format!(
            "{}-{}-{}.sock",
            socket_name,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("the clock must be after the Unix epoch")
                .as_nanos()
        );
        PathBuf::from("/tmp").join(unique)
    }

    async fn cleanup_paths(path: &Path) {
        let _ = tokio::fs::remove_file(path).await;
        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".lock");
        let _ = tokio::fs::remove_file(PathBuf::from(lock_name)).await;
    }

    fn is_socket(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support Unix domain sockets or file-system I/O.
    async fn rejects_active_socket_path() {
        let path = test_socket_path("active-socket");
        let existing = tokio::net::UnixListener::bind(&path).unwrap();

        let error = prepare_unix_listener(&path, 0o660).await.unwrap_err();

        assert!(error.to_string().contains("already accepts connections"));
        assert!(is_socket(&path));
        drop(existing);
        cleanup_paths(&path).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support Unix domain sockets or file-system I/O.
    async fn replaces_stale_socket_and_cleanup_removes_it() {
        let path = test_socket_path("stale-socket");
        let stale = tokio::net::UnixListener::bind(&path).unwrap();
        drop(stale);

        let (listener, guard) = prepare_unix_listener(&path, 0o660).await.unwrap();
        assert!(is_socket(&path));

        drop(listener);
        guard.cleanup().await.unwrap();
        assert!(!tokio::fs::try_exists(&path).await.unwrap());
        cleanup_paths(&path).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support file-system I/O.
    async fn refuses_to_remove_regular_file() {
        let path = test_socket_path("regular-file");
        tokio::fs::write(&path, b"not a socket").await.unwrap();

        let error = prepare_unix_listener(&path, 0o660).await.unwrap_err();

        assert!(error.to_string().contains("not a Unix domain socket"));
        assert!(tokio::fs::try_exists(&path).await.unwrap());
        cleanup_paths(&path).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support file-system I/O.
    async fn refuses_to_remove_symlink() {
        let path = test_socket_path("symlink");
        let target = test_socket_path("symlink-target");
        tokio::fs::write(&target, b"target").await.unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let error = prepare_unix_listener(&path, 0o660).await.unwrap_err();

        assert!(error.to_string().contains("not a Unix domain socket"));
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(tokio::fs::try_exists(&target).await.unwrap());
        cleanup_paths(&path).await;
        cleanup_paths(&target).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support Unix domain sockets or file-system I/O.
    async fn two_concurrent_starters_only_one_binds() {
        let path = test_socket_path("concurrent");

        let (listener, guard) = prepare_unix_listener(&path, 0o660).await.unwrap();

        let error = prepare_unix_listener(&path, 0o660).await.unwrap_err();
        assert!(error
            .to_string()
            .contains("locked by another service instance"));
        assert!(is_socket(&path));

        drop(listener);
        drop(guard);
        cleanup_paths(&path).await;
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support Unix domain sockets or file-system I/O.
    async fn cleanup_leaves_successor_socket_untouched() {
        let path = test_socket_path("successor");
        let moved = test_socket_path("successor-moved");

        let (listener, guard) = prepare_unix_listener(&path, 0o660).await.unwrap();
        // Move this socket to keep its inode allocated. The replacement at the
        // original path then has a different inode.
        tokio::fs::rename(&path, &moved).await.unwrap();
        let successor = tokio::net::UnixListener::bind(&path).unwrap();

        // The old guard must not remove the replacement, which has a different inode.
        guard.cleanup().await.unwrap();
        assert!(is_socket(&path));

        drop(listener);
        drop(successor);
        cleanup_paths(&path).await;
        cleanup_paths(&moved).await;
    }
}
