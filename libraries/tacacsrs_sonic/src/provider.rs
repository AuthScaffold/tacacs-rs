//! SONiC credential provider with fixed, root-confined object namespaces.

use std::fmt;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tacacsrs_credential_resolution::SymmetricKeyFormat;
use tacacsrs_credential_resolution::{
    CredentialKind, CredentialReference, CredentialRequest, CredentialResolver, ProviderErrorKind,
    ResolutionError, ResolvedCredential,
};
use tacacsrs_credential_resolution::{SecretBytes, SymmetricKeyMaterial};

mod pem;

/// Production credential roots for the SONiC central agent.
#[derive(Clone)]
pub struct SonicCredentialRoots {
    profiles: PathBuf,
    additional: Vec<PathBuf>,
}

impl SonicCredentialRoots {
    /// Host-managed SSL profiles for both mTLS and EPSK.
    pub const DEFAULT_PROFILE_ROOT: &'static str = "/etc/sonic/ssl-certs";

    /// Creates provider roots that tests can replace.
    #[must_use]
    pub fn new(profiles: impl Into<PathBuf>) -> Self {
        Self {
            profiles: profiles.into(),
            additional: Vec::new(),
        }
    }

    /// Allows explicit mTLS files under a host-selected directory.
    ///
    /// # Errors
    /// Rejects relative paths, traversal and the filesystem root.
    pub fn allow_directory(&mut self, path: PathBuf) -> anyhow::Result<()> {
        anyhow::ensure!(crate::tls::valid_path(&path), "invalid SONiC credential root");
        if path != self.profiles && !self.additional.contains(&path) {
            self.additional.push(path);
        }
        Ok(())
    }

    pub(crate) fn additional(&self) -> &[PathBuf] {
        &self.additional
    }
}

impl Default for SonicCredentialRoots {
    fn default() -> Self {
        Self::new(Self::DEFAULT_PROFILE_ROOT)
    }
}

impl fmt::Debug for SonicCredentialRoots {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SonicCredentialRoots")
            .field("directories", &"<redacted>")
            .finish()
    }
}

/// Ownership, mode, and size policy for SONiC credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SonicCredentialPolicy {
    lookup_ssl_group: bool,
    expected_uid: u32,
    expected_gid: Option<u32>,
    root_mode: u32,
    file_mode: u32,
    max_epsk_bytes: usize,
}

impl SonicCredentialPolicy {
    pub(crate) const fn ssl_profiles() -> Self {
        Self {
            lookup_ssl_group: true,
            ..Self::production_from_root_group()
        }
    }

    /// Creates the production policy for the `ssl-certs` group.
    #[must_use]
    pub const fn production(group_gid: u32) -> Self {
        Self {
            lookup_ssl_group: false,
            expected_uid: 0,
            expected_gid: Some(group_gid),
            root_mode: 0o750,
            file_mode: 0o640,
            max_epsk_bytes: 4096,
        }
    }

    /// Creates a policy for tests and non-production checks.
    #[must_use]
    pub const fn new(owner_uid: u32, group_gid: u32) -> Self {
        Self {
            lookup_ssl_group: false,
            expected_uid: owner_uid,
            expected_gid: Some(group_gid),
            root_mode: 0o750,
            file_mode: 0o640,
            max_epsk_bytes: 4096,
        }
    }

    /// Creates a production policy that trusts the root-owned directory group.
    #[must_use]
    pub const fn production_from_root_group() -> Self {
        Self {
            lookup_ssl_group: false,
            expected_uid: 0,
            expected_gid: None,
            root_mode: 0o750,
            file_mode: 0o640,
            max_epsk_bytes: 4096,
        }
    }
}

/// Sanitized provider initialization failure.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SonicCredentialInitializationError {
    /// The provider cannot open a credential root.
    RootUnavailable,
    /// The credential root metadata violates the configured policy.
    InvalidRootMetadata,
}

impl fmt::Display for SonicCredentialInitializationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootUnavailable => formatter.write_str("SONiC credential root is unavailable"),
            Self::InvalidRootMetadata => {
                formatter.write_str("SONiC credential root metadata is invalid")
            }
        }
    }
}

impl std::error::Error for SonicCredentialInitializationError {}

/// Provider for SONiC central credential references.
pub struct SonicCredentialResolver {
    roots: SonicCredentialRoots,
    policy: SonicCredentialPolicy,
}

impl SonicCredentialResolver {
    /// Verifies the profile root before constructing a reloadable resolver.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the profile root is unavailable or unsafe.
    pub fn open(
        roots: SonicCredentialRoots,
        policy: SonicCredentialPolicy,
    ) -> Result<Self, SonicCredentialInitializationError> {
        let (_, root_gid) = linux::open_root(&roots.profiles, policy)?;
        let policy = SonicCredentialPolicy {
            expected_gid: Some(root_gid),
            ..policy
        };
        Ok(Self { roots, policy })
    }

    /// Creates a provider that opens roots and makes sure that they are valid
    /// during each reload.
    #[must_use]
    pub fn reloadable(roots: SonicCredentialRoots, policy: SonicCredentialPolicy) -> Self {
        Self { roots, policy }
    }

    /// Returns the provider roots without exposing them through `Debug`.
    #[must_use]
    pub const fn roots(&self) -> &SonicCredentialRoots {
        &self.roots
    }
}

impl fmt::Debug for SonicCredentialResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SonicCredentialResolver")
            .field("roots", &self.roots)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl CredentialResolver for SonicCredentialResolver {
    async fn resolve(
        &self,
        request: &CredentialRequest,
        scope: &tacacsrs_credential_resolution::WorkScope,
    ) -> Result<ResolvedCredential, ResolutionError> {
        let reference = request.reference().clone();
        let kind = request.kind();
        let roots = self.roots.clone();
        let policy = self.policy;
        let work = spawn_registered_blocking(scope, move || {
            let mut policy = policy;
            if policy.lookup_ssl_group {
                policy.expected_gid = Some(
                    nix::unistd::Group::from_name("ssl-certs")
                        .map_err(|_| ProviderErrorKind::Unavailable)?
                        .ok_or(ProviderErrorKind::Unavailable)?
                        .gid
                        .as_raw(),
                );
            }
            roots.resolve(kind, &reference, policy)
        })
        .ok_or_else(|| {
            ResolutionError::provider(ProviderErrorKind::Unavailable, request.context())
        })?;
        let (bytes, _result_lease) = work.await.map_err(|_| {
            ResolutionError::provider(ProviderErrorKind::Unavailable, request.context())
        })?;
        bytes.map_err(|kind| ResolutionError::provider(kind, request.context()))
    }
}

impl SonicCredentialRoots {
    fn resolve(
        &self,
        kind: CredentialKind,
        reference: &CredentialReference,
        policy: SonicCredentialPolicy,
    ) -> Result<ResolvedCredential, ProviderErrorKind> {
        use ProviderErrorKind::InvalidMaterial;
        match (kind, reference) {
            (CredentialKind::SymmetricKey, CredentialReference::SymmetricKey(id))
                if crate::tls::valid_epsk(id) =>
            {
                let (root, gid) =
                    linux::open_root(&self.profiles, policy).map_err(map_initialization_error)?;
                let policy = SonicCredentialPolicy {
                    expected_gid: Some(gid),
                    ..policy
                };
                let directory = linux::open_directory(&root, Path::new(id), policy)?;
                let bytes = linux::read_file(
                    &directory,
                    Path::new("psk.bin"),
                    policy,
                    policy.max_epsk_bytes,
                    || {},
                )?;
                Ok(ResolvedCredential::SymmetricKey(SymmetricKeyMaterial {
                    validity: tacacsrs_credential_resolution::CredentialValidity::unbounded(),
                    key_format: Some(SymmetricKeyFormat::OctetStringKeyFormat),
                    key: SecretBytes::from_zeroizing(bytes),
                }))
            }
            (CredentialKind::CaCertificateBag, CredentialReference::CertificateBag(id)) => {
                let bytes = self.read_pem(id, "ca-bundle.pem", policy)?;
                pem::authorities(&bytes)
            }
            (
                CredentialKind::CertificateWithKey,
                CredentialReference::CertificateWithKey {
                    certificate: Some(cert),
                    asymmetric_key: Some(key),
                },
            ) => {
                let combined = cert == key && Path::new(cert).is_absolute();
                if cert != key && !(Path::new(cert).is_absolute() && Path::new(key).is_absolute()) {
                    return Err(InvalidMaterial);
                }
                let chain = self.read_pem(cert, "cert.pem", policy)?;
                let separate = (!combined)
                    .then(|| self.read_pem(key, "key.pem", policy))
                    .transpose()?;
                pem::identity(&chain, separate.as_deref().map(Vec::as_slice))
            }
            _ => Err(InvalidMaterial),
        }
    }

    fn read_pem(
        &self,
        reference: &str,
        filename: &str,
        policy: SonicCredentialPolicy,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, ProviderErrorKind> {
        const MAX_PEM_BYTES: usize = 4 * 1024 * 1024;
        let path = Path::new(reference);
        let (root, relative) = if crate::tls::valid_profile(reference) {
            (&self.profiles, path.join(filename))
        } else {
            let root = std::iter::once(&self.profiles)
                .chain(&self.additional)
                .filter(|root| crate::tls::valid_path(path) && path.starts_with(root))
                .max_by_key(|root| root.components().count())
                .ok_or(ProviderErrorKind::InvalidMaterial)?;
            (
                root,
                path.strip_prefix(root)
                    .map_err(|_| ProviderErrorKind::InvalidMaterial)?
                    .to_owned(),
            )
        };
        let (mut directory, gid) =
            linux::open_root(root, policy).map_err(map_initialization_error)?;
        let policy = SonicCredentialPolicy {
            expected_gid: Some(gid),
            ..policy
        };
        for part in relative
            .parent()
            .ok_or(ProviderErrorKind::InvalidMaterial)?
            .iter()
        {
            directory = linux::open_directory(&directory, Path::new(part), policy)?;
        }
        let leaf = relative
            .file_name()
            .ok_or(ProviderErrorKind::InvalidMaterial)?;
        linux::read_file(&directory, Path::new(leaf), policy, MAX_PEM_BYTES, || {})
    }
}

fn spawn_registered_blocking<Output: Send + 'static>(
    scope: &tacacsrs_credential_resolution::WorkScope,
    work: impl FnOnce() -> Output + Send + 'static,
) -> Option<tokio::task::JoinHandle<(Output, tacacsrs_credential_resolution::WorkScope)>> {
    let lease = scope.register()?;
    Some(tokio::task::spawn_blocking(move || {
        let output = work();
        (output, lease)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacacsrs_credential_resolution::WorkScope;

    struct QueuedPayload(tacacsrs_credential_resolution::WorkScopeControl);

    impl Drop for QueuedPayload {
        fn drop(&mut self) {
            assert!(!self.0.is_quiet(), "queued payload must be disposed before its work lease");
        }
    }

    mod path_tests {
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        use super::*;

        #[test]
        fn explicit_paths_are_checked_again_after_directory_replacement() {
            let temp = tempfile::tempdir().unwrap();
            let meta = temp.path().metadata().unwrap();
            let policy = SonicCredentialPolicy::new(meta.uid(), meta.gid());
            let mut roots = SonicCredentialRoots::new(temp.path().join("profiles"));
            let vendor = temp.path().join("vendor");
            let subdir = vendor.join("client");
            fs::create_dir_all(&subdir).unwrap();
            for path in [&vendor, &subdir] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o750)).unwrap();
            }
            let key = subdir.join("client.pem");
            fs::write(&key, [1; 32]).unwrap();
            fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
            let path = key.to_str().unwrap();
            assert!(roots.read_pem(path, "key.pem", policy).is_err());
            for invalid in ["/", "relative", "/allowed/../other"] {
                assert!(roots.allow_directory(invalid.into()).is_err());
            }
            roots.allow_directory(vendor).unwrap();
            assert!(roots.read_pem(path, "key.pem", policy).is_ok());
            let moved = temp.path().join("outside");
            fs::rename(&subdir, &moved).unwrap();
            symlink(moved, &subdir).unwrap();
            assert!(roots.read_pem(path, "key.pem", policy).is_err());
        }
    }

    #[tokio::test]
    async fn registered_blocking_discards_queued_payload_before_releasing_lease() {
        let (control, root) = WorkScope::new(());
        let queued = spawn_registered_blocking(&root, move || QueuedPayload(control)).unwrap();
        drop(root);
        drop(queued.await.unwrap());
    }

    #[test]
    fn registered_blocking_queued_before_start_keeps_scope_after_handle_drop() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (release, blocked) = std::sync::mpsc::channel();
        let (entered, started) = std::sync::mpsc::channel();
        let occupying = runtime.spawn_blocking(move || {
            entered.send(()).unwrap();
            blocked.recv().unwrap();
        });
        started.recv().unwrap();
        let (control, root) = WorkScope::new(());
        let queued = {
            let _entered = runtime.enter();
            spawn_registered_blocking(&root, || Err::<(), _>("queued test error")).unwrap()
        };
        drop(queued);
        control.seal();
        drop(root);
        assert!(!control.is_quiet());
        release.send(()).unwrap();
        runtime.block_on(occupying).unwrap();
        drop(runtime);
        assert!(control.is_quiet());
    }

    #[test]
    fn registered_blocking_running_keeps_scope_after_handle_drop() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (release, blocked) = std::sync::mpsc::channel();
        let (entered, started) = std::sync::mpsc::channel();
        let (control, root) = WorkScope::new(());
        let running = {
            let _entered = runtime.enter();
            spawn_registered_blocking(&root, move || {
                entered.send(()).unwrap();
                blocked.recv().unwrap();
            })
            .unwrap()
        };
        started.recv().unwrap();
        drop(running);
        control.seal();
        drop(root);
        assert!(!control.is_quiet());
        release.send(()).unwrap();
        drop(runtime);
        assert!(control.is_quiet());
    }

    #[tokio::test]
    async fn registered_blocking_closure_and_queued_result_retain_scope() {
        let (control, root) = WorkScope::new(());
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let handle = spawn_registered_blocking(&root, move || {
            entered.send(()).unwrap();
            waiting.recv().unwrap();
            Err::<(), _>("private test error")
        })
        .unwrap();
        started.await.unwrap();
        control.seal();
        drop(root);
        assert!(!control.is_quiet());
        release.send(()).unwrap();
        tokio::task::yield_now().await;
        assert!(!control.is_quiet());
        let queued = handle.await.unwrap();
        assert!(!control.is_quiet());
        assert!(queued.0.is_err());
        drop(queued);
        assert!(control.is_quiet());
    }

    #[tokio::test]
    async fn registered_blocking_unwind_releases_scope() {
        let (control, root) = WorkScope::new(());
        let handle = spawn_registered_blocking(&root, || panic!("test unwind")).unwrap();
        control.seal();
        drop(root);
        assert!(handle.await.is_err());
        assert!(control.is_quiet());
    }
}

fn map_initialization_error(error: SonicCredentialInitializationError) -> ProviderErrorKind {
    match error {
        SonicCredentialInitializationError::RootUnavailable => ProviderErrorKind::Unavailable,
        SonicCredentialInitializationError::InvalidRootMetadata => {
            ProviderErrorKind::InvalidMaterial
        }
    }
}

mod linux {
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use rustix::fd::OwnedFd;
    use rustix::fs::{FileType, Mode, OFlags, fstat, open, openat};
    use zeroize::Zeroizing;

    use super::{SonicCredentialInitializationError, SonicCredentialPolicy};
    use tacacsrs_credential_resolution::ProviderErrorKind;

    pub(super) fn open_root(
        path: &Path,
        policy: SonicCredentialPolicy,
    ) -> Result<(OwnedFd, u32), SonicCredentialInitializationError> {
        if !crate::tls::valid_path(path) {
            return Err(SonicCredentialInitializationError::InvalidRootMetadata);
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut root = open("/", flags, Mode::empty())
            .map_err(|_| SonicCredentialInitializationError::RootUnavailable)?;
        for component in path.iter().skip(1) {
            root = openat(&root, component, flags, Mode::empty())
                .map_err(|_| SonicCredentialInitializationError::RootUnavailable)?;
        }
        let stat = fstat(&root).map_err(|_| SonicCredentialInitializationError::RootUnavailable)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
            || stat.st_uid != policy.expected_uid
            || policy
                .expected_gid
                .is_some_and(|expected| stat.st_gid != expected)
            || stat.st_mode & 0o7777 != policy.root_mode
        {
            return Err(SonicCredentialInitializationError::InvalidRootMetadata);
        }
        Ok((root, stat.st_gid))
    }

    pub(super) fn open_directory(
        root: &OwnedFd,
        name: &Path,
        policy: SonicCredentialPolicy,
    ) -> Result<OwnedFd, ProviderErrorKind> {
        let fd = openat(
            root,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_open_error)?;
        let stat = fstat(&fd).map_err(|_| ProviderErrorKind::Unavailable)?;
        if stat.st_uid != policy.expected_uid
            || Some(stat.st_gid) != policy.expected_gid
            || stat.st_mode & 0o7777 != policy.root_mode
        {
            return Err(ProviderErrorKind::InvalidMaterial);
        }
        Ok(fd)
    }

    pub(super) fn read_file(
        root: &OwnedFd,
        reference: &Path,
        policy: SonicCredentialPolicy,
        max_bytes: usize,
        after_initial_metadata: impl FnOnce(),
    ) -> Result<Zeroizing<Vec<u8>>, ProviderErrorKind> {
        let fd = openat(
            root,
            reference,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_open_error)?;
        let before = fstat(&fd).map_err(|_| ProviderErrorKind::Unavailable)?;
        validate_file_metadata(&before, policy, max_bytes)?;
        after_initial_metadata();

        let mut file = File::from(fd);
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            usize::try_from(before.st_size).map_err(|_| ProviderErrorKind::InvalidMaterial)? + 1,
        ));
        file.by_ref()
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| ProviderErrorKind::Unavailable)?;
        if bytes.len() > max_bytes || bytes.len() < 16 {
            return Err(ProviderErrorKind::InvalidMaterial);
        }

        let after = file
            .metadata()
            .map_err(|_| ProviderErrorKind::Unavailable)?;
        validate_unchanged_metadata(&before, &after)?;

        Ok(bytes)
    }

    fn validate_unchanged_metadata(
        before: &rustix::fs::Stat,
        after: &std::fs::Metadata,
    ) -> Result<(), ProviderErrorKind> {
        if before.st_dev != after.dev()
            || before.st_ino != after.ino()
            || u64::try_from(before.st_size) != Ok(after.size())
            || before.st_mtime != after.mtime()
            || i128::from(before.st_mtime_nsec) != i128::from(after.mtime_nsec())
            || before.st_ctime != after.ctime()
            || i128::from(before.st_ctime_nsec) != i128::from(after.ctime_nsec())
        {
            return Err(ProviderErrorKind::Unavailable);
        }

        Ok(())
    }

    fn validate_file_metadata(
        stat: &rustix::fs::Stat,
        policy: SonicCredentialPolicy,
        max_bytes: usize,
    ) -> Result<(), ProviderErrorKind> {
        let size = usize::try_from(stat.st_size).map_err(|_| ProviderErrorKind::InvalidMaterial)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_uid != policy.expected_uid
            || policy.expected_gid != Some(stat.st_gid)
            || stat.st_mode & 0o7777 != policy.file_mode
            || stat.st_nlink != 1
            || stat.st_size < 16
            || size > max_bytes
        {
            return Err(ProviderErrorKind::InvalidMaterial);
        }
        Ok(())
    }

    fn map_open_error(error: rustix::io::Errno) -> ProviderErrorKind {
        match error {
            rustix::io::Errno::NOENT => ProviderErrorKind::NotFound,
            rustix::io::Errno::ACCESS | rustix::io::Errno::PERM => ProviderErrorKind::AccessDenied,
            rustix::io::Errno::LOOP
            | rustix::io::Errno::NOTDIR
            | rustix::io::Errno::NXIO
            | rustix::io::Errno::NODEV
            | rustix::io::Errno::ISDIR => ProviderErrorKind::InvalidMaterial,
            _ => ProviderErrorKind::Unavailable,
        }
    }

    #[cfg(test)]
    mod tests {
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use super::*;

        #[test]
        fn nanosecond_only_metadata_changes_are_rejected() {
            let file = tempfile::tempfile().expect("temporary file");
            let after = file.metadata().expect("file metadata");
            let mut before = fstat(&file).expect("file stat");
            assert_eq!(validate_unchanged_metadata(&before, &after), Ok(()));

            before.st_mtime_nsec = (before.st_mtime_nsec + 1) % 1_000_000_000;
            assert_eq!(
                validate_unchanged_metadata(&before, &after),
                Err(ProviderErrorKind::Unavailable)
            );

            let mut before = fstat(&file).expect("file stat");
            before.st_ctime_nsec = (before.st_ctime_nsec + 1) % 1_000_000_000;
            assert_eq!(
                validate_unchanged_metadata(&before, &after),
                Err(ProviderErrorKind::Unavailable)
            );
        }

        #[test]
        fn metadata_change_during_read_is_rejected_without_returning_bytes() {
            let temp = tempfile::tempdir().expect("temporary root");
            let root_path = temp.path().join("epsk");
            fs::create_dir(&root_path).expect("create root");
            fs::set_permissions(&root_path, fs::Permissions::from_mode(0o750))
                .expect("set root mode");
            let object_path = root_path.join("race-object");
            fs::write(&object_path, [0x41; 32]).expect("write object");
            fs::set_permissions(&object_path, fs::Permissions::from_mode(0o640))
                .expect("set object mode");
            File::open(&object_path)
                .expect("open object")
                .set_modified(std::time::UNIX_EPOCH)
                .expect("set initial modification time");
            let metadata = fs::metadata(&root_path).expect("root metadata");
            let policy = SonicCredentialPolicy::new(metadata.uid(), metadata.gid());
            let (root, _) = open_root(&root_path, policy).expect("open root");

            let outcome = read_file(&root, Path::new("race-object"), policy, 4096, || {
                fs::write(&object_path, [0x42; 32]).expect("replace same-length contents");
            });

            // Remove the secret owner before the assertion. This prevents a
            // regression from printing the bytes.
            assert_eq!(outcome.map(|_| ()).err(), Some(ProviderErrorKind::Unavailable));
        }

        #[test]
        fn successful_read_returns_a_zeroizing_owner() {
            let temp = tempfile::tempdir().expect("temporary root");
            let root_path = temp.path().join("epsk");
            fs::create_dir(&root_path).expect("create root");
            fs::set_permissions(&root_path, fs::Permissions::from_mode(0o750))
                .expect("set root mode");
            let object_path = root_path.join("good-object");
            fs::write(&object_path, [0x41; 32]).expect("write object");
            fs::set_permissions(&object_path, fs::Permissions::from_mode(0o640))
                .expect("set object mode");
            let metadata = fs::metadata(&root_path).expect("root metadata");
            let policy = SonicCredentialPolicy::new(metadata.uid(), metadata.gid());
            let (root, _) = open_root(&root_path, policy).expect("open root");

            // The explicit type makes sure that this path cannot return a plain Vec<u8>.
            let secret: Zeroizing<Vec<u8>> =
                read_file(&root, Path::new("good-object"), policy, 4096, || {})
                    .expect("read object");
            assert_eq!(secret.as_slice(), vec![0x41u8; 32]);
        }
    }
}
