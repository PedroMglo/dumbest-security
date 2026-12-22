//! Strict filesystem denial for a disposable worker. Already-open descriptors
//! still require independent controls. Never silently downgrade the ABI.
use super::{GuardError, OfflineGuard, PrivateDirectoryError};
use std::{
    fs::File,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_REG: u64 = 1 << 8;
const TRUNCATE: u64 = 1 << 14;
const READ_CATALOG: u64 = READ_DIR | READ_FILE;
const WRITE_CATALOG: u64 = READ_CATALOG | WRITE_FILE | REMOVE_FILE | MAKE_REG | TRUNCATE;

#[derive(Debug)]
pub enum KeyCreationScopeError {
    Directory(PrivateDirectoryError),
    Isolation(GuardError),
}

impl KeyCreationScopeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Directory(error) => error.code(),
            Self::Isolation(_) => "key_directory_isolation_unavailable",
        }
    }
}

#[derive(Debug)]
pub enum CatalogReadScopeError {
    CatalogDirectory(PrivateDirectoryError),
    KeyDirectory(PrivateDirectoryError),
    Isolation(GuardError),
}

impl CatalogReadScopeError {
    pub fn stage(&self) -> &'static str {
        match self {
            Self::CatalogDirectory(_) => "catalog_directory",
            Self::KeyDirectory(_) => "key_directory",
            Self::Isolation(_) => "isolation",
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::CatalogDirectory(error) | Self::KeyDirectory(error) => error.code(),
            Self::Isolation(_) => "catalog_isolation_unavailable",
        }
    }
    fn into_guard(self) -> GuardError {
        match self {
            Self::Isolation(error) => error,
            _ => GuardError::MountPolicy,
        }
    }
}

impl OfflineGuard {
    /// Apply irreversibly to this thread after single-threaded startup. The
    /// caller must discard the process on any error. Requires ABI 3 (truncate).
    pub fn deny_filesystem(&self) -> Result<u32, GuardError> {
        deny_filesystem()
    }

    /// Confine the metadata scan command to directory enumeration under
    /// pinned roots. Individual files require only O_PATH and statx. The
    /// optional private catalog destination has an independent set of rights.
    pub fn restrict_scan(
        &self,
        roots: impl IntoIterator<Item = PathBuf>,
        catalog: Option<(&Path, &Path)>,
    ) -> Result<(), GuardError> {
        let rules = Ruleset::new()?;
        self.pin_scan_mounts()?;
        self.allow_scan_roots(&rules, roots)?;
        if let Some((dir, keys)) = catalog {
            self.allow_catalog_write(&rules, dir, &[keys])?;
        }
        rules.enforce()
    }

    /// Enumerate a scan scope while reading a separate catalog. Source files
    /// remain metadata-only and both catalog directories are read-only.
    pub fn restrict_scan_and_catalog_read(
        &self,
        roots: impl IntoIterator<Item = PathBuf>,
        dir: &Path,
        keys: &Path,
    ) -> Result<(), GuardError> {
        let roots: Vec<_> = roots.into_iter().collect();
        if roots.iter().any(|root| {
            [dir, keys]
                .iter()
                .any(|scope| root.starts_with(scope) || scope.starts_with(root))
        }) {
            return Err(GuardError::MountPolicy);
        }
        let rules = Ruleset::new()?;
        self.pin_scan_mounts()?;
        self.allow_scan_roots(&rules, roots)?;
        self.allow_catalog_read(&rules, dir, keys)
            .map_err(CatalogReadScopeError::into_guard)?;
        rules.enforce()
    }

    fn allow_scan_roots(
        &self,
        rules: &Ruleset,
        roots: impl IntoIterator<Item = PathBuf>,
    ) -> Result<(), GuardError> {
        for root in roots {
            // Preserve the scanner's distinct skip reasons for inaccessible,
            // changed, non-directory and forbidden targets.
            if let Ok(dir) = self.target(&root) {
                if dir.metadata().is_ok_and(|m| m.is_dir()) {
                    rules.allow(&dir, READ_DIR)?;
                }
            }
        }
        Ok(())
    }

    /// Confine a standalone catalog process before opening the database or key.
    pub fn restrict_catalog(
        &self,
        dir: &Path,
        keys: &Path,
        writable: bool,
    ) -> Result<(), GuardError> {
        if !writable {
            return self
                .restrict_catalog_read_with_reason(dir, keys)
                .map_err(CatalogReadScopeError::into_guard);
        }
        let rules = Ruleset::new()?;
        self.allow_catalog_write(&rules, dir, &[keys])?;
        rules.enforce()
    }

    /// Apply the regular read-only catalog scope and retain a redacted diagnostic.
    pub fn restrict_catalog_read_with_reason(
        &self,
        dir: &Path,
        keys: &Path,
    ) -> Result<(), CatalogReadScopeError> {
        let rules = Ruleset::new().map_err(CatalogReadScopeError::Isolation)?;
        self.allow_catalog_read(&rules, dir, keys)?;
        rules.enforce().map_err(CatalogReadScopeError::Isolation)
    }

    fn allow_catalog_read(
        &self,
        rules: &Ruleset,
        dir: &Path,
        keys: &Path,
    ) -> Result<(), CatalogReadScopeError> {
        use CatalogReadScopeError::{CatalogDirectory, Isolation, KeyDirectory};
        let dir = self
            .mounts
            .pin_private_directory(dir)
            .map_err(CatalogDirectory)?;
        rules.allow(&dir, READ_CATALOG).map_err(Isolation)?;
        let keys = self
            .mounts
            .pin_private_directory(keys)
            .map_err(KeyDirectory)?;
        rules.allow(&keys, READ_CATALOG).map_err(Isolation)
    }

    /// A copy can read both keys and the source. Only its destination is writable.
    pub fn restrict_catalog_copy(
        &self,
        source: (&Path, &Path),
        destination: (&Path, &Path),
    ) -> Result<(), GuardError> {
        let rules = Ruleset::new()?;
        self.allow_catalog_write(&rules, destination.0, &[source.0, source.1, destination.1])?;
        rules.enforce()
    }

    /// Key initialization needs directory enumeration and exclusive creation.
    pub fn restrict_key_creation(&self, dir: &Path) -> Result<(), GuardError> {
        self.restrict_key_creation_with_reason(dir)
            .map_err(|error| match error {
                KeyCreationScopeError::Directory(_) => GuardError::MountPolicy,
                KeyCreationScopeError::Isolation(error) => error,
            })
    }

    /// Install the key creation scope and retain a redacted diagnostic on refusal.
    pub fn restrict_key_creation_with_reason(
        &self,
        dir: &Path,
    ) -> Result<(), KeyCreationScopeError> {
        use KeyCreationScopeError::{Directory, Isolation};
        let rules = Ruleset::new().map_err(Isolation)?;
        let pinned = self.mounts.pin_private_directory(dir).map_err(Directory)?;
        rules
            .allow(&pinned, READ_DIR | MAKE_REG | WRITE_FILE)
            .map_err(Isolation)?;
        rules.enforce().map_err(Isolation)
    }

    fn allow_catalog_write(
        &self,
        rules: &Ruleset,
        dir: &Path,
        read_only: &[&Path],
    ) -> Result<(), GuardError> {
        let writable = self.pin_private_dir(dir)?;
        let metadata = writable.metadata().map_err(|_| GuardError::MountPolicy)?;
        for &path in read_only {
            if path.starts_with(dir) || dir.starts_with(path) {
                return Err(GuardError::MountPolicy);
            }
            let pinned = self.pin_private_dir(path)?;
            let other = pinned.metadata().map_err(|_| GuardError::MountPolicy)?;
            if (metadata.dev(), metadata.ino()) == (other.dev(), other.ino()) {
                return Err(GuardError::MountPolicy);
            }
            rules.allow(&pinned, READ_CATALOG)?;
        }
        rules.allow(&writable, WRITE_CATALOG)
    }

    fn pin_private_dir(&self, path: &Path) -> Result<File, GuardError> {
        self.mounts
            .pin_private_directory(path)
            .map_err(|_| GuardError::MountPolicy)
    }
}

pub(super) fn deny_filesystem() -> Result<u32, GuardError> {
    let rules = Ruleset::new()?;
    rules.enforce()?;
    Ok(rules.abi)
}

pub(super) fn allow_tree_reads(root: &File) -> Result<(), GuardError> {
    let rules = Ruleset::new()?;
    rules.allow(root, READ_DIR | READ_FILE)?;
    rules.enforce()
}

pub(super) fn allow_file_reads<'a>(
    files: impl IntoIterator<Item = &'a File>,
) -> Result<(), GuardError> {
    let rules = Ruleset::new()?;
    for file in files {
        rules.allow(file, READ_FILE)?;
    }
    rules.enforce()
}

pub(super) struct Ruleset {
    abi: u32,
    fd: OwnedFd,
}

impl Ruleset {
    pub(super) fn new() -> Result<Self, GuardError> {
        Self::with_network(0)
    }

    #[cfg(feature = "postgres-connect-synthetic")]
    pub(super) fn tcp_client(port: std::num::NonZeroU16) -> Result<Self, GuardError> {
        // Linux Landlock ABI 4 adds TCP bind/connect controls by port.
        const BIND_TCP: u64 = 1 << 0;
        const CONNECT_TCP: u64 = 1 << 1;
        let rules = Self::with_network(BIND_TCP | CONNECT_TCP)?;
        #[repr(C)]
        struct NetPort {
            allowed_access: u64,
            port: u64,
        }
        let allowed = NetPort {
            allowed_access: CONNECT_TCP,
            port: u64::from(port.get()),
        };
        // SAFETY: Linux UAPI rule type NET_PORT, live ruleset and initialized attribute.
        if unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rules.fd.as_raw_fd(),
                2u32,
                &allowed,
                0u32,
            )
        } != 0
        {
            return Err(GuardError::FilterUnavailable);
        }
        Ok(rules)
    }

    fn with_network(network_access: u64) -> Result<Self, GuardError> {
        let failed = GuardError::FilterUnavailable;
        // SAFETY: Linux VERSION query has no input or output buffer.
        let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) };
        if abi < 3 || (network_access != 0 && abi < 4) {
            return Err(failed);
        }
        // Linux UAPI landlock_ruleset_attr v1 prefix. Bits 0-14 include
        // REFER and TRUNCATE. ABI 5 added IOCTL_DEV (bit 15), and ABI 9
        // added filesystem Unix socket resolution (bit 16).
        let rights: u64 = match abi {
            3..=4 => 0x7fff,
            5..=8 => 0xffff,
            _ => 0x1ffff,
        };
        let attributes = [rights, network_access];
        // Keep the 8-byte attribute for filesystem-only workers on ABI 3.
        let size = if network_access == 0 {
            std::mem::size_of::<u64>()
        } else {
            std::mem::size_of_val(&attributes)
        };
        // SAFETY: initialized filesystem and network masks and flags zero.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                attributes.as_ptr(),
                size,
                0u32,
            )
        };
        if fd < 0 {
            return Err(failed);
        }
        // SAFETY: a successful creation syscall returns a fresh descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        Ok(Self {
            abi: abi as u32,
            fd,
        })
    }

    fn allow(&self, parent: &File, allowed_access: u64) -> Result<(), GuardError> {
        #[repr(C, packed)]
        struct PathBeneath {
            allowed_access: u64,
            parent_fd: i32,
        }
        let rule = PathBeneath {
            allowed_access,
            parent_fd: parent.as_raw_fd(),
        };
        // SAFETY: Linux UAPI path-beneath rule (type 1), a live O_PATH
        // descriptor, and reserved flags set to zero.
        if unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                1u32,
                &rule,
                0u32,
            )
        } != 0
        {
            return Err(GuardError::FilterUnavailable);
        }
        Ok(())
    }

    #[cfg(feature = "postgres-connect-synthetic")]
    pub(super) fn raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    pub(super) fn enforce(&self) -> Result<(), GuardError> {
        // Seccomp has already set NNP.
        // SAFETY: valid descriptor and reserved flags set to zero.
        if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), 0u32) }
            != 0
        {
            return Err(GuardError::FilterUnavailable);
        }
        Ok(())
    }
}

/// A dedicated probe, never used to authorize access to user files.
/// Verify an actual open transitions from allowed to EACCES, while the
/// independent network guard denies socket creation without a connection.
pub fn check_worker() -> Result<u32, GuardError> {
    let guard = OfflineGuard::enter()?;
    let failed = GuardError::FilterUnavailable;
    drop(std::fs::File::open(".").map_err(|_| failed)?);
    let abi = guard.deny_filesystem()?;
    if std::fs::File::open(".")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::EACCES)
    {
        return Err(failed);
    }
    // SAFETY: probe creation only, never contacts an endpoint.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd >= 0 {
        // SAFETY: unexpected fresh descriptor.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
        return Err(failed);
    }
    if std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
        return Err(failed);
    }
    Ok(abi)
}
