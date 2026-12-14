//! Strict filesystem denial for a disposable worker. Already-open descriptors
//! still require independent controls. Never silently downgrade the ABI.
use super::{GuardError, OfflineGuard};
use std::{
    fs::File,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
};

const READ_DIR: u64 = 1 << 3;
const READ_FILE: u64 = 1 << 2;
const CATALOG: u64 = READ_DIR | READ_FILE | (1 << 1) | (1 << 5) | (1 << 8) | (1 << 14);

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
        for root in roots {
            // Preserve the scanner's distinct skip reasons for inaccessible,
            // changed, non-directory and forbidden targets.
            if let Ok(dir) = self.target(&root) {
                if dir.metadata().is_ok_and(|m| m.is_dir()) {
                    rules.allow(&dir, READ_DIR)?;
                }
            }
        }
        if let Some((dir, keys)) = catalog {
            for (path, rights) in [(dir, CATALOG), (keys, READ_DIR | READ_FILE)] {
                self.private_directory(path)
                    .map_err(|_| GuardError::MountPolicy)?;
                let pinned = self.target(path).map_err(|_| GuardError::MountPolicy)?;
                rules.allow(&pinned, rights)?;
            }
        }
        rules.enforce()
    }
}

pub(super) fn deny_filesystem() -> Result<u32, GuardError> {
    let rules = Ruleset::new()?;
    rules.enforce()?;
    Ok(rules.abi)
}

struct Ruleset {
    abi: u32,
    fd: OwnedFd,
}

impl Ruleset {
    fn new() -> Result<Self, GuardError> {
        let failed = GuardError::FilterUnavailable;
        // SAFETY: Linux VERSION query has no input or output buffer.
        let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) };
        if abi < 3 {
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
        // SAFETY: initialized 8-byte filesystem mask, flags zero.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &rights,
                std::mem::size_of_val(&rights),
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

    fn enforce(&self) -> Result<(), GuardError> {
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
