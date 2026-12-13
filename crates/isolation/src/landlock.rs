//! Strict filesystem denial for a disposable worker. Already-open descriptors
//! still require independent controls. Never silently downgrade the ABI.
use super::{GuardError, OfflineGuard};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

impl OfflineGuard {
    /// Apply irreversibly to this thread after single-threaded startup. The
    /// caller must discard the process on any error. Requires ABI 3 (truncate).
    pub fn deny_filesystem(&self) -> Result<u32, GuardError> {
        let failed = GuardError::FilterUnavailable;
        // SAFETY: Linux VERSION query has no input or output buffer.
        let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) };
        if abi < 3 {
            return Err(failed);
        }
        // Linux UAPI landlock_ruleset_attr v1 prefix. Bits 0-14 include
        // REFER and TRUNCATE. ABI 5 added IOCTL_DEV (bit 15).
        let rights: u64 = if abi >= 5 { 0xffff } else { 0x7fff };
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
        let rules = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        // An empty ruleset grants no exceptions. Seccomp has already set NNP.
        // SAFETY: valid descriptor and reserved flags set to zero.
        if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0u32) } != 0
        {
            return Err(failed);
        }
        Ok(abi as u32)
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
