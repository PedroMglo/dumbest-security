//! Linux metadata handles. One component per lookup. Only explicitly named
//! targets may enter a mount present in the original local mount table.
use super::{GuardError, MountPolicy, OfflineGuard};
use std::{
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
    sync::atomic::{AtomicBool, Ordering},
};

static CANCEL: AtomicBool = AtomicBool::new(false);
extern "C" fn cancel(_: libc::c_int) {
    CANCEL.store(true, Ordering::Relaxed);
}

/// Call once in the single-threaded CLI. The signal handler never allocates.
pub fn cancellation_flag() -> Result<&'static AtomicBool, GuardError> {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: valid signal and process-lifetime C callback, lock-free atomic store only.
        if unsafe { libc::signal(signal, cancel as *const () as libc::sighandler_t) }
            == libc::SIG_ERR
        {
            return Err(GuardError::FilterUnavailable);
        }
    }
    Ok(&CANCEL)
}

impl MountPolicy {
    fn check_mount(&self, file: &File, path: &Path) -> io::Result<()> {
        let expected = path
            .ancestors()
            .find_map(|p| self.allowed.get(p))
            .copied()
            .flatten();
        // SAFETY: statx initializes a kernel ABI output buffer for this live FD.
        let mut info: libc::statx = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_NO_AUTOMOUNT,
                libc::STATX_MNT_ID,
                &mut info,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if info.stx_mask & libc::STATX_MNT_ID == 0 || expected != Some(info.stx_mnt_id) {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        Ok(())
    }
}

impl OfflineGuard {
    /// Resolve a normalized absolute scope. O_PATH never opens file data.
    pub fn target(&self, path: &Path) -> io::Result<File> {
        if !self.mounts.permits(path) || path == Path::new("/") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: static valid path, O_PATH requires no mode argument.
        let fd = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: unique ownership transferred from open.
        let mut parent = unsafe { File::from_raw_fd(fd) };
        let mut prefix = std::path::PathBuf::from("/");
        self.mounts.check_mount(&parent, &prefix)?;
        for component in path.components() {
            if let Component::Normal(name) = component {
                prefix.push(name);
                parent =
                    self.lookup(&parent, &prefix, self.mounts.allowed.contains_key(&prefix))?;
            }
        }
        Ok(parent)
    }

    /// Descendants may never cross mounts, including same-device binds.
    pub fn child(&self, parent: &File, path: &Path) -> io::Result<File> {
        if !self.mounts.permits(path) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.lookup(parent, path, false)
    }

    fn lookup(&self, parent: &File, path: &Path, explicit_mount: bool) -> io::Result<File> {
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let name =
            std::ffi::CString::new(name.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: kernel requires unused fields and extension bytes to be zero.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
        how.resolve =
            libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
        if !explicit_mount {
            how.resolve |= libc::RESOLVE_NO_XDEV;
        }
        // SAFETY: parent, name and sized how remain valid throughout the call.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                parent.as_raw_fd(),
                name.as_ptr(),
                &how,
                std::mem::size_of_val(&how),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: sole owner of the newly created file descriptor.
        let file = unsafe { File::from_raw_fd(fd as i32) };
        self.mounts.check_mount(&file, path)?;
        Ok(file)
    }
}
