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
        self.check_mount_id(Self::descriptor_info(file.as_raw_fd())?.stx_mnt_id, path)
    }

    pub(super) fn check_mount_id(&self, id: u64, path: &Path) -> io::Result<()> {
        let expected = path
            .ancestors()
            .find_map(|p| self.allowed.get(p))
            .copied()
            .flatten();
        if expected != Some(id) {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        Ok(())
    }

    /// Attribute lookup on the descriptor itself. Avoid synchronizing a
    /// potentially foreign inherited descriptor with its backing store.
    pub(super) fn descriptor_info(fd: i32) -> io::Result<libc::statx> {
        let mask = libc::STATX_MNT_ID | libc::STATX_TYPE | libc::STATX_INO;
        // SAFETY: statx initializes a kernel ABI output buffer. An already
        // closed directory-iterator descriptor yields EBADF.
        let mut info: libc::statx = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::statx(
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_NO_AUTOMOUNT | libc::AT_STATX_DONT_SYNC,
                mask,
                &mut info,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if info.stx_mask & mask != mask {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        Ok(info)
    }
}

impl MountPolicy {
    /// Resolve a normalized absolute scope. O_PATH never opens file data.
    pub(super) fn target(&self, path: &Path) -> io::Result<File> {
        if !self.permits(path) || path == Path::new("/") {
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
        self.check_mount(&parent, &prefix)?;
        for component in path.components() {
            if let Component::Normal(name) = component {
                prefix.push(name);
                parent = self.lookup(&parent, &prefix, self.allowed.contains_key(&prefix))?;
            }
        }
        Ok(parent)
    }

    /// Descendants may never cross mounts, including same-device binds.
    fn child(&self, parent: &File, path: &Path) -> io::Result<File> {
        if !self.permits(path) {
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
        self.check_mount(&file, path)?;
        Ok(file)
    }
}

impl MountPolicy {
    /// SQLite reopens by name. Require a dedicated directory and a trusted
    /// chain all the way up to the mount root before allowing that operation.
    fn private_directory(&self, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no arguments or side effects.
        let uid = unsafe { libc::geteuid() };
        let refuse = || io::Error::from(io::ErrorKind::PermissionDenied);
        if uid == 0
            || !path.is_absolute()
            || path.parent().is_none()
            || ["/dev", "/proc", "/sys"]
                .iter()
                .any(|p| path.starts_with(p))
        {
            return Err(refuse());
        }
        let mut prefix = std::path::PathBuf::from("/");
        for component in path.components() {
            match component {
                Component::RootDir => continue,
                Component::Normal(name) => prefix.push(name),
                _ => return Err(refuse()),
            }
            let m = self.target(&prefix)?.metadata()?;
            if !m.is_dir() {
                return Err(refuse());
            }
            if prefix == path {
                if m.uid() != uid || m.mode() & 0o7777 != 0o700 {
                    return Err(refuse());
                }
            } else if (m.uid() != uid && m.uid() != 0)
                || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
            {
                return Err(refuse());
            }
        }
        Ok(())
    }
}

impl OfflineGuard {
    pub fn target(&self, path: &Path) -> io::Result<File> {
        self.mounts.target(path)
    }
    pub fn child(&self, parent: &File, path: &Path) -> io::Result<File> {
        self.mounts.child(parent, path)
    }
    pub fn private_directory(&self, path: &Path) -> io::Result<()> {
        self.mounts.private_directory(path)
    }
    pub fn private_file(&self, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let m = self.target(path)?.metadata()?;
        // SAFETY: geteuid has no arguments or side effects.
        if !m.is_file()
            || m.nlink() != 1
            || m.mode() & 0o7777 != 0o600
            || m.uid() != unsafe { libc::geteuid() }
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

impl OfflineGuard {
    /// Reopen only an owner-only regular file pinned below a private directory.
    /// No arbitrary path is accepted from a record in the catalog.
    pub fn private_input(&self, dir: &Path, name: &str) -> io::Result<File> {
        use std::os::unix::fs::MetadataExt;
        self.private_directory(dir)?;
        if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let parent = self.target(dir)?;
        let pinned = self.child(&parent, &dir.join(name))?;
        let verify = |m: &std::fs::Metadata| {
            // SAFETY: geteuid has no arguments.
            m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o7777 == 0o600
                && m.uid() == unsafe { libc::geteuid() }
        };
        let before = pinned.metadata()?;
        if !verify(&before) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let input = File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
        let after = input.metadata()?;
        if !verify(&after) || (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(input)
    }
}

/// Metadata-only preflight for the standalone Unix-socket storage executable.
/// This never constructs an OfflineGuard and cannot authorize discovery.
pub fn pin_postgres_endpoint(dir: &Path, port: u16) -> Result<File, GuardError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let policy = MountPolicy::current()?;
    super::linux::check_startup(&policy)?;
    super::linux::bound_worker()?;
    super::linux::unix_only()?;
    if port == 0 || unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(GuardError::FilterUnavailable);
    }
    policy
        .private_directory(dir)
        .map_err(|_| GuardError::MountPolicy)?;
    let parent = policy.target(dir).map_err(|_| GuardError::MountPolicy)?;
    let socket = policy
        .child(&parent, &dir.join(format!(".s.PGSQL.{port}")))
        .map_err(|_| GuardError::MountPolicy)?;
    let m = socket.metadata().map_err(|_| GuardError::MountPolicy)?;
    if !m.file_type().is_socket()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
    {
        return Err(GuardError::MountPolicy);
    }
    Ok(socket)
}
