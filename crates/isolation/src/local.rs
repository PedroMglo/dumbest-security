//! Linux metadata handles. One component per lookup. Only explicitly named
//! targets may enter a mount present in the original local mount table.
use super::{GuardError, MountPolicy, OfflineGuard};
use std::{
    fs::{File, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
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
            .find_map(|p| self.entries.get(p))
            .and_then(|records| super::MountRecord::local_id(records));
        if expected != Some(id) {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        Ok(())
    }

    /// Attribute lookup on the descriptor itself. Avoid synchronizing a
    /// potentially foreign inherited descriptor with its backing store.
    pub(super) fn descriptor_info(fd: i32) -> io::Result<libc::statx> {
        descriptor_statx(fd, libc::STATX_MNT_ID | libc::STATX_TYPE | libc::STATX_INO)
    }
}

fn descriptor_statx(fd: i32, mask: u32) -> io::Result<libc::statx> {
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

impl OfflineGuard {
    pub(super) fn pin_scan_mounts(&self) -> Result<&File, GuardError> {
        if let Some(file) = self.scan_mounts.get() {
            return Ok(file);
        }
        let file = MountPolicy::open_table()?;
        self.scan_mounts
            .set(file)
            .map_err(|_| GuardError::MountPolicy)?;
        self.scan_mounts.get().ok_or(GuardError::MountPolicy)
    }

    /// Capture the current mount table for scan consistency. The startup
    /// table still controls which paths the guard can admit.
    pub fn scan_mount_snapshot(&self) -> Result<MountPolicy, GuardError> {
        let mut file = self.pin_scan_mounts()?;
        file.seek(SeekFrom::Start(0))
            .map_err(|_| GuardError::MountPolicy)?;
        MountPolicy::read_table(file)
    }

    /// Read the boot identifier before applying the narrower scan rules.
    /// It is used only to scope protected local comparison evidence.
    pub fn file_object_boot_id(&self) -> Option<[u8; 36]> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open("/proc/sys/kernel/random/boot_id")
            .ok()?;
        // SAFETY: fstatfs writes to the initialized kernel ABI buffer.
        let mut fs_info: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs_info) } != 0
            || fs_info.f_type != libc::PROC_SUPER_MAGIC
            || !file.metadata().ok()?.is_file()
        {
            return None;
        }
        let reader = File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        let mut bytes = [0; 38];
        let len = super::read_window(reader, &mut bytes)?;
        let id: [u8; 36] = bytes[..36].try_into().ok()?;
        (len == 37
            && bytes[36] == b'\n'
            && id.iter().enumerate().all(|(index, &b)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    matches!(b, b'0'..=b'9' | b'a'..=b'f')
                }
            }))
        .then_some(id)
    }

    /// Read optional comparison attributes from a handle already admitted by
    /// the scan guard. The mount ID is unique within the current kernel boot.
    pub fn file_object_attributes(&self, file: &File) -> io::Result<libc::statx> {
        let mask = libc::STATX_MNT_ID_UNIQUE
            | libc::STATX_TYPE
            | libc::STATX_INO
            | libc::STATX_BTIME
            | libc::STATX_NLINK
            | libc::STATX_CTIME
            | libc::STATX_SIZE;
        descriptor_statx(file.as_raw_fd(), mask)
    }
}

impl MountPolicy {
    /// Resolve a normalized absolute scope. O_PATH never opens file data.
    pub(super) fn target(&self, path: &Path) -> io::Result<File> {
        if !self.permits(path) || path == Path::new("/") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut parent = self.root()?;
        let mut prefix = std::path::PathBuf::from("/");
        for component in path.components() {
            if let Component::Normal(name) = component {
                prefix.push(name);
                parent = self.lookup(&parent, &prefix, self.entries.contains_key(&prefix))?;
            }
        }
        Ok(parent)
    }

    fn root(&self) -> io::Result<File> {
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
        let root = unsafe { File::from_raw_fd(fd) };
        self.check_mount(&root, Path::new("/"))?;
        Ok(root)
    }

    /// Descendants may never cross mounts, including same-device binds.
    pub(super) fn child(&self, parent: &File, path: &Path) -> io::Result<File> {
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

/// A private catalog or key directory failed local scope validation.
#[derive(Debug)]
pub enum PrivateDirectoryError {
    InvalidPath,
    MountScope,
    Unavailable(io::Error),
    NotDirectory,
    AncestorOwner,
    AncestorWritable,
    DirectoryOwner,
    DirectoryMode,
}

impl PrivateDirectoryError {
    /// A fixed diagnostic that carries no paths, ownership values or OS text.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath => "invalid_directory_path",
            Self::MountScope => "mount_scope_not_admitted",
            Self::Unavailable(_) => "directory_unavailable",
            Self::NotDirectory => "not_a_directory",
            Self::AncestorOwner => "untrusted_ancestor_owner",
            Self::AncestorWritable => "untrusted_ancestor_permissions",
            Self::DirectoryOwner => "unexpected_directory_owner",
            Self::DirectoryMode => "invalid_directory_mode",
        }
    }
}

impl From<PrivateDirectoryError> for io::Error {
    fn from(error: PrivateDirectoryError) -> Self {
        match error {
            PrivateDirectoryError::Unavailable(error) => error,
            _ => io::ErrorKind::PermissionDenied.into(),
        }
    }
}

impl MountPolicy {
    /// Walk the trusted chain once and return the exact directory checked.
    pub(super) fn pin_private_directory(&self, path: &Path) -> Result<File, PrivateDirectoryError> {
        use std::os::unix::fs::MetadataExt;
        use PrivateDirectoryError::{InvalidPath, MountScope, Unavailable};
        // SAFETY: geteuid has no arguments or side effects.
        let uid = unsafe { libc::geteuid() };
        if uid == 0
            || !path.is_absolute()
            || path.parent().is_none()
            || path.components().any(|part| part == Component::ParentDir)
            || ["/dev", "/proc", "/sys"]
                .iter()
                .any(|p| path.starts_with(p))
        {
            return Err(InvalidPath);
        }
        if !self.permits(path) {
            return Err(MountScope);
        }
        let mut prefix = std::path::PathBuf::from("/");
        let mut pinned = self.root().map_err(Unavailable)?;
        for component in path.components() {
            match component {
                Component::RootDir => continue,
                Component::Normal(name) => prefix.push(name),
                _ => return Err(InvalidPath),
            }
            pinned = self
                .lookup(&pinned, &prefix, self.entries.contains_key(&prefix))
                .map_err(Unavailable)?;
            let m = pinned.metadata().map_err(Unavailable)?;
            if !m.is_dir() {
                return Err(PrivateDirectoryError::NotDirectory);
            }
            if prefix == path {
                if m.uid() != uid {
                    return Err(PrivateDirectoryError::DirectoryOwner);
                }
                if m.mode() & 0o7777 != 0o700 {
                    return Err(PrivateDirectoryError::DirectoryMode);
                }
            } else {
                if m.uid() != uid && m.uid() != 0 {
                    return Err(PrivateDirectoryError::AncestorOwner);
                }
                if m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0 {
                    return Err(PrivateDirectoryError::AncestorWritable);
                }
            }
        }
        Ok(pinned)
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
        self.mounts
            .pin_private_directory(path)
            .map(drop)
            .map_err(Into::into)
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
        if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let parent = self.mounts.pin_private_directory(dir)?;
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

pub const CATALOG_FILE_NAME: &str = "catalog.sqlite";
pub const CATALOG_COPY_FILE_NAME: &str = "catalog.copy.sqlite";

impl OfflineGuard {
    /// Pin the source of a recovery copy and refuse a live SQLite writer.
    /// The lock lasts until the returned read-only file is closed.
    pub fn catalog_recovery_input(&self, dir: &Path) -> io::Result<File> {
        let input = self.private_input(dir, CATALOG_FILE_NAME)?;
        let lock = libc::flock {
            l_type: libc::F_RDLCK as libc::c_short,
            l_whence: libc::SEEK_SET as libc::c_short,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        // The range extends beyond EOF, including SQLite's POSIX lock bytes.
        // SAFETY: the live read-only descriptor accepts F_RDLCK and the lock
        // structure is initialized for this nonblocking fcntl call.
        if unsafe {
            libc::fcntl(
                input.as_raw_fd(),
                libc::F_OFD_SETLK,
                &lock as *const libc::flock,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(input)
    }

    /// Publish an already verified encrypted copy in its private directory.
    /// Rename within the admitted mount and refuse a pre-existing catalog.
    pub fn publish_catalog_copy(&self, dir: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        let parent = self.mounts.pin_private_directory(dir)?;
        let staged = self.child(&parent, &dir.join(CATALOG_COPY_FILE_NAME))?;
        let input = self.private_input(dir, CATALOG_COPY_FILE_NAME)?;
        let before = staged.metadata()?;
        let after = input.metadata()?;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let directory = File::open(format!("/proc/self/fd/{}", parent.as_raw_fd()))?;
        let from = std::ffi::CString::new(CATALOG_COPY_FILE_NAME)?;
        let to = std::ffi::CString::new(CATALOG_FILE_NAME)?;
        input.sync_all()?;
        // SAFETY: both names are fixed single components. The same pinned
        // directory descriptor is valid for both sides of the rename.
        if unsafe {
            libc::renameat2(
                parent.as_raw_fd(),
                from.as_ptr(),
                parent.as_raw_fd(),
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        directory.sync_all()
    }
}

/// Metadata-only preflight for the standalone Unix-socket storage executable.
/// This never constructs an OfflineGuard and cannot authorize discovery.
pub fn pin_postgres_endpoint(dir: &Path, port: u16) -> Result<File, GuardError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let policy = MountPolicy::for_startup()?;
    super::linux::bound_worker()?;
    super::linux::unix_only()?;
    if port == 0 || unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(GuardError::FilterUnavailable);
    }
    let parent = policy
        .pin_private_directory(dir)
        .map_err(|_| GuardError::MountPolicy)?;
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
