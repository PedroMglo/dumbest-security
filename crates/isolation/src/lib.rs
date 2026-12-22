//! Linux-only fail-closed guard. No external traffic or socket-based services.
//! Not a complete sandbox: stronger filesystem/IPC confinement remains a gate.
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    UnsupportedPlatform,
    MountPolicy,
    /// The kernel denied reopening an already pinned source for reading.
    LocalReadDenied,
    StartupDescriptors,
    StartupPrivileges,
    FilterUnavailable,
}

#[derive(Debug)]
pub struct MountPolicy {
    entries: BTreeMap<PathBuf, Vec<MountRecord>>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct MountRecord {
    id: u64,
    parent: u64,
    device: (u32, u32),
    root: Box<str>,
    flags: Box<str>,
    filesystem: Box<str>,
    superblock_options: Box<str>,
}

impl MountRecord {
    fn local_id(records: &[Self]) -> Option<u64> {
        match records {
            [record] if LOCAL_FS.contains(&record.filesystem.as_ref()) => Some(record.id),
            // Stacked mounts are ambiguous even when they share one device.
            _ => None,
        }
    }
}

/// Paths whose mount table entries differ between two observations.
pub struct MountChanges<'a>(Vec<&'a Path>);

impl MountChanges<'_> {
    pub fn affects(&self, scope: &Path) -> bool {
        self.0
            .iter()
            .any(|mount| scope.starts_with(mount) || mount.starts_with(scope))
    }
}

const LOCAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "tmpfs", "ramfs", "vfat", "exfat", "ntfs3",
    "zfs", "overlay", "squashfs", "erofs", "iso9660", "udf",
];

#[cfg(unix)]
fn decode_mount_path(s: &str) -> Result<PathBuf, GuardError> {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let mut bytes = Vec::new();
    let mut input = s.bytes();
    while let Some(b) = input.next() {
        if b == b'\\' {
            let a = input.next().ok_or(GuardError::MountPolicy)?;
            let c = input.next().ok_or(GuardError::MountPolicy)?;
            let d = input.next().ok_or(GuardError::MountPolicy)?;
            if !(b'0'..=b'3').contains(&a)
                || !(b'0'..=b'7').contains(&c)
                || !(b'0'..=b'7').contains(&d)
            {
                return Err(GuardError::MountPolicy);
            }
            bytes.push((a - b'0') * 64 + (c - b'0') * 8 + (d - b'0'));
        } else {
            bytes.push(b);
        }
    }
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

impl MountPolicy {
    #[cfg(unix)]
    pub fn parse(raw: &str) -> Result<Self, GuardError> {
        let mut entries = BTreeMap::<PathBuf, Vec<MountRecord>>::new();
        for line in raw.lines() {
            let (before, after) = line.split_once(" - ").ok_or(GuardError::MountPolicy)?;
            let mut fields = before.split_ascii_whitespace();
            let invalid = GuardError::MountPolicy;
            let id = fields.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
            let parent = fields.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
            let (major, minor) = fields
                .next()
                .ok_or(invalid)?
                .split_once(':')
                .ok_or(invalid)?;
            let device = (
                major.parse().map_err(|_| invalid)?,
                minor.parse().map_err(|_| invalid)?,
            );
            // Some filesystems (such as nsfs) render the kernel object here.
            // This field is for comparison and is never resolved as a path.
            let root = fields.next().ok_or(invalid)?.into();
            let point = decode_mount_path(fields.next().ok_or(invalid)?)?;
            let flags = fields.next().ok_or(invalid)?.into();
            let mut filesystem_fields = after.split_ascii_whitespace();
            let filesystem = filesystem_fields.next().ok_or(invalid)?.into();
            // The mount source precedes options shared by every mount of this superblock.
            let superblock_options = filesystem_fields.nth(1).ok_or(invalid)?.into();
            if id == 0 || !point.is_absolute() {
                return Err(GuardError::MountPolicy);
            }
            entries.entry(point).or_default().push(MountRecord {
                id,
                parent,
                device,
                root,
                flags,
                filesystem,
                superblock_options,
            });
        }
        if !entries.contains_key(Path::new("/")) {
            return Err(GuardError::MountPolicy);
        }
        for records in entries.values_mut() {
            records.sort_unstable();
        }
        Ok(Self { entries })
    }
    #[cfg(target_os = "linux")]
    pub fn current() -> Result<Self, GuardError> {
        Self::read_table(Self::open_table()?)
    }
    #[cfg(target_os = "linux")]
    fn open_table() -> Result<std::fs::File, GuardError> {
        Self::open_table_at(&Self::open_proc()?)
    }

    #[cfg(target_os = "linux")]
    fn open_proc() -> Result<std::fs::File, GuardError> {
        use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open("/proc")
            .map_err(|_| GuardError::MountPolicy)
    }

    #[cfg(target_os = "linux")]
    fn open_table_at(proc: &std::fs::File) -> Result<std::fs::File, GuardError> {
        use std::os::fd::AsRawFd;

        Self::open_proc_entry(proc.as_raw_fd(), c"self/mountinfo", libc::O_RDONLY)
            .map_err(|_| GuardError::MountPolicy)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn for_startup() -> Result<Self, GuardError> {
        use std::os::fd::AsRawFd;

        let proc = Self::open_proc()?;
        let mounts = Self::read_table(Self::open_table_at(&proc)?)?;
        let status = Self::open_proc_entry(proc.as_raw_fd(), c"self/status", libc::O_RDONLY)
            .map_err(|_| GuardError::StartupPrivileges)?;
        linux::check_startup(&mounts, proc, status)?;
        Ok(mounts)
    }

    #[cfg(target_os = "linux")]
    fn open_proc_entry(
        parent: std::os::fd::RawFd,
        entry: &std::ffi::CStr,
        flags: libc::c_int,
    ) -> std::io::Result<std::fs::File> {
        use std::os::fd::FromRawFd;

        // SAFETY: fstatfs writes into the initialized kernel ABI buffer.
        let mut info: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(parent, &mut info) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if info.f_type != libc::PROC_SUPER_MAGIC {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        // Permit procfs's relative `self` symlink and stay on this exact mount.
        // Even a bind from the same procfs instance crosses a mount boundary.
        // SAFETY: the kernel requires the unused fields to be zero.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_MAGICLINKS;
        // SAFETY: the proc descriptor, borrowed path and sized argument remain valid.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                parent,
                entry.as_ptr(),
                &how,
                std::mem::size_of_val(&how),
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the successful call transfers sole ownership of the new descriptor.
        Ok(unsafe { std::fs::File::from_raw_fd(fd as i32) })
    }
    #[cfg(target_os = "linux")]
    fn read_table(reader: impl std::io::Read) -> Result<Self, GuardError> {
        use std::io::Read;
        const MAX_BYTES: u64 = 4 * 1024 * 1024;
        let mut raw = String::new();
        let size = reader
            .take(MAX_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|_| GuardError::MountPolicy)?;
        if size as u64 > MAX_BYTES {
            return Err(GuardError::MountPolicy);
        }
        Self::parse(&raw)
    }
    pub fn changes_since<'a>(&'a self, before: &'a Self) -> MountChanges<'a> {
        MountChanges(
            self.entries
                .iter()
                .filter(|(path, entry)| before.entries.get(*path) != Some(*entry))
                .map(|(path, _)| path.as_path())
                .chain(
                    before
                        .entries
                        .keys()
                        .filter(|path| !self.entries.contains_key(*path))
                        .map(PathBuf::as_path),
                )
                .collect(),
        )
    }
    pub fn permits(&self, path: &Path) -> bool {
        use std::path::Component;
        path.is_absolute()
            && !path.components().any(|c| c == Component::ParentDir)
            && self
                .entries
                .get(Path::new("/"))
                .and_then(|records| MountRecord::local_id(records))
                .is_some()
            && path.ancestors().all(|p| {
                self.entries
                    .get(p)
                    .is_none_or(|records| MountRecord::local_id(records).is_some())
            })
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod display;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod landlock;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod local;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod local_file;
#[cfg(all(
    feature = "postgres-connect-synthetic",
    target_os = "linux",
    target_arch = "x86_64"
))]
pub mod postgres_connect;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod procfs;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use display::DesktopGuard;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use landlock::{check_worker, CatalogReadScopeError, KeyCreationScopeError};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use local::{
    cancellation_flag, pin_postgres_endpoint, PrivateDirectoryError, CATALOG_COPY_FILE_NAME,
    CATALOG_FILE_NAME,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use local_file::{
    FileVersion, LocalFileAndPipeGuard, LocalFileGuard, LocalFilesAndPipeGuard, LocalFilesGuard,
    LocalTreeCoverage, LocalTreeOptions, LocalTreeSkips, LocatedSample, VersionedLocalFileGuard,
    VersionedLocalFilesGuard,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub struct PostgresInput {
    limit: usize,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub struct SealedPostgresInput(PostgresInput);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl PostgresInput {
    /// Validate a metadata pipe before choosing the Unix peer. Commands with
    /// no request body keep their existing standard input behavior.
    pub fn check(limit: usize) -> Result<Self, GuardError> {
        if limit != 0 {
            require_stdin_pipe()?;
        }
        Ok(Self {
            limit,
            _not_send: std::marker::PhantomData,
        })
    }

    /// Complete confinement after connecting the kernel-pinned Unix stream
    /// and before receiving any metadata or protocol bytes.
    pub fn seal(self) -> Result<SealedPostgresInput, GuardError> {
        landlock::deny_filesystem()?;
        linux::connected_only()?;
        Ok(SealedPostgresInput(self))
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl SealedPostgresInput {
    /// Consume the checked channel once and clear the owned bytes on drop.
    pub fn read(self) -> Option<impl AsRef<[u8]>> {
        let bytes = if self.0.limit == 0 {
            Vec::new()
        } else {
            read_bounded_stdin(self.0.limit)?
        };
        Some(Zeroizing::new(bytes))
    }
}

/// Capability token: discovery cannot construct a guard without installing
/// the kernel filter. Keep it in the dedicated scanner process.
pub struct OfflineGuard {
    mounts: MountPolicy,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    scan_mounts: std::cell::OnceCell<std::fs::File>,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}
/// Evidence of a successful default-deny filter for in-memory computation.
pub struct MemoryGuard(std::marker::PhantomData<std::rc::Rc<()>>);

/// A disposable worker that can read only anonymous stdin and write only the
/// inherited output streams. Consume the token to read one bounded message.
pub struct PipeGuard<'a>(&'a OfflineGuard);

impl PipeGuard<'_> {
    pub fn read(self, limit: usize) -> Option<Vec<u8>> {
        let _guard = self.0;
        read_bounded_stdin(limit)
    }

    /// Read until EOF or the caller's buffer is full. A full buffer does not
    /// establish EOF. A failed read clears the bytes received so far.
    pub fn read_into(self, bytes: &mut [u8]) -> Option<usize> {
        let _guard = self.0;
        read_window(DescriptorReader::stdin(), bytes)
    }
}

struct DescriptorReader(libc::c_int);

impl DescriptorReader {
    fn stdin() -> Self {
        Self(0)
    }
}

impl std::io::Read for DescriptorReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            // SAFETY: the live descriptor is admitted by the descriptor filter.
            // Use the full-width argument checked by Seccomp and the exact buffer length.
            let count = unsafe {
                libc::syscall(
                    libc::SYS_read,
                    libc::c_long::from(self.0),
                    bytes.as_mut_ptr(),
                    bytes.len(),
                )
            };
            usize::try_from(count).map_err(|_| std::io::Error::last_os_error())
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = (self.0, bytes);
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }
}

fn read_window(mut input: impl std::io::Read, bytes: &mut [u8]) -> Option<usize> {
    let mut filled = 0;
    while filled < bytes.len() {
        match input.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                bytes[..filled].zeroize();
                return None;
            }
        }
    }
    Some(filled)
}

fn read_bounded_stdin(limit: usize) -> Option<Vec<u8>> {
    read_bounded(DescriptorReader::stdin(), limit)
}

fn allocate_read_buffer(size: usize) -> Option<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(size).ok()?;
    buffer.resize(size, 0);
    Some(buffer)
}

/// Read a bounded message to EOF with fallible allocation and clear the old
/// buffer when growing. The caller owns the returned bytes.
pub fn read_bounded(mut input: impl std::io::Read, limit: usize) -> Option<Vec<u8>> {
    let ceiling = limit.checked_add(1)?;
    let mut bytes = Zeroizing::new(Vec::new());
    loop {
        let filled = bytes.len();
        let size = filled.saturating_mul(2).max(4096).min(ceiling);
        // Fill a fresh allocation and wipe the previous one on replacement.
        // Growing a populated Vec directly can leave a freed copy behind.
        let mut next = Zeroizing::new(allocate_read_buffer(size)?);
        next[..filled].copy_from_slice(&bytes);
        bytes = next;
        let end = filled + read_window(&mut input, &mut bytes[filled..])?;
        if end > limit {
            return None;
        }
        if end < size {
            bytes.truncate(end);
            return Some(std::mem::take(&mut *bytes));
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn require_stdin_pipe() -> Result<(), GuardError> {
    require_anonymous_pipe(libc::STDIN_FILENO)?;
    require_access_mode(libc::STDIN_FILENO, libc::O_RDONLY)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn require_anonymous_pipe(fd: std::os::fd::RawFd) -> Result<(), GuardError> {
    let info = MountPolicy::descriptor_info(fd).map_err(|_| GuardError::StartupDescriptors)?;
    let target = procfs::descriptor_target(fd)?;
    (u32::from(info.stx_mode) & libc::S_IFMT == libc::S_IFIFO
        && target.as_os_str().as_encoded_bytes().starts_with(b"pipe:["))
    .then_some(())
    .ok_or(GuardError::StartupDescriptors)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn access_mode(fd: std::os::fd::RawFd) -> Result<libc::c_int, GuardError> {
    // SAFETY: F_GETFL queries existing descriptors without changing them.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    (flags >= 0 && flags & libc::O_PATH == 0)
        .then_some(flags & libc::O_ACCMODE)
        .ok_or(GuardError::StartupDescriptors)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn require_access_mode(fd: std::os::fd::RawFd, expected: libc::c_int) -> Result<(), GuardError> {
    (access_mode(fd)? == expected)
        .then_some(())
        .ok_or(GuardError::StartupDescriptors)
}

/// Check the destination before reading portable metadata from a catalog.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn require_snapshot_output() -> Result<(), GuardError> {
    require_anonymous_pipe(libc::STDOUT_FILENO)?;
    require_access_mode(libc::STDOUT_FILENO, libc::O_WRONLY)
}

/// One private acknowledgement per published metadata watch pass.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub struct WatchControl<'a> {
    _guard: &'a OfflineGuard,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl WatchControl<'_> {
    pub fn wait_for_ack(&self, deadline: std::time::Instant) -> std::io::Result<()> {
        use std::{io, time::Instant};

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut input = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            // SAFETY: one initialized poll entry for the inherited control pipe.
            let ready = unsafe { libc::poll(&mut input, 1, millis) };
            if ready == 0 {
                continue;
            }
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            let mut byte = 0u8;
            // SAFETY: read at most one byte into a live byte on the stack.
            match unsafe { libc::read(input.fd, (&mut byte as *mut u8).cast(), 1) } {
                1 if byte == 1 => return Ok(()),
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => continue,
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}

impl OfflineGuard {
    pub fn enter() -> Result<Self, GuardError> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let mounts = MountPolicy::for_startup()?;
            linux::install()?;
            // No process dumps of sensitive metadata. Never silently lose this control.
            // SAFETY: PR_SET_DUMPABLE takes a scalar, no pointers.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
                return Err(GuardError::FilterUnavailable);
            }
            Ok(Self {
                mounts,
                scan_mounts: std::cell::OnceCell::new(),
                _not_send: std::marker::PhantomData,
            })
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            Err(GuardError::UnsupportedPlatform)
        }
    }
    /// Irreversible second filter for a dedicated computation worker with
    /// its entire input already in memory. No file, IPC or process creation.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn restrict_to_memory(self) -> Result<MemoryGuard, GuardError> {
        linux::bound_worker()?;
        self.deny_filesystem()?;
        // Seed the standard library per-thread hash state before sealing.
        // Parsers create maps only after the filter denies getrandom and all IO.
        let _seed = std::collections::hash_map::RandomState::new();
        linux::memory_only()?;
        Ok(MemoryGuard(std::marker::PhantomData))
    }
    /// Irreversible guard for a standalone metadata query. Install before
    /// reading any bytes from the anonymous input pipe. Discard on failure.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn restrict_to_snapshot_pipe(&self) -> Result<PipeGuard<'_>, GuardError> {
        require_stdin_pipe()?;
        linux::bound_worker()?;
        self.deny_filesystem()?;
        let _seed = std::collections::hash_map::RandomState::new();
        linux::input_only(&[], &[], true)?;
        Ok(PipeGuard(self))
    }

    /// Require an inherited anonymous output pipe before reading a catalog.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn require_snapshot_output(&self) -> Result<(), GuardError> {
        require_snapshot_output()
    }

    /// Check the private control channel before applying filesystem confinement.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn watch_control(&self) -> Result<WatchControl<'_>, GuardError> {
        require_stdin_pipe()?;
        Ok(WatchControl { _guard: self })
    }

    /// Accept a bounded local file selection before pinning source descriptors.
    /// The caller must still confine filesystem access before reading content.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn read_local_selection(&self, limit: usize) -> Option<Vec<u8>> {
        require_stdin_pipe().ok()?;
        linux::bound_worker().ok()?;
        read_bounded_stdin(limit)
    }

    /// Confine a bounded catalog update before receiving a metadata request.
    /// The catalog keeps its journal rights and the key directory stays read-only.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn read_catalog_update(&self, dir: &Path, keys: &Path, limit: usize) -> Option<Vec<u8>> {
        require_stdin_pipe().ok()?;
        linux::bound_worker().ok()?;
        self.restrict_catalog(dir, keys, true).ok()?;
        read_bounded_stdin(limit)
    }
    pub fn mounts(&self) -> &MountPolicy {
        &self.mounts
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::*;
    use std::{
        ffi::{c_void, CString},
        fs,
        os::fd::AsRawFd,
    };

    // Narrow binding to the installed, reviewed libseccomp C ABI. No custom
    // syscall-number table or raw BPF program. Fedora needs libseccomp-devel.
    #[link(name = "seccomp")]
    extern "C" {
        fn seccomp_init(def_action: u32) -> *mut c_void;
        fn seccomp_release(ctx: *mut c_void);
        fn seccomp_syscall_resolve_name(name: *const libc::c_char) -> libc::c_int;
        fn seccomp_rule_add_array(
            ctx: *mut c_void,
            action: u32,
            syscall: libc::c_int,
            arg_cnt: libc::c_uint,
            arg_array: *const c_void,
        ) -> libc::c_int;
        fn seccomp_attr_set(ctx: *mut c_void, attr: libc::c_int, value: u32) -> libc::c_int;
        fn seccomp_load(ctx: *mut c_void) -> libc::c_int;
    }

    struct Context(*mut c_void);
    impl Drop for Context {
        fn drop(&mut self) {
            // SAFETY: owned non-null libseccomp context, released exactly once.
            unsafe { seccomp_release(self.0) }
        }
    }

    fn unprivileged(status: &str) -> bool {
        let field = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
        };
        // Reject set-ID, saved privilege, filesystem-ID changes and root.
        let ordinary_ids = |key: &str| {
            let Some(values) = field(key) else {
                return false;
            };
            let mut ids = values.split_ascii_whitespace().map(str::parse::<u32>);
            let Some(Ok(id)) = ids.next() else {
                return false;
            };
            id != 0 && (0..3).all(|_| ids.next() == Some(Ok(id))) && ids.next().is_none()
        };
        ordinary_ids("Uid:")
            && ordinary_ids("Gid:")
            && ["CapPrm:", "CapEff:", "CapAmb:"]
                .iter()
                .all(|key| field(key).is_some_and(|s| u64::from_str_radix(s, 16) == Ok(0)))
    }

    #[test]
    fn fail_closed_on_privileged_or_incomplete_status() {
        let ordinary =
            "Uid: 1000 1000 1000 1000\nGid: 1000 1000 1000 1000\nCapPrm: 0\nCapEff: 0\nCapAmb: 0";
        assert!(unprivileged(ordinary));
        for other in [
            ordinary.replace("1000", "0"),
            ordinary.replacen("1000", "10", 1),
            ordinary.replace("CapEff: 0", "CapEff: 2"),
            ordinary.replace("CapAmb: 0", ""),
        ] {
            assert!(!unprivileged(&other));
        }
    }

    pub(super) fn check_startup(
        policy: &MountPolicy,
        proc: fs::File,
        status: fs::File,
    ) -> Result<(), GuardError> {
        // The kernel status can include a long supplementary group list.
        // Consuming the file also closes it before checking inherited descriptors.
        let status = read_bounded(status, 1024 * 1024).ok_or(GuardError::StartupPrivileges)?;
        let status = std::str::from_utf8(&status).map_err(|_| GuardError::StartupPrivileges)?;
        if !unprivileged(status) {
            return Err(GuardError::StartupPrivileges);
        }
        let err = |_| GuardError::StartupDescriptors;
        let cwd = std::env::current_dir().map_err(err)?;
        let entries = |entry| {
            let directory = MountPolicy::open_proc_entry(
                proc.as_raw_fd(),
                entry,
                libc::O_RDONLY | libc::O_DIRECTORY,
            )
            .map_err(err)?;
            procfs::Entries::new(directory)
        };
        let mut tasks = entries(c"self/task")?;
        if !policy.permits(&cwd) || tasks.next_id()?.is_none() || tasks.next_id()?.is_some() {
            return Err(GuardError::StartupDescriptors);
        }
        drop(tasks);
        let mut descriptors = entries(c"self/fd")?;
        drop(proc);

        // A single-threaded process should see only stdio and the directory
        // opened by this iterator. Stop at the first inherited extra FD.
        let mut saw_directory = false;
        while let Some(fd) = descriptors.next_id()? {
            if fd == descriptors.fd() {
                saw_directory = true;
            } else if fd > libc::STDERR_FILENO {
                return Err(GuardError::StartupDescriptors);
            }
        }
        if !saw_directory {
            return Err(GuardError::StartupDescriptors);
        }
        for fd in libc::STDIN_FILENO..=libc::STDERR_FILENO {
            let mode = super::access_mode(fd)?;
            let directional = if fd == libc::STDIN_FILENO {
                libc::O_RDONLY
            } else {
                libc::O_WRONLY
            };
            if mode != directional && mode != libc::O_RDWR {
                return Err(GuardError::StartupDescriptors);
            }
            let info = MountPolicy::descriptor_info(fd).map_err(err)?;
            let target = procfs::descriptor_target_at(descriptors.fd(), fd)?;
            let kind = u32::from(info.stx_mode) & libc::S_IFMT;
            if kind == libc::S_IFREG {
                // Refuse detached files, renamed ancestors that cross the
                // mount policy and procfs names that no longer resolve to
                // this exact inode. The lookup is O_PATH only.
                policy
                    .check_mount_id(info.stx_mnt_id, &target)
                    .map_err(err)?;
                let pinned = policy.target(&target).map_err(err)?;
                let current = MountPolicy::descriptor_info(pinned.as_raw_fd()).map_err(err)?;
                if (
                    current.stx_dev_major,
                    current.stx_dev_minor,
                    current.stx_ino,
                ) != (info.stx_dev_major, info.stx_dev_minor, info.stx_ino)
                {
                    return Err(GuardError::StartupDescriptors);
                }
            } else {
                let anonymous_pipe = kind == libc::S_IFIFO
                    && target.as_os_str().as_encoded_bytes().starts_with(b"pipe:[");
                // SAFETY: existing standard descriptor, isatty only queries it.
                let terminal = kind == libc::S_IFCHR && unsafe { libc::isatty(fd) } == 1;
                let null = kind == libc::S_IFCHR
                    && target == Path::new("/dev/null")
                    && (info.stx_rdev_major, info.stx_rdev_minor) == (1, 3);
                if !(anonymous_pipe || terminal || null) {
                    return Err(GuardError::StartupDescriptors);
                }
            }
        }
        Ok(())
    }

    const ALLOW: u32 = 0x7fff0000;
    const ERRNO_EPERM: u32 = 0x00050000 | libc::EPERM as u32;

    // libseccomp scmp_arg_cmp
    #[repr(C)]
    struct Comparison {
        arg: u32,
        op: u32,
        datum_a: u64,
        datum_b: u64,
    }

    pub(super) fn input_only(
        file_fds: &[u64],
        metadata_fds: &[u64],
        stdin_pipe: bool,
    ) -> Result<(), GuardError> {
        const EQ: u32 = 4; // SCMP_CMP_EQ
        const MASKED_EQ: u32 = 7; // SCMP_CMP_MASKED_EQ
        let ctx = build_filter(
            ERRNO_EPERM,
            ALLOW,
            &[
                "brk",
                "munmap",
                "mremap",
                "madvise",
                "futex",
                "rt_sigreturn",
                "exit",
                "exit_group",
            ],
            &[],
        )?;
        let allow = |syscall: i64, cmp: &[Comparison]| {
            // SAFETY: libseccomp copies the initialized predicate array.
            if unsafe {
                seccomp_rule_add_array(
                    ctx.0,
                    ALLOW,
                    syscall as i32,
                    cmp.len() as u32,
                    cmp.as_ptr().cast(),
                )
            } != 0
            {
                return Err(GuardError::FilterUnavailable);
            }
            Ok(())
        };
        let allow_fd = |syscall, fd| {
            allow(
                syscall,
                &[Comparison {
                    arg: 0,
                    op: EQ,
                    datum_a: fd,
                    datum_b: 0,
                }],
            )
        };
        for &fd in file_fds {
            allow_fd(libc::SYS_read, fd)?;
        }
        for &fd in file_fds.iter().chain(metadata_fds) {
            allow_fd(libc::SYS_fstat, fd)?;
            allow_fd(libc::SYS_close, fd)?;
        }
        if stdin_pipe {
            allow_fd(libc::SYS_read, 0)?;
        }
        allow_fd(libc::SYS_write, 1)?;
        allow_fd(libc::SYS_write, 2)?;
        // Large graph vectors may need anonymous allocator mappings. No
        // file-backed, executable or shared mappings in this reader.
        allow(
            libc::SYS_mmap,
            &[
                Comparison {
                    arg: 2,
                    op: MASKED_EQ,
                    datum_a: libc::PROT_EXEC as u64,
                    datum_b: 0,
                },
                Comparison {
                    arg: 3,
                    op: EQ,
                    datum_a: (libc::MAP_ANONYMOUS | libc::MAP_PRIVATE) as u64,
                    datum_b: 0,
                },
            ],
        )?;
        activate(ctx)
    }

    pub(super) fn unix_only() -> Result<(), GuardError> {
        deny_non_unix_sockets()?;
        filter(
            ALLOW,
            ERRNO_EPERM,
            &[
                "socketpair",
                "bind",
                "listen",
                "accept",
                "accept4",
                "io_uring_setup",
                "io_uring_enter",
                "io_uring_register",
                "pidfd_getfd",
                "recvmsg",
                "recvmmsg",
            ],
            &[],
        )
    }

    pub(super) fn deny_non_unix_sockets() -> Result<(), GuardError> {
        // Restrict socket creation to AF_UNIX even during peer selection,
        // before installing the connected-only policy.
        let cmp = Comparison {
            arg: 0,
            op: 1,
            datum_a: libc::AF_UNIX as u64,
            datum_b: 0,
        }; // SCMP_CMP_NE
           // SAFETY: libseccomp copies a single initialized comparison.
        let raw = unsafe { seccomp_init(ALLOW) };
        if raw.is_null() {
            return Err(GuardError::FilterUnavailable);
        }
        let ctx = Context(raw);
        if unsafe {
            seccomp_rule_add_array(
                ctx.0,
                ERRNO_EPERM,
                libc::SYS_socket as i32,
                1,
                std::ptr::from_ref(&cmp).cast(),
            )
        } != 0
        {
            return Err(GuardError::FilterUnavailable);
        }
        activate(ctx)
    }

    pub(super) fn worker_deadline() -> Result<(), GuardError> {
        let failed = GuardError::FilterUnavailable;
        // SAFETY: called during single-threaded startup. Install a real-time
        // deadline even if SIGALRM was ignored or masked by the launcher.
        unsafe {
            let mut signals = std::mem::zeroed();
            if libc::sigemptyset(&mut signals) != 0
                || libc::sigaddset(&mut signals, libc::SIGALRM) != 0
                || libc::signal(libc::SIGALRM, libc::SIG_DFL) == libc::SIG_ERR
                || libc::sigprocmask(libc::SIG_UNBLOCK, &signals, std::ptr::null_mut()) != 0
            {
                return Err(failed);
            }
            let remaining = libc::alarm(15);
            if (1..15).contains(&remaining) {
                libc::alarm(remaining);
            }
        }
        Ok(())
    }

    pub(super) fn bound_worker() -> Result<(), GuardError> {
        worker_deadline()?;
        // SAFETY: valid resource IDs and initialized kernel ABI buffers.
        unsafe {
            for (resource, cap) in [
                (libc::RLIMIT_AS, 256 * 1024 * 1024),
                (libc::RLIMIT_CPU, 10),
                (libc::RLIMIT_CORE, 0),
            ] {
                let mut limit = std::mem::zeroed();
                if libc::getrlimit(resource, &mut limit) != 0 {
                    return Err(GuardError::FilterUnavailable);
                }
                limit.rlim_cur = limit.rlim_cur.min(cap);
                limit.rlim_max = limit.rlim_cur;
                if libc::setrlimit(resource, &limit) != 0 {
                    return Err(GuardError::FilterUnavailable);
                }
            }
        }
        Ok(())
    }

    const CONNECTED_SYSCALLS: &[&str] = &[
        "read",
        "write",
        "readv",
        "writev",
        "recvfrom",
        "close",
        "shutdown",
        "epoll_wait",
        "epoll_pwait",
        "epoll_ctl",
        "poll",
        "ppoll",
        "clock_gettime",
        "brk",
        "mmap",
        "munmap",
        "mremap",
        "madvise",
        "mprotect",
        "futex",
        "getrandom",
        "rt_sigreturn",
        "exit",
        "exit_group",
    ];

    fn stream_sendto() -> [Comparison; 3] {
        [
            Comparison {
                arg: 3,
                op: 7,
                datum_a: libc::MSG_FASTOPEN as u64,
                datum_b: 0,
            },
            Comparison {
                arg: 4,
                op: 4,
                datum_a: 0,
                datum_b: 0,
            },
            Comparison {
                arg: 5,
                op: 4,
                datum_a: 0,
                datum_b: 0,
            },
        ]
    }

    pub(super) fn connected_only() -> Result<(), GuardError> {
        connected_stream(None)
    }

    #[cfg(feature = "postgres-connect-synthetic")]
    pub(super) fn connected_tcp_reactor(fd: i32) -> Result<(), GuardError> {
        connected_stream(Some(fd))
    }

    fn connected_stream(reactor_stream: Option<i32>) -> Result<(), GuardError> {
        // Only stdio, the pre-opened Unix stream and the single-threaded
        // reactor survive startup. No open, connect, recvmsg, socket or exec.
        let ctx = build_filter(ERRNO_EPERM, ALLOW, CONNECTED_SYSCALLS, &[])?;
        // A connected stream can send without a destination. Require that
        // shape and deny the Fast Open flag.
        add_allow(&ctx, libc::SYS_sendto, &stream_sendto())?;
        if let Some(fd) = reactor_stream {
            // Tokio's debug conversion verifies that this stream is nonblocking.
            let predicates = [eq(0, fd as u64), eq(1, libc::F_GETFL as u64)];
            add_allow(&ctx, libc::SYS_fcntl, &predicates)?;
        }
        activate(ctx)
    }

    fn eq(arg: u32, datum_a: u64) -> Comparison {
        Comparison {
            arg,
            op: 4,
            datum_a,
            datum_b: 0,
        }
    }

    fn add_allow(ctx: &Context, nr: libc::c_long, cmp: &[Comparison]) -> Result<(), GuardError> {
        // SAFETY: libseccomp copies the initialized predicate array.
        if unsafe {
            seccomp_rule_add_array(
                ctx.0,
                ALLOW,
                nr as i32,
                cmp.len() as u32,
                cmp.as_ptr().cast(),
            )
        } != 0
        {
            return Err(GuardError::FilterUnavailable);
        }
        Ok(())
    }

    #[cfg(feature = "postgres-connect-synthetic")]
    pub(super) enum PostgresSetup {
        Unix,
        Tcp,
        TcpReactor,
    }

    #[cfg(feature = "postgres-connect-synthetic")]
    pub(super) fn one_postgres_connect(
        fd: i32,
        address: *const libc::sockaddr,
        length: libc::socklen_t,
        filesystem_rule: i32,
        setup: PostgresSetup,
    ) -> Result<(), GuardError> {
        const MASKED_EQ: u32 = 7;
        let ctx = build_filter(ERRNO_EPERM, ALLOW, CONNECTED_SYSCALLS, &[])?;
        let allow = |nr, cmp: &[Comparison]| add_allow(&ctx, nr, cmp);
        allow(
            libc::SYS_connect,
            &[
                eq(0, fd as u64),
                eq(1, address as u64),
                eq(2, u64::from(length)),
            ],
        )?;
        if matches!(setup, PostgresSetup::Unix) {
            allow(
                libc::SYS_getsockopt,
                &[
                    eq(0, fd as u64),
                    eq(1, libc::SOL_SOCKET as u64),
                    eq(2, libc::SO_PEERCRED as u64),
                ],
            )?;
        }
        if matches!(setup, PostgresSetup::TcpReactor) {
            allow(
                libc::SYS_epoll_create1,
                &[eq(0, libc::EPOLL_CLOEXEC as u64)],
            )?;
            allow(
                libc::SYS_eventfd2,
                &[
                    eq(0, 0),
                    eq(1, (libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) as u64),
                ],
            )?;
            // After dropping the Landlock ruleset, the first free descriptor
            // is immediately above the owned stream. Mio creates and clones
            // its epoll descriptor there. Pin the full syscall argument.
            allow(
                libc::SYS_fcntl,
                &[eq(0, fd as u64 + 1), eq(1, libc::F_DUPFD_CLOEXEC as u64)],
            )?;
            allow(
                libc::SYS_fcntl,
                &[
                    eq(0, fd as u64),
                    eq(1, libc::F_SETFL as u64),
                    eq(2, libc::O_NONBLOCK as u64),
                ],
            )?;
            allow(
                libc::SYS_fcntl,
                &[eq(0, fd as u64), eq(1, libc::F_GETFL as u64)],
            )?;
        }
        allow(
            libc::SYS_landlock_restrict_self,
            &[eq(0, filesystem_rule as u64), eq(1, 0)],
        )?;
        allow(libc::SYS_sendto, &stream_sendto())?;
        // The second filter is allowed to tighten the first. TSYNC and zero
        // flags cannot create a seccomp notification listener descriptor.
        allow(
            libc::SYS_seccomp,
            &[
                eq(0, libc::SECCOMP_SET_MODE_FILTER as u64),
                Comparison {
                    arg: 1,
                    op: MASKED_EQ,
                    datum_a: !(libc::SECCOMP_FILTER_FLAG_TSYNC
                        | libc::SECCOMP_FILTER_FLAG_TSYNC_ESRCH),
                    datum_b: 0,
                },
            ],
        )?;
        allow(
            libc::SYS_seccomp,
            &[eq(0, libc::SECCOMP_GET_ACTION_AVAIL as u64), eq(1, 0)],
        )?;
        allow(
            libc::SYS_seccomp,
            &[eq(0, libc::SECCOMP_GET_NOTIF_SIZES as u64), eq(1, 0)],
        )?;
        allow(
            libc::SYS_prctl,
            &[eq(0, libc::PR_SET_NO_NEW_PRIVS as u64), eq(1, 1)],
        )?;
        allow(libc::SYS_prctl, &[eq(0, libc::PR_GET_NO_NEW_PRIVS as u64)])?;
        activate(ctx)
    }

    pub(super) fn memory_only() -> Result<(), GuardError> {
        // No mmap of inherited files, open, read, write, ioctl or exec.
        filter(
            ERRNO_EPERM,
            ALLOW,
            &[
                "brk",
                "munmap",
                "madvise",
                "futex",
                "rt_sigreturn",
                "exit",
                "exit_group",
            ],
            &[],
        )
    }

    pub(super) fn install() -> Result<(), GuardError> {
        install_network_boundary(None)
    }

    pub(super) fn install_network_boundary(display: Option<i32>) -> Result<(), GuardError> {
        let required = [
            "socket",
            "socketpair",
            "connect",
            "bind",
            "listen",
            "accept",
            "accept4",
            "sendto",
            "recvfrom",
            "sendmmsg",
            "recvmmsg",
            "shutdown",
            "getsockname",
            "getpeername",
            "getsockopt",
            "setsockopt",
            "io_uring_setup",
            "io_uring_enter",
            "io_uring_register",
            "pidfd_getfd",
            "bpf",
            "ptrace",
            "process_vm_readv",
            "process_vm_writev",
            "setns",
            "unshare",
            "mount",
            "umount2",
            "open_by_handle_at",
            "name_to_handle_at",
            "userfaultfd",
            "keyctl",
            "request_key",
            "add_key",
            "perf_event_open",
            "pidfd_open",
            "open_tree",
            "move_mount",
            "fsopen",
            "fsconfig",
            "fsmount",
            "fspick",
            "mount_setattr",
        ];
        let optional = ["socketcall", "send", "recv"];
        let ctx = build_filter(ALLOW, ERRNO_EPERM, &required, &optional)?;
        for nr in [libc::SYS_sendmsg, libc::SYS_recvmsg] {
            let cmp = display.map(|fd| Comparison {
                arg: 0,
                op: 1, // SCMP_CMP_NE
                datum_a: fd as u64,
                datum_b: 0,
            });
            let predicates = cmp.as_slice();
            // SAFETY: libseccomp copies the initialized comparisons.
            if unsafe {
                seccomp_rule_add_array(
                    ctx.0,
                    ERRNO_EPERM,
                    nr as i32,
                    predicates.len() as u32,
                    predicates.as_ptr().cast(),
                )
            } != 0
            {
                return Err(GuardError::FilterUnavailable);
            }
        }
        activate(ctx)
    }

    #[test]
    fn unavailable_required_rule_fails_closed() {
        assert_eq!(
            filter(ALLOW, ERRNO_EPERM, &["ds_missing_synthetic_syscall"], &[]),
            Err(GuardError::FilterUnavailable)
        );
    }

    fn filter(
        default: u32,
        action: u32,
        required: &[&str],
        optional: &[&str],
    ) -> Result<(), GuardError> {
        activate(build_filter(default, action, required, optional)?)
    }

    fn build_filter(
        default: u32,
        action: u32,
        required: &[&str],
        optional: &[&str],
    ) -> Result<Context, GuardError> {
        // SAFETY: documented libseccomp API, null checked before use.
        let raw = unsafe { seccomp_init(default) };
        if raw.is_null() {
            return Err(GuardError::FilterUnavailable);
        }
        let ctx = Context(raw);
        for (names, mandatory) in [(required, true), (optional, false)] {
            for name in names {
                let name = CString::new(*name).map_err(|_| GuardError::FilterUnavailable)?;
                // SAFETY: valid NUL-terminated constant name and owned context.
                let nr = unsafe { seccomp_syscall_resolve_name(name.as_ptr()) };
                if nr == -1 {
                    if mandatory {
                        return Err(GuardError::FilterUnavailable);
                    }
                    continue;
                }
                // SAFETY: no argument predicates; null pointer with count zero.
                if unsafe { seccomp_rule_add_array(ctx.0, action, nr, 0, std::ptr::null()) } != 0 {
                    return Err(GuardError::FilterUnavailable);
                }
            }
        }
        Ok(ctx)
    }

    fn activate(ctx: Context) -> Result<(), GuardError> {
        // SCMP_FLTATR_CTL_NNP=3, CTL_TSYNC=4. No partial/thread-only fallback.
        // SAFETY: documented attribute IDs, valid context.
        if unsafe { seccomp_attr_set(ctx.0, 3, 1) } != 0
            || unsafe { seccomp_attr_set(ctx.0, 4, 1) } != 0
            || unsafe { seccomp_load(ctx.0) } != 0
        {
            return Err(GuardError::FilterUnavailable);
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_table_requires_a_procfs_root() {
        let local = std::fs::File::open(std::env::temp_dir()).unwrap();
        assert_eq!(
            MountPolicy::open_table_at(&local).unwrap_err(),
            GuardError::MountPolicy
        );
        assert!(MountPolicy::current().is_ok());
    }

    #[test]
    fn bounded_reads_preserve_payloads_across_allocations_and_stop_at_one_extra_byte() {
        let payload = vec![b'x'; 19_997];
        for limit in [19_997, 19_998, 20_000_000] {
            assert_eq!(
                read_bounded(payload.as_slice(), limit),
                Some(payload.clone())
            );
        }
        let mut reader = std::io::Cursor::new(&payload);
        assert!(read_bounded(&mut reader, 4096).is_none());
        assert_eq!(reader.position(), 4097);
        reader.set_position(0);
        assert!(read_bounded(&mut reader, usize::MAX).is_none());
        assert_eq!(reader.position(), 0);
        assert_eq!(read_bounded(&b""[..], 0), Some(Vec::new()));
        assert_eq!(read_bounded(&b"x"[..], 0), None);
    }

    #[test]
    fn clears_the_filled_part_of_a_buffer_after_a_read_error() {
        use std::io::{self, Read};

        struct FailedRead;
        impl Read for FailedRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }

        let mut bytes = [0xff; 8];
        assert!(read_window(b"test".as_slice().chain(FailedRead), &mut bytes).is_none());
        assert_eq!(bytes, [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(read_window(b"test".as_slice(), &mut bytes), Some(4));
        assert_eq!(&bytes[..4], b"test");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn refuses_threaded_startup() {
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| barrier.wait());
            let check = MountPolicy::for_startup();
            barrier.wait();
            assert!(matches!(check, Err(GuardError::StartupDescriptors)));
        });
    }

    #[test]
    fn rejects_network_unknown_nested_and_escaped_mounts() {
        let p = MountPolicy::parse(
            "1 0 0:1 / / rw - ext4 mock rw\n\
            2 1 0:2 / /mnt/remote rw - nfs4 mock rw\n\
            3 2 0:3 / /mnt/remote/local rw - tmpfs mock rw\n\
            4 1 0:4 / /mnt/cloud\\040folder rw - fuse.mock mock rw\n\
            5 1 0:5 / /mnt/unknown rw - unknown mock rw\n\
            6 1 0:6 / /mnt/usb rw - exfat mock rw\n\
            7 1 0:7 / /mnt/automatic rw - autofs mock rw\n\
            8 7 0:8 / /mnt/automatic/local rw - tmpfs mock rw\n\
            9 1 0:9 net:[42] /mnt/namespace rw - nsfs mock rw\n",
        )
        .unwrap();
        assert!(p.permits(Path::new("/mnt/usb/a.env")));
        for path in [
            "/mnt/remote/a",
            "/mnt/remote/local/a",
            "/mnt/cloud folder/a",
            "/mnt/unknown/a",
            "/mnt/automatic",
            "/mnt/automatic/local/a",
            "/mnt/namespace",
            "relative",
            "/mnt/usb/../remote/a",
        ] {
            assert!(!p.permits(Path::new(path)));
        }
        assert!(MountPolicy::parse("invalid").is_err());
    }

    #[test]
    fn mount_changes_affect_ancestors_and_descendants_of_the_selected_path() {
        let before = MountPolicy::parse(
            "1 0 0:1 / / rw - ext4 mock rw\n\
             2 1 0:2 / /selected/tree rw - tmpfs mock rw\n",
        )
        .unwrap();
        let after = MountPolicy::parse(
            "1 0 0:1 / / rw - ext4 mock rw\n\
             3 1 0:3 / /selected/file rw - tmpfs mock rw\n",
        )
        .unwrap();
        let changed = after.changes_since(&before);
        for path in ["/selected", "/selected/file", "/selected/tree/child"] {
            assert!(changed.affects(Path::new(path)));
        }
        for path in ["/selected/sibling", "/selected-other", "/unrelated"] {
            assert!(!changed.affects(Path::new(path)));
        }
        assert!(!after.changes_since(&after).affects(Path::new("/")));
    }

    #[test]
    fn mount_changes_detect_a_remount_with_the_same_id() {
        let before = MountPolicy::parse(
            "1 0 0:1 / / rw - ext4 mock rw\n\
             2 1 0:2 / /selected rw,nosuid - tmpfs mock rw\n",
        )
        .unwrap();
        let after = MountPolicy::parse(
            "1 0 0:1 / / rw - ext4 mock rw\n\
             2 1 0:2 / /selected ro,nosuid - tmpfs mock rw\n",
        )
        .unwrap();
        assert!(before.permits(Path::new("/selected/file")));
        assert!(after.permits(Path::new("/selected/file")));
        let changes = after.changes_since(&before);
        assert!(changes.affects(Path::new("/selected/file")));
        assert!(!changes.affects(Path::new("/unrelated")));

        let changed_superblock = MountPolicy::parse(
            "1 0 0:1 / / rw - ext4 mock rw\n\
             2 1 0:2 / /selected rw,nosuid - tmpfs mock ro\n",
        )
        .unwrap();
        let changes = changed_superblock.changes_since(&before);
        assert!(changes.affects(Path::new("/selected/file")));
        assert!(!changes.affects(Path::new("/unrelated")));
        assert!(MountPolicy::parse("1 0 0:1 / / rw - ext4 mock\n").is_err());

        let stack = [
            "1 0 0:1 / / rw - ext4 mock rw",
            "2 1 0:2 / /selected rw,nosuid - tmpfs mock rw",
            "3 2 0:2 / /selected ro,nosuid - tmpfs mock rw",
        ];
        let original = MountPolicy::parse(&stack.join("\n")).unwrap();
        let reordered = MountPolicy::parse(&[stack[0], stack[2], stack[1]].join("\n")).unwrap();
        assert!(!reordered.permits(Path::new("/selected/file")));
        assert!(!reordered
            .changes_since(&original)
            .affects(Path::new("/selected")));
    }
}
