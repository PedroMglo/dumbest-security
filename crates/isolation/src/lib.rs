//! Linux-only fail-closed guard. No external traffic or socket-based services.
//! Not a complete sandbox: stronger filesystem/IPC confinement remains a gate.
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    UnsupportedPlatform,
    MountPolicy,
    StartupDescriptors,
    StartupPrivileges,
    FilterUnavailable,
}

#[derive(Debug)]
pub struct MountPolicy {
    allowed: BTreeMap<PathBuf, Option<u64>>,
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
        let mut allowed = BTreeMap::new();
        for line in raw.lines() {
            let (before, after) = line.split_once(" - ").ok_or(GuardError::MountPolicy)?;
            let id = before
                .split(' ')
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| *v > 0)
                .ok_or(GuardError::MountPolicy)?;
            let point =
                decode_mount_path(before.split(' ').nth(4).ok_or(GuardError::MountPolicy)?)?;
            let ty = after.split(' ').next().ok_or(GuardError::MountPolicy)?;
            if !point.is_absolute() {
                return Err(GuardError::MountPolicy);
            }
            let local = LOCAL_FS.contains(&ty);
            allowed
                .entry(point)
                .and_modify(|v| *v = None) // Ambiguous overmount, even on one device.
                .or_insert(local.then_some(id));
        }
        if !allowed.contains_key(Path::new("/")) {
            return Err(GuardError::MountPolicy);
        }
        Ok(Self { allowed })
    }
    #[cfg(target_os = "linux")]
    pub fn current() -> Result<Self, GuardError> {
        let raw =
            std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| GuardError::MountPolicy)?;
        Self::parse(&raw)
    }
    pub fn permits(&self, path: &Path) -> bool {
        use std::path::Component;
        path.is_absolute()
            && !path.components().any(|c| c == Component::ParentDir)
            && self
                .allowed
                .get(Path::new("/"))
                .is_some_and(Option::is_some)
            && path.ancestors().all(|p| self.allowed.get(p) != Some(&None))
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod landlock;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod local;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use landlock::check_worker;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use local::{cancellation_flag, pin_postgres_endpoint};

/// Install in the dedicated persistence process after connecting its sole
/// kernel-pinned Unix stream and before accepting any metadata or protocol bytes.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn seal_postgres_worker() -> Result<(), GuardError> {
    landlock::deny_filesystem()?;
    linux::connected_only()
}

/// Capability token: discovery cannot construct a guard without installing
/// the kernel filter. Keep it in the dedicated scanner process.
pub struct OfflineGuard {
    mounts: MountPolicy,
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
}

fn read_bounded_stdin(limit: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(u64::try_from(limit).ok()?.checked_add(1)?)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

impl OfflineGuard {
    pub fn enter() -> Result<Self, GuardError> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let mounts = MountPolicy::current()?;
            linux::check_startup(&mounts)?;
            linux::install()?;
            // No process dumps of sensitive metadata. Never silently lose this control.
            // SAFETY: PR_SET_DUMPABLE takes a scalar, no pointers.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
                return Err(GuardError::FilterUnavailable);
            }
            Ok(Self {
                mounts,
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
        let stdin =
            std::fs::read_link("/proc/self/fd/0").map_err(|_| GuardError::StartupDescriptors)?;
        if !stdin.as_os_str().as_encoded_bytes().starts_with(b"pipe:[") {
            return Err(GuardError::StartupDescriptors);
        }
        linux::bound_worker()?;
        self.deny_filesystem()?;
        let _seed = std::collections::hash_map::RandomState::new();
        linux::snapshot_pipe()?;
        Ok(PipeGuard(self))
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

    pub(super) fn check_startup(policy: &MountPolicy) -> Result<(), GuardError> {
        let status =
            fs::read_to_string("/proc/self/status").map_err(|_| GuardError::StartupPrivileges)?;
        if !unprivileged(&status) {
            return Err(GuardError::StartupPrivileges);
        }
        let err = |_| GuardError::StartupDescriptors;
        let cwd = std::env::current_dir().map_err(err)?;
        if !policy.permits(&cwd) || fs::read_dir("/proc/self/task").map_err(err)?.count() != 1 {
            return Err(GuardError::StartupDescriptors);
        }
        // Drop the iterator before inspecting descriptors; its own FD disappears.
        let mut descriptors = Vec::new();
        for entry in fs::read_dir("/proc/self/fd").map_err(err)? {
            let path = entry.map_err(err)?.path();
            let n = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(GuardError::StartupDescriptors)?;
            descriptors.push((n, path));
        }
        for (n, path) in descriptors {
            let fd = i32::try_from(n).map_err(|_| GuardError::StartupDescriptors)?;
            let info = match MountPolicy::descriptor_info(fd) {
                Ok(info) => info,
                Err(e) if e.raw_os_error() == Some(libc::EBADF) && fd > 2 => continue,
                Err(_) => return Err(GuardError::StartupDescriptors),
            };
            if fd > 2 {
                return Err(GuardError::StartupDescriptors);
            }
            let target = fs::read_link(path).map_err(err)?;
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

    pub(super) fn snapshot_pipe() -> Result<(), GuardError> {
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
        for (syscall, fd) in [
            (libc::SYS_read, 0),
            (libc::SYS_write, 1),
            (libc::SYS_write, 2),
        ] {
            allow(
                syscall,
                &[Comparison {
                    arg: 0,
                    op: EQ,
                    datum_a: fd,
                    datum_b: 0,
                }],
            )?;
        }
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
        activate(ctx)?;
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

    pub(super) fn bound_worker() -> Result<(), GuardError> {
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
            for (resource, cap) in [
                (libc::RLIMIT_AS, 256 * 1024 * 1024),
                (libc::RLIMIT_CPU, 10),
                (libc::RLIMIT_CORE, 0),
            ] {
                let mut limit = std::mem::zeroed();
                if libc::getrlimit(resource, &mut limit) != 0 {
                    return Err(failed);
                }
                limit.rlim_cur = limit.rlim_cur.min(cap);
                limit.rlim_max = limit.rlim_cur;
                if libc::setrlimit(resource, &limit) != 0 {
                    return Err(failed);
                }
            }
        }
        Ok(())
    }

    pub(super) fn connected_only() -> Result<(), GuardError> {
        // Only stdio, the pre-opened Unix stream and the single-threaded
        // reactor survive startup. No open, connect, recvmsg, socket or exec.
        filter(
            ERRNO_EPERM,
            ALLOW,
            &[
                "read",
                "write",
                "readv",
                "writev",
                "recvfrom",
                "sendto",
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
            ],
            &[],
        )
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
            "sendmsg",
            "recvmsg",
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
        filter(ALLOW, ERRNO_EPERM, &required, &optional)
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
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn refuses_threaded_startup() {
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| barrier.wait());
            let check = linux::check_startup(&MountPolicy::current().unwrap());
            barrier.wait();
            assert_eq!(check, Err(GuardError::StartupDescriptors));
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
            6 1 0:6 / /mnt/usb rw - exfat mock rw\n",
        )
        .unwrap();
        assert!(p.permits(Path::new("/mnt/usb/a.env")));
        for path in [
            "/mnt/remote/a",
            "/mnt/remote/local/a",
            "/mnt/cloud folder/a",
            "/mnt/unknown/a",
            "relative",
            "/mnt/usb/../remote/a",
        ] {
            assert!(!p.permits(Path::new(path)));
        }
        assert!(MountPolicy::parse("invalid").is_err());
    }
}
