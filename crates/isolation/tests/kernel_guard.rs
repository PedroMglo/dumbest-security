// Standalone test executable (no harness threads), synthetic probes only.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "kernel_guard/automount.rs"]
mod automount;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "kernel_guard/guest_automount.rs"]
mod guest_automount;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn probe() {
    for family in [libc::AF_INET, libc::AF_INET6, libc::AF_UNIX] {
        // SAFETY: socket creation probe only; never connects to an endpoint.
        let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            panic!("socket creation unexpectedly allowed");
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    // Invalid parameters, no actual ring, process or external endpoint.
    for syscall in [
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_pidfd_getfd,
    ] {
        assert_eq!(
            unsafe { libc::syscall(syscall, -1i64, 0usize, 0usize, 0usize, 0usize, 0usize) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    let mut pair = [-1; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) };
    if rc == 0 {
        unsafe {
            libc::close(pair[0]);
            libc::close(pair[1]);
        }
        panic!("socketpair unexpectedly allowed");
    }
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_isolation::OfflineGuard;
    match std::env::args().nth(1).as_deref() {
        Some("--accept-stdio") => {
            OfflineGuard::enter().unwrap();
            return;
        }
        Some("--reject-stdio") => {
            assert!(matches!(
                OfflineGuard::enter(),
                Err(ds_isolation::GuardError::StartupDescriptors)
            ));
            return;
        }
        Some("--active-automount") => return automount::check_live(),
        Some("--guest-uncovered-automount") => return guest_automount::run(),
        Some("--guest-automount-control") => return guest_automount::lookup_control(),
        Some("--trap-open-control") => return automount::trap_control(false),
        Some("--trap-stat-control") => return automount::trap_control(true),
        Some("--reject-namespace-root") => {
            // SAFETY: this reads the worker's own effective identity.
            assert_eq!(unsafe { libc::geteuid() }, 0);
            assert!(matches!(
                OfflineGuard::enter(),
                Err(ds_isolation::GuardError::StartupPrivileges)
            ));
            return;
        }
        Some("--reject-namespace-capabilities") => {
            // SAFETY: this reads the worker's own effective identity.
            assert_ne!(unsafe { libc::geteuid() }, 0);
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let permitted = status
                .lines()
                .find_map(|line| line.strip_prefix("CapPrm:"))
                .unwrap();
            assert_ne!(u64::from_str_radix(permitted.trim(), 16).unwrap(), 0);
            assert!(matches!(
                OfflineGuard::enter(),
                Err(ds_isolation::GuardError::StartupPrivileges)
            ));
            return;
        }
        Some(mode @ ("--owned-files" | "--owned-files-pressure")) => {
            let dir = std::env::current_dir().unwrap();
            let guard = OfflineGuard::enter().unwrap();
            let files = guard
                .restrict_to_local_files(
                    &[dir.join("selected/fixture"), dir.join("selected/pressure")],
                    PRESSURE_SAMPLE_BYTES,
                )
                .unwrap();
            if mode == "--owned-files-pressure" {
                hold_worker_memory(PRESSURE_SAMPLE_BYTES / 2);
                assert!(files.read().is_none());
            } else {
                let samples = files.read().unwrap();
                assert_eq!(samples[0], b"synthetic file");
                assert_eq!(samples[1].len(), PRESSURE_SAMPLE_BYTES);
            }
            return;
        }
        Some(mode @ ("--bounded-pair-pressure" | "--bounded-pair-overflow")) => {
            let selected = std::env::current_dir().unwrap().join("selected");
            let guard = OfflineGuard::enter().unwrap();
            let input = guard
                .restrict_to_local_files_and_pipe([
                    (&selected.join("fixture"), 16),
                    (&selected.join("second"), 6),
                ])
                .unwrap();
            let (mut file, mut key) = ([0xff; 17], [0xff; 7]);
            if mode == "--bounded-pair-overflow" {
                assert!(input
                    .read_files_and_bounded_pipe([&mut file, &mut key], 4)
                    .is_none());
                assert_eq!(&file[..14], &[0; 14]);
                assert_eq!(&key[..6], &[0; 6]);
            } else {
                const LIMIT: usize = 6 * 1024 * 1024;
                hold_worker_memory(1024 * 1024);
                assert!(Vec::<u8>::new().try_reserve_exact(LIMIT + 1).is_err());
                let ([file_len, key_len], pipe) = input
                    .read_files_and_bounded_pipe([&mut file, &mut key], LIMIT)
                    .unwrap();
                assert_eq!(&file[..file_len], b"synthetic file");
                assert_eq!(&key[..key_len], b"second");
                assert_eq!(pipe.as_slice(), b"synthetic pipe");
            }
            return;
        }
        Some(
            mode @ ("--watch-ack" | "--watch-bad-ack" | "--watch-ack-timeout" | "--watch-ack-eof"),
        ) => {
            use std::{
                io::ErrorKind,
                time::{Duration, Instant},
            };
            let guard = OfflineGuard::enter().unwrap();
            let control = guard.watch_control().unwrap();
            guard.deny_filesystem().unwrap();
            let remaining = if mode == "--watch-ack-timeout" {
                20
            } else {
                1000
            };
            let result = control.wait_for_ack(Instant::now() + Duration::from_millis(remaining));
            let expected = match mode {
                "--watch-ack" => Ok(()),
                "--watch-bad-ack" => Err(ErrorKind::InvalidData),
                "--watch-ack-timeout" => Err(ErrorKind::TimedOut),
                _ => Err(ErrorKind::UnexpectedEof),
            };
            assert_eq!(result.map_err(|error| error.kind()), expected);
            probe();
            return;
        }
        Some("--scan-scope") => {
            let root = std::env::current_dir().unwrap();
            let inside = root.join("selected");
            let outside = root.join("unselected");
            let guard = OfflineGuard::enter().unwrap();
            guard.restrict_scan([inside.clone()], None).unwrap();
            let mounts = guard.scan_mount_snapshot().unwrap();
            assert!(!mounts.changes_since(&mounts).affects(&inside));
            assert_eq!(std::fs::read_dir(&inside).unwrap().count(), 1);
            for result in [
                std::fs::read_dir(outside).unwrap_err(),
                std::fs::File::open(inside.join("fixture")).unwrap_err(),
                std::fs::File::create(inside.join("write")).unwrap_err(),
                std::fs::remove_file(inside.join("fixture")).unwrap_err(),
                std::fs::File::open("/proc/self/mountinfo").unwrap_err(),
            ] {
                assert_eq!(result.raw_os_error(), Some(libc::EACCES));
            }
            probe();
            return;
        }
        Some("--scan-catalog-read-scope") => {
            let root = std::env::current_dir().unwrap();
            let scope = root.join("selected");
            let catalog = root.join("destination");
            let keys = root.join("keys");
            let guard = OfflineGuard::enter().unwrap();
            assert!(guard
                .restrict_scan_and_catalog_read([root.clone()], &catalog, &keys)
                .is_err());
            guard
                .restrict_scan_and_catalog_read([scope.clone()], &catalog, &keys)
                .unwrap();
            assert!(std::fs::read_dir(&scope).unwrap().next().is_some());
            assert!(std::fs::read(keys.join("fixture")).is_ok());
            assert!(std::fs::read_dir(&catalog).is_ok());
            for denied in [
                std::fs::File::open(scope.join("fixture")).unwrap_err(),
                std::fs::read_dir(root.join("unselected")).unwrap_err(),
                std::fs::File::create(catalog.join("file")).unwrap_err(),
            ] {
                assert_eq!(denied.raw_os_error(), Some(libc::EACCES));
            }
            probe();
            return;
        }
        Some("--catalog-scope") => {
            check_catalog_scope(&std::env::args().nth(2).unwrap());
            return;
        }
        Some("--versioned-selection-supervisor") => {
            check_versioned_selection();
            return;
        }
        Some("--local-reader-tests") => {
            use std::{fs, os::unix::fs::DirBuilderExt};
            let exe = std::env::current_exe().unwrap();
            let dir = exe
                .parent()
                .unwrap()
                .join(format!("ds-local-readers-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            check_local_readers(&exe, &dir);
            fs::remove_dir_all(dir).unwrap();
            return;
        }
        Some(
            mode @ ("--approved-prefix-selection"
            | "--refused-prefix-selection"
            | "--changed-prefix-tail"),
        ) => {
            let selected = std::env::current_dir().unwrap().join("selected");
            let guard = OfflineGuard::enter().unwrap();
            let inputs = guard
                .restrict_to_versioned_local_samples(
                    &[selected.join("oversized"), selected.join("second")],
                    16,
                    true,
                )
                .unwrap();
            assert!(inputs.sample_buffer_sizes().eq([Some(16), Some(7)]));
            let mut buffers = [[0xff; 17]; 2];
            let windows = buffers.iter_mut().enumerate().map(|(index, buffer)| {
                if mode == "--changed-prefix-tail" && index == 1 {
                    eprintln!("sealed");
                    println!("resume");
                }
                &mut buffer[..]
            });
            let samples = inputs.read_samples_into(windows);
            match mode {
                "--approved-prefix-selection" => {
                    assert_eq!(samples.as_deref(), Some(&[(16, true), (6, false)][..]));
                    assert_eq!(&buffers[0][..16], &[b'x'; 16]);
                    assert_eq!(&buffers[1][..6], b"second");
                }
                "--refused-prefix-selection" => {
                    assert!(samples.is_none());
                    assert_eq!(buffers, [[0xff; 17]; 2]);
                }
                _ => {
                    assert!(samples.is_none());
                    assert_eq!(buffers[0][..16], [0; 16]);
                    assert_eq!(buffers[1][..6], [0; 6]);
                }
            }
            if mode != "--refused-prefix-selection" {
                assert_eq!(buffers[0][16], 0xff);
                assert_eq!(buffers[1][6..], [0xff; 11]);
                check_closed_inputs(4);
            }
            assert_eq!(
                std::fs::File::open(selected.join("oversized"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EPERM)
            );
            probe();
            return;
        }
        Some(
            mode @ ("--approved-selection" | "--refused-selection" | "--changed-earlier-versioned"),
        ) => {
            let selected = std::env::current_dir().unwrap().join("selected");
            let guard = OfflineGuard::enter().unwrap();
            let inputs = guard
                .restrict_to_versioned_local_files(
                    &[selected.join("fixture"), selected.join("second")],
                    16,
                )
                .unwrap();
            let mut buffers = [[0xff; 17]; 2];
            let windows = buffers.iter_mut().enumerate().map(|(index, buffer)| {
                if mode == "--changed-earlier-versioned" && index == 1 {
                    eprintln!("sealed");
                    println!("resume");
                }
                &mut buffer[..]
            });
            let read = if mode == "--changed-earlier-versioned" {
                let mut context = [0xff; 16];
                let read = inputs.read_into_with_context(windows, &mut context);
                assert!(read.is_none());
                assert_eq!(&context[..7], &[0; 7]);
                assert_eq!(&context[7..], &[0xff; 9]);
                read.map(|(lengths, _)| lengths)
            } else {
                inputs.read_into(windows)
            };
            match mode {
                "--refused-selection" => {
                    assert!(read.is_none());
                    assert_eq!(buffers, [[0xff; 17]; 2]);
                }
                "--approved-selection" => {
                    assert_eq!(read.as_deref(), Some(&[14, 6][..]));
                    assert_eq!(&buffers[0][..14], b"synthetic file");
                    assert_eq!(&buffers[1][..6], b"second");
                    check_closed_inputs(4);
                }
                _ => {
                    assert!(read.is_none());
                    assert_eq!(buffers[0][..14], [0; 14]);
                    assert_eq!(buffers[1][..6], [0; 6]);
                    check_closed_inputs(4);
                }
            }
            assert_eq!(buffers[0][14..], [0xff; 3]);
            assert_eq!(buffers[1][6..], [0xff; 11]);
            assert_eq!(
                std::fs::File::open(selected.join("fixture"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EPERM)
            );
            probe();
            return;
        }
        Some(
            mode @ ("--file-scope"
            | "--tree-scope"
            | "--tree-scope-with-skips"
            | "--located-file-scope"),
        ) => {
            check_file_scope(mode);
            return;
        }
        Some(
            mode @ ("--changed-earlier-sample"
            | "--changed-tree-directory"
            | "--changed-tree-skipped"
            | "--changed-tree-hardlink"),
        ) => {
            let selected = std::env::current_dir().unwrap().join("selected");
            let guard = OfflineGuard::enter().unwrap();
            let input = if mode == "--changed-earlier-sample" {
                guard.restrict_to_local_files(
                    &[selected.join("fixture"), selected.join("second")],
                    16,
                )
            } else {
                guard.restrict_to_local_tree_with_options(
                    &selected,
                    16,
                    ds_isolation::LocalTreeOptions {
                        skip_unsupported: mode == "--changed-tree-hardlink",
                        ..Default::default()
                    },
                )
            }
            .unwrap();
            let mut buffers = vec![[0xff; 17]; input.file_count()];
            let windows = buffers.iter_mut().enumerate().map(|(index, buffer)| {
                if index == 1 {
                    // This call happens after the first sample's own version check.
                    eprintln!("sealed");
                    println!("resume");
                }
                &mut buffer[..]
            });
            assert!(input.read_samples_into(windows).is_none());
            assert_eq!(buffers[0][..14], [0; 14]);
            assert_eq!(buffers[0][14..], [0xff; 3]);
            let last = buffers.last().unwrap();
            assert_eq!(last[..6], [0; 6]);
            assert_eq!(last[6..], [0xff; 11]);
            return;
        }
        Some(mode @ ("--file-and-pipe-scope" | "--pair-and-pipe-scope")) => {
            let selected = std::env::current_dir().unwrap().join("selected");
            let path = selected.join("fixture");
            let second = selected.join("second");
            let guard = OfflineGuard::enter().unwrap();
            let denied = || {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EPERM)
                )
            };
            let check_sealed = || {
                let mut probe_buffer = [0u8; 1];
                // SAFETY: zero-byte read probes and writable space for the raw fstat ABI.
                unsafe {
                    for fd in [1, 2] {
                        assert_eq!(libc::read(fd, probe_buffer.as_mut_ptr().cast(), 0), -1);
                        denied();
                    }
                    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
                    assert_eq!(libc::syscall(libc::SYS_fstat, 0, stat.as_mut_ptr()), -1);
                    denied();
                    assert_eq!(libc::dup(0), -1);
                    denied();
                }
                for file in [&path, &second] {
                    assert_eq!(
                        std::fs::File::open(file).unwrap_err().raw_os_error(),
                        Some(libc::EPERM)
                    );
                }
            };
            let mut file = [0; 17];
            let mut pipe = [0; 32];
            let (file_size, pipe_size) = if mode == "--pair-and-pipe-scope" {
                let input = guard
                    .restrict_to_local_files_and_pipe([(&path, 16), (&second, 6)])
                    .unwrap();
                check_sealed();
                let mut key = [0; 7];
                let ([file_size, key_size], pipe_size) = input
                    .read_files_into([&mut file, &mut key], &mut pipe)
                    .unwrap();
                assert_eq!(&key[..key_size], b"second");
                (file_size, pipe_size)
            } else {
                let input = guard.restrict_to_local_file_and_pipe(&path, 16).unwrap();
                check_sealed();
                let [file_size, pipe_size] = input.read_into(&mut file, &mut pipe).unwrap();
                (file_size, pipe_size)
            };
            assert_eq!(&file[..file_size], b"synthetic file");
            assert_eq!(&pipe[..pipe_size], b"synthetic pipe");
            probe();
            return;
        }
        Some(
            mode @ ("--changed-input"
            | "--changed-prefix"
            | "--changed-buffer"
            | "--changed-pair-buffer"
            | "--changed-located-buffer"
            | "--changed-file-and-pipe"
            | "--changed-pair-and-pipe"),
        ) => {
            let selected = std::env::current_dir().unwrap().join("selected");
            let guard = OfflineGuard::enter().unwrap();
            let wait_for_change = || {
                eprintln!("sealed");
                // The supervisor filled stdout. Wait for it to change the fixture.
                println!("resume");
            };
            if mode == "--changed-prefix" {
                let input = guard
                    .restrict_to_local_prefix(&selected.join("changed"), 4)
                    .unwrap();
                wait_for_change();
                assert!(input.read().is_none());
            } else if mode == "--changed-buffer" {
                let input = guard
                    .restrict_to_local_file(&selected.join("changed"), 16)
                    .unwrap();
                wait_for_change();
                assert!(input.read_into(&mut [0; 17]).is_none());
            } else if mode == "--changed-file-and-pipe" {
                let input = guard
                    .restrict_to_local_file_and_pipe(&selected.join("changed"), 16)
                    .unwrap();
                wait_for_change();
                assert!(input.read_into(&mut [0; 17], &mut [0; 32]).is_none());
            } else if mode == "--changed-pair-and-pipe" {
                let input = guard
                    .restrict_to_local_files_and_pipe([
                        (&selected.join("fixture"), 16),
                        (&selected.join("changed"), 14),
                    ])
                    .unwrap();
                wait_for_change();
                let (mut first, mut second, mut pipe) = ([0xff; 17], [0xff; 15], [0xff; 32]);
                assert!(input
                    .read_files_into([&mut first, &mut second], &mut pipe)
                    .is_none());
                assert_eq!(first[..14], [0; 14]);
                assert_eq!(first[14..], [0xff; 3]);
                assert_eq!(second, [0xff; 15]);
                assert_eq!(pipe, [0xff; 32]);
            } else {
                let input = guard
                    .restrict_to_local_files(
                        &[selected.join("fixture"), selected.join("changed")],
                        16,
                    )
                    .unwrap();
                wait_for_change();
                if mode == "--changed-pair-buffer" {
                    let (mut first, mut second) = ([0xff; 17], [0xff; 17]);
                    assert!(input.read_pair_into([&mut first, &mut second]).is_none());
                    assert_eq!(first[..14], [0; 14]);
                    assert_eq!(first[14..], [0xff; 3]);
                    assert_eq!(second, [0xff; 17]);
                } else if mode == "--changed-located-buffer" {
                    let mut buffers = [[0xff; 17]; 2];
                    assert!(input
                        .read_located_into(buffers.iter_mut().map(|buffer| &mut buffer[..]))
                        .is_none());
                    assert_eq!(buffers[0][..14], [0; 14]);
                    assert_eq!(buffers[0][14..], [0xff; 3]);
                    assert_eq!(buffers[1], [0xff; 17]);
                } else {
                    assert!(input.read().is_none());
                }
            }
            return;
        }
        Some("--desktop-scope") => {
            use std::os::fd::AsRawFd;
            let dir = std::env::current_dir().unwrap();
            let (_guard, stream) =
                ds_isolation::DesktopGuard::connect(&dir, "wayland-test", false).unwrap();
            assert_eq!(
                std::fs::File::open(".").unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            probe();
            // SAFETY: the prohibited syscall is passed an invalid message
            // pointer. Seccomp must refuse it before argument validation.
            assert_eq!(unsafe { libc::sendmsg(1, std::ptr::null(), 0) }, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
            let message = b"synthetic display message";
            let mut payload = libc::iovec {
                iov_base: message.as_ptr().cast_mut().cast(),
                iov_len: message.len(),
            };
            // SAFETY: Linux msghdr permits zero initialization. The single
            // iovec stays alive throughout the send on the pinned stream.
            let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
            header.msg_iov = &mut payload;
            header.msg_iovlen = 1;
            assert_eq!(
                unsafe { libc::sendmsg(stream.as_raw_fd(), &header, libc::MSG_NOSIGNAL) },
                message.len() as isize
            );
            return;
        }
        _ => {}
    }
    if std::env::args().any(|x| x == "--child") {
        probe();
        return;
    }
    check_inherited_stdio();
    {
        let _sock = std::os::unix::net::UnixDatagram::unbound().expect("synthetic local socket");
        assert!(
            OfflineGuard::enter().is_err(),
            "guard accepted inherited socket"
        );
    }
    {
        let _dir = std::fs::File::open(".").unwrap();
        assert!(OfflineGuard::enter().is_err());
    }
    let filters = || {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|s| s.strip_prefix("Seccomp_filters:"))
            .unwrap()
            .trim()
            .parse::<usize>()
            .unwrap()
    };
    let before = filters();
    let guard = OfflineGuard::enter().expect("mandatory isolation must be available");
    assert_eq!(filters(), before + 1);
    // SAFETY: query numeric properties of the current process only.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), 1);
        assert_eq!(libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0), 0);
    }
    probe();
    // std::process::Command may itself need socketpair on Linux. Use a
    // minimal fork/exec probe with prepared C strings; no endpoint is contacted.
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let exe = CString::new(std::env::current_exe().unwrap().as_os_str().as_bytes()).unwrap();
    let arg = CString::new("--child").unwrap();
    let argv = [exe.as_ptr(), arg.as_ptr(), std::ptr::null()];
    // SAFETY: this test is a dedicated single-threaded process. The child
    // performs only async-signal-safe execv/_exit before replacing its image.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe {
            libc::execv(exe.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "child lost network guard or exec failed"
    );
    // A launcher can ignore or mask the watchdog signal. The isolated
    // worker must restore it and preserve an earlier, shorter deadline.
    // SAFETY: standalone single-threaded synthetic process, no live locks.
    let timed = unsafe { libc::fork() };
    assert!(timed >= 0);
    if timed == 0 {
        // SAFETY: initialized signal set and current process only.
        unsafe {
            let mut mask = std::mem::zeroed();
            assert_eq!(libc::sigemptyset(&mut mask), 0);
            assert_eq!(libc::sigaddset(&mut mask, libc::SIGALRM), 0);
            assert_eq!(
                libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()),
                0
            );
            assert_ne!(libc::signal(libc::SIGALRM, libc::SIG_IGN), libc::SIG_ERR);
            libc::alarm(1);
        }
        let _memory = guard.restrict_to_memory().unwrap();
        let now = std::time::Instant::now();
        while now.elapsed().as_secs() < 3 {
            std::hint::spin_loop();
        }
        std::process::exit(1);
    }
    assert_eq!(unsafe { libc::waitpid(timed, &mut status, 0) }, timed);
    assert!(libc::WIFSIGNALED(status));
    assert_eq!(libc::WTERMSIG(status), libc::SIGALRM);
    let flag = ds_isolation::cancellation_flag().unwrap();
    assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
    assert!(flag.load(std::sync::atomic::Ordering::Relaxed));
    guard.restrict_to_memory().unwrap();
    // Test the actual syscall, not a libc zero-length shortcut or vDSO.
    let mut byte = 0u8;
    // SAFETY: one writable byte, flags zero.
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_getrandom, &mut byte, 1usize, 0u32) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    probe();
    assert_eq!(
        std::fs::File::open(".").unwrap_err().raw_os_error(),
        Some(libc::EPERM)
    );
    assert_eq!(unsafe { libc::write(1, std::ptr::null(), 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    // The filter must reject even an anonymous mapping and an invalid
    // read descriptor before attempting to interpret either.
    // SAFETY: non-fixed private mapping, no file. The probe never dereferences it.
    assert_eq!(
        unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_NONE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        },
        libc::MAP_FAILED
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    // SAFETY: one writable byte, descriptor intentionally invalid.
    assert_eq!(
        unsafe { libc::read(-1, (&mut byte as *mut u8).cast(), 1) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    assert!(OfflineGuard::enter().is_err());
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_catalog_scope(mode: &str) {
    use ds_isolation::OfflineGuard;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    let root = std::env::current_dir().unwrap();
    let source = root.join("selected");
    let destination = root.join("destination");
    let keys = root.join("keys");
    let outside = root.join("unselected");
    let guard = OfflineGuard::enter().unwrap();
    let denied = |error: std::io::Error| assert_eq!(error.raw_os_error(), Some(libc::EACCES));
    match mode {
        "read" => guard.restrict_catalog(&source, &keys, false).unwrap(),
        "edit" => guard.restrict_catalog(&source, &keys, true).unwrap(),
        "copy" => {
            assert!(guard
                .restrict_catalog_copy((&source, &keys), (&source, &keys))
                .is_err());
            guard
                .restrict_catalog_copy((&source, &keys), (&destination, &keys))
                .unwrap();
        }
        "init-key" => guard.restrict_key_creation(&destination).unwrap(),
        _ => panic!("unknown fixture mode"),
    }
    denied(File::open(outside.join("fixture")).unwrap_err());
    denied(File::create_new(outside.join("write")).unwrap_err());
    if mode == "init-key" {
        let path = destination.join("new-key");
        assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);
        let mut key = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        key.write_all(b"synthetic key").unwrap();
        denied(File::open(&path).unwrap_err());
        denied(File::create(&path).unwrap_err());
        denied(fs::remove_file(path).unwrap_err());
        denied(File::open(source.join("fixture")).unwrap_err());
    } else {
        File::open(source.join("fixture")).unwrap();
        File::open(keys.join("fixture")).unwrap();
        denied(File::create_new(keys.join("write")).unwrap_err());
        denied(fs::remove_file(keys.join("fixture")).unwrap_err());
        if mode == "edit" {
            let path = source.join("journal");
            File::create_new(&path).unwrap();
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            fs::remove_file(path).unwrap();
        } else {
            denied(File::create_new(source.join("write")).unwrap_err());
            denied(fs::remove_file(source.join("fixture")).unwrap_err());
        }
        if mode == "copy" {
            let path = destination.join("copy");
            fs::write(&path, b"synthetic copy").unwrap();
            fs::remove_file(path).unwrap();
        } else {
            denied(File::create_new(destination.join("write")).unwrap_err());
        }
    }
    probe();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_versioned_selection() {
    use ds_isolation::{FileVersion, OfflineGuard};
    use std::process::{Command, Stdio};
    let exe = std::env::current_exe().unwrap();
    let dir = std::env::current_dir().unwrap();
    let selected = dir.join("selected");
    let sources = [selected.join("fixture"), selected.join("second")];
    let guard = OfflineGuard::enter().unwrap();
    for (mode, indexes) in [
        ("--approved-selection", &[0, 1][..]),
        ("--refused-selection", &[0, 0]),
        ("--refused-selection", &[0]),
        ("--refused-selection", &[0, 1, 0]),
    ] {
        let versions: Vec<_> = indexes
            .iter()
            .map(|&index| {
                guard
                    .inspect_local_file_version(&sources[index], 16)
                    .unwrap()
            })
            .collect();
        let mut child = Command::new(&exe)
            .env_clear()
            .arg(mode)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        FileVersion::write_selection_to(&versions, child.stdin.take().unwrap()).unwrap();
        assert!(child.wait().unwrap().success());
    }
    let versions: Vec<_> = sources
        .iter()
        .map(|path| guard.inspect_local_file_version(path, 16).unwrap())
        .collect();
    check_changed_input(&exe, &dir, "--changed-earlier-versioned", Some(&versions));
    std::fs::write(&sources[0], b"synthetic file").unwrap();

    let oversized = selected.join("oversized");
    assert!(guard.inspect_local_file_version(&oversized, 16).is_err());
    let versions = [
        guard
            .inspect_local_file_version(&oversized, usize::MAX)
            .unwrap(),
        guard.inspect_local_file_version(&sources[1], 16).unwrap(),
    ];
    for (mode, approved) in [
        ("--approved-prefix-selection", &versions[..]),
        ("--refused-prefix-selection", &versions[..1]),
    ] {
        let mut child = Command::new(&exe)
            .env_clear()
            .arg(mode)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        FileVersion::write_selection_to(approved, child.stdin.take().unwrap()).unwrap();
        assert!(child.wait().unwrap().success());
    }
    check_changed_input(&exe, &dir, "--changed-prefix-tail", Some(&versions));
    std::fs::write(oversized, [b'x'; 32]).unwrap();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_file_scope(mode: &str) {
    let with_skips = mode == "--tree-scope-with-skips";
    let tree = mode == "--tree-scope" || with_skips;
    let selected = std::env::current_dir().unwrap().join("selected");
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let input = if tree {
        guard.restrict_to_local_tree_with_options(
            &selected,
            16,
            ds_isolation::LocalTreeOptions {
                skip_unsupported: with_skips,
                ..Default::default()
            },
        )
    } else {
        guard.restrict_to_local_files(&[selected.join("fixture"), selected.join("second")], 16)
    }
    .unwrap();
    let denied = |code| assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(code));
    let mut buffer = [0u8; 1];
    // SAFETY: zero-byte read probes using a live buffer in a disposable process.
    unsafe {
        for fd in [0, 1, 2] {
            assert_eq!(libc::read(fd, buffer.as_mut_ptr().cast(), 0), -1);
            denied(libc::EPERM);
        }
    }
    for path in ["selected/fixture", "unselected/fixture"] {
        assert_eq!(
            std::fs::File::open(path).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    if tree {
        let mut metadata_handles = Vec::new();
        for fd in 3..16 {
            // SAFETY: fstat receives an initialized kernel ABI buffer. The
            // read and directory iteration probes have zero lengths.
            unsafe {
                let mut stat: libc::stat = std::mem::zeroed();
                if libc::syscall(libc::SYS_fstat, fd, &mut stat) == 0
                    && (stat.st_mode & libc::S_IFMT != libc::S_IFREG
                        || stat.st_size > 16
                        || stat.st_nlink != 1)
                {
                    metadata_handles.push(fd);
                    assert_eq!(libc::read(fd, buffer.as_mut_ptr().cast(), 0), -1);
                    denied(libc::EPERM);
                    assert_eq!(
                        libc::syscall(libc::SYS_getdents64, fd, buffer.as_mut_ptr(), 0),
                        -1
                    );
                    denied(libc::EPERM);
                    assert_eq!(libc::dup(fd), -1);
                    denied(libc::EPERM);
                }
            }
        }
        assert_eq!(metadata_handles.len(), if with_skips { 5 } else { 3 });
        assert_eq!(
            input.read().unwrap(),
            [b"synthetic file".as_slice(), b"second"]
        );
        for fd in metadata_handles {
            // SAFETY: the initialized ABI buffer remains live for the syscall.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::syscall(libc::SYS_fstat, fd, &mut stat) }, -1);
            denied(libc::EBADF);
        }
    } else if mode == "--located-file-scope" {
        let mut buffers = [[0; 17]; 2];
        assert_eq!(input.file_count(), 2);
        let located = input
            .read_located_into(buffers.iter_mut().map(|buffer| &mut buffer[..]))
            .unwrap();
        assert_eq!(
            located,
            [(selected.join("fixture"), 14), (selected.join("second"), 6)]
        );
        assert_eq!(&buffers[0][..located[0].1], b"synthetic file");
        assert_eq!(&buffers[1][..located[1].1], b"second");
    } else {
        let mut first = [0; 17];
        let mut second = [0; 17];
        let [first_size, second_size] = input.read_pair_into([&mut first, &mut second]).unwrap();
        assert_eq!(&first[..first_size], b"synthetic file");
        assert_eq!(&second[..second_size], b"second");
    }
    check_closed_inputs(if tree { 4 } else { 2 });
    probe();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_closed_inputs(expected: usize) {
    let denied = |code| assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(code));
    let mut buffer = [0u8; 1];
    let mut closed_inputs = 0;
    // SAFETY: no newly opened descriptors are possible. Zero-byte probes
    // distinguish the allowed, now-closed descriptors from forbidden ones.
    unsafe {
        for fd in 3..16 {
            assert_eq!(libc::read(fd, buffer.as_mut_ptr().cast(), 0), -1);
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EBADF) => {
                    closed_inputs += 1;
                    assert_eq!(libc::dup(fd), -1);
                    denied(libc::EPERM);
                    assert_eq!(libc::write(fd, buffer.as_ptr().cast(), 0), -1);
                    denied(libc::EPERM);
                    assert_eq!(libc::lseek(fd, 0, libc::SEEK_SET), -1);
                    denied(libc::EPERM);
                }
                code => assert_eq!(code, Some(libc::EPERM)),
            }
        }
    }
    assert_eq!(closed_inputs, expected);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_changed_input(
    exe: &std::path::Path,
    dir: &std::path::Path,
    mode: &str,
    approval: Option<&[ds_isolation::FileVersion]>,
) {
    use std::{
        fs::{self, File, OpenOptions},
        io::{BufRead, BufReader, Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::FileExt,
        },
        process::{Command, Stdio},
        time::{Duration, UNIX_EPOCH},
    };
    let path = dir.join("selected/changed");
    fs::write(&path, b"synthetic file").unwrap();
    let mut pipe = [-1; 2];
    // SAFETY: two writable integers, CLOEXEC prevents accidental inheritance.
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    // SAFETY: successful pipe2 transfers both fresh descriptors.
    let mut out = unsafe { File::from_raw_fd(pipe[0]) };
    let mut writer = unsafe { File::from_raw_fd(pipe[1]) };
    // SAFETY: no third argument is required for F_GETPIPE_SZ.
    let capacity = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETPIPE_SZ) };
    assert!(capacity > 0);
    let mut fill = vec![0; capacity as usize];
    writer.write_all(&fill).unwrap();
    let mut child = Command::new(exe)
        .env_clear()
        .arg(mode)
        .current_dir(dir)
        .stdin(
            if approval.is_some()
                || matches!(mode, "--changed-file-and-pipe" | "--changed-pair-and-pipe")
            {
                Stdio::piped()
            } else {
                Stdio::null()
            },
        )
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(versions) = approval {
        let context = if mode == "--changed-earlier-versioned" {
            &b"fixture"[..]
        } else {
            &[]
        };
        ds_isolation::FileVersion::write_selection_with_context(
            versions,
            context,
            child.stdin.take().unwrap(),
        )
        .unwrap();
    }
    let mut error = BufReader::new(child.stderr.take().unwrap());
    let mut ready = String::new();
    error.read_line(&mut ready).unwrap();
    assert_eq!(ready, "sealed\n");
    match mode {
        "--changed-earlier-sample" | "--changed-earlier-versioned" => {
            let first = dir.join("selected/fixture");
            let modified = fs::metadata(&first).unwrap().modified().unwrap();
            fs::write(&first, b"synthetic edit").unwrap();
            File::open(first).unwrap().set_modified(modified).unwrap();
        }
        "--changed-prefix-tail" => {
            let file = OpenOptions::new()
                .write(true)
                .open(dir.join("selected/oversized"))
                .unwrap();
            let modified = file.metadata().unwrap().modified().unwrap();
            file.write_all_at(b"tail", 16).unwrap();
            file.set_modified(modified).unwrap();
        }
        "--changed-tree-directory" => {
            fs::write(dir.join("selected/nested/late"), b"new synthetic file").unwrap();
        }
        "--changed-tree-skipped" => {
            fs::write(dir.join("selected/oversized"), b"now small").unwrap();
        }
        "--changed-tree-hardlink" => {
            fs::write(
                dir.join("unselected/fixture"),
                b"changed through another name",
            )
            .unwrap();
        }
        _ => {
            fs::write(&path, b"synthetic edit").unwrap();
            File::open(path)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(60))
                .unwrap();
        }
    }
    out.read_exact(&mut fill).unwrap();
    let mut reply = String::new();
    out.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "resume\n");
    let mut errors = String::new();
    error.read_to_string(&mut errors).unwrap();
    assert!(child.wait().unwrap().success(), "{errors}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_inherited_stdio() {
    use std::{
        fs::{self, File},
        io::Write,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::{fs::DirBuilderExt, process::CommandExt},
        },
        process::{Command, Stdio},
    };
    let exe = std::env::current_exe().unwrap();
    let dir = exe
        .parent()
        .unwrap()
        .join(format!("ds-inherited-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let output = dir.join("report");
    let probe = |input: Stdio, out: Stdio, expected: &str| {
        let result = Command::new(&exe)
            .env_clear()
            .arg(expected)
            .stdin(input)
            .stdout(out)
            .status()
            .unwrap();
        assert!(result.success());
    };
    let file = File::create_new(&output).unwrap();
    probe(
        Stdio::null(),
        file.try_clone().unwrap().into(),
        "--accept-stdio",
    );
    probe(
        Stdio::null(),
        File::open(&output).unwrap().into(),
        "--reject-stdio",
    );
    fs::remove_file(&output).unwrap();
    // procfs marks a detached target with this suffix. A different live file
    // can occupy that exact name. Checking only the path would accept it.
    File::create_new(dir.join("report (deleted)")).unwrap();
    File::create_new(&output).unwrap();
    probe(Stdio::null(), file.into(), "--reject-stdio");
    let socket: OwnedFd = std::os::unix::net::UnixDatagram::unbound().unwrap().into();
    probe(Stdio::null(), socket.into(), "--reject-stdio");
    let mut pipe = [-1; 2];
    // SAFETY: pipe2 initializes two fresh descriptors on success.
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    // SAFETY: both descriptors are fresh and uniquely owned.
    let reader = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
    let writer = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
    probe(
        reader.try_clone().unwrap().into(),
        writer.try_clone().unwrap().into(),
        "--accept-stdio",
    );
    probe(writer.into(), Stdio::null(), "--reject-stdio");
    probe(Stdio::null(), reader.into(), "--reject-stdio");

    let input = File::open(&output).unwrap();
    let inherited: Vec<_> = (0..256).map(|_| input.try_clone().unwrap()).collect();
    for count in [1, inherited.len()] {
        let extras: Vec<_> = inherited[..count].iter().map(AsRawFd::as_raw_fd).collect();
        let mut cmd = Command::new(&exe);
        cmd.env_clear()
            .arg("--reject-stdio")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        // SAFETY: the files stay alive through spawn. The child only queries
        // the slice and calls fcntl on the existing descriptors before exec.
        unsafe {
            cmd.pre_exec(move || {
                for &fd in &extras {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        assert!(cmd.status().unwrap().success());
    }
    for (mode, bytes) in [
        ("--watch-ack", &[1][..]),
        ("--watch-bad-ack", &[2][..]),
        ("--watch-ack-timeout", &[][..]),
        ("--watch-ack-eof", &[][..]),
    ] {
        let mut child = Command::new(&exe)
            .env_clear()
            .arg(mode)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut control = child.stdin.take().unwrap();
        control.write_all(bytes).unwrap();
        if mode == "--watch-ack-eof" {
            drop(control);
            assert!(child.wait().unwrap().success());
        } else {
            assert!(child.wait().unwrap().success());
            drop(control);
        }
    }
    check_local_readers(&exe, &dir);
    assert!(Command::new(&exe)
        .env_clear()
        .arg("--scan-catalog-read-scope")
        .current_dir(&dir)
        .stdin(Stdio::null())
        .status()
        .unwrap()
        .success());
    for mode in ["read", "edit", "copy", "init-key"] {
        assert!(Command::new(&exe)
            .env_clear()
            .args(["--catalog-scope", mode])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
    }
    let parent = File::open(&dir).unwrap();
    let display = std::os::unix::net::UnixListener::bind(format!(
        "/proc/self/fd/{}/wayland-test",
        parent.as_raw_fd()
    ))
    .unwrap();
    assert!(Command::new(&exe)
        .env_clear()
        .arg("--desktop-scope")
        .current_dir(&dir)
        .status()
        .unwrap()
        .success());
    let (mut client, _) = display.accept().unwrap();
    let mut message = Vec::new();
    std::io::Read::read_to_end(&mut client, &mut message).unwrap();
    assert_eq!(message, b"synthetic display message");
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PRESSURE_SAMPLE_BYTES: usize = 16 * 1024 * 1024;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn hold_worker_memory(chunk: usize) {
    let map = |size, prot| {
        // SAFETY: fresh anonymous mappings in the disposable worker only.
        unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                prot,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        }
    };
    let resident = map(PRESSURE_SAMPLE_BYTES, libc::PROT_READ | libc::PROT_WRITE);
    assert_ne!(resident, libc::MAP_FAILED);
    for offset in (0..PRESSURE_SAMPLE_BYTES).step_by(4096) {
        // SAFETY: the offset is inside the live writable mapping.
        unsafe { resident.cast::<u8>().add(offset).write_volatile(1) };
    }
    // Keep the 16 MiB resident and fill the remaining address space without
    // charging those extra pages to the host. The child releases both on exit.
    for _ in 0..(256 * 1024 * 1024 / chunk) {
        if map(chunk, libc::PROT_NONE) == libc::MAP_FAILED {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOMEM)
            );
            return;
        }
    }
    panic!("worker exceeded its address-space limit");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_local_readers(exe: &std::path::Path, dir: &std::path::Path) {
    use std::{
        fs::{self, File},
        io::Write,
        os::unix::fs::DirBuilderExt,
        process::{Command, Stdio},
    };
    for subdir in ["selected", "unselected", "keys", "destination"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join(subdir))
            .unwrap();
    }
    fs::write(dir.join("selected/fixture"), b"synthetic file").unwrap();
    assert!(Command::new(exe)
        .env_clear()
        .arg("--scan-scope")
        .current_dir(dir)
        .status()
        .unwrap()
        .success());
    fs::write(dir.join("selected/second"), b"second").unwrap();
    fs::write(dir.join("selected/oversized"), [b'x'; 32]).unwrap();
    fs::create_dir(dir.join("selected/nested")).unwrap();
    File::create_new(dir.join("unselected/fixture")).unwrap();
    File::create_new(dir.join("keys/fixture")).unwrap();
    for mode in ["--file-scope", "--tree-scope", "--located-file-scope"] {
        assert!(Command::new(exe)
            .env_clear()
            .arg(mode)
            .current_dir(dir)
            .stdin(Stdio::null())
            .status()
            .unwrap()
            .success());
    }
    let pressure_sample = dir.join("selected/pressure");
    File::create_new(&pressure_sample)
        .unwrap()
        .set_len(PRESSURE_SAMPLE_BYTES as u64)
        .unwrap();
    for mode in ["--owned-files", "--owned-files-pressure"] {
        let output = Command::new(exe)
            .env_clear()
            .arg(mode)
            .current_dir(dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success() && output.stdout.is_empty() && output.stderr.is_empty(),
            "{mode}: {output:?}"
        );
    }
    fs::remove_file(pressure_sample).unwrap();
    for mode in [
        "--file-and-pipe-scope",
        "--pair-and-pipe-scope",
        "--bounded-pair-pressure",
        "--bounded-pair-overflow",
    ] {
        let mut child = Command::new(exe)
            .env_clear()
            .arg(mode)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"synthetic pipe")
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
    assert!(Command::new(exe)
        .env_clear()
        .arg("--versioned-selection-supervisor")
        .current_dir(dir)
        .stdin(Stdio::null())
        .status()
        .unwrap()
        .success());
    for mode in [
        "--changed-input",
        "--changed-prefix",
        "--changed-buffer",
        "--changed-pair-buffer",
        "--changed-located-buffer",
        "--changed-file-and-pipe",
        "--changed-pair-and-pipe",
        "--changed-earlier-sample",
        "--changed-tree-directory",
        "--changed-tree-skipped",
    ] {
        check_changed_input(exe, dir, mode, None);
    }
    // Restore the strict fixture before adding metadata-only entries.
    fs::write(dir.join("selected/fixture"), b"synthetic file").unwrap();
    fs::remove_file(dir.join("selected/changed")).unwrap();
    fs::remove_file(dir.join("selected/nested/late")).unwrap();
    fs::write(dir.join("selected/oversized"), [b'x'; 32]).unwrap();
    fs::hard_link(
        dir.join("unselected/fixture"),
        dir.join("selected/hardlink"),
    )
    .unwrap();
    std::os::unix::fs::symlink("../unselected/fixture", dir.join("selected/symlink")).unwrap();
    assert!(Command::new(exe)
        .env_clear()
        .arg("--tree-scope-with-skips")
        .current_dir(dir)
        .stdin(Stdio::null())
        .status()
        .unwrap()
        .success());
    check_changed_input(exe, dir, "--changed-tree-hardlink", None);
}
