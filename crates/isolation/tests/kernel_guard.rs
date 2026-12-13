// Standalone test executable (no harness threads), synthetic probes only.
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
    if std::env::args().any(|x| x == "--child") {
        probe();
        return;
    }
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
    assert!(OfflineGuard::enter().is_err());
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
