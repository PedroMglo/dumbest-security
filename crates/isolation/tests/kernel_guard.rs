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
    let _guard = OfflineGuard::enter().expect("mandatory isolation must be available");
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
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
