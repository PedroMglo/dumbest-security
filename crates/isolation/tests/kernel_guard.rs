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
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    }
    let mut pair = [-1; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) };
    if rc == 0 {
        unsafe { libc::close(pair[0]); libc::close(pair[1]); }
        panic!("socketpair unexpectedly allowed");
    }
    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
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
        assert!(OfflineGuard::enter().is_err(), "guard accepted inherited socket");
    }
    let _guard = OfflineGuard::enter().expect("mandatory isolation must be available");
    probe();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--child").status().unwrap();
    assert!(child.success(), "child lost network guard");
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
