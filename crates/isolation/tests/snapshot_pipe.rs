//! Test only synthetic stdin, never connect a socket.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use std::{
        io::{Read, Write},
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    let mode = std::env::args().nth(1);
    if let Some(mode) = mode.filter(|m| matches!(m.as_str(), "--null" | "--pipe" | "--timeout")) {
        let guard = ds_isolation::OfflineGuard::enter().unwrap();
        if mode == "--null" {
            assert!(guard.restrict_to_snapshot_pipe().is_err());
            return;
        }
        if mode == "--timeout" {
            // SAFETY: single-threaded disposable test, one-second deadline.
            unsafe { libc::alarm(1) };
        }
        guard.restrict_to_snapshot_pipe().unwrap();
        let mut input = [0u8; 2];
        std::io::stdin().read_exact(&mut input).unwrap();
        assert_eq!(&input, b"ok");
        let denied = || {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            )
        };
        assert_eq!(
            std::fs::File::open(".").unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        // SAFETY: dedicated test process, zero-byte operations and non-fixed
        // mappings. All pointers refer to initialized buffers or are null.
        unsafe {
            assert_eq!(libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0), -1);
            denied();
            assert_eq!(libc::dup(0), -1);
            denied();
            for fd in [1, 2] {
                assert_eq!(libc::read(fd, input.as_mut_ptr().cast(), 0), -1);
                denied();
            }
            assert_eq!(libc::write(0, input.as_ptr().cast(), 0), -1);
            denied();
            for (prot, flags, fd) in [
                (libc::PROT_READ, libc::MAP_PRIVATE, 0),
                (libc::PROT_EXEC, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1),
                (libc::PROT_READ, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1),
            ] {
                assert_eq!(
                    libc::mmap(std::ptr::null_mut(), 4096, prot, flags, fd, 0),
                    libc::MAP_FAILED
                );
                denied();
            }
        }
        std::io::stdout().write_all(b"accepted\n").unwrap();
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let command = |mode: &str| {
        let mut cmd = Command::new(&exe);
        cmd.env_clear()
            .arg(mode)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    };
    assert!(command("--null")
        .stdin(Stdio::null())
        .status()
        .unwrap()
        .success());
    let mut child = command("--pipe").stdin(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"ok").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success() && result.stderr.is_empty());
    assert_eq!(result.stdout, b"accepted\n");
    let mut blocked = command("--timeout").stdin(Stdio::piped()).spawn().unwrap();
    let writer = blocked.stdin.take().unwrap();
    let result = blocked.wait_with_output().unwrap();
    drop(writer);
    assert_eq!(result.status.signal(), Some(libc::SIGALRM));
    assert!(result.stdout.is_empty() && result.stderr.is_empty());
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
