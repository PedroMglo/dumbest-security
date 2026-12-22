//! Test only synthetic stdin, never connect a socket.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use std::{
        io::Write,
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    const LARGE: usize = 24 * 1024 + 7;
    let mode = std::env::args().nth(1);
    if let Some(mode) = mode.filter(|m| {
        matches!(
            m.as_str(),
            "--null"
                | "--pipe"
                | "--timeout"
                | "--fixed-window"
                | "--bounded-overflow"
                | "--bounded-exact"
        )
    }) {
        let guard = ds_isolation::OfflineGuard::enter().unwrap();
        if mode == "--null" {
            assert!(guard.restrict_to_snapshot_pipe().is_err());
            return;
        }
        if mode == "--timeout" {
            // SAFETY: single-threaded disposable test, one-second deadline.
            unsafe { libc::alarm(1) };
        }
        let pipe = guard.restrict_to_snapshot_pipe().unwrap();
        if mode == "--bounded-exact" {
            let bytes = pipe.read(LARGE).unwrap();
            assert_eq!(bytes.len(), LARGE);
            assert!(bytes
                .iter()
                .enumerate()
                .all(|(index, &byte)| byte == (index % 251) as u8));
            return;
        }
        if matches!(mode.as_str(), "--fixed-window" | "--bounded-overflow") {
            let tail = if mode == "--fixed-window" {
                let mut bytes = [0; 2];
                assert_eq!(pipe.read_into(&mut bytes), Some(2));
                assert_eq!(bytes, *b"AB");
                &b"CDEF"[..]
            } else {
                assert!(pipe.read(2).is_none());
                &b"DEF"[..]
            };
            let mut raw = [0u8; 4];
            // SAFETY: fd 0 is the authorized pipe. A direct read checks what
            // remains in the kernel rather than any process-local stdin buffer.
            let count = unsafe {
                libc::syscall(
                    libc::SYS_read,
                    libc::c_long::from(libc::STDIN_FILENO),
                    raw.as_mut_ptr(),
                    raw.len(),
                )
            };
            assert_eq!(count as usize, tail.len());
            assert_eq!(&raw[..tail.len()], tail);
            return;
        }
        let mut input = [0u8; 2];
        assert_eq!(pipe.read_into(&mut input), Some(2));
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
            let map = |bytes| {
                libc::mmap(
                    std::ptr::null_mut(),
                    bytes,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            let page = map(4096);
            assert_ne!(page, libc::MAP_FAILED);
            assert_eq!(libc::munmap(page, 4096), 0);
            // Reserve address space only. The existing worker mappings
            // must make this exceed the hard 256 MiB limit.
            assert_eq!(map(256 * 1024 * 1024), libc::MAP_FAILED);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOMEM)
            );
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
    let large: Vec<_> = (0..LARGE).map(|index| (index % 251) as u8).collect();
    for (mode, input) in [
        ("--fixed-window", &b"ABCDEF"[..]),
        ("--bounded-overflow", &b"ABCDEF"[..]),
        ("--bounded-exact", large.as_slice()),
    ] {
        let mut child = command(mode).stdin(Stdio::piped()).spawn().unwrap();
        let mut writer = child.stdin.take();
        writer.as_mut().unwrap().write_all(input).unwrap();
        // An exact-size message needs EOF. The fixed window and the over-limit
        // reader must both stop while the pipe writer remains open.
        if mode == "--bounded-exact" {
            drop(writer.take());
        }
        let result = child.wait_with_output().unwrap();
        drop(writer);
        assert!(
            result.status.success() && result.stdout.is_empty() && result.stderr.is_empty(),
            "{result:?}"
        );
    }
    let mut blocked = command("--timeout").stdin(Stdio::piped()).spawn().unwrap();
    let mut writer = blocked.stdin.take().unwrap();
    writer.write_all(b"o").unwrap();
    let result = blocked.wait_with_output().unwrap();
    drop(writer);
    assert_eq!(result.status.signal(), Some(libc::SIGALRM));
    assert!(result.stdout.is_empty() && result.stderr.is_empty());
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
