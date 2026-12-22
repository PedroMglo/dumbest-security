//! Exercise bounded broker inputs and the Unix connected-stream policy without a server.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use std::{
        fs::File,
        io::Write,
        os::fd::FromRawFd,
        process::{Command, Stdio},
    };

    if let Some(mode) = std::env::args().nth(1) {
        #[cfg(feature = "private-tcp-preview")]
        if mode == "--frame-pressure" {
            check_frame_under_pressure();
            return;
        }
        worker(&mode);
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let command = |mode: &str| {
        let mut command = Command::new(&exe);
        command.env_clear().arg(mode);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    };
    #[cfg(feature = "private-tcp-preview")]
    {
        let result = command("--frame-pressure")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            result.status.success() && result.stdout.is_empty() && result.stderr.is_empty(),
            "{result:?}"
        );
    }
    for mode in ["--no-body", "--no-pipe"] {
        let result = command(mode).stdin(Stdio::null()).output().unwrap();
        assert!(
            result.status.success() && result.stderr.is_empty(),
            "{result:?}"
        );
        if result.stdout == b"outer sandbox denied sendto\n" {
            println!(
                "Outer sandbox denied sendto. Exercised the Unix stream with descriptor writes."
            );
        } else {
            assert!(result.stdout.is_empty());
        }
    }
    let mut pipe = [-1; 2];
    // SAFETY: space for the two descriptors returned by pipe2.
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    // SAFETY: both descriptors are fresh and owned by this test.
    let (reader, writer) = unsafe { (File::from_raw_fd(pipe[0]), File::from_raw_fd(pipe[1])) };
    let result = command("--wrong-direction")
        .stdin(Stdio::from(writer))
        .output()
        .unwrap();
    drop(reader);
    assert!(
        result.status.success() && result.stderr.is_empty(),
        "{result:?}"
    );

    for (mode, body) in [("--exact", &b"test"[..]), ("--overflow", &b"test123"[..])] {
        let mut child = command(mode).stdin(Stdio::piped()).spawn().unwrap();
        let mut writer = child.stdin.take();
        writer.as_mut().unwrap().write_all(body).unwrap();
        if mode == "--exact" {
            drop(writer.take());
        }
        let result = child.wait_with_output().unwrap();
        drop(writer);
        assert!(
            result.status.success() && result.stderr.is_empty(),
            "{result:?}"
        );
    }
}

#[cfg(all(
    feature = "private-tcp-preview",
    target_os = "linux",
    target_arch = "x86_64"
))]
fn check_frame_under_pressure() {
    use ds_domain::identity_lineage::snapshot::comparison::MAX_BYTES;
    use std::io::{self, Read};

    // SAFETY: lower resource limits in this disposable child and reserve
    // virtual address space without touching any of its pages.
    unsafe {
        let mut limit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_AS, &mut limit), 0);
        limit.rlim_cur = limit.rlim_cur.min(64 * 1024 * 1024);
        assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &limit), 0);
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_CORE, &no_core), 0);
        while libc::mmap(
            std::ptr::null_mut(),
            1024 * 1024,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        ) != libc::MAP_FAILED
        {}
    }
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOMEM)
    );
    assert!(Vec::<u8>::new().try_reserve_exact(MAX_BYTES).is_err());

    let frame = b"DSPGTCP\x01"
        .as_slice()
        .chain(io::Cursor::new(1u32.to_be_bytes()))
        .chain(io::Cursor::new(1u16.to_be_bytes()))
        .chain(io::Cursor::new((MAX_BYTES as u32).to_be_bytes()))
        .chain(io::repeat(0).take(MAX_BYTES as u64 + 2));
    assert!(ds_pg_store::private_frame::read(frame, MAX_BYTES).is_none());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn worker(mode: &str) {
    use ds_isolation::{GuardError, PostgresInput};
    use std::{
        io,
        os::{fd::AsRawFd, unix::net::UnixStream},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let limit = if mode == "--no-body" { 0 } else { 4 };
    let input = PostgresInput::check(limit);
    if matches!(mode, "--no-pipe" | "--wrong-direction") {
        assert!(matches!(input, Err(GuardError::StartupDescriptors)));
        return;
    }
    let (sender, receiver) = UnixStream::pair().unwrap();
    sender.set_nonblocking(true).unwrap();
    receiver.set_nonblocking(true).unwrap();
    let fd = sender.as_raw_fd();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    let (mut sender, mut receiver) = {
        let _entered = rt.enter();
        (
            tokio::net::UnixStream::from_std(sender).unwrap(),
            tokio::net::UnixStream::from_std(receiver).unwrap(),
        )
    };
    // The pair is anonymous and both ends belong to this synthetic process.
    // These zero-byte calls supply no external destination.
    let send_empty = |flags, address_len| unsafe {
        libc::sendto(
            fd,
            std::ptr::null(),
            0,
            flags,
            std::ptr::null(),
            address_len,
        )
    };
    let can_send = match send_empty(0, 0) {
        0 => true,
        -1 if io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) => false,
        result => panic!(
            "unexpected sendto result {result}: {}",
            io::Error::last_os_error()
        ),
    };
    if mode == "--no-body" && !can_send {
        println!("outer sandbox denied sendto");
    }
    // SAFETY: startup of a single-threaded disposable test. In the actual
    // broker the Unix bootstrap filter already sets no-new-privileges.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        libc::alarm(3);
    }
    let input = input.unwrap().seal().unwrap();
    for (flags, length) in [(0, 1), (libc::MSG_FASTOPEN, 0)] {
        assert_eq!(send_empty(flags, length), -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    }
    let body = input.read();
    match mode {
        "--exact" => assert_eq!(body.unwrap().as_ref(), b"test"),
        "--no-body" => assert!(body.unwrap().as_ref().is_empty()),
        "--overflow" => {
            assert!(body.is_none());
            let mut tail = [0; 2];
            // SAFETY: fd 0 is the authorized pipe and the destination has room
            // for both unread synthetic bytes.
            let count = unsafe {
                libc::syscall(
                    libc::SYS_read,
                    libc::c_long::from(libc::STDIN_FILENO),
                    tail.as_mut_ptr(),
                    tail.len(),
                )
            };
            assert_eq!(count, 2);
            assert_eq!(tail, *b"23");
        }
        _ => unreachable!(),
    }
    rt.block_on(async {
        if can_send {
            assert_eq!(send_empty(0, 0), 0);
            sender.write_all(b"ok").await.unwrap();
        } else {
            // SAFETY: the connected, writable fixture descriptor remains
            // owned by sender and both initialized bytes are live.
            assert_eq!(unsafe { libc::write(fd, b"ok".as_ptr().cast(), 2) }, 2);
        }
        let mut output = [0; 2];
        receiver.read_exact(&mut output).await.unwrap();
        assert_eq!(output, *b"ok");
    });
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
