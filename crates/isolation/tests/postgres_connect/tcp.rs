//! Live loopback checks in a disposable user and network namespace.
use crate::loopback::{supervisor_command, Loopback};
use ds_isolation::postgres_connect::{ConnectError, PrivateTcpConnection};
use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener},
    num::NonZeroU16,
    process::{Command, Output, Stdio},
    ptr,
};

pub fn run_if_requested() {
    if env::var_os("DS_PG_TCP_NAMESPACE_TEST").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    let result = supervisor_command("--tcp-supervisor").output().unwrap();
    assert_success(result);
    println!("isolated TCP: selected peer reached, alternate peer idle, interface-down connection refused");
}

pub fn dispatch() -> bool {
    let mut args = env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--tcp-supervisor") => {
            let original = args.next().unwrap();
            assert!(args.next().is_none());
            supervise(original.to_str().unwrap().parse().unwrap());
        }
        Some("--tcp-worker") => {
            let port = args.next().unwrap();
            let mode = args.next().unwrap();
            assert!(args.next().is_none());
            worker(
                port.to_str().unwrap().parse().unwrap(),
                mode.to_str().unwrap(),
            );
        }
        _ => return false,
    }
    true
}

fn supervise(host_namespace: u64) {
    let loopback = Loopback::bring_up(host_namespace);
    let selected = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = selected.local_addr().unwrap().port();
    let other_ip = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), port)).unwrap();
    for listener in [&selected, &other_ip] {
        listener.set_nonblocking(true).unwrap();
    }
    let worker = |mode: &str| {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .env_clear()
            .arg("--tcp-worker")
            .arg(port.to_string())
            .arg(mode);
        command
    };
    assert_success(worker("available").stdin(Stdio::null()).output().unwrap());
    let (mut stream, _) = selected.accept().unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"synthetic TCP acknowledgement");
    assert_idle(&selected);
    assert_idle(&other_ip);

    let mut child = worker("after-interface-down")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut ready)
        .unwrap();
    if ready != "sealed\n" {
        let output = child.wait_with_output().unwrap();
        panic!(
            "TCP worker failed before the route change: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    loopback.set_up(false);
    child.stdin.take().unwrap().write_all(b"g").unwrap();
    assert_success(child.wait_with_output().unwrap());
    assert_success(
        worker("already-down")
            .stdin(Stdio::null())
            .output()
            .unwrap(),
    );
    assert_idle(&selected);
    assert_idle(&other_ip);
}

fn assert_idle(listener: &TcpListener) {
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

fn assert_success(result: Output) {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn refused(result: libc::c_int) {
    assert_eq!(result, -1);
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
}

fn worker(port: NonZeroU16, mode: &str) {
    let connector = PrivateTcpConnection::prepare(port);
    if mode == "already-down" {
        assert!(connector.is_err());
        return;
    }
    let connector =
        connector.expect("prepare an unprivileged, interface-bound loopback connection");
    let (fd, address, length) = connector.probe_arguments();
    // SAFETY: the connector owns an initialized sockaddr_in until process exit.
    let copied = unsafe { ptr::read(address.cast::<libc::sockaddr_in>()) };
    let other = libc::sockaddr_in {
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes([127, 0, 0, 2]),
        },
        ..copied
    };
    let other = ptr::from_ref(&other).cast();
    // SAFETY: all probes are limited to descriptors and loopback addresses
    // belonging to this disposable test namespace.
    unsafe {
        refused(libc::connect(fd, ptr::from_ref(&copied).cast(), length));
        refused(libc::connect(fd, other, length));
        refused(libc::connect(fd, address, length - 1));
        refused(libc::connect(2, address, length));
        refused(libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0));
        refused(libc::dup(fd));
        // Linux x86_64 SO_BINDTOIFINDEX. Zero would clear the device binding.
        refused(libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            62,
            ptr::from_ref(&0i32).cast(),
            size_of::<i32>() as libc::socklen_t,
        ));
        refused(libc::sendto(fd, ptr::null(), 0, libc::MSG_FASTOPEN, other, length) as libc::c_int);
    }
    if mode == "after-interface-down" {
        let mut stdout = io::stdout().lock();
        stdout.write_all(b"sealed\n").unwrap();
        stdout.flush().unwrap();
        let mut go = [0];
        io::stdin().read_exact(&mut go).unwrap();
        assert_eq!(&go, b"g");
        let failure = connector.connect().unwrap_err();
        assert!(
            matches!(failure, ConnectError::Socket(ref error) if matches!(error.raw_os_error(), Some(libc::ENETUNREACH | libc::ENETDOWN | libc::EHOSTUNREACH))),
            "{failure:?}"
        );
        // SAFETY: the sealed address still exists after the failed socket is closed.
        refused(unsafe { libc::connect(fd, address, length) });
    } else {
        assert_eq!(mode, "available");
        let mut stream = connector
            .connect()
            .expect("connect to the selected loopback listener");
        // SAFETY: the same open stream and sealed address still exist.
        refused(unsafe { libc::connect(fd, address, length) });
        stream.write_all(b"synthetic TCP acknowledgement").unwrap();
    }
}
