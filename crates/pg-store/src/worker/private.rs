use super::{database_policy, execute, runtime, sealed, Request};
use ds_isolation::postgres_connect::{
    check_broker_launcher, require_broker_pipes, PrivateEndpoint, PrivateTcpConnection,
};
use ds_pg_store::{private_frame, private_tls::PrivateTls};
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io,
    mem::ManuallyDrop,
    net::Ipv4Addr,
    os::{fd::FromRawFd, unix::fs::MetadataExt},
    path::Path,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

const PRODUCE_FRAME: &str = "__private-tcp-frame";

struct PrivateRequest {
    source: Ipv4Addr,
    peer: Ipv4Addr,
    endpoint: PrivateEndpoint,
    identity: String,
    database: String,
    operation: Request,
}

impl PrivateRequest {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let command = args.next()?;
        let source = args.next()?.to_str()?.parse().ok()?;
        let peer = args.next()?.to_str()?.parse().ok()?;
        let port = args.next()?.to_str()?.parse().ok()?;
        let interface = args.next()?;
        let identity = args.next()?.into_string().ok()?;
        let database = args.next()?.into_string().ok()?;
        ds_pg_store::session_config(&database)?;
        let operation = Request::parse(command.to_str()?, args.next().as_deref())?;
        if args.next().is_some() {
            return None;
        }
        let endpoint = PrivateEndpoint::new(source, peer, port, interface.to_str()?)?;
        Some(Self {
            source,
            peer,
            endpoint,
            identity,
            database,
            operation,
        })
    }
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> Option<serde_json::Value> {
    let PrivateRequest {
        source,
        peer,
        endpoint,
        identity,
        database,
        operation,
    } = PrivateRequest::parse(args)?;
    let guard = PrivateTcpConnection::prepare_broker(&endpoint).ok()?;
    let rt = runtime()?;
    if !sealed() {
        return None;
    }
    // SAFETY: the isolated, single-threaded broker checked fd 0 as its
    // readable anonymous pipe. Only this File owns it and it closes on return.
    let input = unsafe { File::from_raw_fd(libc::STDIN_FILENO) };
    let frame = private_frame::read(input, operation.input_limit())?;
    let tls = PrivateTls::new(&identity, &frame.ca).ok()?;
    let password = frame.password;
    execute(&rt, operation, frame.projection, || {
        let stream = guard.connect().ok()?;
        let stream = {
            let _entered = rt.enter();
            tokio::net::TcpStream::from_std(stream).ok()?
        };
        let (client, connection) = rt
            .block_on(tls.connect_on(stream, &database, &password))
            .ok()?;
        drop(password);
        rt.spawn(async move {
            let _ = connection.await;
        });
        let source = source.to_string();
        let peer = peer.to_string();
        rt.block_on(database_policy::preflight(
            &client,
            &database,
            Some((&source, &peer)),
        ))?;
        Some(client)
    })
}

/// Dispatch commands whose worker already writes the response to its own pipe.
pub(crate) fn dispatch() -> Option<bool> {
    let mut args = env::args_os().skip(1);
    let action = args.next()?;
    match action.to_str()? {
        "private-tcp-files" => Some(
            args.next()
                .is_some_and(|directory| launch(Path::new(&directory), args.collect()).is_some()),
        ),
        PRODUCE_FRAME => Some(args.next().is_some_and(|directory| {
            let Some(request) = PrivateRequest::parse(args) else {
                return false;
            };
            produce(Path::new(&directory), request.operation.input_limit()).is_some()
        })),
        _ => None,
    }
}

fn launch(directory: &Path, args: Vec<OsString>) -> Option<()> {
    if !directory.is_absolute() {
        return None;
    }
    let request = PrivateRequest::parse(args.iter().cloned())?;
    check_broker_launcher().ok()?;
    // Discovery emits its bounded snapshot after traversal. Delay startup
    // of both workers so their hard deadlines apply to submission only.
    wait_for_input(request.operation.input_limit() != 0)?;

    let mut broker = Command::new("/proc/self/exe")
        .env_clear()
        .arg("private-tcp")
        .args(&args)
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let Some(writer) = broker.stdin.take() else {
        let _ = broker.wait();
        return None;
    };
    let source = Command::new("/proc/self/exe")
        .env_clear()
        .arg(PRODUCE_FRAME)
        .arg(directory)
        .args(&args)
        .stdout(Stdio::from(writer))
        .stderr(Stdio::null())
        .spawn();
    if let Ok(mut child) = source {
        let _ = child.wait();
    }
    // A broker success proves it received the whole frame and committed its
    // transaction, even if the producer was interrupted during process exit.
    broker.wait().ok()?.success().then_some(())
}

fn wait_for_input(projection_required: bool) -> Option<()> {
    let mut input = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: poll writes only the initialized pollfd. The coordinator
        // waits for readiness without reading scanner or credential data.
        let count = unsafe { libc::poll(&mut input, 1, -1) };
        if count == 1 {
            if input.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return None;
            }
            return if input.revents & libc::POLLIN != 0 {
                projection_required.then_some(())
            } else {
                (!projection_required && input.revents & libc::POLLHUP != 0).then_some(())
            };
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
    }
}

fn produce(directory: &Path, cap: usize) -> Option<()> {
    require_broker_parent()?;
    require_broker_pipes().ok()?;
    let guard = ds_isolation::OfflineGuard::enter().ok()?;
    let inputs = guard
        .restrict_to_private_files_and_pipe(
            directory,
            [
                ("ca.der", private_frame::MAX_CA_BYTES),
                ("password", private_frame::MAX_PASSWORD_BYTES),
            ],
        )
        .ok()?;
    let mut ca = zeroed(private_frame::MAX_CA_BYTES + 1)?;
    let mut password = Zeroizing::new(zeroed(private_frame::MAX_PASSWORD_BYTES + 1)?);
    let ([ca_len, password_len], projection) =
        inputs.read_files_and_bounded_pipe([&mut ca, &mut password], cap)?;
    if cap != 0 && projection.is_empty() {
        return None;
    }
    // SAFETY: fd 1 is the checked write-only anonymous pipe. Use unbuffered
    // writes and leave the descriptor to the kernel at process exit.
    let mut output = ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDOUT_FILENO) });
    private_frame::write(
        &mut *output,
        &ca[..ca_len],
        &password[..password_len],
        &projection,
    )
    .ok()
}

fn zeroed(size: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).ok()?;
    bytes.resize(size, 0);
    Some(bytes)
}

fn require_broker_parent() -> Option<()> {
    // SAFETY: getppid has no arguments. Recheck it after comparing the
    // executable inodes so an orphaned producer cannot admit a new parent.
    let parent = unsafe { libc::getppid() };
    let launcher = fs::metadata(format!("/proc/{parent}/exe")).ok()?;
    let own = fs::metadata("/proc/self/exe").ok()?;
    let current = unsafe { libc::getppid() };
    (current == parent && (launcher.dev(), launcher.ino()) == (own.dev(), own.ino())).then_some(())
}
