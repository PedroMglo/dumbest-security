//! Disposable veth routes. Network changes belong to the fixture supervisors.
use crate::{
    loopback::{supervisor_command, Loopback},
    veth::{self, ip},
};
use ds_isolation::postgres_connect::{PrivateEndpoint, PrivateTcpConnection};
use ds_isolation::GuardError;
use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    num::NonZeroU16,
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
    time::Duration,
};

const LAN_SOURCE: &str = "10.150.1.1";
const LAN_PEER: &str = "10.150.1.2";
const OVERLAY_SOURCE: &str = "100.97.1.1";
const OVERLAY_PEER: &str = "100.97.1.2";
const GATEWAY: &str = "10.150.1.254";

pub fn run_if_requested() {
    if env::var("DS_PG_PRIVATE_ROUTE_TEST").as_deref() != Ok("1") {
        return;
    }
    veth::require_driver();
    let result = supervisor_command("--private-route-supervisor")
        .output()
        .unwrap();
    assert_success(result);
    println!(
        "private IPv4: LAN and overlay-range peers reached, no alternate interface or gateway used"
    );
}

pub fn dispatch() -> bool {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("--private-route-supervisor") => supervise(args.next().unwrap().parse().unwrap()),
        Some("--private-route-peer") => peer(args.next().unwrap().parse().unwrap()),
        Some("--private-route-worker") => worker(args.by_ref()),
        _ => return false,
    }
    assert!(args.next().is_none());
    true
}

fn assert_success(result: Output) -> Output {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn resolved_neighbor(network: &Loopback, address: &str, interface: &str) -> bool {
    let result = ip(
        network,
        &["neighbor", "show", "to", address, "dev", interface],
    );
    String::from_utf8(result.stdout)
        .unwrap()
        .split_ascii_whitespace()
        .any(|field| field == "lladdr")
}

struct Peer {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Peer {
    fn start(network: &Loopback) -> Self {
        let mut child = veth::peer_command(network, "--private-route-peer")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut peer = Self {
            child,
            input,
            output,
        };
        assert_eq!(peer.reply(), "namespace\n");
        peer
    }

    fn reply(&mut self) -> String {
        let mut reply = String::new();
        self.output.read_line(&mut reply).unwrap();
        reply
    }

    fn command(&mut self, command: &str) -> String {
        writeln!(self.input, "{command}").unwrap();
        self.reply()
    }
}

fn supervise(host_namespace: u64) {
    veth::require_driver();
    let network = Loopback::bring_up(host_namespace);
    let mut server = Peer::start(&network);
    for (client, remote, address) in [
        ("lan0", "lan1", LAN_SOURCE),
        ("overlay0", "overlay1", OVERLAY_SOURCE),
    ] {
        veth::link(&network, client, remote, &server.child);
        veth::address(&network, client, &format!("{address}/32"));
    }
    ip(
        &network,
        &[
            "route",
            "add",
            &format!("{OVERLAY_PEER}/32"),
            "dev",
            "overlay0",
            "src",
            OVERLAY_SOURCE,
        ],
    );
    let target = format!("{LAN_PEER}/32");
    let direct = || {
        ip(
            &network,
            &[
                "route", "replace", &target, "dev", "lan0", "src", LAN_SOURCE,
            ],
        )
    };
    let alternate = || {
        ip(
            &network,
            &[
                "route",
                "replace",
                &target,
                "dev",
                "overlay0",
                "src",
                OVERLAY_SOURCE,
            ],
        );
    };
    let gateway = || {
        ip(
            &network,
            &[
                "route", "replace", &target, "via", GATEWAY, "dev", "lan0", "onlink", "src",
                LAN_SOURCE,
            ],
        );
    };
    direct();
    let port: u16 = server.command("links").trim().parse().unwrap();
    let launch = |mode: &str, interface: &str, source: &str, destination: &str| {
        let mut cmd = Command::new(env::current_exe().unwrap());
        cmd.env_clear().args([
            "--private-route-worker",
            mode,
            interface,
            source,
            destination,
            &port.to_string(),
        ]);
        cmd
    };
    assert_success(
        launch("connect", "lan0", LAN_SOURCE, LAN_PEER)
            .stdin(Stdio::null())
            .output()
            .unwrap(),
    );
    assert_eq!(server.command("lan"), "accepted\n");
    assert_success(
        launch("connect", "overlay0", OVERLAY_SOURCE, OVERLAY_PEER)
            .stdin(Stdio::null())
            .output()
            .unwrap(),
    );
    assert_eq!(server.command("overlay"), "accepted\n");
    assert_success(
        launch("refuse-interface", "overlay0", LAN_SOURCE, LAN_PEER)
            .stdin(Stdio::null())
            .output()
            .unwrap(),
    );

    for (change, claim, next_hop, via) in [
        (&alternate as &dyn Fn(), "alternate", LAN_PEER, "overlay0"),
        (&gateway, "gateway", GATEWAY, "lan0"),
    ] {
        direct();
        ip(&network, &["neighbor", "flush", "dev", "lan0"]);
        assert!(!resolved_neighbor(&network, next_hop, via));
        let mut child = launch("keep-bound-interface", "lan0", LAN_SOURCE, LAN_PEER)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "sealed\n");
        change();
        child.stdin.take().unwrap().write_all(b"g").unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(server.command("lan"), "accepted\n");
        assert!(resolved_neighbor(&network, LAN_PEER, "lan0"));
        assert!(!resolved_neighbor(&network, next_hop, via));
        assert_eq!(server.command("idle"), "idle\n");
        assert_success(
            launch("refuse-route", "lan0", LAN_SOURCE, LAN_PEER)
                .stdin(Stdio::null())
                .output()
                .unwrap(),
        );

        // Verify that the alternate path resolves for the unrestricted control
        // client inside the same namespace.
        let address = SocketAddr::new(LAN_PEER.parse().unwrap(), port);
        let mut probe = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
        probe.write_all(b"control").unwrap();
        drop(probe);
        assert_eq!(server.command(claim), "accepted\n");
        assert!(resolved_neighbor(&network, next_hop, via));
        assert_eq!(server.command("idle"), "idle\n");
    }
    assert_eq!(server.command("quit"), "done\n");
    assert!(server.child.wait().unwrap().success());
}

fn peer(client_namespace: u64) {
    let network = Loopback::bring_up(client_namespace);
    veth::enable_peer(&network);
    println!("namespace");
    let mut commands = io::stdin().lock().lines();
    assert_eq!(commands.next().unwrap().unwrap(), "links");
    for (name, address) in [("lan1", LAN_PEER), ("overlay1", OVERLAY_PEER)] {
        veth::address(&network, name, &format!("{address}/24"));
    }
    ip(
        &network,
        &["address", "add", &format!("{GATEWAY}/32"), "dev", "lan1"],
    );
    let lan = TcpListener::bind((LAN_PEER, 0)).unwrap();
    let port = lan.local_addr().unwrap().port();
    let overlay = TcpListener::bind((OVERLAY_PEER, port)).unwrap();
    for listener in [&lan, &overlay] {
        listener.set_nonblocking(true).unwrap();
    }
    println!("{port}");
    for command in commands {
        let command = command.unwrap();
        let (listener, source, expected) = match command.as_str() {
            "lan" => (&lan, LAN_SOURCE, b"confined".as_slice()),
            "overlay" => (&overlay, OVERLAY_SOURCE, b"confined".as_slice()),
            "alternate" => (&lan, OVERLAY_SOURCE, b"control".as_slice()),
            "gateway" => (&lan, LAN_SOURCE, b"control".as_slice()),
            "idle" => {
                for listener in [&lan, &overlay] {
                    assert_eq!(
                        listener.accept().unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                }
                println!("idle");
                continue;
            }
            "quit" => {
                println!("done");
                return;
            }
            _ => panic!("unknown fixture step"),
        };
        let (mut stream, sender) = listener.accept().unwrap();
        assert_eq!(sender.ip(), source.parse::<Ipv4Addr>().unwrap());
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut body = Vec::new();
        stream.read_to_end(&mut body).unwrap();
        assert_eq!(body, expected);
        println!("accepted");
    }
}

fn worker(mut args: impl Iterator<Item = String>) {
    let mode = args.next().unwrap();
    let interface = args.next().unwrap();
    let source = args.next().unwrap().parse().unwrap();
    let destination = args.next().unwrap().parse().unwrap();
    let port = args.next().unwrap().parse::<NonZeroU16>().unwrap();
    let endpoint = PrivateEndpoint::new(source, destination, port, &interface).unwrap();
    let prepared = PrivateTcpConnection::prepare_private(&endpoint);
    if mode == "refuse-route" {
        assert!(matches!(prepared, Err(GuardError::MountPolicy)));
        return;
    }
    if mode == "refuse-interface" {
        assert!(matches!(prepared, Err(GuardError::FilterUnavailable)));
        return;
    }
    let tcp = prepared.expect("verify and bind the selected direct route");
    let (fd, address, length) = tcp.probe_arguments();
    if mode == "keep-bound-interface" {
        let mut stdout = io::stdout().lock();
        stdout.write_all(b"sealed\n").unwrap();
        stdout.flush().unwrap();
        let mut command = [0];
        io::stdin().read_exact(&mut command).unwrap();
        assert_eq!(&command, b"g");
    } else {
        assert_eq!(mode, "connect");
    }
    let mut stream = tcp.connect().unwrap();
    stream.write_all(b"confined").unwrap();
    // SAFETY: these are the original probe arguments for the sealed fixture socket.
    assert_eq!(unsafe { libc::connect(fd, address, length) }, -1);
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
}
