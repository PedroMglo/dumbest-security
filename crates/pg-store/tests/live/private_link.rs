use super::{administer, provision_database, round_trip, tun, Target};
use crate::{loopback::Loopback, veth};
use data_encoding::BASE64;
use std::{
    env,
    io::{self, BufRead, BufReader, Write},
    os::{fd::RawFd, unix::net::UnixDatagram},
    process::Stdio,
};

pub(super) const CLIENT_IF: &str = "pgclient0";
const SERVER_IF: &str = "pgserver0";

pub(super) fn supervise(network: &Loopback, target: Target) {
    let bin = env::var_os("DS_PG_BIN").unwrap();
    let mut command = veth::peer_command(network, "--tls-server");
    command
        .env("DS_PG_BIN", bin)
        .arg(target.name())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let (local_wire, remote_wire) = if matches!(target, Target::Overlay) {
        let (local, remote) = UnixDatagram::pair().unwrap();
        tun::pass_wire(&mut command, &remote);
        (Some(local), Some(remote))
    } else {
        veth::require_driver();
        (None, None)
    };
    let mut server = command.spawn().unwrap();
    drop(remote_wire);
    let mut writer = server.stdin.take().unwrap();
    let mut replies = BufReader::new(server.stdout.take().unwrap()).lines();
    assert_eq!(replies.next().unwrap().unwrap(), "namespace");

    let (source, peer) = target.addresses();
    let _relay = if let Some(wire) = local_wire {
        Some(tun::Relay::attach(network, CLIENT_IF, source, peer, wire))
    } else {
        veth::link(network, CLIENT_IF, SERVER_IF, &server);
        veth::address(network, CLIENT_IF, &format!("{source}/24"));
        None
    };
    writeln!(writer, "link ready").unwrap();
    let encoded = replies.next().unwrap().unwrap();
    let ca = BASE64.decode(encoded.as_bytes()).unwrap();
    round_trip(target, &ca, |step| {
        writeln!(writer, "{step}").unwrap();
        assert_eq!(replies.next().unwrap().unwrap(), "applied");
    });
    writeln!(writer, "stop").unwrap();
    assert!(server.wait().unwrap().success());
    assert!(replies.next().is_none());
}

pub(super) fn serve(client_namespace: u64, target: Target, wire: Option<RawFd>) {
    assert!(matches!(target, Target::Lan | Target::Overlay));
    assert_eq!(wire.is_some(), matches!(target, Target::Overlay));
    let network = Loopback::bring_up(client_namespace);
    veth::enable_peer(&network);
    let wire = wire.map(|fd| tun::take_wire(&network, fd));
    println!("namespace");
    let mut commands = io::stdin().lock().lines();
    assert_eq!(commands.next().unwrap().unwrap(), "link ready");

    let (source, peer) = target.addresses();
    let _relay = if let Some(wire) = wire {
        Some(tun::Relay::attach(&network, SERVER_IF, peer, source, wire))
    } else {
        veth::address(&network, SERVER_IF, &format!("{peer}/24"));
        None
    };
    let (mut pg, ca) = provision_database(target);
    println!("{}", BASE64.encode(&ca));
    for step in commands {
        let step = step.unwrap();
        if step == "stop" {
            assert!(pg.stop());
            return;
        }
        administer(&pg, &step);
        println!("applied");
    }
    panic!("the client fixture closed without stopping PostgreSQL");
}
