//! A point-to-point IPv4 link carried only between two fixture namespaces.
use crate::{loopback::Loopback, veth};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{fs::OpenOptionsExt, net::UnixDatagram, process::CommandExt},
    },
    path::Path,
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
};

pub(super) fn require_driver() {
    assert!(
        Path::new("/sys/module/tun").is_dir() && Path::new("/dev/net/tun").exists(),
        "the isolated overlay fixture requires a preloaded TUN driver and /dev/net/tun"
    );
}

pub(super) fn pass_wire(command: &mut Command, wire: &UnixDatagram) {
    let fd = wire.as_raw_fd();
    command.arg(fd.to_string());
    // SAFETY: the freshly created fixture socket remains owned by the caller
    // until spawn returns. Only its descriptor is inherited by the fixture.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Adopt the verified fixture's inherited end of the anonymous socket pair.
pub(super) fn take_wire(network: &Loopback, fd: RawFd) -> UnixDatagram {
    network.assert_current();
    assert!(fd > 2);
    // SAFETY: the supervisor passed the fresh socket pair descriptor as a
    // dedicated argument. The child restores close-on-exec before subprocesses.
    let wire = unsafe { UnixDatagram::from_raw_fd(fd) };
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
        0
    );
    wire
}

pub(super) struct Relay {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Relay {
    pub(super) fn attach(
        network: &Loopback,
        interface: &str,
        address: Ipv4Addr,
        peer: Ipv4Addr,
        wire: UnixDatagram,
    ) -> Self {
        network.assert_current();
        require_driver();
        wire.set_nonblocking(true).unwrap();
        let tun = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .unwrap();
        assert!(interface.len() < libc::IFNAMSIZ);
        // SAFETY: a zeroed ifreq has room for the name and initialized flags.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (out, byte) in request.ifr_name.iter_mut().zip(interface.bytes()) {
            *out = byte as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        assert_eq!(
            unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut request) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        veth::address(network, interface, &format!("{address}/32"));
        veth::ip(
            network,
            &[
                "route",
                "add",
                &format!("{peer}/32"),
                "dev",
                interface,
                "src",
                &address.to_string(),
            ],
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = thread::spawn(move || relay(tun, wire, address, peer, &stopping));
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.thread.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap().unwrap();
        }
    }
}

fn relay(
    mut tun: File,
    wire: UnixDatagram,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut descriptors = [
        libc::pollfd {
            fd: tun.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wire.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let mut packet = [0; 2048];
    while !stop.load(Ordering::Relaxed) {
        // SAFETY: poll writes only the initialized pollfd array.
        if unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                50,
            )
        } < 0
        {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if descriptors[0].revents & libc::POLLIN != 0 {
            let length = tun.read(&mut packet)?;
            if between(&packet[..length], local, peer) {
                match wire.send(&packet[..length]) {
                    Ok(_) => (),
                    // The fixture uses TCP, which retransmits a dropped packet.
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                    Err(error) => return Err(error),
                }
            }
        }
        if descriptors[1].revents & libc::POLLIN != 0 {
            let length = wire.recv(&mut packet)?;
            if between(&packet[..length], peer, local) {
                match tun.write(&packet[..length]) {
                    Ok(count) if count == length => (),
                    Ok(_) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}

fn between(packet: &[u8], source: Ipv4Addr, destination: Ipv4Addr) -> bool {
    packet.len() >= 20
        && packet[0] >> 4 == 4
        && packet[12..16] == source.octets()
        && packet[16..20] == destination.octets()
}
