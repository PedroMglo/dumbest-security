//! Kernel guards for one prepared PostgreSQL socket and immutable destination.
mod route;

use crate::{landlock, linux, pin_postgres_endpoint, require_access_mode, GuardError, MountPolicy};
use std::{
    fs::File,
    io,
    mem::{offset_of, size_of},
    net::{Ipv4Addr, TcpStream},
    num::NonZeroU16,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    path::Path,
    ptr::{self, NonNull},
};

struct Address {
    ptr: NonNull<libc::sockaddr>,
    map_len: usize,
    len: libc::socklen_t,
}

impl Address {
    fn seal_unix(endpoint: &File) -> Result<Self, GuardError> {
        let error = GuardError::FilterUnavailable;
        let pathname = format!("/proc/self/fd/{}", endpoint.as_raw_fd());
        // SAFETY: sockaddr_un consists of integer fields. Zero initializes
        // unused path bytes, including the terminating NUL.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if pathname.len() >= address.sun_path.len() {
            return Err(error);
        }
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (out, byte) in address.sun_path.iter_mut().zip(pathname.bytes()) {
            *out = byte as libc::c_char;
        }
        let len = (offset_of!(libc::sockaddr_un, sun_path) + pathname.len() + 1) as libc::socklen_t;
        Self::seal(address, len)
    }

    fn seal_ipv4(ip: Ipv4Addr, port: NonZeroU16) -> Result<Self, GuardError> {
        let address = ipv4_address(ip, port.get());
        Self::seal(address, size_of::<libc::sockaddr_in>() as libc::socklen_t)
    }

    fn seal<T: Copy>(address: T, len: libc::socklen_t) -> Result<Self, GuardError> {
        let error = GuardError::FilterUnavailable;
        // SAFETY: query page size and allocate a private, anonymous mapping.
        let map_len = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let map_len = usize::try_from(map_len)
            .ok()
            .filter(|len| *len >= size_of::<T>())
            .ok_or(error)?;
        let memory = unsafe {
            libc::mmap(
                ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if memory == libc::MAP_FAILED {
            return Err(error);
        }
        let Some(ptr) = NonNull::new(memory.cast::<libc::sockaddr>()) else {
            // SAFETY: this mapping is still owned and unsealed.
            unsafe { libc::munmap(memory, map_len) };
            return Err(error);
        };
        // SAFETY: this address is page-aligned and can hold the initialized sockaddr.
        // After mseal succeeds, the mapping is immutable until process exit.
        if unsafe {
            ptr.as_ptr().cast::<T>().write(address);
            libc::mprotect(memory, map_len, libc::PROT_READ) != 0
                || libc::syscall(libc::SYS_mseal, memory, map_len, 0usize) != 0
        } {
            // SAFETY: no successful seal on either failure path.
            unsafe { libc::munmap(memory, map_len) };
            return Err(error);
        }
        Ok(Self { ptr, map_len, len })
    }

    fn connect(&self, fd: RawFd) -> io::Result<()> {
        // SAFETY: the live descriptor and initialized sealed address are owned by the caller.
        if unsafe { libc::connect(fd, self.ptr.as_ptr(), self.len) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// One checked socket and one immutable address in a disposable process.
/// The test API admits only the existing private Unix-socket policy.
pub struct SyntheticConnection {
    endpoint: File,
    socket: OwnedFd,
    address: Address,
    uid: libc::uid_t,
    filesystem: landlock::Ruleset,
}

#[derive(Debug)]
pub enum ConnectError {
    Socket(io::Error),
    Filesystem(GuardError),
    Seccomp(GuardError),
    Peer,
}

impl SyntheticConnection {
    pub fn prepare(dir: &Path, port: u16) -> Result<Self, GuardError> {
        let endpoint = pin_postgres_endpoint(dir, port)?;
        // SAFETY: open one unconnected Unix stream. The startup guard ran
        // before selecting the peer or creating this descriptor.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(GuardError::FilterUnavailable);
        }
        // SAFETY: this is the fresh descriptor returned by socket().
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let address = Address::seal_unix(&endpoint)?;
        // SAFETY: geteuid has no arguments.
        let uid = unsafe { libc::geteuid() };
        // Landlock's RESOLVE_UNIX would deny even this connection if the
        // empty ruleset took effect before address resolution. The first
        // Seccomp filter denies opens during the permitted connect.
        let filesystem = landlock::Ruleset::new()?;
        linux::one_postgres_connect(
            fd,
            address.ptr.as_ptr().cast(),
            address.len,
            filesystem.raw_fd(),
            linux::PostgresSetup::Unix,
        )?;
        Ok(Self {
            endpoint,
            socket,
            address,
            uid,
            filesystem,
        })
    }

    /// Raw inputs for the synthetic syscall assertions. The pointer remains
    /// sealed for the lifetime of the process.
    pub fn probe_arguments(&self) -> (RawFd, *const libc::sockaddr, libc::socklen_t, usize) {
        (
            self.socket.as_raw_fd(),
            self.address.ptr.as_ptr().cast(),
            self.address.len,
            self.address.map_len,
        )
    }

    pub fn connect(self) -> Result<UnixStream, ConnectError> {
        let fd = self.socket.as_raw_fd();
        if let Err(error) = self.address.connect(fd) {
            seal(&self.filesystem)?;
            return Err(ConnectError::Socket(error));
        }
        // SAFETY: connected Unix stream and writable storage for SO_PEERCRED.
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                ptr::from_mut(&mut peer).cast(),
                &mut len,
            )
        };
        seal(&self.filesystem)?;
        if rc != 0 || len as usize != size_of::<libc::ucred>() || peer.uid != self.uid {
            return Err(ConnectError::Peer);
        }
        drop(self.endpoint);
        Ok(UnixStream::from(self.socket))
    }
}

fn seal(filesystem: &landlock::Ruleset) -> Result<(), ConnectError> {
    filesystem.enforce().map_err(ConnectError::Filesystem)?;
    linux::connected_only().map_err(ConnectError::Seccomp)
}

/// A disposable TCP worker limited to one checked IPv4 endpoint.
pub struct PrivateTcpConnection {
    socket: OwnedFd,
    address: Address,
    reactor: bool,
}

/// An explicit IPv4 endpoint on loopback or a directly connected private route.
pub struct PrivateEndpoint {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    port: NonZeroU16,
    interface: String,
}

impl PrivateEndpoint {
    pub fn new(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        port: NonZeroU16,
        interface: &str,
    ) -> Option<Self> {
        let is_loopback = source == Ipv4Addr::LOCALHOST
            && destination == Ipv4Addr::LOCALHOST
            && interface == "lo";
        let allowed =
            |ip: Ipv4Addr| ip.is_private() || matches!(ip.octets(), [100, 64..=127, _, _]);
        if !is_loopback
            && (source == destination
                || !allowed(source)
                || !allowed(destination)
                || interface.is_empty()
                || interface == "lo"
                || interface.len() >= libc::IFNAMSIZ
                || !interface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        {
            return None;
        }
        Some(Self {
            source,
            destination,
            port,
            interface: interface.into(),
        })
    }
}

/// Require checked standard streams for the private PostgreSQL workers and
/// their coordinator. Only diagnostics may use the checked null device.
pub fn require_broker_pipes() -> Result<(), GuardError> {
    require_broker_data_pipes()?;
    let diagnostic = crate::procfs::descriptor_target(libc::STDERR_FILENO)?;
    if diagnostic != Path::new("/dev/null") {
        crate::require_anonymous_pipe(libc::STDERR_FILENO)?;
    }
    require_access_mode(2, libc::O_WRONLY)
}

fn require_broker_data_pipes() -> Result<(), GuardError> {
    crate::require_stdin_pipe()?;
    crate::require_snapshot_output()
}

/// Check the coordinator before it starts a broker or frame producer.
/// Bootstrap checks alone do not authorize any secret access.
pub fn check_broker_launcher() -> Result<(), GuardError> {
    require_broker_data_pipes()?;
    MountPolicy::for_startup().map(drop)
}

impl PrivateTcpConnection {
    /// Require private pipe I/O before preparing the broker's socket.
    pub fn prepare_broker(endpoint: &PrivateEndpoint) -> Result<Self, GuardError> {
        require_broker_pipes()?;
        Self::prepare_private_reactor(endpoint)
    }

    pub fn prepare(port: NonZeroU16) -> Result<Self, GuardError> {
        Self::prepare_inner(port, false, None)
    }

    /// Prepare a loopback connection with a short bootstrap window for the
    /// single-thread I/O reactor. The caller creates the reactor before connect.
    pub fn prepare_reactor(port: NonZeroU16) -> Result<Self, GuardError> {
        Self::prepare_inner(port, true, None)
    }

    /// Admit only the configured on-link route and bind its interface and source.
    pub fn prepare_private(endpoint: &PrivateEndpoint) -> Result<Self, GuardError> {
        Self::prepare_inner(endpoint.port, false, Some(endpoint))
    }

    /// Prepare a direct private IPv4 socket with the same bounded reactor setup.
    pub fn prepare_private_reactor(endpoint: &PrivateEndpoint) -> Result<Self, GuardError> {
        Self::prepare_inner(endpoint.port, true, Some(endpoint))
    }

    fn prepare_inner(
        port: NonZeroU16,
        reactor: bool,
        private: Option<&PrivateEndpoint>,
    ) -> Result<Self, GuardError> {
        MountPolicy::for_startup()?;
        linux::bound_worker()?;
        let refused = GuardError::FilterUnavailable;
        // SAFETY: process dump control and creation of a single TCP socket.
        let fd = unsafe {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                return Err(refused);
            }
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                libc::IPPROTO_TCP,
            )
        };
        if fd < 0 {
            return Err(refused);
        }
        // SAFETY: socket returned a fresh descriptor owned by this process.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // The reactor rule may clone only descriptors created above this
        // socket. Fail closed if startup left a gap in standard I/O.
        if fd != 3 {
            return Err(refused);
        }
        let ip = if let Some(endpoint) = private.filter(|endpoint| endpoint.interface != "lo") {
            let index = bind_interface(fd, &endpoint.interface, Some(endpoint.source))?;
            let source_port = bind_direct_source(fd, endpoint.source)?;
            route::verify_direct(endpoint, source_port, index)?;
            endpoint.destination
        } else {
            bind_interface(fd, "lo", None)?;
            Ipv4Addr::LOCALHOST
        };
        let address = Address::seal_ipv4(ip, port)?;
        let filesystem = landlock::Ruleset::tcp_client(port)?;
        linux::one_postgres_connect(
            fd,
            address.ptr.as_ptr(),
            address.len,
            filesystem.raw_fd(),
            if reactor {
                linux::PostgresSetup::TcpReactor
            } else {
                linux::PostgresSetup::Tcp
            },
        )?;
        // Unlike the Unix peer, TCP needs no filesystem resolution.
        filesystem.enforce()?;
        Ok(Self {
            socket,
            address,
            reactor,
        })
    }

    /// Raw inputs for assertions in the isolated kernel test.
    pub fn probe_arguments(&self) -> (RawFd, *const libc::sockaddr, libc::socklen_t) {
        (
            self.socket.as_raw_fd(),
            self.address.ptr.as_ptr(),
            self.address.len,
        )
    }

    pub fn connect(self) -> Result<TcpStream, ConnectError> {
        let fd = self.socket.as_raw_fd();
        let mut result = self.address.connect(fd);
        if self.reactor {
            // SAFETY: this changes the mode of the same owned stream only.
            if result.is_ok() && unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
                result = Err(io::Error::last_os_error());
            }
            linux::connected_tcp_reactor(fd).map_err(ConnectError::Seccomp)?;
        } else {
            linux::connected_only().map_err(ConnectError::Seccomp)?;
        }
        result.map_err(ConnectError::Socket)?;
        Ok(TcpStream::from(self.socket))
    }
}

fn ipv4_address(ip: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

fn bind_interface(fd: RawFd, name: &str, source: Option<Ipv4Addr>) -> Result<i32, GuardError> {
    // Linux x86_64 UAPI asm-generic/socket.h.
    const SO_BINDTOIFINDEX: libc::c_int = 62;
    let refused = GuardError::FilterUnavailable;
    // SAFETY: ifreq has integer fields and enough space for the validated interface name.
    let mut interface: libc::ifreq = unsafe { std::mem::zeroed() };
    for (out, byte) in interface.ifr_name.iter_mut().zip(name.bytes()) {
        *out = byte as libc::c_char;
    }
    if unsafe { libc::ioctl(fd, libc::SIOCGIFINDEX, &mut interface) } != 0 {
        return Err(refused);
    }
    // SAFETY: the successful ioctl stored its result in ifru_ifindex.
    let index = unsafe { interface.ifr_ifru.ifru_ifindex };
    if index <= 0 || unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut interface) } != 0 {
        return Err(refused);
    }
    // SAFETY: the successful ioctl stored its result in ifru_flags.
    let flags = i32::from(unsafe { interface.ifr_ifru.ifru_flags });
    if flags & libc::IFF_UP == 0 || (flags & libc::IFF_LOOPBACK != 0) != source.is_none() {
        return Err(refused);
    }
    if let Some(source) = source {
        if unsafe { libc::ioctl(fd, libc::SIOCGIFADDR, &mut interface) } != 0 {
            return Err(refused);
        }
        // SAFETY: SIOCGIFADDR populated an IPv4 sockaddr in ifru_addr.
        let address = unsafe {
            ptr::read_unaligned(
                ptr::addr_of!(interface.ifr_ifru.ifru_addr).cast::<libc::sockaddr_in>(),
            )
        };
        if address.sin_family as i32 != libc::AF_INET
            || address.sin_addr.s_addr.to_ne_bytes() != source.octets()
        {
            return Err(refused);
        }
    }
    let mut bound = 0i32;
    let size = size_of::<i32>() as libc::socklen_t;
    let mut read_size = size;
    // SAFETY: input and output buffers are valid for their indicated sizes.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_BINDTOIFINDEX,
            ptr::from_ref(&index).cast(),
            size,
        ) != 0
            || libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_BINDTOIFINDEX,
                ptr::from_mut(&mut bound).cast(),
                &mut read_size,
            ) != 0
    } || read_size != size
        || bound != index
    {
        return Err(refused);
    }
    Ok(index)
}

fn bind_direct_source(fd: RawFd, source: Ipv4Addr) -> Result<NonZeroU16, GuardError> {
    let refused = GuardError::FilterUnavailable;
    let expected = ipv4_address(source, 0);
    let mut actual = expected;
    let mut direct = 0i32;
    let yes = 1i32;
    let size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let flag_size = size_of::<i32>() as libc::socklen_t;
    let mut actual_size = size;
    let mut read_size = flag_size;
    // SAFETY: only the owned IPv4 socket and correctly sized local buffers are used.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DONTROUTE,
            ptr::from_ref(&yes).cast(),
            flag_size,
        ) != 0
            || libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_DONTROUTE,
                ptr::from_mut(&mut direct).cast(),
                &mut read_size,
            ) != 0
            || libc::bind(fd, ptr::from_ref(&expected).cast(), size) != 0
            || libc::getsockname(fd, ptr::from_mut(&mut actual).cast(), &mut actual_size) != 0
    } || direct != 1
        || read_size != flag_size
        || actual_size != size
        || actual.sin_family != expected.sin_family
        || actual.sin_addr.s_addr != expected.sin_addr.s_addr
    {
        return Err(refused);
    }
    NonZeroU16::new(u16::from_be(actual.sin_port)).ok_or(refused)
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn admits_only_explicit_private_ipv4_endpoints() {
        let source = Ipv4Addr::new(192, 168, 1, 1);
        let peer = Ipv4Addr::new(192, 168, 1, 2);
        let port = NonZeroU16::new(5432).unwrap();
        assert!(PrivateEndpoint::new(source, peer, port, "test0").is_some());
        for excluded in [
            Ipv4Addr::new(100, 63, 0, 1),
            Ipv4Addr::new(100, 128, 0, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
        ] {
            assert!(PrivateEndpoint::new(source, excluded, port, "test0").is_none());
            assert!(PrivateEndpoint::new(excluded, peer, port, "test0").is_none());
        }
        for interface in ["", "lo", "bad/name", "abcdefghijklmnop"] {
            assert!(PrivateEndpoint::new(source, peer, port, interface).is_none());
        }
        assert!(PrivateEndpoint::new(source, source, port, "test0").is_none());
    }
}
