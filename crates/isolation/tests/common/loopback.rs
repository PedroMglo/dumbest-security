//! Disposable network fixture shared by the kernel and live PostgreSQL tests.
use std::{
    env, fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    process::{Command, Stdio},
};

fn namespace_id() -> u64 {
    fs::metadata("/proc/self/ns/net").unwrap().ino()
}

pub fn supervisor_command(mode: &str) -> Command {
    let mut command = Command::new("/usr/bin/unshare");
    command
        .env_clear()
        .args(["--user", "--map-current-user", "--net", "--keep-caps"])
        .arg(env::current_exe().unwrap())
        .arg(mode)
        .arg(namespace_id().to_string())
        .stdin(Stdio::null());
    command
}

pub struct Loopback {
    namespace: u64,
}

impl Loopback {
    pub fn bring_up(host_namespace: u64) -> Self {
        let namespace = namespace_id();
        assert_ne!(namespace, host_namespace);
        let devices = fs::read_to_string("/proc/net/dev").unwrap();
        let devices: Vec<_> = devices
            .lines()
            .skip(2)
            .map(|row| row.split_once(':').unwrap().0.trim())
            .collect();
        assert_eq!(devices, ["lo"]);
        let loopback = Self { namespace };
        loopback.set_up(true);
        // Keep effective supervisor permissions in the fixture, but prevent
        // their inheritance when spawning the server and broker workers.
        assert_eq!(
            unsafe {
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0,
                )
            },
            0
        );
        loopback
    }

    pub fn set_up(&self, up: bool) {
        self.assert_current();
        // SAFETY: the fixture validated its isolated namespace during startup.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: socket returned a fresh descriptor. The ifreq name is NUL-terminated.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut interface: libc::ifreq = unsafe { std::mem::zeroed() };
        interface.ifr_name[0] = b'l' as libc::c_char;
        interface.ifr_name[1] = b'o' as libc::c_char;
        let fd = socket.as_raw_fd();
        assert_eq!(
            unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut interface) },
            0
        );
        let flags = unsafe { interface.ifr_ifru.ifru_flags };
        assert_ne!(flags & libc::IFF_LOOPBACK as i16, 0);
        interface.ifr_ifru.ifru_flags = if up {
            flags | libc::IFF_UP as i16
        } else {
            flags & !(libc::IFF_UP as i16)
        };
        assert_eq!(
            unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS, &interface) },
            0,
            "{}",
            io::Error::last_os_error()
        );
    }

    pub fn assert_current(&self) {
        assert_eq!(namespace_id(), self.namespace);
    }
}
