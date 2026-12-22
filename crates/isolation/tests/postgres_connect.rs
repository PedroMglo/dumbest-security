//! A single-threaded kernel test with two disposable Unix listeners.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/loopback.rs"]
mod loopback;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "postgres_connect/private_ipv4.rs"]
mod private_ipv4;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "postgres_connect/tcp.rs"]
mod tcp;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/veth.rs"]
mod veth;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native {
    use ds_isolation::postgres_connect::{ConnectError, SyntheticConnection};
    use std::{
        fs,
        io::{self, Read, Write},
        mem::offset_of,
        os::{
            fd::AsRawFd,
            unix::{
                fs::{DirBuilderExt, PermissionsExt},
                net::UnixListener,
            },
        },
        path::Path,
        process::{Command, Stdio},
        ptr,
    };

    const PORT: u16 = 55436;
    const OTHER_PORT: u16 = 55437;
    const STALE_PORT: u16 = 55438;

    fn refused(value: libc::c_int) {
        assert_eq!(value, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    }

    fn worker(dir: &Path) {
        let connector =
            SyntheticConnection::prepare(dir, PORT).expect("install pinned connect guard");
        let (fd, address, length, map_len) = connector.probe_arguments();
        // SAFETY: both copies contain initialized sockaddr_un bytes. The
        // selected address remains read-only and both candidate paths are
        // owned by the synthetic parent.
        let copied = unsafe { ptr::read(address.cast::<libc::sockaddr_un>()) };
        let mut other = copied;
        other.sun_path.fill(0);
        let path = dir.join(format!(".s.PGSQL.{OTHER_PORT}"));
        let bytes = path.as_os_str().as_encoded_bytes();
        assert!(bytes.len() < other.sun_path.len());
        for (out, byte) in other.sun_path.iter_mut().zip(bytes) {
            *out = *byte as libc::c_char;
        }
        let other_len =
            (offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
        let memory = address.cast_mut().cast();
        // SAFETY: only the owned synthetic socket, valid sized address
        // buffers, standard descriptors and the dedicated mmap page are used.
        unsafe {
            refused(libc::connect(fd, ptr::from_ref(&copied).cast(), length));
            refused(libc::connect(fd, ptr::from_ref(&other).cast(), other_len));
            refused(libc::connect(fd, address, length - 1));
            refused(libc::connect(2, address, length));
            refused(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0));
            refused(libc::dup(fd));
            refused(libc::sendto(
                fd,
                ptr::null(),
                0,
                libc::MSG_FASTOPEN,
                ptr::from_ref(&other).cast(),
                other_len,
            ) as libc::c_int);
            refused(libc::mprotect(
                memory,
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
            ));
            refused(libc::munmap(memory, map_len));
            refused(libc::madvise(memory, map_len, libc::MADV_DONTNEED));
            assert_eq!(
                libc::mmap(
                    memory,
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                    -1,
                    0,
                ),
                libc::MAP_FAILED
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            assert_eq!(
                libc::mremap(memory, map_len, map_len * 2, libc::MREMAP_MAYMOVE),
                libc::MAP_FAILED
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        }
        let mut stream = connector
            .connect()
            .expect("connect to the only pinned listener");
        assert_eq!(fd, stream.as_raw_fd());
        // SAFETY: the same open stream and sealed address still exist.
        refused(unsafe { libc::connect(fd, address, length) });
        // SAFETY: a zero-length probe targets only the second synthetic listener.
        refused(unsafe {
            libc::sendto(
                fd,
                ptr::null(),
                0,
                libc::MSG_FASTOPEN,
                ptr::from_ref(&other).cast(),
                other_len,
            )
        } as libc::c_int);
        stream.write_all(b"synthetic acknowledgement").unwrap();
    }

    fn stale(dir: &Path) {
        let connector =
            SyntheticConnection::prepare(dir, STALE_PORT).expect("install pinned connect guard");
        let (fd, address, length, _) = connector.probe_arguments();
        assert!(matches!(
            connector.connect(),
            Err(ConnectError::Socket(error)) if error.raw_os_error() == Some(libc::ECONNREFUSED)
        ));
        // SAFETY: the address is still sealed. Seccomp must refuse the retry
        // before Linux considers the now-closed descriptor.
        refused(unsafe { libc::connect(fd, address, length) });
    }

    pub fn run() {
        let mut args = std::env::args_os().skip(1);
        if let Some(dir) = args.next() {
            if args.next().is_some() {
                stale(Path::new(&dir));
            } else {
                worker(Path::new(&dir));
            }
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let directory = std::env::current_dir()
            .unwrap()
            .join(format!("ds-peer-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        struct Scratch<'a>(&'a Path);
        impl Drop for Scratch<'_> {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(self.0);
            }
        }
        let _scratch = Scratch(&directory);
        let listen = |port| {
            let path = directory.join(format!(".s.PGSQL.{port}"));
            let listener = UnixListener::bind(&path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
            listener.set_nonblocking(true).unwrap();
            listener
        };
        let expected = listen(PORT);
        let unselected = listen(OTHER_PORT);
        drop(listen(STALE_PORT));
        let child = Command::new(exe)
            .env_clear()
            .arg(&directory)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        let (mut stream, _) = expected.accept().unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"synthetic acknowledgement");
        assert_eq!(
            unselected.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            expected.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let failed_peer = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .arg(&directory)
            .arg("--stale")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            failed_peer.status.success(),
            "{}",
            String::from_utf8_lossy(&failed_peer.stderr)
        );
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if !tcp::dispatch() && !private_ipv4::dispatch() {
        native::run();
        tcp::run_if_requested();
        private_ipv4::run_if_requested();
    }
}
