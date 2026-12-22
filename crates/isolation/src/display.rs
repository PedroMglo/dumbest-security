//! Dedicated reader for a trusted local Wayland compositor. This guard
//! cannot authorize discovery or storage.
use super::{landlock, linux, read_bounded_stdin, GuardError, MountPolicy};
use std::{
    os::{fd::AsRawFd, unix::fs::FileTypeExt, unix::fs::MetadataExt, unix::net::UnixStream},
    path::Path,
};

pub struct DesktopGuard {
    snapshot_pending: bool,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl DesktopGuard {
    /// Validate startup, connect a single pinned Unix socket, then seal
    /// before the caller handles snapshot bytes or compositor messages.
    pub fn connect(
        runtime: &Path,
        name: &str,
        from_snapshot: bool,
    ) -> Result<(Self, UnixStream), GuardError> {
        let failed = GuardError::StartupDescriptors;
        let mounts = MountPolicy::for_startup()?;
        if from_snapshot {
            crate::require_stdin_pipe()?;
        }
        if name.is_empty()
            || name.len() > 63
            || matches!(name, "." | "..")
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        {
            return Err(failed);
        }
        let parent = mounts.pin_private_directory(runtime).map_err(|_| failed)?;
        let pinned = mounts
            .child(&parent, &runtime.join(name))
            .map_err(|_| failed)?;
        let meta = pinned.metadata().map_err(|_| failed)?;
        // SAFETY: scalar query of the current identity only.
        let uid = unsafe { libc::geteuid() };
        if !meta.file_type().is_socket() || meta.uid() != uid || meta.nlink() != 1 {
            return Err(failed);
        }
        linux::deny_non_unix_sockets()?;
        let stream = UnixStream::connect(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
            .map_err(|_| failed)?;
        drop(pinned);
        drop(parent);
        let fd = stream.as_raw_fd();
        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of_val(&credentials) as libc::socklen_t;
        // SAFETY: a connected Unix fd, initialized buffers with exact lengths.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
            || len as usize != std::mem::size_of_val(&credentials)
            || credentials.uid != uid
            || credentials.pid <= 0
        {
            return Err(failed);
        }
        // SAFETY: scalar process property, no pointers.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(GuardError::FilterUnavailable);
        }
        linux::install_network_boundary(Some(fd))?;
        // xkbcommon-dl resolves this SONAME during keyboard initialization.
        // Load it before Landlock denies further filesystem opens. Keep the
        // loader reference for the lifetime of this dedicated process.
        // SAFETY: constant SONAME, trusted system loader and library search path.
        if unsafe { libc::dlopen(c"libxkbcommon.so.0".as_ptr(), libc::RTLD_NOW) }.is_null() {
            return Err(GuardError::FilterUnavailable);
        }
        landlock::deny_filesystem()?;
        Ok((
            Self {
                snapshot_pending: from_snapshot,
                _not_send: std::marker::PhantomData,
            },
            stream,
        ))
    }

    pub fn read_snapshot(&mut self, limit: usize) -> Option<Vec<u8>> {
        if !std::mem::take(&mut self.snapshot_pending) {
            return None;
        }
        linux::worker_deadline().ok()?;
        let bytes = read_bounded_stdin(limit);
        // SAFETY: no concurrent worker; only startup input is time limited.
        unsafe { libc::alarm(0) };
        bytes
    }
}
