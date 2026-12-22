//! Inspect startup threads and standard streams through pinned procfs handles.
use crate::{GuardError, MountPolicy};
use std::{
    ffi::{CStr, OsString},
    fs::File,
    os::{
        fd::{AsRawFd, IntoRawFd, RawFd},
        unix::ffi::OsStringExt,
    },
    path::PathBuf,
    ptr::NonNull,
};

const REFUSED: GuardError = GuardError::StartupDescriptors;

pub(super) struct Entries {
    dir: NonNull<libc::DIR>,
    fd: RawFd,
}

impl Entries {
    pub(super) fn new(file: File) -> Result<Self, GuardError> {
        let fd = file.as_raw_fd();
        if fd <= libc::STDERR_FILENO {
            return Err(REFUSED);
        }
        // SAFETY: fd is an open directory. fdopendir takes ownership only on success.
        let dir = NonNull::new(unsafe { libc::fdopendir(fd) }).ok_or(REFUSED)?;
        let fd = file.into_raw_fd();
        Ok(Self { dir, fd })
    }

    pub(super) fn fd(&self) -> RawFd {
        self.fd
    }

    pub(super) fn next_id(&mut self) -> Result<Option<i32>, GuardError> {
        loop {
            // SAFETY: the directory is owned by self. Check errno immediately
            // after readdir to distinguish end of directory from a read failure.
            let entry = unsafe {
                let errno = libc::__errno_location();
                *errno = 0;
                let entry = libc::readdir(self.dir.as_ptr());
                if entry.is_null() {
                    return if *errno == 0 { Ok(None) } else { Err(REFUSED) };
                }
                entry
            };
            // SAFETY: d_name points to the kernel-provided NUL-terminated name.
            // Use it before calling readdir again.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            return std::str::from_utf8(name)
                .ok()
                .and_then(|name| name.parse::<i32>().ok())
                .filter(|&id| id >= 0)
                .map(Some)
                .ok_or(REFUSED);
        }
    }
}

impl Drop for Entries {
    fn drop(&mut self) {
        // SAFETY: the DIR pointer and its underlying descriptor are owned by self.
        unsafe { libc::closedir(self.dir.as_ptr()) };
    }
}

pub(super) fn descriptor_target(fd: RawFd) -> Result<PathBuf, GuardError> {
    let proc = MountPolicy::open_proc().map_err(|_| REFUSED)?;
    let directory = MountPolicy::open_proc_entry(
        proc.as_raw_fd(),
        c"self/fd",
        libc::O_PATH | libc::O_DIRECTORY,
    )
    .map_err(|_| REFUSED)?;
    descriptor_target_at(directory.as_raw_fd(), fd)
}

pub(super) fn descriptor_target_at(directory: RawFd, fd: RawFd) -> Result<PathBuf, GuardError> {
    let name = match fd {
        libc::STDIN_FILENO => c"0",
        libc::STDOUT_FILENO => c"1",
        libc::STDERR_FILENO => c"2",
        _ => return Err(REFUSED),
    };
    // O_PATH with O_NOFOLLOW returns the procfs link itself. This lookup
    // refuses a covering mount and never follows the link to its target.
    let link = MountPolicy::open_proc_entry(directory, name, libc::O_PATH).map_err(|_| REFUSED)?;
    let mut buffer = [0; libc::PATH_MAX as usize + 1];
    // SAFETY: an empty path addresses the pinned symlink. The buffer remains
    // live and writable for its full length.
    let size = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    let size = usize::try_from(size).map_err(|_| REFUSED)?;
    if size == 0 || size >= buffer.len() {
        return Err(REFUSED);
    }
    Ok(PathBuf::from(OsString::from_vec(buffer[..size].to_vec())))
}
