//! Short-lived metadata watch. Kernel events are invalidations only. Never
//! use an event name as a path or infer file identity from rename cookies.
use super::{denied, linux, normalize, Limits};
use ds_domain::coverage::Summary;
use ds_isolation::OfflineGuard;
use serde::Serialize;
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_DIRECTORIES: usize = 256;
const MAX_PASSES: u32 = 16;
const INTERVAL: Duration = Duration::from_millis(100);
const MASK: u32 = libc::IN_ATTRIB
    | libc::IN_MODIFY
    | libc::IN_CLOSE_WRITE
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_DELETE_SELF
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_MOVE_SELF
    | libc::IN_UNMOUNT
    | libc::IN_ONLYDIR
    | libc::IN_EXCL_UNLINK;

pub(super) struct Subscriptions {
    pub(super) root: File,
    pub(super) failed: bool,
    fd: File,
    count: usize,
}

#[derive(Default, Debug, Clone, Copy)]
struct Batch {
    dirty: bool,
    overflow: bool,
}
impl Batch {
    // Linux struct inotify_event has four native-endian 32-bit fields.
    // Ignore names including non-UTF8 input. No unaligned struct reads.
    fn consume(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if bytes.len() < 16 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mask = u32::from_ne_bytes(bytes[4..8].try_into().unwrap());
            let n = u32::from_ne_bytes(bytes[12..16].try_into().unwrap()) as usize;
            bytes = bytes.get(16 + n..).ok_or(io::ErrorKind::InvalidData)?;
            self.dirty = true;
            self.overflow |= mask & libc::IN_Q_OVERFLOW != 0;
        }
        Ok(())
    }
}
impl Subscriptions {
    fn new(root: &File) -> io::Result<Self> {
        let root = root.try_clone()?;
        // SAFETY: integer flags only. The returned descriptor has one owner.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh descriptor transferred to File.
        let fd = unsafe { File::from_raw_fd(fd) };
        Ok(Self {
            root,
            fd,
            count: 0,
            failed: false,
        })
    }
    pub(super) fn add(&mut self, dir: &File) -> io::Result<()> {
        self.failed = true;
        if self.count >= MAX_DIRECTORIES {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let anchor = CString::new(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: procfs refers to a live verified directory descriptor. No
        // user-supplied path is re-resolved by the watch registration.
        if unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), anchor.as_ptr(), MASK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        self.count += 1;
        self.failed = false;
        Ok(())
    }
    fn pending(&mut self) -> io::Result<Batch> {
        let mut batch = Batch::default();
        let mut buffer = [0; 8192];
        for _ in 0..8 {
            match self.fd.read(&mut buffer) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => batch.consume(&buffer[..n])?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(batch),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        // Bound each drain. Treat saturation as a lost event regardless of
        // whether a kernel overflow record would appear in the next read.
        Ok(Batch {
            dirty: true,
            overflow: true,
        })
    }
}

#[derive(Serialize)]
pub struct Update {
    pub pass: u32,
    pub directories: usize,
    pub overflow_or_saturation: bool,
    pub changed_during_scan: bool,
    pub coverage: Summary,
}
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum End {
    Elapsed,
    Partial,
    Cancelled,
    PassLimit,
    Unstable,
}

fn unchanged(guard: &OfflineGuard, path: &Path, root: &File) -> io::Result<()> {
    let current = guard.target(path)?.metadata()?;
    let original = root.metadata()?;
    if !current.is_dir() || (current.dev(), current.ino()) != (original.dev(), original.ino()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// At most one explicit directory, one minute and sixteen bounded passes.
/// Rebuild the subscriptions before enumerating each directory. Fresh full
/// reconciliation on every dirty batch covers missed children and renames.
pub fn follow(
    guard: &OfflineGuard,
    dir: &Path,
    seconds: u32,
    cancel: &AtomicBool,
    mut emit: impl FnMut(Update) -> io::Result<()>,
) -> io::Result<End> {
    if !(1..=60).contains(&seconds) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let path = normalize(dir, &std::env::current_dir()?)
        .filter(|p| !denied(p))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let root = guard.target(&path)?;
    let end = Instant::now() + Duration::from_secs(u64::from(seconds));
    let mut dirty = Batch::default();
    let mut partial = false;
    for pass in 1..=MAX_PASSES {
        if cancel.load(Ordering::Relaxed) {
            return Ok(End::Cancelled);
        }
        unchanged(guard, &path, &root)?;
        let time = end.saturating_duration_since(Instant::now());
        if time.is_zero() {
            return Ok(End::Unstable);
        }
        let mut watches = Subscriptions::new(&root)?;
        let report = linux::traverse(
            guard,
            std::slice::from_ref(&path),
            true,
            Limits {
                time,
                ..Default::default()
            },
            cancel,
            &mut |_| {},
            Some(&mut watches),
        )
        .map_err(|_| io::ErrorKind::PermissionDenied)?;
        unchanged(guard, &path, &root)?;
        let coverage = Summary::from_scan(&report).ok_or(io::ErrorKind::InvalidData)?;
        partial |= !coverage.complete_within_requested_scope;
        let pending = watches.pending()?;
        emit(Update {
            pass,
            directories: watches.count,
            overflow_or_saturation: dirty.overflow,
            changed_during_scan: pending.dirty,
            coverage,
        })?;
        if cancel.load(Ordering::Relaxed) {
            return Ok(End::Cancelled);
        }
        if watches.count == 0 {
            return Ok(End::Partial);
        }
        dirty = pending;
        loop {
            let remaining = end.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(INTERVAL));
            if cancel.load(Ordering::Relaxed) {
                return Ok(End::Cancelled);
            }
            unchanged(guard, &path, &root)?;
            let batch = watches.pending()?;
            dirty.dirty |= batch.dirty;
            dirty.overflow |= batch.overflow;
            if Instant::now() >= end {
                return Ok(if dirty.dirty {
                    End::Unstable
                } else if partial {
                    End::Partial
                } else {
                    End::Elapsed
                });
            }
            if dirty.dirty {
                break;
            }
        }
    }
    Ok(End::PassLimit)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lost_or_truncated_notifications_never_mean_clean() {
        let mut batch = Batch::default();
        let mut header = [0u8; 16];
        header[4..8].copy_from_slice(&libc::IN_Q_OVERFLOW.to_ne_bytes());
        batch.consume(&header).unwrap();
        assert!(batch.dirty && batch.overflow);
        header[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(batch.consume(&header).is_err());
        assert!(batch.consume(&header[..15]).is_err());
    }
}
