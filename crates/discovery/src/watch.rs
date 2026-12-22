//! Short-lived metadata watch. Kernel events are invalidations only. Never
//! use an event name as a path or infer file identity from rename cookies.
use super::{denied, linux, normalize, profiles::Registry, Limits, ScanOptions};
use ds_domain::{
    coverage::Summary, file_objects::FileObjectCapture, Candidate, ScanReport, SkipReason,
};
use ds_isolation::{MountPolicy, OfflineGuard};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_DIRECTORIES: usize = 256;
pub const MAX_PASSES: u32 = 16;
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

#[derive(Default)]
struct Counts {
    files: u64,
    unknown: u64,
    path_bytes: usize,
    logical: u64,
    candidates: Vec<Candidate>,
}
struct Directory {
    device: u64,
    inode: u64,
    counts: Counts,
}
pub(super) struct Subscriptions {
    root: File,
    root_path: PathBuf,
    pub(super) failed: bool,
    fd: File,
    names: BTreeMap<i32, PathBuf>,
    dirs: BTreeMap<PathBuf, Directory>,
    refreshing: Option<PathBuf>,
}

#[derive(Default, Debug)]
struct Batch {
    dirty: bool,
    overflow: bool,
    rebuild: bool,
    changed: BTreeSet<i32>,
}
impl Batch {
    // Linux struct inotify_event has four native-endian 32-bit fields.
    // Ignore names including non-UTF8 input. No unaligned struct reads.
    fn consume(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if bytes.len() < 16 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let wd = i32::from_ne_bytes(bytes[..4].try_into().unwrap());
            let mask = u32::from_ne_bytes(bytes[4..8].try_into().unwrap());
            let n = u32::from_ne_bytes(bytes[12..16].try_into().unwrap()) as usize;
            bytes = bytes.get(16 + n..).ok_or(io::ErrorKind::InvalidData)?;
            self.dirty = true;
            self.overflow |= mask & libc::IN_Q_OVERFLOW != 0;
            self.rebuild |= wd < 0
                || n == 0
                || mask
                    & (libc::IN_ISDIR
                        | libc::IN_DELETE_SELF
                        | libc::IN_MOVE_SELF
                        | libc::IN_UNMOUNT
                        | libc::IN_IGNORED)
                    != 0;
            if self.changed.len() < MAX_DIRECTORIES {
                self.changed.insert(wd);
            } else {
                self.rebuild = true;
            }
        }
        Ok(())
    }
}
impl Subscriptions {
    fn new(root: &File, path: &Path) -> io::Result<Self> {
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
            root_path: path.to_owned(),
            fd,
            names: BTreeMap::new(),
            dirs: BTreeMap::new(),
            refreshing: None,
            failed: false,
        })
    }
    // Only the path recorded by the walker can be reopened. Event names
    // are ignored. Descendants must still pass the original mount boundary.
    pub(super) fn open_scope(&self, guard: &OfflineGuard, path: &Path) -> io::Result<File> {
        let mut file = self.root.try_clone()?;
        if self.refreshing.is_some() {
            let root = &self.root_path;
            let mut prefix = root.clone();
            for component in path
                .strip_prefix(root)
                .map_err(|_| io::ErrorKind::PermissionDenied)?
            {
                prefix.push(component);
                file = guard.child(&file, &prefix)?;
                self.verify(&file, &prefix)?;
            }
        }
        Ok(file)
    }
    fn verify(&self, file: &File, path: &Path) -> io::Result<()> {
        let d = self.dirs.get(path).ok_or(io::ErrorKind::InvalidData)?;
        let m = file.metadata()?;
        if !m.is_dir() || (m.dev(), m.ino()) != (d.device, d.inode) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    pub(super) fn record(&mut self, path: &Path, len: u64, filename_matched: bool, retained: bool) {
        let Some(dir) = path.parent().and_then(|p| self.dirs.get_mut(p)) else {
            self.failed = true;
            return;
        };
        let counts = &mut dir.counts;
        counts.files += 1;
        counts.logical += len;
        if !filename_matched {
            counts.unknown += 1;
        }
        if retained {
            counts.path_bytes += path.as_os_str().len();
        }
    }
    pub(super) fn remember(&mut self, path: &Path, candidate: &Candidate) {
        if let Some(dir) = path.parent().and_then(|p| self.dirs.get_mut(p)) {
            dir.counts.candidates.push(candidate.clone());
        } else {
            self.failed = true;
        }
    }
    pub(super) fn add(&mut self, dir: &File, path: &Path) -> io::Result<bool> {
        if let Some(active) = &self.refreshing {
            self.verify(dir, path)?;
            // Each dirty directory owns only its immediate file counts.
            return Ok(active == path);
        }
        self.failed = true;
        if self.dirs.len() >= MAX_DIRECTORIES {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let anchor = CString::new(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: procfs refers to a live verified directory descriptor. No
        // user-supplied path is re-resolved by the watch registration.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), anchor.as_ptr(), MASK) };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        let m = dir.metadata()?;
        if self.names.insert(wd, path.to_owned()).is_some() || self.dirs.contains_key(path) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.dirs.insert(
            path.to_owned(),
            Directory {
                device: m.dev(),
                inode: m.ino(),
                counts: Counts::default(),
            },
        );
        self.failed = false;
        Ok(true)
    }
    fn refresh(
        &mut self,
        guard: &OfflineGuard,
        dirty: &Batch,
        end: Instant,
        cancel: &AtomicBool,
        registry: Registry,
    ) -> Option<(ScanReport, u64)> {
        if dirty.overflow || dirty.rebuild || dirty.changed.is_empty() {
            return None;
        }
        let limits = Limits::default();
        let mut checked = 0;
        for wd in &dirty.changed {
            let path = self.names.get(wd)?.clone();
            self.dirs.get_mut(&path)?.counts = Counts::default();
            self.refreshing = Some(path.clone());
            let left = limits.entries.checked_sub(checked)?;
            let report = linux::traverse(
                guard,
                std::slice::from_ref(&path),
                ScanOptions {
                    recursive: true,
                    limits: Limits {
                        entries: left,
                        time: end.checked_duration_since(Instant::now())?,
                        ..limits
                    },
                    registry,
                },
                cancel,
                &mut |_| {},
                linux::ScanAttachment {
                    watch: Some(self),
                    ..Default::default()
                },
            )
            .ok()?;
            if !report.complete_within_requested_scope
                || self.failed
                || report.regular_file_visits != self.dirs.get(&path)?.counts.files
            {
                return None;
            }
            self.verify(&self.open_scope(guard, &path).ok()?, &path)
                .ok()?;
            self.refreshing = None;
            checked += report.visited;
        }
        // A live watch descriptor can remain attached to a directory that
        // acquired a covering mount. Validate clean names before reusing them.
        for path in self.dirs.keys() {
            if cancel.load(Ordering::Relaxed) || Instant::now() >= end {
                return None;
            }
            self.verify(&guard.target(path).ok()?, path).ok()?;
        }
        let mut report = ScanReport {
            profile_registry_version: registry.version(),
            ..Default::default()
        };
        let mut path_bytes = 0;
        let mut logical = 0u64;
        for dir in self.dirs.values() {
            let c = &dir.counts;
            report.visited += c.files + 1;
            report.regular_file_visits += c.files;
            report.unmatched_regular_file_visits += c.unknown;
            path_bytes += c.path_bytes;
            logical = logical.checked_add(c.logical)?;
        }
        if report.visited > limits.entries
            || path_bytes > crate::MAX_SCAN_PATH_BYTES
            || logical > limits.logical_bytes
        {
            return None;
        }
        for dir in self.dirs.values() {
            report
                .candidates
                .extend(dir.counts.candidates.iter().cloned());
        }
        if report.candidates.len() > limits.candidates {
            return None;
        }
        report.normalize();
        report.structurally_valid().then_some((report, checked))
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
            ..Batch::default()
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub pass: u32,
    pub selective: bool,
    pub entries_checked: u64,
    pub directories: usize,
    pub overflow_or_saturation: bool,
    pub changed_during_scan: bool,
    pub coverage: Summary,
}
#[derive(Deserialize, Serialize, Debug, PartialEq, Eq)]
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
/// Reuse clean directories only after complete traversal. Structural
/// changes, unknown descriptors or lost notifications force a full pass.
pub fn follow(
    guard: &OfflineGuard,
    dir: &Path,
    seconds: u32,
    cancel: &AtomicBool,
    mut emit: impl FnMut(Update) -> io::Result<()>,
) -> io::Result<End> {
    follow_reports(guard, dir, seconds, cancel, |update, _, _| emit(update))
}

/// Local catalog consumers may persist the original metadata evidence. The
/// ordinary watch output still contains only aggregate coverage.
pub fn follow_reports(
    guard: &OfflineGuard,
    dir: &Path,
    seconds: u32,
    cancel: &AtomicBool,
    emit: impl FnMut(Update, &ScanReport, std::time::SystemTime) -> io::Result<()>,
) -> io::Result<End> {
    follow_reports_with_registry(guard, dir, seconds, cancel, Registry::default(), emit)
}

pub fn follow_reports_with_registry(
    guard: &OfflineGuard,
    dir: &Path,
    seconds: u32,
    cancel: &AtomicBool,
    registry: Registry,
    mut emit: impl FnMut(Update, &ScanReport, std::time::SystemTime) -> io::Result<()>,
) -> io::Result<End> {
    follow_captures(
        guard,
        dir,
        seconds,
        cancel,
        registry,
        None,
        |update, report, _, started| emit(update, report, started),
    )
}

/// When tracking file objects, every emitted pass obtains fresh versions in
/// the same walk as its candidates. Cached directory counts are used only by
/// metadata-only watches.
pub fn follow_captures(
    guard: &OfflineGuard,
    dir: &Path,
    seconds: u32,
    cancel: &AtomicBool,
    registry: Registry,
    boot_id: Option<[u8; 36]>,
    mut emit: impl FnMut(
        Update,
        &ScanReport,
        Option<&FileObjectCapture>,
        std::time::SystemTime,
    ) -> io::Result<()>,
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
    let mut watches = Subscriptions::new(&root, &path)?;
    let mut reusable = false;
    let mut previous_mounts = scan_mounts(guard)?;
    for pass in 1..=MAX_PASSES {
        let mut capture = boot_id.map(FileObjectCapture::with_version_diagnostics);
        let start = std::time::SystemTime::now();
        if cancel.load(Ordering::Relaxed) {
            return Ok(End::Cancelled);
        }
        unchanged(guard, &path, &root)?;
        let time = end.saturating_duration_since(Instant::now());
        if time.is_zero() {
            return Ok(End::Unstable);
        }
        let mounts = scan_mounts(guard)?;
        let refreshed = if reusable
            && capture.is_none()
            && !mounts.changes_since(&previous_mounts).affects(&path)
        {
            let refreshed = watches.refresh(guard, &dirty, end, cancel, registry);
            if scan_mounts(guard)?.changes_since(&mounts).affects(&path) {
                None
            } else {
                refreshed
            }
        } else {
            None
        };
        let selective = refreshed.is_some();
        let (mut report, entries_checked) = if let Some(values) = refreshed {
            values
        } else {
            if pass > 1 {
                watches = Subscriptions::new(&root, &path)?;
            }
            let time = end.saturating_duration_since(Instant::now());
            if time.is_zero() {
                return Ok(End::Unstable);
            }
            let mut attachment = linux::ScanAttachment {
                watch: Some(&mut watches),
                ..Default::default()
            };
            if let Some(capture) = capture.as_mut() {
                attachment.file_objects = Some(&mut capture.objects);
                attachment.version_diagnostics = capture.version_diagnostics.as_mut();
            }
            let report = linux::traverse(
                guard,
                std::slice::from_ref(&path),
                ScanOptions {
                    recursive: true,
                    limits: Limits {
                        time,
                        ..Default::default()
                    },
                    registry,
                },
                cancel,
                &mut |_| {},
                attachment,
            )
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
            let checked = report.visited;
            (report, checked)
        };
        unchanged(guard, &path, &root)?;
        let mut pending = watches.pending()?;
        if scan_mounts(guard)?.changes_since(&mounts).affects(&path) {
            report.candidates.clear();
            report.version_tracking = report.version_tracking.map(|_| Default::default());
            if let Some(capture) = &mut capture {
                capture.objects.clear();
                if let Some(diagnostics) = capture.version_diagnostics.as_mut() {
                    diagnostics.reasons.clear();
                    diagnostics.hard_link_groups.clear();
                }
            }
            if !report.skipped.contains_key(&SkipReason::ChangedDuringScan) {
                report.skip(SkipReason::ChangedDuringScan);
            }
            pending.dirty = true;
            pending.rebuild = true;
        }
        let coverage = Summary::from_scan(&report).ok_or(io::ErrorKind::InvalidData)?;
        reusable = coverage.complete_within_requested_scope;
        partial |= !coverage.complete_within_requested_scope;
        emit(
            Update {
                pass,
                directories: watches.dirs.len(),
                selective,
                entries_checked,
                overflow_or_saturation: dirty.overflow,
                changed_during_scan: pending.dirty,
                coverage,
            },
            &report,
            capture.as_ref(),
            start,
        )?;
        if cancel.load(Ordering::Relaxed) {
            return Ok(End::Cancelled);
        }
        if watches.dirs.is_empty() {
            return Ok(End::Partial);
        }
        previous_mounts = mounts;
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
            dirty.rebuild |= batch.rebuild;
            dirty.changed.extend(batch.changed);
            if !dirty.dirty
                && scan_mounts(guard)?
                    .changes_since(&previous_mounts)
                    .affects(&path)
            {
                dirty.dirty = true;
                dirty.rebuild = true;
            }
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

fn scan_mounts(guard: &OfflineGuard) -> io::Result<MountPolicy> {
    guard
        .scan_mount_snapshot()
        .map_err(|_| io::ErrorKind::PermissionDenied.into())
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
