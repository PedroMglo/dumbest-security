//! Filename/metadata inventory only. Never open a regular file for reading.
use ds_domain::{CandidateKind, ScanReport, SkipReason};
use std::{
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub mod formats;
pub mod profiles;
pub mod projection;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod watch;

pub fn classify(name: &str) -> Option<CandidateKind> {
    profiles::classify_path(Path::new(name)).map(|p| p.kind)
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub entries: u64,
    /// Maximum distinct filename candidates retained in this scan.
    pub candidates: usize,
    /// Sum of logical lengths of regular-file visits. No target data is read.
    pub logical_bytes: u64,
    pub depth: usize,
    pub time: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            entries: 10_000,
            candidates: 1_000_000,
            logical_bytes: u64::MAX,
            depth: 32,
            time: Duration::from_secs(30),
        }
    }
}
impl Limits {
    pub fn valid(self) -> bool {
        (1..=1_000_000).contains(&self.entries)
            && (1..=1_000_000).contains(&self.candidates)
            && self.logical_bytes > 0
            && self.depth <= 64
            && !self.time.is_zero()
            && self.time <= Duration::from_secs(3600)
    }
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Progress {
    pub visited: u64,
    pub logical_bytes: u64,
    pub candidates: usize,
    pub finished: bool,
}

pub fn normalize(path: &Path, cwd: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() || !cwd.is_absolute() {
        return None;
    }
    let p = if path.is_absolute() {
        path.to_owned()
    } else {
        cwd.join(path)
    };
    let mut normalized = PathBuf::from("/");
    for component in p.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(n) => normalized.push(n),
            _ => return None, // no parent traversal or platform prefixes
        }
    }
    Some(normalized)
}
pub fn denied(path: &Path) -> bool {
    path == Path::new("/")
        || ["/proc", "/sys", "/dev"]
            .iter()
            .any(|p| path.starts_with(p))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::*;
    use ds_domain::{path_hex, Candidate, Evidence};
    use ds_isolation::OfflineGuard;
    use std::{
        collections::HashSet,
        fs::{self, File},
        os::{
            fd::AsRawFd,
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };

    pub(super) const PATH_BUDGET: usize = 8 * 1024 * 1024;
    struct Walker<'a> {
        guard: &'a OfflineGuard,
        limits: Limits,
        recursive: bool,
        cancel: &'a AtomicBool,
        deadline: Instant,
        report: ScanReport,
        seen_candidates: HashSet<PathBuf>,
        stopped: bool,
        path_bytes: usize,
        logical_bytes: u64,
        progress: &'a mut dyn FnMut(Progress),
        watch: Option<&'a mut watch::Subscriptions>,
    }
    impl Walker<'_> {
        fn notify(&mut self, finished: bool) {
            (self.progress)(Progress {
                visited: self.report.visited,
                logical_bytes: self.logical_bytes,
                candidates: self.report.candidates.len(),
                finished,
            });
        }
        fn permitted(&mut self, path: &Path) -> bool {
            if denied(path) {
                self.report.skip(SkipReason::DeniedPath);
                false
            } else if !self.guard.mounts().permits(path) {
                self.report.skip(SkipReason::NonlocalMount);
                false
            } else {
                true
            }
        }
        fn take(&mut self) -> bool {
            if self.stopped {
                return false;
            }
            if self.report.visited % 256 == 0 {
                self.notify(false);
            }
            let reason = if self.cancel.load(Ordering::Relaxed) {
                Some(SkipReason::Cancelled)
            } else if self.report.visited >= self.limits.entries || Instant::now() >= self.deadline
            {
                Some(SkipReason::BudgetExhausted)
            } else {
                None
            };
            if let Some(reason) = reason {
                self.report.skip(reason);
                self.stopped = true;
                false
            } else {
                self.report.visited += 1;
                true
            }
        }
        fn visit(&mut self, parent: Option<&File>, path: &Path, device: Option<u64>, depth: usize) {
            if !self.take() || !self.permitted(path) {
                return;
            }
            let handle = match parent {
                None => match &self.watch {
                    Some(watch) => watch.open_scope(self.guard, path),
                    None => self.guard.target(path),
                },
                Some(dir) => self.guard.child(dir, path),
            };
            let file = match handle {
                Ok(f) => f,
                Err(e) => {
                    self.report.skip(if e.raw_os_error() == Some(libc::EXDEV) {
                        SkipReason::DeviceBoundary
                    } else {
                        SkipReason::InaccessibleOrChanged
                    });
                    return;
                }
            };
            let Ok(meta) = file.metadata() else {
                self.report.skip(SkipReason::InaccessibleOrChanged);
                return;
            };
            if meta.file_type().is_symlink() {
                self.report.skip(SkipReason::Symlink);
                return;
            }
            if device.is_some_and(|d| d != meta.dev()) {
                self.report.skip(SkipReason::DeviceBoundary);
                return;
            }
            if meta.is_file() {
                self.report.regular_file_visits += 1;
                // Count every visit, including unknown names and repeated
                // hard links. The boundary file receives no routing evidence.
                if meta.len() > self.limits.logical_bytes - self.logical_bytes {
                    self.report.skip(SkipReason::BudgetExhausted);
                    self.stopped = true;
                    return;
                }
                self.logical_bytes += meta.len();
                let profile = profiles::classify_path(path);
                if let Some(watch) = &mut self.watch {
                    watch.record(path, meta.len(), profile.is_some());
                }
                if let Some(profile) = profile {
                    if !self.seen_candidates.contains(path) {
                        let len = path.as_os_str().as_bytes().len();
                        if self.report.candidates.len() >= self.limits.candidates
                            || len > 16384
                            || self.path_bytes + len > PATH_BUDGET
                        {
                            self.report.skip(SkipReason::BudgetExhausted);
                            self.stopped = true;
                            return;
                        }
                        self.path_bytes += len;
                        self.seen_candidates.insert(path.to_owned());
                        let candidate = Candidate {
                            path_hex: path_hex(path.as_os_str().as_bytes()),
                            kind: profile.kind,
                            profile_id: profile.id.to_owned(),
                            size_bytes: meta.len(),
                            evidence: Evidence::FilenameOnly,
                        };
                        if let Some(watch) = &mut self.watch {
                            watch.remember(path, &candidate);
                        }
                        self.report.candidates.push(candidate);
                    }
                } else {
                    self.report.unmatched_regular_file_visits += 1;
                }
                return;
            }
            if !meta.is_dir() {
                self.report.skip(SkipReason::SpecialFile);
                return;
            }
            if depth > 0 && !self.recursive {
                self.report.skip(SkipReason::NonrecursiveDirectory);
                return;
            }
            if depth >= self.limits.depth {
                self.report.skip(SkipReason::DepthLimit);
                return;
            }
            if let Some(watch) = &mut self.watch {
                match watch.add(&file, path) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(_) => {
                        self.stopped = true;
                        self.report.skip(SkipReason::InaccessibleOrChanged);
                        return;
                    }
                }
            }
            // Linux procfs descriptor anchor: the open directory remains stable
            // if its path is renamed; metadata is resolved relative to its fd.
            // openat2 rejects mount transitions below this descriptor.
            let anchor = format!("/proc/self/fd/{}", file.as_raw_fd());
            let Ok(children) = fs::read_dir(anchor) else {
                self.report.skip(SkipReason::InaccessibleOrChanged);
                return;
            };
            let first_candidate = self.report.candidates.len();
            for entry in children {
                if self.stopped {
                    break;
                }
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name();
                        self.visit(Some(&file), &path.join(&name), Some(meta.dev()), depth + 1);
                    }
                    Err(_) => {
                        self.report.skip(SkipReason::InaccessibleOrChanged);
                        break;
                    }
                }
            }
            // A pinned handle can outlive its binding to the authorized name.
            // Never attribute stale observations to the replacement directory.
            let current = match parent {
                Some(parent) => self.guard.child(parent, path),
                None => self.guard.target(path),
            }
            .and_then(|f| f.metadata());
            if !current.is_ok_and(|after| same_directory(&meta, &after)) {
                self.report.candidates.truncate(first_candidate);
                self.report.skip(SkipReason::InaccessibleOrChanged);
                self.stopped = true;
            }
        }
    }

    fn same_directory(before: &fs::Metadata, after: &fs::Metadata) -> bool {
        after.is_dir()
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
    }

    pub fn scan(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        recursive: bool,
        limits: Limits,
        cancel: &AtomicBool,
    ) -> Result<ScanReport, &'static str> {
        scan_with_progress(guard, targets, recursive, limits, cancel, &mut |_| {})
    }
    pub fn scan_with_progress(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        recursive: bool,
        limits: Limits,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<ScanReport, &'static str> {
        traverse(guard, targets, recursive, limits, cancel, progress, None)
    }
    pub(super) fn traverse(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        recursive: bool,
        limits: Limits,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
        watch: Option<&mut watch::Subscriptions>,
    ) -> Result<ScanReport, &'static str> {
        if watch.is_some() && (targets.len() != 1 || !targets[0].is_absolute()) {
            return Err("invalid_watch");
        }
        if targets.is_empty() || targets.len() > 1024 || !limits.valid() {
            return Err("invalid_scan_request");
        }
        let cwd = std::env::current_dir().map_err(|_| "invalid_working_directory")?;
        let mut walker = Walker {
            guard,
            limits,
            recursive,
            cancel,
            deadline: Instant::now() + limits.time,
            report: ScanReport::default(),
            seen_candidates: HashSet::new(),
            stopped: false,
            path_bytes: 0,
            logical_bytes: 0,
            progress,
            watch,
        };
        let mut paths = Vec::new();
        for t in targets {
            if let Some(path) = normalize(t, &cwd) {
                paths.push(path);
            } else {
                walker.report.skip(SkipReason::DeniedPath);
            }
        }
        paths.sort();
        paths.dedup();
        for path in paths {
            if walker.stopped {
                break;
            }
            walker.visit(None, &path, None, 0);
        }
        if walker.watch.as_ref().is_some_and(|w| w.failed) {
            return Err("watch_unavailable");
        }
        if !walker.stopped {
            if cancel.load(Ordering::Relaxed) {
                walker.report.skip(SkipReason::Cancelled);
            } else if Instant::now() >= walker.deadline {
                walker.report.skip(SkipReason::BudgetExhausted);
            }
        }
        walker.report.profile_registry_version = profiles::REGISTRY_VERSION;
        walker.report.normalize();
        walker.notify(true);
        Ok(walker.report)
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::{scan, scan_with_progress};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn candidate_classification() {
        assert_eq!(
            classify(".env.local"),
            Some(CandidateKind::ConfigurationCandidate)
        );
        assert_eq!(
            classify("server.crt"),
            Some(CandidateKind::CertificateCandidate)
        );
        assert_eq!(
            classify("sample.kdbx"),
            Some(CandidateKind::PasswordVaultCandidate)
        );
        assert_eq!(classify("ordinary.txt"), None);
    }
    #[test]
    fn explicit_paths_only() {
        assert_eq!(
            normalize(Path::new("./a"), Path::new("/tmp")),
            Some(PathBuf::from("/tmp/a"))
        );
        assert!(normalize(Path::new("../a"), Path::new("/tmp")).is_none());
        assert!(denied(Path::new("/proc/self")));
        assert!(!denied(Path::new("/process")));
    }
}
