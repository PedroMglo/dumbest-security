//! Filename/metadata inventory only. Never open a regular file for reading.
use ds_domain::{CandidateKind, ScanReport, SkipReason};
use std::{
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub mod profiles;

pub fn classify(name: &str) -> Option<CandidateKind> {
    profiles::classify_path(Path::new(name)).map(|p| p.kind)
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub entries: u64,
    pub depth: usize,
    pub time: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            entries: 10_000,
            depth: 32,
            time: Duration::from_secs(30),
        }
    }
}
impl Limits {
    pub fn valid(self) -> bool {
        (1..=1_000_000).contains(&self.entries)
            && self.depth <= 64
            && !self.time.is_zero()
            && self.time <= Duration::from_secs(3600)
    }
}

pub fn normalize(path: &Path, cwd: &Path) -> Option<PathBuf> {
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
        ffi::{CString, OsStr},
        fs::{self, File},
        io,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };

    // SAFETY boundary: openat with O_PATH never opens regular file content.
    // The returned fd has one owner; O_NOFOLLOW rejects following the last link.
    fn open_path(dir: libc::c_int, name: &OsStr, directory: bool) -> io::Result<File> {
        let name = CString::new(name.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let flags = libc::O_PATH
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | if directory { libc::O_DIRECTORY } else { 0 };
        let fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }

    struct Walker<'a> {
        guard: &'a OfflineGuard,
        limits: Limits,
        recursive: bool,
        cancel: &'a AtomicBool,
        deadline: Instant,
        report: ScanReport,
        seen_candidates: HashSet<PathBuf>,
        stopped: bool,
    }
    impl Walker<'_> {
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
        fn target(&mut self, path: &Path) {
            if self.stopped || !self.permitted(path) {
                return;
            }
            let Some(name) = path.file_name() else {
                self.report.skip(SkipReason::DeniedPath);
                return;
            };
            let Ok(mut parent) = open_path(libc::AT_FDCWD, OsStr::new("/"), true) else {
                self.report.skip(SkipReason::InaccessibleOrChanged);
                return;
            };
            let mut prefix = PathBuf::from("/");
            if let Some(parent_path) = path.parent() {
                for part in parent_path.components() {
                    let Component::Normal(part) = part else {
                        continue;
                    };
                    prefix.push(part);
                    if !self.permitted(&prefix) {
                        return;
                    }
                    match open_path(parent.as_raw_fd(), part, true) {
                        Ok(next) => parent = next,
                        Err(_) => {
                            self.report.skip(SkipReason::InaccessibleOrChanged);
                            return;
                        }
                    }
                }
            }
            self.visit(&parent, name, path, None, 0);
        }
        fn visit(
            &mut self,
            parent: &File,
            name: &OsStr,
            path: &Path,
            device: Option<u64>,
            depth: usize,
        ) {
            if self.stopped || !self.take() || !self.permitted(path) {
                return;
            }
            let Ok(file) = open_path(parent.as_raw_fd(), name, false) else {
                self.report.skip(SkipReason::InaccessibleOrChanged);
                return;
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
                if let Some(profile) = profiles::classify_path(path) {
                    if self.seen_candidates.insert(path.to_owned()) {
                        self.report.candidates.push(Candidate {
                            path_hex: path_hex(path.as_os_str().as_bytes()),
                            kind: profile.kind,
                            profile_id: profile.id.to_owned(),
                            size_bytes: meta.len(),
                            evidence: Evidence::FilenameOnly,
                        });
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
            // Linux procfs descriptor anchor: the open directory remains stable
            // if its path is renamed; metadata is resolved relative to its fd.
            // Host mount changes and same-device bind mounts need stronger confinement.
            let anchor = format!("/proc/self/fd/{}", file.as_raw_fd());
            let Ok(children) = fs::read_dir(anchor) else {
                self.report.skip(SkipReason::InaccessibleOrChanged);
                return;
            };
            for entry in children {
                if self.stopped {
                    break;
                }
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name();
                        self.visit(&file, &name, &path.join(&name), Some(meta.dev()), depth + 1);
                    }
                    Err(_) => {
                        self.report.skip(SkipReason::InaccessibleOrChanged);
                        break;
                    }
                }
            }
        }
    }
    pub fn scan(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        recursive: bool,
        limits: Limits,
        cancel: &AtomicBool,
    ) -> Result<ScanReport, &'static str> {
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
            walker.target(&path);
        }
        walker.report.profile_registry_version = profiles::REGISTRY_VERSION;
        walker.report.normalize();
        Ok(walker.report)
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::scan;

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
