//! Filename/metadata inventory only. Never open a regular file for reading.
pub use ds_domain::coverage::ScanStop;
use ds_domain::{CandidateKind, ScanReport, SkipReason};
use std::{
    path::{Component, Path, PathBuf},
    time::Duration,
};

mod config_value;
pub mod credential_reuse;
pub mod formats;
pub mod kdbx;
pub mod kubernetes;
mod manifest_document;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod partitions;
pub mod profiles;
pub mod projection;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod symlink_visits;
pub mod synthetic_references;
pub mod vault_snapshot;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod watch;
mod xml_value;

/// Maximum total raw path bytes retained by a path-bearing metadata inventory.
pub use ds_domain::coverage::MAX_SCAN_PATH_BYTES;
const MAX_SCAN_TARGETS: usize = 1024;
/// Maximum native path length in a scan occurrence or an explicit planned target.
pub const MAX_TARGET_PATH_BYTES: usize = 16 * 1024;

pub fn classify(name: &str) -> Option<CandidateKind> {
    profiles::classify_path(Path::new(name)).map(|p| p.kind)
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub entries: u64,
    /// Maximum distinct file occurrences retained in this scan.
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

#[derive(Clone, Copy, Debug)]
pub struct ScanOptions {
    pub recursive: bool,
    pub limits: Limits,
    pub registry: profiles::Registry,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SummaryProfiles {
    pub filenames: bool,
    pub symlinks: bool,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Progress {
    pub visited: u64,
    pub logical_bytes: u64,
    pub candidates: usize,
    pub finished: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_by: Option<ScanStop>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationProgress>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct VerificationProgress {
    pub rejected_scopes: usize,
    pub discarded_candidates: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub rejected_subtrees: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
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
fn metadata_error(error: std::io::Error) -> SkipReason {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => SkipReason::AccessDenied,
        std::io::ErrorKind::NotFound => SkipReason::PathMissing,
        _ => SkipReason::InaccessibleOrChanged,
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn target_error(error: std::io::Error) -> SkipReason {
    if error.raw_os_error() == Some(libc::EXDEV) {
        SkipReason::DeviceBoundary
    } else {
        metadata_error(error)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::*;
    use crate::symlink_visits::SymlinkVisits;
    use data_encoding::HEXLOWER_PERMISSIVE;
    use ds_domain::{
        coverage::{symlink_profiles, Summary},
        file_objects::{
            FileObject, FileObjectCapture, UntrackedReason, VersionDiagnostics, VersionTracking,
        },
        path_hex,
        snapshot::Profile,
        Candidate,
    };
    use ds_isolation::{MountPolicy, OfflineGuard};
    use std::{
        collections::{BTreeMap, HashMap, HashSet},
        fs::{self, File},
        ops::Range,
        os::{
            fd::AsRawFd,
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };

    #[derive(Default)]
    pub(super) struct ScanAttachment<'a> {
        pub watch: Option<&'a mut watch::Subscriptions>,
        pub file_objects: Option<&'a mut Vec<Option<FileObject>>>,
        pub version_diagnostics: Option<&'a mut VersionDiagnostics>,
        pub(super) symlink_profiles: Option<SymlinkVisits>,
    }

    // Include record storage in the budget for retained names and metadata.
    const MAX_ANCHOR_BYTES: usize = 8 * 1024 * 1024;

    struct Binding {
        path: PathBuf,
        metadata: fs::Metadata,
        subtree_end: usize,
        candidates: Range<usize>,
        revisits: Range<usize>,
    }

    fn binding_bytes(path_bytes: usize) -> usize {
        path_bytes + std::mem::size_of::<Binding>()
    }

    pub(super) fn exact_file_batch_limit(max_path_bytes: usize) -> usize {
        MAX_SCAN_TARGETS.min(MAX_ANCHOR_BYTES / binding_bytes(max_path_bytes))
    }

    enum BindingFailure {
        Interrupted(ScanStop),
        Metadata(SkipReason),
    }

    struct Revisit {
        candidate: usize,
        size_bytes: u64,
        version: Option<FileObservation>,
    }

    #[derive(PartialEq, Eq, Hash)]
    struct HardLinkIdentity {
        attributes: FileObject,
        size: u64,
        links: u64,
    }

    #[derive(PartialEq, Eq)]
    enum FileObservation {
        Version(FileObject),
        HardLinked(HardLinkIdentity),
        Untracked(UntrackedReason),
    }

    impl FileObservation {
        fn untracked_reason(&self) -> Option<UntrackedReason> {
            match self {
                Self::Version(object) if object.modified.is_some() => None,
                Self::Version(_) => Some(UntrackedReason::AttributesUnavailable),
                Self::HardLinked(_) => Some(UntrackedReason::MultipleHardLinks),
                Self::Untracked(reason) => Some(*reason),
            }
        }
    }

    struct Scope {
        root: PathBuf,
        bindings: Range<usize>,
        candidates: Range<usize>,
        revisits: Range<usize>,
    }

    #[derive(Default)]
    struct SummaryIndex {
        directories: HashMap<PathBuf, HashMap<std::ffi::OsString, usize>>,
        profiles: Vec<Profile>,
        index_bytes: usize,
    }

    impl SummaryIndex {
        // Account for table capacity and a profile per candidate as well as
        // retained strings. Directory names are shared by all entries in a directory.
        const MAX_INDEX_BYTES: usize = 3 * MAX_SCAN_PATH_BYTES;

        fn record(
            &mut self,
            path: &Path,
            profile: Profile,
            max_candidates: usize,
        ) -> Result<Option<usize>, ScanStop> {
            let parent = path.parent().expect("regular file has a parent");
            let name = path.file_name().expect("regular file has a name");
            let directory = self.directories.get_mut(parent);
            if let Some(index) = directory.as_ref().and_then(|entries| entries.get(name)) {
                return Ok(Some(*index));
            }
            if self.profiles.len() >= max_candidates {
                return Err(ScanStop::CandidateLimit);
            }
            if path.as_os_str().as_bytes().len() > MAX_TARGET_PATH_BYTES {
                return Err(ScanStop::PathLengthLimit);
            }
            let mut bytes = name.as_bytes().len()
                + 2 * std::mem::size_of::<(std::ffi::OsString, usize)>()
                + 2 * std::mem::size_of::<Profile>();
            if directory.is_none() {
                bytes += parent.as_os_str().as_bytes().len()
                    + 2 * std::mem::size_of::<(PathBuf, HashMap<std::ffi::OsString, usize>)>();
            }
            if bytes > Self::MAX_INDEX_BYTES - self.index_bytes {
                return Err(ScanStop::SummaryIndexLimit);
            }
            let directory = match directory {
                Some(directory) => directory,
                None => self.directories.entry(parent.to_owned()).or_default(),
            };
            directory.insert(name.to_owned(), self.profiles.len());
            self.profiles.push(profile);
            self.index_bytes += bytes;
            Ok(None)
        }
    }

    struct Walker<'a> {
        guard: &'a OfflineGuard,
        limits: Limits,
        recursive: bool,
        registry: profiles::Registry,
        cancel: &'a AtomicBool,
        deadline: Instant,
        report: ScanReport,
        seen_candidates: HashMap<PathBuf, usize>,
        observed_versions: Vec<FileObservation>,
        summary_index: Option<SummaryIndex>,
        scope_start: usize,
        verification: VerificationProgress,
        path_bytes: usize,
        bindings: Vec<Binding>,
        revisits: Vec<Revisit>,
        anchor_bytes: usize,
        logical_bytes: u64,
        progress: &'a mut dyn FnMut(Progress),
        attachment: ScanAttachment<'a>,
    }
    impl Walker<'_> {
        fn summary(&self, filenames: bool) -> Option<Summary> {
            let index = self.summary_index.as_ref()?;
            let unprofiled = index
                .profiles
                .iter()
                .filter(|&&profile| profile == Profile::UnprofiledFile)
                .count();
            let summary = Summary::from_counted_scan(
                &self.report,
                index.profiles.len() as u64,
                unprofiled as u64,
            )?;
            if !filenames {
                return Some(summary);
            }
            let mut counts = BTreeMap::new();
            for &profile in &index.profiles {
                *counts.entry(profile).or_default() += 1;
            }
            summary.with_filename_profiles(counts)
        }

        fn candidate_count(&self) -> usize {
            self.summary_index.as_ref().map_or_else(
                || self.report.candidates.len(),
                |index| index.profiles.len(),
            )
        }

        fn notify(&mut self, finished: bool) {
            let candidates = self.candidate_count();
            (self.progress)(Progress {
                visited: self.report.visited,
                logical_bytes: self.logical_bytes,
                candidates,
                finished,
                stopped_by: self.report.stopped_by,
                verification: (finished && self.verification != VerificationProgress::default())
                    .then_some(self.verification),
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
            if self.report.stopped_by.is_some() {
                return false;
            }
            if self.report.visited.is_multiple_of(256) {
                self.notify(false);
            }
            let reason = self.interruption().or_else(|| {
                (self.report.visited >= self.limits.entries).then_some(ScanStop::EntryLimit)
            });
            if let Some(reason) = reason {
                self.stop(reason);
                false
            } else {
                self.report.visited += 1;
                true
            }
        }

        fn interruption(&self) -> Option<ScanStop> {
            if self.cancel.load(Ordering::Relaxed) {
                Some(ScanStop::Cancelled)
            } else if Instant::now() >= self.deadline {
                Some(ScanStop::Deadline)
            } else {
                None
            }
        }

        fn stop(&mut self, reason: ScanStop) {
            self.stop_with_skip(reason, reason.skip_reason());
        }

        fn stop_with_skip(&mut self, reason: ScanStop, skip: SkipReason) {
            self.report.stopped_by.get_or_insert(reason);
            self.report.skip(skip);
        }

        fn remember_binding(&mut self, path: &Path, metadata: &fs::Metadata) -> bool {
            let bytes = binding_bytes(path.as_os_str().as_bytes().len());
            if !self.reserve_anchor_bytes(bytes) {
                return false;
            }
            self.bindings.push(Binding {
                path: path.to_owned(),
                metadata: metadata.clone(),
                subtree_end: self.bindings.len() + 1,
                candidates: 0..0,
                revisits: 0..0,
            });
            true
        }

        fn reserve_anchor_bytes(&mut self, bytes: usize) -> bool {
            if bytes > MAX_ANCHOR_BYTES - self.anchor_bytes {
                self.stop(ScanStop::AnchorByteLimit);
                return false;
            }
            self.anchor_bytes += bytes;
            true
        }

        fn verify_binding(&self, binding: &Binding) -> Result<(), BindingFailure> {
            if let Some(reason) = self.interruption() {
                return Err(BindingFailure::Interrupted(reason));
            }
            let current = self
                .guard
                .target(&binding.path)
                .and_then(|file| file.metadata());
            compare_metadata(&binding.metadata, current).map_err(BindingFailure::Metadata)
        }

        fn verify_scope(&self, scope: &Scope) -> Result<Vec<(usize, SkipReason)>, BindingFailure> {
            let mut index = scope.bindings.start;
            let mut rejected = Vec::new();
            while index < scope.bindings.end {
                let binding = &self.bindings[index];
                match self.verify_binding(binding) {
                    Ok(()) => index += 1,
                    Err(BindingFailure::Metadata(reason))
                        if index != scope.bindings.start && self.attachment.watch.is_none() =>
                    {
                        // Descendant observations depend on this directory binding.
                        rejected.push((index, reason));
                        index = binding.subtree_end;
                    }
                    Err(failure) => return Err(failure),
                }
            }
            Ok(rejected)
        }

        fn verify_scopes(
            &mut self,
            scopes: Vec<Scope>,
            mounts: &MountPolicy,
        ) -> Result<(), &'static str> {
            let checked: Vec<_> = scopes
                .iter()
                .map(|scope| self.verify_scope(scope))
                .collect();
            let current = self
                .guard
                .scan_mount_snapshot()
                .map_err(|_| "mount_policy_unavailable")?;
            let changed = current.changes_since(mounts);
            let mut discarded = Vec::new();
            let mut retained_by_revisit = HashSet::new();
            for (scope, result) in scopes.into_iter().zip(checked) {
                let result = result.and_then(|subtrees| {
                    if !scope.bindings.is_empty() && changed.affects(&scope.root) {
                        Err(BindingFailure::Metadata(SkipReason::ChangedDuringScan))
                    } else {
                        Ok(subtrees)
                    }
                });
                let subtrees = match result {
                    Ok(subtrees) => subtrees,
                    Err(failure) => {
                        self.verification.rejected_scopes += 1;
                        match failure {
                            BindingFailure::Metadata(reason) => self.report.skip(reason),
                            BindingFailure::Interrupted(reason)
                                if !self.report.skipped.contains_key(&reason.skip_reason()) =>
                            {
                                self.stop(reason);
                            }
                            BindingFailure::Interrupted(_) => {}
                        }
                        discarded.push(scope.candidates);
                        continue;
                    }
                };
                for &(index, reason) in &subtrees {
                    self.verification.rejected_subtrees += 1;
                    self.report.skip(reason);
                    discarded.push(self.bindings[index].candidates.clone());
                }
                // A later validated scope can supply an independent observation
                // for a path first visited under another scope.
                let mut rejected_revisits = subtrees
                    .iter()
                    .map(|&(index, _)| &self.bindings[index].revisits)
                    .peekable();
                for index in scope.revisits {
                    if is_rejected(index, &mut rejected_revisits) {
                        continue;
                    }
                    let revisit = &mut self.revisits[index];
                    if !discarded.is_empty() {
                        retained_by_revisit.insert(revisit.candidate);
                    }
                    if self.summary_index.is_none() {
                        self.report.candidates[revisit.candidate].size_bytes = revisit.size_bytes;
                    }
                    if self.attachment.file_objects.is_some() {
                        self.observed_versions[revisit.candidate] =
                            revisit.version.take().ok_or("invalid_report")?;
                    }
                }
            }
            let before = self.candidate_count();
            if let Some(index) = &mut self.summary_index {
                retain_confirmed(&mut index.profiles, &discarded, &retained_by_revisit);
            } else {
                retain_confirmed(
                    &mut self.report.candidates,
                    &discarded,
                    &retained_by_revisit,
                );
            }
            self.verification.discarded_candidates += before - self.candidate_count();
            retain_confirmed(
                &mut self.observed_versions,
                &discarded,
                &retained_by_revisit,
            );
            Ok(())
        }

        fn finish_candidates(&mut self) -> Result<(), &'static str> {
            let Some(objects) = self.attachment.file_objects.take() else {
                self.report.normalize();
                return Ok(());
            };
            if self.observed_versions.len() != self.report.candidates.len() {
                return Err("invalid_report");
            }
            let mut rows: Vec<_> = std::mem::take(&mut self.report.candidates)
                .into_iter()
                .zip(std::mem::take(&mut self.observed_versions))
                .collect();
            // Directory checks guard name bindings. An in-place file write can
            // change a captured version without changing the enclosing directory.
            let before = rows.len();
            rows.retain_mut(|(candidate, observation)| {
                if matches!(observation, FileObservation::Untracked(_)) {
                    return true;
                }
                if let Some(reason) = self.interruption() {
                    if !self.report.skipped.contains_key(&reason.skip_reason()) {
                        self.stop(reason);
                    }
                    let reason = match observation {
                        FileObservation::HardLinked(_) => UntrackedReason::MultipleHardLinks,
                        _ => UntrackedReason::VerificationInterrupted,
                    };
                    *observation = FileObservation::Untracked(reason);
                    return true;
                }
                if let Err(reason) = verify_file_observation(self.guard, candidate, observation) {
                    self.report.skip(reason);
                    return false;
                }
                true
            });
            self.verification.discarded_candidates += before - rows.len();
            rows.sort_unstable_by(|(a, _), (b, _)| a.path_hex.cmp(&b.path_hex));
            let mut tracking = VersionTracking::default();
            let mut diagnostics = self.attachment.version_diagnostics.take();
            let mut groups = HashMap::<HardLinkIdentity, Vec<u32>>::new();
            (self.report.candidates, *objects) = rows
                .into_iter()
                .enumerate()
                .map(|(ordinal, (candidate, version))| {
                    let reason = version.untracked_reason();
                    tracking.record(reason);
                    if let Some(diagnostics) = diagnostics.as_deref_mut() {
                        diagnostics.reasons.push(reason);
                    }
                    let object = match version {
                        FileObservation::Version(object) => Some(object),
                        FileObservation::HardLinked(identity) => {
                            groups.entry(identity).or_default().push(ordinal as u32);
                            None
                        }
                        FileObservation::Untracked(_) => None,
                    };
                    (candidate, object)
                })
                .unzip();
            if let Some(diagnostics) = diagnostics {
                diagnostics
                    .hard_link_groups
                    .extend(groups.into_iter().filter_map(|(identity, members)| {
                        (members.len() >= 2 && members.len() as u64 <= identity.links)
                            .then_some(members)
                    }));
                diagnostics
                    .hard_link_groups
                    .sort_unstable_by_key(|members| members[0]);
            }
            self.report.version_tracking = Some(tracking);
            Ok(())
        }

        fn record_revisit(&mut self, candidate: usize, file: &File, meta: &fs::Metadata) {
            if candidate < self.scope_start
                && self.reserve_anchor_bytes(std::mem::size_of::<Revisit>())
            {
                self.revisits.push(Revisit {
                    candidate,
                    size_bytes: meta.len(),
                    version: self.attachment.file_objects.as_ref().map(|_| {
                        observe_file(
                            self.guard,
                            file,
                            meta,
                            self.attachment.version_diagnostics.is_some(),
                        )
                    }),
                });
            }
        }

        fn record_candidate(
            &mut self,
            path: &Path,
            file: &File,
            meta: &fs::Metadata,
            profile: &profiles::Profile,
        ) {
            if let Some(index) = &mut self.summary_index {
                match index.record(path, profile.id, self.limits.candidates) {
                    Ok(Some(candidate)) => self.record_revisit(candidate, file, meta),
                    Err(reason) => self.stop(reason),
                    Ok(None) => {}
                }
                return;
            }
            if let Some(&candidate) = self.seen_candidates.get(path) {
                self.record_revisit(candidate, file, meta);
                return;
            }
            let len = path.as_os_str().as_bytes().len();
            let index = self.report.candidates.len();
            let limit = if index >= self.limits.candidates {
                Some(ScanStop::CandidateLimit)
            } else if len > MAX_TARGET_PATH_BYTES {
                Some(ScanStop::PathLengthLimit)
            } else if self.path_bytes + len > MAX_SCAN_PATH_BYTES {
                Some(ScanStop::PathByteLimit)
            } else {
                None
            };
            if let Some(reason) = limit {
                self.stop(reason);
                return;
            }
            self.path_bytes += len;
            self.seen_candidates.insert(path.to_owned(), index);
            let candidate = Candidate {
                path_hex: path_hex(path.as_os_str().as_bytes()),
                kind: profile.kind,
                profile_id: profile.id.label().to_owned(),
                size_bytes: meta.len(),
                evidence: profile.kind.evidence(),
            };
            if let (Some(watch), None) = (&mut self.attachment.watch, &self.attachment.file_objects)
            {
                watch.remember(path, &candidate);
            }
            if self.attachment.file_objects.is_some() {
                self.observed_versions.push(observe_file(
                    self.guard,
                    file,
                    meta,
                    self.attachment.version_diagnostics.is_some(),
                ));
            }
            self.report.candidates.push(candidate);
        }

        fn visit(&mut self, parent: Option<&File>, path: &Path, device: Option<u64>, depth: usize) {
            if !self.take() || !self.permitted(path) {
                return;
            }
            let handle = match parent {
                None => match &self.attachment.watch {
                    Some(watch) => watch.open_scope(self.guard, path),
                    None => self.guard.target(path),
                },
                Some(dir) => self.guard.child(dir, path),
            };
            let file = match handle {
                Ok(f) => f,
                Err(e) => {
                    self.report.skip(target_error(e));
                    return;
                }
            };
            let meta = match file.metadata() {
                Ok(meta) => meta,
                Err(error) => {
                    self.report.skip(metadata_error(error));
                    return;
                }
            };
            if meta.file_type().is_symlink() {
                self.report.skip(SkipReason::Symlink);
                if let Some(visits) = &mut self.attachment.symlink_profiles {
                    visits.record(self.registry, path);
                }
                return;
            }
            if device.is_some_and(|d| d != meta.dev()) {
                self.report.skip(SkipReason::DeviceBoundary);
                return;
            }
            if meta.is_file() {
                self.report.regular_file_visits += 1;
                if parent.is_none() && !self.remember_binding(path, &meta) {
                    return;
                }
                // Count every visit, including unknown names and repeated
                // hard links. The boundary file receives no routing evidence.
                if meta.len() > self.limits.logical_bytes - self.logical_bytes {
                    self.stop(ScanStop::LogicalByteLimit);
                    return;
                }
                self.logical_bytes += meta.len();
                let filename_profile = self.registry.classify_path(path);
                if filename_profile.is_none() {
                    self.report.unmatched_regular_file_visits += 1;
                }
                let profile = filename_profile.or_else(|| self.registry.unprofiled());
                if let (Some(watch), None) =
                    (&mut self.attachment.watch, &self.attachment.file_objects)
                {
                    watch.record(
                        path,
                        meta.len(),
                        filename_profile.is_some(),
                        profile.is_some(),
                    );
                }
                if let Some(profile) = profile {
                    self.record_candidate(path, &file, &meta, profile);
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
            if let Some(watch) = &mut self.attachment.watch {
                match watch.add(&file, path) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(_) => {
                        self.stop(ScanStop::ScopeChanged);
                        return;
                    }
                }
            }
            // Linux procfs descriptor anchor: the open directory remains stable
            // if its path is renamed; metadata is resolved relative to its fd.
            // openat2 rejects mount transitions below this descriptor.
            let anchor = format!("/proc/self/fd/{}", file.as_raw_fd());
            let children = match fs::read_dir(anchor) {
                Ok(children) => children,
                Err(error) => {
                    self.report.skip(metadata_error(error));
                    return;
                }
            };
            let first_candidate = self.candidate_count();
            let first_binding = self.bindings.len();
            let first_revisit = self.revisits.len();
            if !self.remember_binding(path, &meta) {
                return;
            }
            for entry in children {
                if self.report.stopped_by.is_some() {
                    break;
                }
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name();
                        self.visit(Some(&file), &path.join(&name), Some(meta.dev()), depth + 1);
                    }
                    Err(error) => {
                        self.report.skip(metadata_error(error));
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
            if let Err(reason) = compare_metadata(&meta, current) {
                self.verification.discarded_candidates += self.candidate_count() - first_candidate;
                if let Some(index) = &mut self.summary_index {
                    index.profiles.truncate(first_candidate);
                } else {
                    self.report.candidates.truncate(first_candidate);
                }
                self.bindings.truncate(first_binding);
                self.revisits.truncate(first_revisit);
                self.observed_versions.truncate(first_candidate);
                self.stop_with_skip(ScanStop::ScopeChanged, reason);
                return;
            }
            let subtree_end = self.bindings.len();
            let candidate_end = self.candidate_count();
            let binding = &mut self.bindings[first_binding];
            binding.subtree_end = subtree_end;
            binding.candidates = first_candidate..candidate_end;
            binding.revisits = first_revisit..self.revisits.len();
        }
    }

    fn observe_file(
        guard: &OfflineGuard,
        file: &File,
        meta: &fs::Metadata,
        associate_links: bool,
    ) -> FileObservation {
        let links = meta.nlink();
        if links > 1 {
            if associate_links {
                if let Ok(attributes) = object_attributes(guard, file, meta) {
                    if attributes.modified.is_none() {
                        return FileObservation::Untracked(UntrackedReason::MultipleHardLinks);
                    }
                    return FileObservation::HardLinked(HardLinkIdentity {
                        attributes,
                        size: meta.len(),
                        links,
                    });
                }
            }
            return FileObservation::Untracked(UntrackedReason::MultipleHardLinks);
        }
        match object_attributes(guard, file, meta) {
            Ok(object) => FileObservation::Version(object),
            Err(reason) => FileObservation::Untracked(reason),
        }
    }

    fn object_attributes(
        guard: &OfflineGuard,
        file: &File,
        meta: &fs::Metadata,
    ) -> Result<FileObject, UntrackedReason> {
        if meta.nlink() == 0 {
            return Err(UntrackedReason::AttributesUnavailable);
        }
        let stat = guard
            .file_object_attributes(file)
            .map_err(|_| UntrackedReason::AttributesUnavailable)?;
        let born = (stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec);
        if u64::from(stat.stx_nlink) != meta.nlink()
            || stat.stx_ino != meta.ino()
            || stat.stx_size != meta.len()
            || libc::makedev(stat.stx_dev_major, stat.stx_dev_minor) != meta.dev()
            || (stat.stx_ctime.tv_sec, i64::from(stat.stx_ctime.tv_nsec))
                != (meta.ctime(), meta.ctime_nsec())
            || stat.stx_mode & libc::S_IFMT as u16 != libc::S_IFREG as u16
            || stat.stx_mnt_id == 0
            || born == (0, 0)
            || born.1 >= 1_000_000_000
            || born > (stat.stx_ctime.tv_sec, stat.stx_ctime.tv_nsec)
        {
            return Err(UntrackedReason::AttributesUnavailable);
        }
        Ok(FileObject {
            mount: stat.stx_mnt_id,
            device: meta.dev(),
            inode: stat.stx_ino,
            born_seconds: born.0,
            born_nanos: born.1,
            modified: u32::try_from(meta.mtime_nsec())
                .ok()
                .filter(|&nanos| nanos < 1_000_000_000)
                .map(|nanos| (meta.mtime(), nanos)),
            changed: Some((stat.stx_ctime.tv_sec, stat.stx_ctime.tv_nsec)),
        })
    }

    fn verify_file_observation(
        guard: &OfflineGuard,
        candidate: &Candidate,
        expected: &FileObservation,
    ) -> Result<(), SkipReason> {
        let bytes = HEXLOWER_PERMISSIVE
            .decode(candidate.path_hex.as_bytes())
            .map_err(|_| SkipReason::InaccessibleOrChanged)?;
        let path = Path::new(std::ffi::OsStr::from_bytes(&bytes));
        let file = guard.target(path).map_err(metadata_error)?;
        let metadata = file.metadata().map_err(metadata_error)?;
        if !metadata.is_file() || metadata.len() != candidate.size_bytes {
            return Err(SkipReason::ChangedDuringScan);
        }
        let current = observe_file(
            guard,
            &file,
            &metadata,
            matches!(expected, FileObservation::HardLinked(_)),
        );
        if matches!(current, FileObservation::Untracked(_)) {
            return Err(SkipReason::InaccessibleOrChanged);
        }
        (&current == expected)
            .then_some(())
            .ok_or(SkipReason::ChangedDuringScan)
    }

    pub(super) fn compare_metadata(
        before: &fs::Metadata,
        current: std::io::Result<fs::Metadata>,
    ) -> Result<(), SkipReason> {
        same_entry(before, &current.map_err(metadata_error)?)
            .then_some(())
            .ok_or(SkipReason::ChangedDuringScan)
    }

    pub(super) fn same_entry(before: &fs::Metadata, after: &fs::Metadata) -> bool {
        before.file_type() == after.file_type()
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
    }

    fn retain_confirmed<T>(
        values: &mut Vec<T>,
        discarded: &[Range<usize>],
        retained_by_revisit: &HashSet<usize>,
    ) {
        if discarded.is_empty() {
            return;
        }
        let mut ranges = discarded.iter().peekable();
        let mut index = 0;
        values.retain(|_| {
            let keep = !is_rejected(index, &mut ranges) || retained_by_revisit.contains(&index);
            index += 1;
            keep
        });
    }

    fn is_rejected<'a>(
        index: usize,
        ranges: &mut std::iter::Peekable<impl Iterator<Item = &'a Range<usize>>>,
    ) -> bool {
        while ranges.peek().is_some_and(|range| range.end <= index) {
            ranges.next();
        }
        ranges.peek().is_some_and(|range| range.contains(&index))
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
        scan_with_options(
            guard,
            targets,
            ScanOptions {
                recursive,
                limits,
                registry: profiles::Registry::default(),
            },
            cancel,
            progress,
        )
    }

    pub fn scan_with_options(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        options: ScanOptions,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<ScanReport, &'static str> {
        traverse(
            guard,
            targets,
            options,
            cancel,
            progress,
            ScanAttachment::default(),
        )
    }

    pub fn scan_summary_with_options(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        options: ScanOptions,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Summary, &'static str> {
        scan_coverage(
            guard,
            targets,
            options,
            SummaryProfiles::default(),
            cancel,
            progress,
        )
        .map(|(summary, _)| summary)
    }

    pub fn scan_symlink_profiles(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        options: ScanOptions,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<symlink_profiles::Report, &'static str> {
        let (summary, profiles) = scan_coverage(
            guard,
            targets,
            options,
            SummaryProfiles {
                symlinks: true,
                ..SummaryProfiles::default()
            },
            cancel,
            progress,
        )?;
        symlink_profiles::Report::new(summary, profiles).ok_or("invalid_summary")
    }

    pub fn scan_coverage(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        options: ScanOptions,
        profiles: SummaryProfiles,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<(Summary, Vec<symlink_profiles::ProfileVisits>), &'static str> {
        let walker = walk(
            guard,
            targets,
            options,
            cancel,
            progress,
            ScanAttachment {
                symlink_profiles: profiles.symlinks.then(SymlinkVisits::default),
                ..Default::default()
            },
            true,
        )?;
        let summary = walker
            .summary(profiles.filenames)
            .ok_or("invalid_summary")?;
        let profiles = walker
            .attachment
            .symlink_profiles
            .map(SymlinkVisits::into_profiles)
            .unwrap_or_default();
        Ok((summary, profiles))
    }

    pub fn scan_with_file_objects(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        recursive: bool,
        limits: Limits,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<(ScanReport, Vec<Option<FileObject>>), &'static str> {
        scan_with_file_object_options(
            guard,
            targets,
            ScanOptions {
                recursive,
                limits,
                registry: profiles::Registry::default(),
            },
            cancel,
            progress,
        )
    }

    pub fn scan_with_file_object_options(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        options: ScanOptions,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<(ScanReport, Vec<Option<FileObject>>), &'static str> {
        let mut objects = Vec::new();
        let report = traverse(
            guard,
            targets,
            options,
            cancel,
            progress,
            ScanAttachment {
                file_objects: Some(&mut objects),
                ..Default::default()
            },
        )?;
        Ok((report, objects))
    }

    pub fn scan_with_file_object_capture(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        options: ScanOptions,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
        boot_id: [u8; 36],
    ) -> Result<(ScanReport, FileObjectCapture), &'static str> {
        let mut capture = FileObjectCapture::with_version_diagnostics(boot_id);
        let report = traverse(
            guard,
            targets,
            options,
            cancel,
            progress,
            ScanAttachment {
                file_objects: Some(&mut capture.objects),
                version_diagnostics: capture.version_diagnostics.as_mut(),
                ..Default::default()
            },
        )?;
        Ok((report, capture))
    }
    pub(super) fn traverse(
        guard: &OfflineGuard,
        targets: &[PathBuf],
        options: ScanOptions,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(Progress),
        attachment: ScanAttachment<'_>,
    ) -> Result<ScanReport, &'static str> {
        walk(guard, targets, options, cancel, progress, attachment, false)
            .map(|walker| walker.report)
    }

    fn walk<'a>(
        guard: &'a OfflineGuard,
        targets: &[PathBuf],
        options: ScanOptions,
        cancel: &'a AtomicBool,
        progress: &'a mut dyn FnMut(Progress),
        attachment: ScanAttachment<'a>,
        compact_summary: bool,
    ) -> Result<Walker<'a>, &'static str> {
        let ScanOptions {
            recursive,
            limits,
            registry,
        } = options;
        if attachment.watch.is_some() && (targets.len() != 1 || !targets[0].is_absolute()) {
            return Err("invalid_watch");
        }
        if targets.is_empty() || targets.len() > MAX_SCAN_TARGETS || !limits.valid() {
            return Err("invalid_scan_request");
        }
        let cwd = std::env::current_dir().map_err(|_| "invalid_working_directory")?;
        let mounts = guard
            .scan_mount_snapshot()
            .map_err(|_| "mount_policy_unavailable")?;
        let mut walker = Walker {
            guard,
            limits,
            recursive,
            registry,
            cancel,
            deadline: Instant::now() + limits.time,
            report: ScanReport {
                profile_registry_version: registry.version(),
                ..Default::default()
            },
            seen_candidates: HashMap::new(),
            observed_versions: Vec::new(),
            summary_index: compact_summary.then(SummaryIndex::default),
            scope_start: 0,
            verification: VerificationProgress::default(),
            path_bytes: 0,
            bindings: Vec::new(),
            revisits: Vec::new(),
            anchor_bytes: 0,
            logical_bytes: 0,
            progress,
            attachment,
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
        let mut scopes = Vec::with_capacity(paths.len());
        for path in paths {
            if walker.report.stopped_by.is_some() {
                break;
            }
            let first_binding = walker.bindings.len();
            let first_candidate = walker.candidate_count();
            let first_revisit = walker.revisits.len();
            walker.scope_start = first_candidate;
            walker.visit(None, &path, None, 0);
            scopes.push(Scope {
                root: path,
                bindings: first_binding..walker.bindings.len(),
                candidates: first_candidate..walker.candidate_count(),
                revisits: first_revisit..walker.revisits.len(),
            });
        }
        if walker
            .attachment
            .watch
            .as_ref()
            .is_some_and(|watch| watch.failed)
        {
            return Err("watch_unavailable");
        }
        walker.verify_scopes(scopes, &mounts)?;
        walker.finish_candidates()?;
        if let Some(reason) = walker.interruption().filter(|reason| {
            walker.report.stopped_by.is_none()
                && !walker.report.skipped.contains_key(&reason.skip_reason())
        }) {
            walker.stop(reason);
        }
        walker.notify(true);
        Ok(walker)
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::{
    scan, scan_coverage, scan_summary_with_options, scan_symlink_profiles,
    scan_with_file_object_capture, scan_with_file_object_options, scan_with_file_objects,
    scan_with_options, scan_with_progress,
};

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
