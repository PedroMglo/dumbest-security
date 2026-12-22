//! Local path-bearing partition plans under one explicitly selected directory.
mod refined;
mod summary;
pub use ds_domain::coverage::{
    MAX_PLAN_BYTES, MAX_PLAN_PARTITIONS, MAX_PLAN_STREAM_BYTES, MAX_PLAN_STREAM_PAGES,
    MAX_PLAN_STREAM_PARTITIONS,
};
pub use refined::{plan_refined_pages, RefinedPlanOptions};
pub use summary::{
    summarize_tree, summarize_tree_with_profiles, summarize_tree_with_symlink_profiles,
    SummaryOptions, TreeSummary,
};

use crate::{
    denied,
    linux::{compare_metadata, same_entry},
    metadata_error, normalize,
    profiles::Registry,
    symlink_visits::SymlinkVisits,
    target_error, Limits, ScanStop, MAX_SCAN_PATH_BYTES, MAX_TARGET_PATH_BYTES,
};
use ds_domain::{path_hex, snapshot::MAX_PROFILES, SkipReason};
use ds_isolation::{MountPolicy, OfflineGuard};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File},
    io::BufRead,
    num::NonZeroUsize,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::MetadataExt,
        },
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_PARTITION_TARGETS: usize = 128;
const MAX_PARTITION_TARGET_BYTES: usize = 64 * 1024;
const MAX_DIRECTORY_CHECK_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SPLIT_DEPTH: usize = 64;
pub const MAX_PLAN_ENTRY_BYTES: usize = MAX_PARTITION_TARGET_BYTES + 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    mode: PlanMode,
    schema_version: u32,
    visited: u64,
    skipped: BTreeMap<SkipReason, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stopped_by: Option<ScanStop>,
    pub complete_directory_listing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    split: Option<Split>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<Page>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry_budget: Option<u64>,
    partitions: Vec<Partition>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Split {
    root_hex: String,
    depth: usize,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    index: usize,
    size: NonZeroUsize,
    total_partitions: usize,
}

impl Page {
    pub fn partition_offset(self) -> Option<usize> {
        self.index.checked_sub(1)?.checked_mul(self.size.get())
    }

    fn count(self) -> usize {
        self.total_partitions.div_ceil(self.size.get()).max(1)
    }

    fn valid(self, len: usize, visited: u64) -> bool {
        let size = self.size.get();
        if size > MAX_PLAN_PARTITIONS || self.total_partitions as u64 > visited {
            return false;
        }
        (1..=self.count()).contains(&self.index)
            && len == (self.total_partitions - (self.index - 1) * size).min(size)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PlanMode {
    ScanPartitions,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Partition {
    recursive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_depth: Option<usize>,
    targets_hex: Vec<String>,
}

pub struct Selection {
    pub recursive: bool,
    pub targets: Vec<PathBuf>,
}

/// Treat a plan entry as an explicit scan selection, subject to normal isolation checks.
pub fn decode_selection(bytes: &[u8]) -> Option<Selection> {
    if bytes.len() > MAX_PLAN_ENTRY_BYTES {
        return None;
    }
    serde_json::from_slice::<Partition>(bytes).ok()?.selection()
}

impl Partition {
    fn path_bytes(&self) -> usize {
        self.targets_hex.iter().map(|path| path.len() / 2).sum()
    }

    fn selection(&self) -> Option<Selection> {
        let count = self.targets_hex.len();
        if !matches!(
            (self.recursive, self.max_depth, count),
            (true, None, 1..=MAX_PARTITION_TARGETS) | (false, Some(0), 1..=MAX_PARTITION_TARGETS)
        ) {
            return None;
        }
        // The accepted targets are lowercase hexadecimal strings. Their
        // canonical JSON needs two quotes per target and one comma between them.
        let empty = if self.recursive {
            r#"{"recursive":true,"targets_hex":[]}"#.len()
        } else {
            r#"{"recursive":false,"max_depth":0,"targets_hex":[]}"#.len()
        };
        let encoded = self
            .targets_hex
            .iter()
            .map(|target| target.len() + 3)
            .sum::<usize>();
        if empty + encoded - 1 > MAX_PLAN_ENTRY_BYTES {
            return None;
        }
        let targets = self
            .targets_hex
            .iter()
            .map(|encoded| decode_target(encoded))
            .collect::<Option<Vec<_>>>()?;
        if targets
            .windows(2)
            .any(|pair| pair[0] >= pair[1] || pair[0].parent() != pair[1].parent())
        {
            return None;
        }
        Some(Selection {
            recursive: self.recursive,
            targets,
        })
    }
}

fn decode_target(encoded: &str) -> Option<PathBuf> {
    if encoded.len() > 2 * MAX_TARGET_PATH_BYTES {
        return None;
    }
    let bytes = data_encoding::HEXLOWER.decode(encoded.as_bytes()).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    let target = PathBuf::from(std::ffi::OsString::from_vec(bytes));
    if !target.is_absolute()
        || denied(&target)
        || normalize(&target, Path::new("/"))?.as_os_str() != target.as_os_str()
    {
        return None;
    }
    Some(target)
}

fn has_selected_ancestor(targets: &BTreeSet<&str>) -> bool {
    // Targets have already passed canonical hexadecimal path validation.
    // Match separators only at native byte boundaries.
    targets.iter().any(|target| {
        target
            .as_bytes()
            .chunks_exact(2)
            .enumerate()
            .any(|(index, pair)| {
                index != 0 && pair == b"2f" && targets.contains(&target[..2 * index])
            })
    })
}

impl Plan {
    /// Validate a bounded, ordered and disjoint set of explicit selections.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PLAN_BYTES {
            return None;
        }
        let plan: Self = serde_json::from_slice(bytes).ok()?;
        let scoped = match (
            plan.schema_version,
            &plan.split,
            plan.page,
            plan.entry_budget,
        ) {
            (1, None, None, None) => None,
            (2, Some(split), None, None) if (2..=MAX_SPLIT_DEPTH).contains(&split.depth) => {
                Some((decode_target(&split.root_hex)?, split.depth))
            }
            (3, Some(split), Some(page), None)
                if (1..=MAX_SPLIT_DEPTH).contains(&split.depth)
                    && page.valid(plan.partitions.len(), plan.visited) =>
            {
                Some((decode_target(&split.root_hex)?, split.depth))
            }
            (4 | 5, Some(split), Some(page), Some(entries))
                if (1..=MAX_SPLIT_DEPTH).contains(&split.depth)
                    && (1..=MAX_PROFILES as u64).contains(&entries)
                    && page.valid(plan.partitions.len(), plan.visited) =>
            {
                Some((decode_target(&split.root_hex)?, split.depth))
            }
            _ => return None,
        };
        if plan.partitions.len() > MAX_PLAN_PARTITIONS
            || plan.complete_directory_listing
                != (plan.skipped.is_empty() && plan.stopped_by.is_none())
        {
            return None;
        }
        let mut paths = BTreeSet::new();
        let mut parent = None;
        let mut path_bytes = 0;
        for partition in &plan.partitions {
            let selection = partition.selection()?;
            if selection.recursive && plan.schema_version < 5 && selection.targets.len() != 1 {
                return None;
            }
            if !selection.recursive
                && plan
                    .entry_budget
                    .is_some_and(|budget| selection.targets.len() as u64 > budget)
            {
                return None;
            }
            for (path, encoded) in selection.targets.into_iter().zip(&partition.targets_hex) {
                path_bytes += path.as_os_str().as_bytes().len();
                if let Some((root, depth)) = &scoped {
                    let level = path.strip_prefix(root).ok()?.components().count();
                    let valid_level = if plan.schema_version >= 4 {
                        (1..=MAX_SPLIT_DEPTH).contains(&level)
                            && (!selection.recursive || level >= *depth)
                    } else {
                        level > 0 && level <= *depth && (!selection.recursive || level == *depth)
                    };
                    if !valid_level {
                        return None;
                    }
                } else {
                    let directory = path.parent()?;
                    let expected = parent.get_or_insert_with(|| directory.to_owned());
                    if expected != directory {
                        return None;
                    }
                }
                if path_bytes > MAX_SCAN_PATH_BYTES || !paths.insert(encoded.as_str()) {
                    return None;
                }
            }
        }
        if paths.len() as u64 > plan.visited
            || (plan.schema_version >= 4 && has_selected_ancestor(&paths))
        {
            return None;
        }
        Some(plan)
    }

    /// Validate the complete NDJSON stream and disjointness across page boundaries.
    pub fn decode_stream(bytes: &[u8]) -> Option<Vec<Self>> {
        if bytes.len() > MAX_PLAN_STREAM_BYTES {
            return None;
        }
        Self::validate_stream(
            bytes
                .strip_suffix(b"\n")
                .unwrap_or(bytes)
                .split(|&byte| byte == b'\n')
                .map(Self::decode),
        )
    }

    /// Read one complete framed stream, retaining at most one encoded page in
    /// addition to the validated selections. Every page includes its newline.
    pub fn read_stream(mut input: impl BufRead) -> Option<Vec<Self>> {
        let mut line = Vec::new();
        let mut remaining = MAX_PLAN_STREAM_BYTES + 1;
        Self::validate_stream(std::iter::from_fn(|| {
            line.clear();
            loop {
                let chunk = match input.fill_buf() {
                    Ok([]) if line.is_empty() => return None,
                    Ok([]) | Err(_) => return Some(None),
                    Ok(chunk) => chunk,
                };
                let newline = chunk.iter().position(|&byte| byte == b'\n');
                let consumed = newline.map_or(chunk.len(), |position| position + 1);
                let body = newline.unwrap_or(consumed);
                if consumed > remaining
                    || body > MAX_PLAN_BYTES - line.len()
                    || line.try_reserve(body).is_err()
                {
                    return Some(None);
                }
                line.extend_from_slice(&chunk[..body]);
                remaining -= consumed;
                input.consume(consumed);
                if newline.is_some() {
                    return Some(Self::decode(&line));
                }
            }
        }))
    }

    fn validate_stream(input: impl Iterator<Item = Option<Self>>) -> Option<Vec<Self>> {
        let mut pages: Vec<Self> = Vec::new();
        let mut targets = BTreeSet::new();
        let mut path_bytes = 0;
        for plan in input {
            let plan = plan?;
            let page = plan.page?;
            if page.index != pages.len() + 1
                || page.count() > MAX_PLAN_STREAM_PAGES
                || page.total_partitions > MAX_PLAN_STREAM_PARTITIONS
                || pages
                    .first()
                    .is_some_and(|first| !first.same_listing(&plan))
            {
                return None;
            }
            path_bytes += plan
                .partitions
                .iter()
                .map(Partition::path_bytes)
                .sum::<usize>();
            if path_bytes > MAX_SCAN_PATH_BYTES {
                return None;
            }
            pages.push(plan);
        }
        if pages.len() != pages.first()?.page?.count() {
            return None;
        }
        for encoded in pages.iter().flat_map(|plan| {
            plan.partitions
                .iter()
                .flat_map(|partition| &partition.targets_hex)
        }) {
            if !targets.insert(encoded.as_str()) {
                return None;
            }
        }
        if has_selected_ancestor(&targets) {
            return None;
        }
        Some(pages)
    }

    fn same_listing(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.split == other.split
            && self.entry_budget == other.entry_budget
            && self.visited == other.visited
            && self.skipped == other.skipped
            && self.stopped_by == other.stopped_by
            && self.complete_directory_listing == other.complete_directory_listing
            && self.page.zip(other.page).is_some_and(|(first, next)| {
                first.size == next.size && first.total_partitions == next.total_partitions
            })
    }

    pub fn entries(&self) -> impl ExactSizeIterator<Item = Result<String, serde_json::Error>> + '_ {
        self.partitions.iter().map(serde_json::to_string)
    }

    pub fn page(&self) -> Option<Page> {
        self.page
    }

    pub fn entry_budget(&self) -> Option<u64> {
        self.entry_budget
    }

    pub fn listing_skips(&self) -> &BTreeMap<SkipReason, u64> {
        &self.skipped
    }

    pub fn listing_stopped_by(&self) -> Option<ScanStop> {
        self.stopped_by
    }

    fn into_pages(self, size: NonZeroUsize) -> impl Iterator<Item = Self> {
        let total_partitions = self.partitions.len();
        let page_count = total_partitions.div_ceil(size.get()).max(1);
        let mut partitions = self.partitions.into_iter();
        (1..=page_count).map(move |index| Self {
            mode: self.mode,
            schema_version: self.schema_version,
            visited: self.visited,
            skipped: self.skipped.clone(),
            stopped_by: self.stopped_by,
            complete_directory_listing: self.complete_directory_listing,
            split: self.split.clone(),
            page: Some(Page {
                index,
                size,
                total_partitions,
            }),
            entry_budget: self.entry_budget,
            partitions: partitions.by_ref().take(size.get()).collect(),
        })
    }

    fn skip(&mut self, reason: SkipReason) {
        self.complete_directory_listing = false;
        *self.skipped.entry(reason).or_default() += 1;
    }

    fn stop(&mut self, reason: ScanStop, skip: SkipReason) {
        self.stopped_by.get_or_insert(reason);
        self.skip(skip);
    }

    fn can_replace_partition(&self) -> bool {
        self.stopped_by.is_none() && !self.skipped.keys().any(|reason| reason.is_metadata_gap())
    }

    fn retain_targets(&mut self, mut confirmed: impl FnMut(&Path, bool) -> bool) {
        self.partitions.retain_mut(|partition| {
            let recursive = partition.recursive;
            partition.targets_hex.retain(|encoded| {
                decode_target(encoded).is_some_and(|path| confirmed(&path, recursive))
            });
            !partition.targets_hex.is_empty()
        });
    }

    fn check_mount_changes(&mut self, root: &Path, before: &MountPolicy, current: &MountPolicy) {
        let changes = current.changes_since(before);
        if changes.affects(root) {
            self.stop(ScanStop::ScopeChanged, SkipReason::ChangedDuringScan);
            self.retain_targets(|path, _| !changes.affects(path));
        }
    }
}

fn split_file_batches(partitions: Vec<Partition>, batch_size: usize) -> Vec<Partition> {
    let mut result = Vec::new();
    for partition in partitions {
        if partition.recursive || partition.targets_hex.len() <= batch_size {
            result.push(partition);
            continue;
        }
        let mut files = partition.targets_hex.into_iter();
        while let Some(file) = files.next() {
            result.push(Partition {
                recursive: false,
                max_depth: Some(0),
                targets_hex: std::iter::once(file)
                    .chain(files.by_ref().take(batch_size - 1))
                    .collect(),
            });
        }
    }
    result
}

/// Enumerate one level under a pinned directory with the scan-only Landlock rules.
/// The returned targets must be explicitly selected when executing a later scan.
pub fn plan(
    guard: &OfflineGuard,
    target: &Path,
    max_entries: u64,
    time: Duration,
    cancel: &AtomicBool,
) -> Result<Plan, &'static str> {
    plan_split(guard, target, 1, max_entries, time, cancel)
}

/// Enumerate down to the requested frontier without reading file contents.
pub fn plan_split(
    guard: &OfflineGuard,
    target: &Path,
    split_depth: usize,
    max_entries: u64,
    time: Duration,
    cancel: &AtomicBool,
) -> Result<Plan, &'static str> {
    plan_split_excluding(
        guard,
        target,
        listing_limits(split_depth, max_entries, time),
        cancel,
        &BTreeSet::new(),
    )
}

pub fn plan_split_excluding(
    guard: &OfflineGuard,
    target: &Path,
    listing: Limits,
    cancel: &AtomicBool,
    excluded_children: &BTreeSet<OsString>,
) -> Result<Plan, &'static str> {
    plan_scoped(
        guard,
        target,
        listing,
        cancel,
        false,
        excluded_children,
        None,
    )
}

/// Partition one verified listing into independently bounded plans for batch capture.
pub fn plan_pages(
    guard: &OfflineGuard,
    target: &Path,
    split_depth: usize,
    max_entries: u64,
    time: Duration,
    cancel: &AtomicBool,
    size: NonZeroUsize,
) -> Result<impl Iterator<Item = Plan>, &'static str> {
    plan_pages_excluding(
        guard,
        target,
        listing_limits(split_depth, max_entries, time),
        cancel,
        size,
        &BTreeSet::new(),
    )
}

pub fn plan_pages_excluding(
    guard: &OfflineGuard,
    target: &Path,
    listing: Limits,
    cancel: &AtomicBool,
    size: NonZeroUsize,
    excluded_children: &BTreeSet<OsString>,
) -> Result<impl Iterator<Item = Plan>, &'static str> {
    if size.get() > MAX_PLAN_PARTITIONS {
        return Err("invalid_limits");
    }
    let plan = plan_scoped(
        guard,
        target,
        listing,
        cancel,
        true,
        excluded_children,
        None,
    )?;
    Ok(plan.into_pages(size))
}

fn listing_limits(split_depth: usize, max_entries: u64, time: Duration) -> Limits {
    Limits {
        depth: split_depth,
        entries: max_entries,
        time,
        ..Limits::default()
    }
}

fn plan_scoped(
    guard: &OfflineGuard,
    target: &Path,
    listing: Limits,
    cancel: &AtomicBool,
    paged: bool,
    excluded_children: &BTreeSet<OsString>,
    symlink_visits: Option<(Registry, &mut SymlinkVisits)>,
) -> Result<Plan, &'static str> {
    let root = confine_plan_root(
        guard,
        target,
        listing.depth,
        listing.entries,
        listing.time,
        paged,
    )?;
    plan_confined(
        guard,
        &root,
        listing,
        cancel,
        paged,
        excluded_children,
        symlink_visits,
    )
}

fn confine_plan_root(
    guard: &OfflineGuard,
    target: &Path,
    split_depth: usize,
    max_entries: u64,
    time: Duration,
    paged: bool,
) -> Result<PathBuf, &'static str> {
    if !(Limits {
        entries: max_entries,
        time,
        depth: split_depth,
        ..Limits::default()
    })
    .valid()
        || !(1..=MAX_SPLIT_DEPTH).contains(&split_depth)
    {
        return Err("invalid_limits");
    }
    let cwd = std::env::current_dir().map_err(|_| "invalid_working_directory")?;
    let root = normalize(target, &cwd)
        .filter(|root| !denied(root))
        .ok_or("invalid_partition_root")?;
    let nested = split_depth > 1;
    if (nested || paged) && root.as_os_str().as_bytes().len() > MAX_TARGET_PATH_BYTES {
        return Err("invalid_partition_root");
    }
    guard
        .restrict_scan([root.clone()], None)
        .map_err(|_| "scan_isolation_unavailable")?;
    Ok(root)
}

/// Enumerate a trusted path inside the caller's existing scan confinement.
fn plan_confined(
    guard: &OfflineGuard,
    root: &Path,
    listing: Limits,
    cancel: &AtomicBool,
    paged: bool,
    excluded_children: &BTreeSet<OsString>,
    symlink_visits: Option<(Registry, &mut SymlinkVisits)>,
) -> Result<Plan, &'static str> {
    if excluded_children
        .iter()
        .any(|name| Path::new(name).file_name() != Some(name.as_os_str()))
    {
        return Err("invalid_partition_exclusion");
    }
    let split_depth = listing.depth;
    let nested = split_depth > 1;
    let deadline = Instant::now() + listing.time;
    let scope = PlanningScope::new(guard, root, deadline, cancel)?;
    let mut planner = Planner {
        guard,
        cancel,
        deadline,
        max_entries: listing.entries,
        root,
        excluded_children,
        symlink_visits,
        path_bytes: 0,
        check_bytes: 0,
        checks: Vec::new(),
        files: Vec::new(),
        directories: Vec::new(),
        result: Plan {
            mode: PlanMode::ScanPartitions,
            schema_version: match (nested, paged) {
                (_, true) => 3,
                (true, false) => 2,
                (false, false) => 1,
            },
            visited: 0,
            skipped: BTreeMap::new(),
            stopped_by: None,
            complete_directory_listing: true,
            split: (nested || paged).then(|| Split {
                root_hex: path_hex(root.as_os_str().as_bytes()),
                depth: split_depth,
            }),
            page: None,
            entry_budget: None,
            partitions: Vec::new(),
        },
    };
    planner
        .walk(root, &scope.handle, split_depth)
        .map_err(|_| "partition_root_unavailable")?;
    planner.verify_directories();
    if planner.result.stopped_by.is_none() {
        planner.check_time();
    }
    let limit = if nested && !paged {
        MAX_PLAN_PARTITIONS
    } else {
        usize::MAX
    };
    planner.directories.sort_unstable();
    planner.directories.dedup();
    planner.result.partitions.extend(
        planner
            .directories
            .into_iter()
            .take(limit.saturating_add(1))
            .map(|directory| Partition {
                recursive: true,
                max_depth: None,
                targets_hex: vec![path_hex(directory.as_os_str().as_bytes())],
            }),
    );
    if planner.result.partitions.len() <= limit {
        append_file_partitions(&mut planner.result.partitions, planner.files, limit);
    }
    if planner.result.partitions.len() > limit {
        planner.result.partitions.truncate(limit);
        planner
            .result
            .stop(ScanStop::PartitionLimit, SkipReason::BudgetExhausted);
    }
    scope.verify(&mut planner.result)?;
    Ok(planner.result)
}

struct PlanningScope<'a> {
    guard: &'a OfflineGuard,
    root: &'a Path,
    handle: File,
    initial: fs::Metadata,
    mounts: MountPolicy,
    deadline: Instant,
    cancel: &'a AtomicBool,
}

impl<'a> PlanningScope<'a> {
    fn new(
        guard: &'a OfflineGuard,
        root: &'a Path,
        deadline: Instant,
        cancel: &'a AtomicBool,
    ) -> Result<Self, &'static str> {
        let mounts = guard
            .scan_mount_snapshot()
            .map_err(|_| "mount_policy_unavailable")?;
        let handle = guard.target(root).map_err(|_| "invalid_partition_root")?;
        let initial = handle
            .metadata()
            .ok()
            .filter(fs::Metadata::is_dir)
            .ok_or("invalid_partition_root")?;
        Ok(Self {
            guard,
            root,
            handle,
            initial,
            mounts,
            deadline,
            cancel,
        })
    }

    fn verify(&self, plan: &mut Plan) -> Result<(), &'static str> {
        let current = match self.current_root() {
            Ok(current) => current,
            Err(reason) => {
                Self::discard(plan, reason);
                return Ok(());
            }
        };
        if !same_entry(&self.initial, &current) {
            plan.stop(ScanStop::ScopeChanged, SkipReason::ChangedDuringScan);
            plan.retain_targets(|path, recursive| self.confirm_target(path, recursive));
            if let Err(reason) = self.current_root() {
                Self::discard(plan, reason);
                return Ok(());
            }
        }
        let current_mounts = self
            .guard
            .scan_mount_snapshot()
            .map_err(|_| "mount_policy_unavailable")?;
        plan.check_mount_changes(self.root, &self.mounts, &current_mounts);
        Ok(())
    }

    fn current_root(&self) -> Result<fs::Metadata, SkipReason> {
        let current = self
            .guard
            .target(self.root)
            .and_then(|handle| handle.metadata())
            .map_err(metadata_error)?;
        // Holding the original directory handle prevents reuse of its inode.
        (current.is_dir()
            && self.initial.dev() == current.dev()
            && self.initial.ino() == current.ino())
        .then_some(current)
        .ok_or(SkipReason::ChangedDuringScan)
    }

    fn discard(plan: &mut Plan, reason: SkipReason) {
        plan.partitions.clear();
        plan.stop(ScanStop::ScopeChanged, reason);
    }

    fn confirm_target(&self, target: &Path, recursive: bool) -> bool {
        let Ok(relative) = target.strip_prefix(self.root) else {
            return false;
        };
        let mut path = self.root.to_owned();
        let mut current = None;
        for component in relative.components() {
            if self.cancel.load(Ordering::Relaxed) || Instant::now() >= self.deadline {
                return false;
            }
            path.push(component);
            let parent = current.as_ref().map_or(&self.handle, |(handle, _)| handle);
            let Ok(entry) = child_metadata(self.guard, parent, &path) else {
                return false;
            };
            current = Some(entry);
        }
        let Some((handle, metadata)) = current else {
            return false;
        };
        let expected_type = if recursive {
            metadata.is_dir()
        } else {
            metadata.is_file()
        };
        let confirmed = expected_type
            && self
                .guard
                .target(target)
                .and_then(|current| current.metadata())
                .is_ok_and(|after| same_entry(&metadata, &after));
        drop(handle);
        confirmed
    }
}

struct Planner<'a> {
    guard: &'a OfflineGuard,
    cancel: &'a AtomicBool,
    deadline: Instant,
    max_entries: u64,
    root: &'a Path,
    excluded_children: &'a BTreeSet<OsString>,
    symlink_visits: Option<(Registry, &'a mut SymlinkVisits)>,
    path_bytes: usize,
    check_bytes: usize,
    checks: Vec<(PathBuf, fs::Metadata)>,
    files: Vec<PathBuf>,
    directories: Vec<PathBuf>,
    result: Plan,
}

impl Planner<'_> {
    fn check_time(&mut self) -> bool {
        let stop = if self.cancel.load(Ordering::Relaxed) {
            Some((ScanStop::Cancelled, SkipReason::Cancelled))
        } else if Instant::now() >= self.deadline {
            Some((ScanStop::Deadline, SkipReason::BudgetExhausted))
        } else {
            None
        };
        if let Some((reason, skip)) = stop {
            self.result.stop(reason, skip);
        }
        stop.is_some()
    }

    fn walk(&mut self, directory: &Path, handle: &File, levels: usize) -> std::io::Result<()> {
        let entries = fs::read_dir(format!("/proc/self/fd/{}", handle.as_raw_fd()))?;
        for entry in entries {
            if self.check_time() {
                break;
            }
            if self.result.visited == self.max_entries {
                self.result
                    .stop(ScanStop::EntryLimit, SkipReason::BudgetExhausted);
                break;
            }
            self.result.visited += 1;
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    self.result.skip(metadata_error(error));
                    break;
                }
            };
            let name = entry.file_name();
            if directory == self.root && self.excluded_children.contains(&name) {
                self.result.skip(SkipReason::OperatorExcluded);
                continue;
            }
            let path = directory.join(name);
            let (child, metadata) = match child_metadata(self.guard, handle, &path) {
                Ok(child) => child,
                Err(reason) => {
                    self.result.skip(reason);
                    if let (SkipReason::Symlink, Some((registry, visits))) =
                        (reason, &mut self.symlink_visits)
                    {
                        visits.record(*registry, &path);
                    }
                    continue;
                }
            };
            let len = path.as_os_str().as_bytes().len();
            if len > MAX_TARGET_PATH_BYTES {
                self.result
                    .stop(ScanStop::PathLengthLimit, SkipReason::BudgetExhausted);
                break;
            }
            if len > MAX_SCAN_PATH_BYTES - self.path_bytes {
                self.result
                    .stop(ScanStop::PathByteLimit, SkipReason::BudgetExhausted);
                break;
            }
            self.path_bytes += len;
            if !metadata.is_dir() {
                self.files.push(path);
            } else if levels == 1 {
                self.directories.push(path);
            } else {
                let bytes = len + std::mem::size_of::<(PathBuf, fs::Metadata)>();
                if bytes > MAX_DIRECTORY_CHECK_BYTES - self.check_bytes {
                    self.result
                        .stop(ScanStop::AnchorByteLimit, SkipReason::BudgetExhausted);
                    break;
                }
                self.check_bytes += bytes;
                self.checks.push((path.clone(), metadata));
                if let Err(error) = self.walk(&path, &child, levels - 1) {
                    self.result.skip(metadata_error(error));
                }
                if self.result.stopped_by.is_some() {
                    break;
                }
            }
        }
        Ok(())
    }

    fn verify_directories(&mut self) {
        let mut unconfirmed = BTreeSet::new();
        let mut checking = true;
        for (path, initial) in std::mem::take(&mut self.checks) {
            if under_unconfirmed_directory(&path, &unconfirmed) {
                continue;
            }
            checking = checking && !self.check_time();
            if checking {
                let current = self
                    .guard
                    .target(&path)
                    .and_then(|handle| handle.metadata());
                match compare_metadata(&initial, current) {
                    Ok(()) => continue,
                    Err(reason) => self.result.stop(ScanStop::ScopeChanged, reason),
                }
            }
            unconfirmed.insert(path);
        }
        if !unconfirmed.is_empty() {
            self.files
                .retain(|path| !under_unconfirmed_directory(path, &unconfirmed));
            self.directories
                .retain(|path| !under_unconfirmed_directory(path, &unconfirmed));
        }
    }
}

fn under_unconfirmed_directory(path: &Path, unconfirmed: &BTreeSet<PathBuf>) -> bool {
    path.ancestors()
        .any(|ancestor| unconfirmed.contains(ancestor))
}

fn child_metadata(
    guard: &OfflineGuard,
    parent: &File,
    path: &Path,
) -> Result<(File, fs::Metadata), SkipReason> {
    if denied(path) {
        return Err(SkipReason::DeniedPath);
    }
    if !guard.mounts().permits(path) {
        return Err(SkipReason::NonlocalMount);
    }
    let child = guard.child(parent, path).map_err(target_error)?;
    let metadata = child.metadata().map_err(metadata_error)?;
    if metadata.is_dir() || metadata.is_file() {
        Ok((child, metadata))
    } else if metadata.file_type().is_symlink() {
        Err(SkipReason::Symlink)
    } else {
        Err(SkipReason::SpecialFile)
    }
}

fn append_file_partitions(partitions: &mut Vec<Partition>, mut files: Vec<PathBuf>, limit: usize) {
    files.sort_unstable_by(|a, b| a.parent().cmp(&b.parent()).then_with(|| a.cmp(b)));
    files.dedup();
    let mut targets_hex = Vec::new();
    let mut bytes = 0;
    let mut parent = None;
    for path in &files {
        let target = path_hex(path.as_os_str().as_bytes());
        let target_bytes = target.len() + 3;
        if !targets_hex.is_empty()
            && (path.parent() != parent
                || targets_hex.len() == MAX_PARTITION_TARGETS
                || bytes + target_bytes > MAX_PARTITION_TARGET_BYTES)
        {
            partitions.push(Partition {
                recursive: false,
                max_depth: Some(0),
                targets_hex: std::mem::take(&mut targets_hex),
            });
            if partitions.len() > limit {
                return;
            }
            bytes = 0;
        }
        parent = path.parent();
        bytes += target_bytes;
        targets_hex.push(target);
    }
    if !targets_hex.is_empty() {
        partitions.push(Partition {
            recursive: false,
            max_depth: Some(0),
            targets_hex,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_readers_apply_the_canonical_partition_size_limit() {
        let parent = format!("/synthetic/{}", "directory/".repeat(120));
        let plan = |count| {
            serde_json::json!({
                "mode": "scan_partitions",
                "schema_version": 1,
                "visited": count,
                "skipped": {},
                "complete_directory_listing": true,
                "partitions": [{
                    "recursive": false,
                    "max_depth": 0,
                    "targets_hex": (0..count)
                        .map(|index| path_hex(format!("{parent}fixture-{index:03}").as_bytes()))
                        .collect::<Vec<_>>(),
                }],
            })
        };
        for (count, accepted) in [(28, true), (29, false)] {
            let plan = plan(count);
            let entry = serde_json::to_vec(&plan["partitions"][0]).unwrap();
            assert_eq!(entry.len() <= MAX_PLAN_ENTRY_BYTES, accepted);
            assert_eq!(decode_selection(&entry).is_some(), accepted);
            assert_eq!(
                Plan::decode(&serde_json::to_vec(&plan).unwrap()).is_some(),
                accepted
            );
        }
    }

    #[test]
    fn late_mounts_keep_only_unaffected_partition_targets() {
        let hex = |path: &str| path_hex(path.as_bytes());
        let listing = serde_json::json!({
            "mode":"scan_partitions", "schema_version":1, "visited":4, "skipped":{},
            "complete_directory_listing":true,
            "partitions":[
                {"recursive":true,"targets_hex":[hex("/fixture/busy")]},
                {"recursive":true,"targets_hex":[hex("/fixture/stable")]},
                {"recursive":false,"max_depth":0,"targets_hex":[hex("/fixture/covered"),hex("/fixture/local")]}
            ]
        });
        let mut plan = Plan::decode(&serde_json::to_vec(&listing).unwrap()).unwrap();
        let before = MountPolicy::parse("1 0 0:1 / / rw - btrfs local rw\n").unwrap();
        let during = MountPolicy::parse(concat!(
            "1 0 0:1 / / rw - btrfs local rw\n",
            "2 1 0:2 / /fixture/busy/nested rw - tmpfs local rw\n",
            "3 1 0:3 / /fixture/covered rw - tmpfs local rw\n",
        ))
        .unwrap();
        plan.check_mount_changes(Path::new("/fixture"), &before, &during);
        assert_eq!(plan.stopped_by, Some(ScanStop::ScopeChanged));
        assert!(!plan.complete_directory_listing);
        assert_eq!(plan.partitions.len(), 2);
        assert_eq!(plan.partitions[0].targets_hex, [hex("/fixture/stable")]);
        assert_eq!(plan.partitions[1].targets_hex, [hex("/fixture/local")]);
        assert!(Plan::decode(&serde_json::to_vec(&plan).unwrap()).is_some());

        let covered_root = MountPolicy::parse(concat!(
            "1 0 0:1 / / rw - btrfs local rw\n",
            "4 1 0:4 / /fixture rw - tmpfs local rw\n",
        ))
        .unwrap();
        plan.check_mount_changes(Path::new("/fixture"), &during, &covered_root);
        assert!(plan.partitions.is_empty());
    }

    #[test]
    fn unconfirmed_directories_exclude_only_their_own_branch() {
        let unconfirmed = BTreeSet::from([PathBuf::from("/fixture/change")]);
        for path in [
            "/fixture/change",
            "/fixture/change/file",
            "/fixture/change/sub/file",
        ] {
            assert!(under_unconfirmed_directory(Path::new(path), &unconfirmed));
        }
        for path in ["/fixture", "/fixture/change-sibling/file", "/fixture/other"] {
            assert!(!under_unconfirmed_directory(Path::new(path), &unconfirmed));
        }
    }

    #[test]
    fn plan_stream_rejects_ancestors_but_accepts_lexical_prefixes() {
        let decode = |later: &[u8]| {
            let pages = [b"/synthetic/branch-\xff".as_slice(), later]
                .into_iter()
                .enumerate()
                .map(|(index, path)| {
                    serde_json::json!({
                        "mode": "scan_partitions",
                        "schema_version": 4,
                        "visited": 2,
                        "skipped": {},
                        "complete_directory_listing": true,
                        "entry_budget": 8,
                        "split": {"root_hex": path_hex(b"/synthetic"), "depth": 1},
                        "page": {"index": index + 1, "size": 1, "total_partitions": 2},
                        "partitions": [{"recursive": true, "targets_hex": [path_hex(path)]}],
                    })
                    .to_string()
                })
                .collect::<Vec<_>>()
                .join("\n");
            let accepted = Plan::decode_stream(pages.as_bytes()).is_some();
            assert!(Plan::read_stream(pages.as_bytes()).is_none());
            let framed = format!("{pages}\n");
            let reader = std::io::BufReader::with_capacity(3, framed.as_bytes());
            assert_eq!(Plan::read_stream(reader).is_some(), accepted);
            accepted
        };
        assert!(decode(b"/synthetic/branch-\xff-sibling"));
        assert!(!decode(b"/synthetic/branch-\xff/child"));
        assert!(!decode(b"/synthetic/branch-\xff"));
    }
}
