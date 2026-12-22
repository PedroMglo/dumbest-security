//! Aggregate a verified partition listing without exporting its paths.
use super::{
    child_metadata, plan_scoped, same_entry, split_file_batches, Partition, Plan, PlanningScope,
    Selection,
};
use crate::{
    linux::exact_file_batch_limit, profiles::Registry, scan_coverage,
    symlink_visits::SymlinkVisits, Limits, ScanOptions, ScanStop, SummaryProfiles,
    MAX_TARGET_PATH_BYTES,
};
pub use ds_domain::coverage::partition_summary::TreeSummary;
use ds_domain::{
    coverage::{
        partition_summary::{
            Listing, RefinementRejection, SymlinkProfiles, MAX_PENDING_PATH_BYTES,
        },
        symlink_profiles::Breakdown,
    },
    SkipReason,
};
use ds_isolation::OfflineGuard;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub struct SummaryOptions {
    pub split_depth: usize,
    pub listing: Limits,
    pub partition: Limits,
    pub registry: Registry,
    pub refine_entry_limits: bool,
    pub excluded_children: BTreeSet<OsString>,
}

#[derive(Default)]
struct SymlinkCounts {
    listing: SymlinkVisits,
    refinements: SymlinkVisits,
    scans: SymlinkVisits,
}

fn link_breakdown(
    visits: SymlinkVisits,
    skipped: &BTreeMap<SkipReason, u64>,
) -> Result<Breakdown, &'static str> {
    let total = skipped.get(&SkipReason::Symlink).copied().unwrap_or(0);
    Breakdown::new(total, visits.into_profiles()).ok_or("invalid_summary")
}

struct TreeWalk<'a> {
    summary: TreeSummary,
    pending_path_bytes: usize,
    options: &'a SummaryOptions,
}

impl TreeWalk<'_> {
    fn refine(
        &mut self,
        guard: &OfflineGuard,
        target: &Path,
        remaining: Duration,
        cancel: &AtomicBool,
        depth: usize,
        symlink_visits: Option<(Registry, &mut SymlinkVisits)>,
    ) -> Option<Vec<ScheduledPartition>> {
        let refinements = self.summary.refinements.as_mut()?;
        let entries = self.options.listing.entries
            - self.summary.listing.visited
            - refinements.listing_visited;
        if refinements.unavailable
            || entries == 0
            || remaining.is_zero()
            || cancel.load(Ordering::Relaxed)
        {
            return None;
        }
        refinements.attempted += 1;
        let mut observed_links = SymlinkVisits::default();
        let mut children =
            ImmediateChildren::new(target, MAX_PENDING_PATH_BYTES - self.pending_path_bytes);
        let listed = children.list(
            guard,
            target,
            entries,
            Instant::now() + remaining,
            cancel,
            symlink_visits
                .as_ref()
                .map(|(registry, _)| (*registry, &mut observed_links)),
        );
        refinements.listing_visited += children.visited;
        if let Err(failure) = listed {
            refinements.unavailable = failure.mount_unavailable;
            *refinements.rejected.entry(failure.reason).or_default() += 1;
            return None;
        }
        let (partitions, bytes, skipped) =
            children.schedule(target, depth, self.options.partition.entries as usize);
        self.pending_path_bytes += bytes;
        refinements.peak_pending_path_bytes = refinements
            .peak_pending_path_bytes
            .max(self.pending_path_bytes);
        refinements.replaced += 1;
        if let Some((_, visits)) = symlink_visits {
            visits.extend(observed_links.into_profiles());
        }
        for (reason, count) in skipped {
            *refinements.skipped.entry(reason).or_default() += count;
        }
        Some(partitions)
    }
}

type SkipCounts = BTreeMap<SkipReason, u64>;

struct ListingFailure {
    reason: RefinementRejection,
    mount_unavailable: bool,
}

impl ListingFailure {
    fn new(reason: RefinementRejection) -> Self {
        Self {
            reason,
            mount_unavailable: false,
        }
    }

    fn unavailable(error: &'static str) -> Self {
        Self {
            reason: RefinementRejection::ListingUnavailable,
            mount_unavailable: error == "mount_policy_unavailable",
        }
    }
}

struct ImmediateChildren {
    visited: u64,
    skipped: SkipCounts,
    bytes: usize,
    limit: usize,
    max_path: usize,
    files: Vec<OsString>,
    directories: Vec<OsString>,
}

fn name_bytes(name: &OsStr) -> usize {
    name.as_bytes().len() + std::mem::size_of::<OsString>()
}

impl ImmediateChildren {
    fn new(parent: &Path, limit: usize) -> Self {
        Self {
            visited: 0,
            skipped: BTreeMap::new(),
            bytes: parent.as_os_str().as_bytes().len(),
            limit,
            max_path: 0,
            files: Vec::new(),
            directories: Vec::new(),
        }
    }

    fn list(
        &mut self,
        guard: &OfflineGuard,
        parent: &Path,
        entries: u64,
        deadline: Instant,
        cancel: &AtomicBool,
        mut links: Option<(Registry, &mut SymlinkVisits)>,
    ) -> Result<(), ListingFailure> {
        use RefinementRejection::{ListingIncomplete, PendingPathByteLimit};
        let scope = PlanningScope::new(guard, parent, deadline, cancel)
            .map_err(ListingFailure::unavailable)?;
        let stream = fs::read_dir(format!("/proc/self/fd/{}", scope.handle.as_raw_fd()))
            .map_err(|_| ListingFailure::new(ListingIncomplete))?;
        for entry in stream {
            if self.visited == entries
                || cancel.load(Ordering::Relaxed)
                || Instant::now() >= deadline
            {
                return Err(ListingFailure::new(ListingIncomplete));
            }
            self.visited += 1;
            let name = entry
                .map_err(|_| ListingFailure::new(ListingIncomplete))?
                .file_name();
            let path = parent.join(&name);
            let metadata = match child_metadata(guard, &scope.handle, &path) {
                Ok((_, metadata)) => metadata,
                Err(reason) if reason.is_metadata_gap() => {
                    return Err(ListingFailure::new(ListingIncomplete));
                }
                Err(reason) => {
                    *self.skipped.entry(reason).or_default() += 1;
                    if let (SkipReason::Symlink, Some((registry, visits))) = (reason, &mut links) {
                        visits.record(*registry, &path);
                    }
                    continue;
                }
            };
            let path_len = path.as_os_str().as_bytes().len();
            if path_len > MAX_TARGET_PATH_BYTES {
                return Err(ListingFailure::new(ListingIncomplete));
            }
            self.bytes += name_bytes(&name);
            if self.bytes > self.limit {
                return Err(ListingFailure::new(PendingPathByteLimit));
            }
            if metadata.is_dir() {
                self.directories.push(name);
            } else {
                self.max_path = self.max_path.max(path_len);
                self.files.push(name);
            }
        }
        self.files.sort_unstable();
        self.directories.sort_unstable();
        if self.files.windows(2).any(|pair| pair[0] == pair[1])
            || self.directories.windows(2).any(|pair| pair[0] == pair[1])
            || self
                .files
                .iter()
                .any(|name| self.directories.binary_search(name).is_ok())
        {
            return Err(ListingFailure::new(ListingIncomplete));
        }
        let current = scope
            .current_root()
            .map_err(|_| ListingFailure::new(ListingIncomplete))?;
        let mounts = guard
            .scan_mount_snapshot()
            .map_err(|_| ListingFailure::unavailable("mount_policy_unavailable"))?;
        if !same_entry(&scope.initial, &current)
            || mounts.changes_since(&scope.mounts).affects(parent)
            || cancel.load(Ordering::Relaxed)
            || Instant::now() >= deadline
        {
            return Err(ListingFailure::new(ListingIncomplete));
        }
        Ok(())
    }

    fn schedule(
        self,
        parent: &Path,
        depth: usize,
        batch_size: usize,
    ) -> (Vec<ScheduledPartition>, usize, SkipCounts) {
        let parent: Rc<Path> = Rc::from(parent);
        let batch_size = batch_size.min(exact_file_batch_limit(self.max_path));
        let mut scheduled = Vec::new();
        let mut files = self.files.into_iter().rev();
        while let Some(file) = files.next() {
            scheduled.push(ScheduledPartition::Children {
                parent: parent.clone(),
                names: std::iter::once(file)
                    .chain(files.by_ref().take(batch_size - 1))
                    .collect(),
                depth: None,
            });
        }
        scheduled.extend(self.directories.into_iter().rev().map(|directory| {
            ScheduledPartition::Children {
                parent: parent.clone(),
                names: vec![directory],
                depth: Some(depth),
            }
        }));
        let bytes = if scheduled.is_empty() { 0 } else { self.bytes };
        (scheduled, bytes, self.skipped)
    }
}

enum ScheduledPartition {
    Planned(Partition, usize),
    Children {
        parent: Rc<Path>,
        names: Vec<OsString>,
        depth: Option<usize>,
    },
}

impl ScheduledPartition {
    fn selection(self, pending_bytes: &mut usize) -> Option<(Selection, usize)> {
        match self {
            Self::Planned(partition, depth) => Some((partition.selection()?, depth)),
            Self::Children {
                parent,
                names,
                depth,
            } => {
                *pending_bytes -= names.iter().map(|name| name_bytes(name)).sum::<usize>();
                // Charge the shared parent until its last queued batch is consumed.
                if Rc::strong_count(&parent) == 1 {
                    *pending_bytes -= parent.as_os_str().as_bytes().len();
                }
                let selection = Selection {
                    recursive: depth.is_some(),
                    targets: names
                        .into_iter()
                        .map(|name| parent.join(name))
                        .collect::<Vec<PathBuf>>(),
                };
                Some((selection, depth.unwrap_or(0)))
            }
        }
    }
}

/// Plan and walk all retained selections under the same metadata-only
/// Landlock rules. Each partition gets independent scan coverage and a
/// deadline bounded by the time remaining for the whole command.
pub fn summarize_tree(
    guard: &OfflineGuard,
    target: &Path,
    options: SummaryOptions,
    cancel: &AtomicBool,
) -> Result<TreeSummary, &'static str> {
    summarize_tree_with_profiles(guard, target, options, SummaryProfiles::default(), cancel)
}

pub fn summarize_tree_with_symlink_profiles(
    guard: &OfflineGuard,
    target: &Path,
    options: SummaryOptions,
    cancel: &AtomicBool,
) -> Result<TreeSummary, &'static str> {
    summarize_tree_with_profiles(
        guard,
        target,
        options,
        SummaryProfiles {
            symlinks: true,
            ..SummaryProfiles::default()
        },
        cancel,
    )
}

pub fn summarize_tree_with_profiles(
    guard: &OfflineGuard,
    target: &Path,
    options: SummaryOptions,
    profiles: SummaryProfiles,
    cancel: &AtomicBool,
) -> Result<TreeSummary, &'static str> {
    if !options.listing.valid() || !options.partition.valid() {
        return Err("invalid_limits");
    }
    let deadline = Instant::now() + options.listing.time;
    let mut symlink_counts = profiles.symlinks.then(SymlinkCounts::default);
    let Plan {
        visited,
        skipped,
        stopped_by,
        complete_directory_listing,
        partitions,
        ..
    } = plan_scoped(
        guard,
        target,
        Limits {
            depth: options.split_depth,
            ..options.listing
        },
        cancel,
        true,
        &options.excluded_children,
        symlink_counts
            .as_mut()
            .map(|counts| (options.registry, &mut counts.listing)),
    )?;
    let batch_size = if options.refine_entry_limits {
        options.partition.entries as usize
    } else {
        usize::MAX
    };
    let mut pending: Vec<_> = split_file_batches(partitions, batch_size)
        .into_iter()
        .rev()
        .map(|partition| ScheduledPartition::Planned(partition, options.partition.depth))
        .collect();
    let mut walk = TreeWalk {
        summary: TreeSummary::new(
            options.registry.version(),
            Listing {
                visited,
                skipped,
                stopped_by,
                complete: complete_directory_listing,
            },
            pending.len(),
            options.refine_entry_limits,
        ),
        pending_path_bytes: 0,
        options: &options,
    };
    if profiles.filenames {
        walk.summary.include_filename_profiles();
    }
    while let Some(partition) = pending.pop() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if cancel.load(Ordering::Relaxed) {
            walk.summary.stopped_by = Some(ScanStop::Cancelled);
            break;
        }
        if remaining.is_zero() {
            walk.summary.stopped_by = Some(ScanStop::Deadline);
            break;
        }
        let (selection, depth) = partition
            .selection(&mut walk.pending_path_bytes)
            .ok_or("invalid_partition")?;
        let limits = Limits {
            depth: if selection.recursive { depth } else { 0 },
            time: remaining.min(options.partition.time),
            ..options.partition
        };
        let scan_options = ScanOptions {
            recursive: selection.recursive,
            limits,
            registry: options.registry,
        };
        match scan_coverage(
            guard,
            &selection.targets,
            scan_options,
            profiles,
            cancel,
            &mut |_| {},
        ) {
            Ok((summary, links)) => {
                let stop = summary.stopped_by;
                if selection.recursive
                    && depth > 0
                    && matches!(
                        stop,
                        Some(
                            ScanStop::EntryLimit
                                | ScanStop::SummaryIndexLimit
                                | ScanStop::AnchorByteLimit
                        )
                    )
                {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if let Some(children) = walk.refine(
                        guard,
                        &selection.targets[0],
                        remaining,
                        cancel,
                        depth - 1,
                        symlink_counts
                            .as_mut()
                            .map(|counts| (options.registry, &mut counts.refinements)),
                    ) {
                        walk.summary.partitions.planned =
                            walk.summary.partitions.planned - 1 + children.len();
                        pending.extend(children);
                        continue;
                    }
                }
                walk.summary.record_partition(summary, stop);
                if let Some(counts) = &mut symlink_counts {
                    counts.scans.extend(links);
                }
            }
            Err(_) => walk.summary.partitions.refused += 1,
        }
    }
    let mut result = walk.summary;
    let partitions = &mut result.partitions;
    partitions.unvisited =
        partitions.planned - partitions.complete - partitions.partial - partitions.refused;
    result.complete_within_requested_scope = result.listing.complete
        && partitions.complete == partitions.planned
        && result
            .refinements
            .as_ref()
            .is_none_or(|r| r.skipped.is_empty());
    if let Some(counts) = symlink_counts {
        let refinements = result
            .refinements
            .as_ref()
            .map(|r| link_breakdown(counts.refinements, &r.skipped))
            .transpose()?;
        result.symlink_profiles = Some(SymlinkProfiles {
            listing: link_breakdown(counts.listing, &result.listing.skipped)?,
            refinements,
            scans: link_breakdown(counts.scans, &result.totals.skipped)?,
        });
    }
    result
        .valid()
        .then_some(result)
        .ok_or("invalid_partition_summary")
}
