//! Build capture pages whose dense recursive selections have been subdivided.
use super::{
    confine_plan_root, decode_target, plan_confined, split_file_batches, Partition, Plan,
    PlanningScope, MAX_PARTITION_TARGETS, MAX_PARTITION_TARGET_BYTES, MAX_PLAN_PARTITIONS,
    MAX_SPLIT_DEPTH,
};
use crate::{scan_with_options, Limits, ScanOptions, ScanStop, MAX_SCAN_PATH_BYTES};
use ds_domain::{snapshot::MAX_PROFILES, SkipReason};
use ds_isolation::OfflineGuard;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub struct RefinedPlanOptions {
    pub split_depth: usize,
    pub listing: Limits,
    pub partition_entries: u64,
    pub partition_time: Duration,
    pub page_size: NonZeroUsize,
    pub excluded_children: BTreeSet<OsString>,
    pub coalesce_small_directories: bool,
}

pub fn plan_refined_pages(
    guard: &OfflineGuard,
    target: &Path,
    options: RefinedPlanOptions,
    cancel: &AtomicBool,
) -> Result<impl Iterator<Item = Plan>, &'static str> {
    let RefinedPlanOptions {
        split_depth,
        listing,
        partition_entries,
        partition_time,
        page_size,
        excluded_children,
        coalesce_small_directories,
    } = options;
    let partition_limits = Limits {
        entries: partition_entries,
        time: partition_time,
        candidates: MAX_PROFILES,
        depth: 64,
        ..Limits::default()
    };
    if page_size.get() > MAX_PLAN_PARTITIONS
        || !listing.valid()
        || !partition_limits.valid()
        || partition_entries > MAX_PROFILES as u64
    {
        return Err("invalid_limits");
    }
    let deadline = Instant::now() + listing.time;
    // Keep a bounded window for fresh target checks if the root changes while
    // planning. Probes must not spend the entire budget before publication.
    let planning_deadline = deadline - (listing.time / 10).min(Duration::from_secs(8));
    let root = confine_plan_root(
        guard,
        target,
        split_depth,
        listing.entries,
        listing.time,
        true,
    )?;
    let scope = PlanningScope::new(guard, &root, deadline, cancel)?;
    let remaining = planning_deadline.saturating_duration_since(Instant::now());
    let mut plan = plan_confined(
        guard,
        &root,
        Limits {
            depth: split_depth,
            time: remaining,
            ..listing
        },
        cancel,
        true,
        &excluded_children,
        None,
    )?;
    plan.schema_version = if coalesce_small_directories { 5 } else { 4 };
    plan.entry_budget = Some(partition_entries);
    let batch_size = partition_entries as usize;
    let mut pending = split_file_batches(std::mem::take(&mut plan.partitions), batch_size);
    let mut used_path_bytes = pending.iter().map(Partition::path_bytes).sum::<usize>();
    pending.reverse();
    let mut probes = BTreeMap::new();

    while let Some(entry) = pending.pop() {
        let remaining = planning_deadline.saturating_duration_since(Instant::now());
        let cancelled = cancel.load(Ordering::Relaxed);
        if cancelled || remaining.is_zero() {
            if cancelled {
                plan.stop(ScanStop::Cancelled, SkipReason::Cancelled);
            } else {
                plan.stop(ScanStop::Deadline, SkipReason::BudgetExhausted);
            }
            plan.partitions.push(entry);
            plan.partitions.extend(pending.into_iter().rev());
            break;
        }
        if !entry.recursive {
            plan.partitions.push(entry);
            continue;
        }
        let selection = entry.selection().ok_or("invalid_partition")?;
        let path = &selection.targets[0];
        // A saved capture retains full paths. The compact summary shares
        // directory names and can fit a tree that exceeds the capture budget.
        let report = scan_with_options(
            guard,
            &selection.targets,
            ScanOptions {
                recursive: true,
                limits: Limits {
                    time: remaining.min(partition_time),
                    ..partition_limits
                },
                registry: Default::default(),
            },
            cancel,
            &mut |_| {},
        );
        let stop = report.as_ref().ok().and_then(|report| report.stopped_by);
        if matches!(stop, Some(ScanStop::EntryLimit | ScanStop::PathByteLimit))
            && plan.visited < listing.entries
            && path
                .strip_prefix(&root)
                .ok()
                .is_some_and(|p| p.components().count() < MAX_SPLIT_DEPTH)
        {
            let remaining = planning_deadline.saturating_duration_since(Instant::now());
            match plan_confined(
                guard,
                path,
                Limits {
                    depth: 1,
                    entries: listing.entries - plan.visited,
                    time: remaining,
                    ..listing
                },
                cancel,
                true,
                &BTreeSet::new(),
                None,
            ) {
                Ok(children) => {
                    plan.visited += children.visited;
                    let replacement = used_path_bytes - entry.path_bytes()
                        + children
                            .partitions
                            .iter()
                            .map(Partition::path_bytes)
                            .sum::<usize>();
                    if children.can_replace_partition() && replacement <= MAX_SCAN_PATH_BYTES {
                        used_path_bytes = replacement;
                        for (reason, count) in children.skipped {
                            add_skips(&mut plan, reason, count);
                        }
                        pending.extend(
                            split_file_batches(children.partitions, batch_size)
                                .into_iter()
                                .rev(),
                        );
                        continue;
                    }
                }
                Err("mount_policy_unavailable") => return Err("mount_policy_unavailable"),
                Err(_) => {}
            }
        }
        if let Some(reason) = stop {
            plan.stopped_by.get_or_insert(reason);
            plan.complete_directory_listing = false;
        }
        match report {
            Ok(report) => {
                if coalesce_small_directories && stop.is_none() {
                    probes.insert(
                        entry.targets_hex[0].clone(),
                        DirectoryProbe {
                            visits: report.visited,
                            candidate_path_bytes: report
                                .candidates
                                .iter()
                                .map(|candidate| candidate.path_hex.len() / 2)
                                .sum(),
                        },
                    );
                }
                for (reason, count) in report.skipped {
                    add_skips(&mut plan, reason, count);
                }
            }
            Err(_) => plan.skip(SkipReason::InaccessibleOrChanged),
        }
        plan.partitions.push(entry);
    }

    scope.verify(&mut plan)?;
    if coalesce_small_directories {
        plan.partitions = coalesce_directories(plan.partitions, &probes, partition_entries)?;
    }
    Ok(plan.into_pages(page_size))
}

struct DirectoryProbe {
    visits: u64,
    candidate_path_bytes: usize,
}

struct DirectoryBatch {
    parent: PathBuf,
    visits: u64,
    candidate_path_bytes: usize,
    encoded_targets: usize,
}

fn coalesce_directories(
    partitions: Vec<Partition>,
    probes: &BTreeMap<String, DirectoryProbe>,
    entry_budget: u64,
) -> Result<Vec<Partition>, &'static str> {
    let mut result: Vec<Partition> = Vec::new();
    let mut batch: Option<DirectoryBatch> = None;
    for mut partition in partitions {
        let target = &partition.targets_hex[0];
        let probe = probes.get(target).filter(|_| partition.recursive);
        let Some(probe) = probe else {
            batch = None;
            result.push(partition);
            continue;
        };
        let path = decode_target(target).ok_or("invalid_partition")?;
        let parent = path.parent().ok_or("invalid_partition")?;
        let encoded_targets = target.len() + 3;
        if let (Some(active), Some(last)) = (batch.as_mut(), result.last_mut()) {
            if active.parent == parent
                && active.visits + probe.visits <= entry_budget
                && active.candidate_path_bytes + probe.candidate_path_bytes <= MAX_SCAN_PATH_BYTES
                && active.encoded_targets + encoded_targets <= MAX_PARTITION_TARGET_BYTES
                && last.targets_hex.len() < MAX_PARTITION_TARGETS
                && last.targets_hex.last().is_some_and(|last| last < target)
            {
                active.visits += probe.visits;
                active.candidate_path_bytes += probe.candidate_path_bytes;
                active.encoded_targets += encoded_targets;
                last.targets_hex.append(&mut partition.targets_hex);
                continue;
            }
        }
        batch = Some(DirectoryBatch {
            parent: parent.to_owned(),
            visits: probe.visits,
            candidate_path_bytes: probe.candidate_path_bytes,
            encoded_targets,
        });
        result.push(partition);
    }
    Ok(result)
}

fn add_skips(plan: &mut Plan, reason: SkipReason, count: u64) {
    plan.complete_directory_listing = false;
    *plan.skipped.entry(reason).or_default() += count;
}
