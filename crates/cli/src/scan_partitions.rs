use ds_discovery::{partitions, Limits, SummaryProfiles};
use ds_isolation::OfflineGuard;
use std::{
    collections::BTreeSet, ffi::OsString, io::Write, num::NonZeroUsize, path::PathBuf,
    time::Duration,
};

pub fn run(
    mut args: impl Iterator<Item = OsString>,
    mut output: impl Write,
) -> Result<bool, &'static str> {
    let mut limits = Limits::default();
    let mut split_depth = None;
    let mut page_size = None;
    let mut summary = false;
    let mut profiles = SummaryProfiles::default();
    let mut partition_entries = None;
    let mut partition_time = None;
    let mut registry = None;
    let mut refine_entry_limits = false;
    let mut coalesce_small_directories = false;
    let mut excluded_children = BTreeSet::new();
    let target = loop {
        let arg = args.next().ok_or("invalid_partition_request")?;
        match arg.to_str() {
            Some("--max-entries") => {
                limits.entries = args
                    .next()
                    .and_then(|n| n.to_str()?.parse().ok())
                    .ok_or("invalid_limits")?;
            }
            Some("--max-seconds") => {
                limits.time = args
                    .next()
                    .and_then(|n| Duration::try_from_secs_f64(n.to_str()?.parse().ok()?).ok())
                    .ok_or("invalid_limits")?;
            }
            Some("--split-depth") if split_depth.is_none() => {
                split_depth = Some(
                    args.next()
                        .and_then(|n| n.to_str()?.parse().ok())
                        .filter(|depth| (1..=partitions::MAX_SPLIT_DEPTH).contains(depth))
                        .ok_or("invalid_limits")?,
                );
            }
            Some("--page-size") if page_size.is_none() => {
                page_size = Some(
                    args.next()
                        .and_then(|n| n.to_str()?.parse::<NonZeroUsize>().ok())
                        .filter(|size| size.get() <= partitions::MAX_PLAN_PARTITIONS)
                        .ok_or("invalid_limits")?,
                );
            }
            Some("--summary") => summary = true,
            Some("--filename-profiles") if !profiles.filenames => profiles.filenames = true,
            Some("--symlink-profiles") if !profiles.symlinks => profiles.symlinks = true,
            Some("--refine-entry-limits") => refine_entry_limits = true,
            Some("--coalesce-small-directories") => coalesce_small_directories = true,
            Some("--exclude-child") => {
                excluded_children.insert(args.next().ok_or("invalid_partition_exclusion")?);
            }
            Some("--partition-max-entries") if partition_entries.is_none() => {
                partition_entries = Some(
                    args.next()
                        .and_then(|n| n.to_str()?.parse().ok())
                        .ok_or("invalid_limits")?,
                );
            }
            Some("--partition-max-seconds") if partition_time.is_none() => {
                partition_time = Some(
                    args.next()
                        .and_then(|n| Duration::try_from_secs_f64(n.to_str()?.parse().ok()?).ok())
                        .ok_or("invalid_limits")?,
                );
            }
            Some("--profile-registry") if registry.is_none() => {
                registry = Some(
                    args.next()
                        .as_deref()
                        .and_then(crate::parse_profile_registry)
                        .ok_or("invalid_profile_registry")?,
                );
            }
            Some("--partition-json") => {
                let selection = args
                    .next()
                    .and_then(|json| partitions::decode_selection(json.as_encoded_bytes()))
                    .filter(|selection| selection.recursive && selection.targets.len() == 1)
                    .ok_or("invalid_partition_request")?;
                break selection
                    .targets
                    .into_iter()
                    .next()
                    .ok_or("invalid_partition_request")?;
            }
            Some("--") => break PathBuf::from(args.next().ok_or("invalid_partition_request")?),
            Some(option) if option.starts_with('-') => return Err("unknown_argument"),
            _ => break PathBuf::from(arg),
        }
    };
    let refined_pages = !summary && refine_entry_limits && page_size.is_some();
    if args.next().is_some()
        || (summary && page_size.is_some())
        || (!summary && (registry.is_some() || profiles.filenames || profiles.symlinks))
        || (coalesce_small_directories && !refined_pages)
        || (!summary
            && !refined_pages
            && (partition_entries.is_some() || partition_time.is_some() || refine_entry_limits))
    {
        return Err("invalid_partition_request");
    }
    if !limits.valid() {
        return Err("invalid_limits");
    }
    let guard = OfflineGuard::enter().map_err(|_| "offline_guard_unavailable")?;
    let cancel = ds_isolation::cancellation_flag().map_err(|_| "cancellation_unavailable")?;
    let depth = split_depth.unwrap_or(1);
    let defaults = Limits::default();
    let partition_limits = Limits {
        entries: partition_entries.unwrap_or(defaults.entries),
        time: partition_time.unwrap_or(defaults.time),
        ..defaults
    };
    if summary {
        let record = partitions::summarize_tree_with_profiles(
            &guard,
            &target,
            partitions::SummaryOptions {
                split_depth: depth,
                listing: limits,
                partition: partition_limits,
                registry: registry.unwrap_or_default(),
                refine_entry_limits,
                excluded_children,
            },
            profiles,
            cancel,
        )?;
        crate::write_json_line(&mut output, |output| serde_json::to_writer(output, &record))?;
        return Ok(record.complete());
    }
    let mut write = |plan: partitions::Plan| {
        crate::write_json_line(&mut output, |output| serde_json::to_writer(output, &plan))?;
        Ok::<_, &'static str>(plan.complete_directory_listing)
    };
    if let Some(size) = page_size {
        if refined_pages {
            let pages = partitions::plan_refined_pages(
                &guard,
                &target,
                partitions::RefinedPlanOptions {
                    split_depth: depth,
                    listing: limits,
                    partition_entries: partition_limits.entries,
                    partition_time: partition_limits.time,
                    page_size: size,
                    excluded_children,
                    coalesce_small_directories,
                },
                cancel,
            )?;
            let mut complete = true;
            for page in pages {
                complete &= write(page)?;
            }
            return Ok(complete);
        }
        let pages = partitions::plan_pages_excluding(
            &guard,
            &target,
            Limits { depth, ..limits },
            cancel,
            size,
            &excluded_children,
        )?;
        let mut complete = true;
        for page in pages {
            complete &= write(page)?;
        }
        Ok(complete)
    } else {
        write(partitions::plan_split_excluding(
            &guard,
            &target,
            Limits { depth, ..limits },
            cancel,
            &excluded_children,
        )?)
    }
}
