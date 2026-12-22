//! A sealed batch projects content hints to the synthetic transport contract.
use super::{detect, snapshot_from_hints, MAX_INPUT};
use ds_domain::{
    formats::{FormatSnapshot, MAX_SAMPLES},
    graph::timestamp,
};
use ds_isolation::PipeGuard;
use serde::Deserialize;
use zeroize::Zeroizing;

const MAX_HEADER: usize = 1024;
const MAX_BATCH: usize = MAX_HEADER + 1 + MAX_SAMPLES * MAX_INPUT;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    schema_version: u8,
    sizes: Vec<usize>,
}

/// Read a JSON header line followed by exactly the declared sample bytes.
/// Only batch-local positions and allowlisted detector results leave the worker.
pub fn project_synthetic_batch_pipe(guard: PipeGuard<'_>, at: &str) -> Option<FormatSnapshot> {
    timestamp(at).ok()?;
    let bytes = Zeroizing::new(guard.read(MAX_BATCH)?);
    let header_end = bytes
        .iter()
        .take(MAX_HEADER + 1)
        .position(|&b| b == b'\n')?;
    let header = &bytes[..header_end];
    let mut body = &bytes[header_end + 1..];
    if header.iter().copied().find(|b| !b.is_ascii_whitespace()) != Some(b'{') {
        return None;
    }
    let header: Header = serde_json::from_slice(header).ok()?;
    if header.schema_version != 1
        || !(1..=MAX_SAMPLES).contains(&header.sizes.len())
        || header.sizes.iter().any(|&size| size > MAX_INPUT)
        || header.sizes.iter().sum::<usize>() != body.len()
    {
        return None;
    }
    let hints = header.sizes.into_iter().map(|size| {
        let (sample, remaining) = body.split_at(size);
        body = remaining;
        detect(sample)
    });
    snapshot_from_hints(at, hints, None, Vec::new())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_synthetic_file_comparison(
    guard: ds_isolation::LocalFilesGuard<'_>,
    [earlier_at, later_at]: [&str; 2],
) -> Option<ds_domain::formats::comparison::ComparisonSnapshot> {
    let mut earlier = Zeroizing::new([0; MAX_INPUT + 1]);
    let mut later = Zeroizing::new([0; MAX_INPUT + 1]);
    let [earlier_len, later_len] = guard.read_pair_into([earlier.as_mut(), later.as_mut()])?;
    let capture = |at, input| snapshot_from_hints(at, [detect(input)], None, Vec::new());
    ds_domain::formats::comparison::ComparisonSnapshot::from_snapshots(
        &capture(earlier_at, &earlier[..earlier_len])?,
        &capture(later_at, &later[..later_len])?,
        [0, 0],
    )
}

/// Classify only after the sealed reader has checked and closed every input.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_synthetic_batch_files(
    guard: ds_isolation::LocalFilesGuard<'_>,
    at: &str,
    include_profiles: bool,
) -> Option<FormatSnapshot> {
    project_synthetic_batch_files_with_registry(
        guard,
        at,
        include_profiles.then(crate::profiles::Registry::default),
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_synthetic_batch_files_with_registry(
    guard: ds_isolation::LocalFilesGuard<'_>,
    at: &str,
    registry: Option<crate::profiles::Registry>,
) -> Option<FormatSnapshot> {
    timestamp(at).ok()?;
    let coverage = guard.tree_coverage();
    let mut buffers = super::sample_buffers(guard.sample_buffer_sizes(), |_| MAX_INPUT + 1)?;
    let located = guard.read_samples_into(buffers.iter_mut().map(Vec::as_mut_slice))?;
    let mut hints = Vec::with_capacity(located.len());
    let mut profiles = Vec::new();
    let mut prefixes = Vec::new();
    for (sample, buffer) in located.into_iter().zip(buffers.iter()) {
        let contents = &buffer[..sample.bytes_read];
        let hint = if sample.prefix_only {
            prefixes.push(hints.len());
            super::detect_prefix(contents)
        } else {
            detect(contents)
        };
        hints.push(hint);
        if let Some(registry) = registry {
            profiles.push(
                registry
                    .classify_path(&sample.path)
                    .map(|profile| profile.id),
            );
        }
    }
    let tree_coverage = if let Some(coverage) = coverage {
        let files_classified = u16::try_from(hints.len()).ok()?;
        Some(ds_domain::formats::FormatTreeCoverage {
            entries_visited: coverage.entries_visited,
            files_classified,
            skipped_oversized: coverage.skipped_oversized,
            skipped_sample_limit: coverage.skipped_sample_limit,
        })
    } else {
        None
    };
    let mut snapshot = snapshot_from_hints(at, hints, tree_coverage, prefixes)?;
    if let Some(after) = coverage.and_then(|counts| counts.after_sample) {
        snapshot = snapshot.with_tree_window(after)?;
    }
    if let Some(registry) = registry {
        snapshot = snapshot.with_filename_profiles(registry.version(), profiles)?;
    }
    if let Some(skips) = coverage.and_then(|counts| counts.skipped_entries) {
        snapshot.with_tree_skips(ds_domain::formats::FormatTreeSkips {
            symlinks: skips.symlinks,
            special: skips.special,
            hard_links: skips.hard_links,
        })
    } else {
        Some(snapshot)
    }
}
