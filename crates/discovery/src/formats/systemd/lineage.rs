//! Relate static systemd declarations to already authorized files.
use super::{credential_id, declarations, environment, Source};
use crate::formats::{
    decode_text, detect,
    selected_file_lineage::{project_recorded, project_selected},
    snapshot_from_hints, Format,
};
use ds_domain::formats::lineage::{
    environment_files::{
        EnvironmentFileBinding, EnvironmentFileCoverage, EnvironmentFileRequirement,
        EnvironmentFiles,
    },
    FormatLineage, SystemdNameBinding, SystemdNameCoverage, SystemdNames, SystemdServiceCoverage,
    MAX_SYSTEMD_SERVICES,
};
use ds_domain::scan_lineage::MAX_REFERENCES;
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// Service fragments occupy the first capture positions and candidate files
/// occupy the remainder. All descriptors close before matching paths or names.
pub fn project_systemd_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    service_count: usize,
    match_credential_ids: bool,
    include_environment_files: bool,
) -> Option<FormatLineage> {
    if !(1..=MAX_SYSTEMD_SERVICES).contains(&service_count) || guard.file_count() < service_count {
        return None;
    }
    project_selected(guard, |files| {
        project_samples(
            files,
            at,
            service_count,
            match_credential_ids,
            include_environment_files,
        )
    })
}

pub fn project_recorded_systemd_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[PathBuf],
    at: &str,
    service_count: usize,
    match_credential_ids: bool,
) -> Option<FormatLineage> {
    if !(1..=MAX_SYSTEMD_SERVICES).contains(&service_count) || guard.file_count() < service_count {
        return None;
    }
    project_recorded(guard, paths, |files| {
        project_samples(files, at, service_count, match_credential_ids, true)
    })
}

fn project_samples(
    inputs: &[(&Path, &[u8])],
    at: &str,
    service_count: usize,
    match_credential_ids: bool,
    include_environment_files: bool,
) -> Option<FormatLineage> {
    let count = inputs.len();
    let targets: BTreeMap<_, _> = inputs
        .iter()
        .enumerate()
        .skip(service_count)
        .map(|(index, (path, _))| (path.as_os_str(), index as u16))
        .collect();
    let mut names = BTreeMap::new();
    if match_credential_ids {
        for (index, (path, _)) in inputs.iter().enumerate().skip(service_count) {
            if let Some(name) = path
                .file_name()
                .and_then(OsStr::to_str)
                .filter(|name| credential_id(name))
            {
                names
                    .entry(name)
                    .and_modify(|position| *position = None)
                    .or_insert(Some(index as u16));
            }
        }
    }
    let mut hints = Vec::with_capacity(count);
    let mut coverage = Vec::with_capacity(service_count);
    let mut name_coverage = Vec::new();
    let mut matches = BTreeMap::new();
    let mut environment_coverage = Vec::new();
    let mut environment_bindings = Vec::new();
    let mut selected = inputs.iter().copied().enumerate();
    for (index, (_, contents)) in selected.by_ref().take(service_count) {
        let hint = detect(contents);
        if hint.format != Format::SystemdService {
            return None;
        }
        let workload = u16::try_from(index + 1).ok()?;
        let mut decoded = Zeroizing::new(String::new());
        let text = decode_text(contents, &mut decoded)?;
        let mut entry = SystemdServiceCoverage::default();
        let mut named = SystemdNameCoverage::default();
        let mut environment = EnvironmentFileCoverage::default();
        let mut environment_matches = BTreeMap::new();
        declarations(text.trim_start_matches('\u{feff}'), |source| match source {
            Source::Absolute(path) => {
                if let Some(position) = targets.get(OsStr::new(path)) {
                    matches.insert((workload, *position), false);
                } else {
                    entry.unmatched_absolute += 1;
                }
            }
            Source::Name(name) if match_credential_ids => match names.get(name) {
                Some(Some(position)) => {
                    matches.entry((workload, *position)).or_insert(true);
                }
                Some(None) => named.ambiguous += 1,
                None => named.unmatched += 1,
            },
            Source::Name(_) | Source::Deferred => entry.deferred += 1,
            Source::EnvironmentFile(value) if include_environment_files => {
                record_environment_file(
                    value,
                    &targets,
                    &mut environment_matches,
                    &mut environment,
                );
            }
            Source::EnvironmentFile(_) => {}
        })
        .ok()?;
        if matches.len() > MAX_REFERENCES {
            return None;
        }
        coverage.push(entry);
        if match_credential_ids {
            name_coverage.push(named);
        }
        if include_environment_files {
            environment_coverage.push(environment);
            environment_bindings.extend(environment_matches.into_iter().map(
                |(occurrence, requirement)| EnvironmentFileBinding {
                    workload,
                    occurrence,
                    requirement,
                    environment_only: !matches.contains_key(&(workload, occurrence)),
                },
            ));
        }
        hints.push(hint);
    }
    let environment_positions: BTreeSet<_> = environment_bindings
        .iter()
        .map(|file| file.occurrence)
        .collect();
    for (index, (_, contents)) in selected {
        let hint = if environment_positions.contains(&u16::try_from(index).ok()?) {
            environment::detect(contents)
        } else {
            detect(contents)
        };
        hints.push(hint);
    }
    let format = snapshot_from_hints(at, hints, None, Vec::new())?;
    let names = match_credential_ids.then(|| {
        let bindings = matches
            .iter()
            .filter_map(|(&(workload, occurrence), &named)| {
                named.then_some(SystemdNameBinding {
                    workload,
                    occurrence,
                })
            })
            .collect();
        SystemdNames {
            services: name_coverage,
            bindings,
        }
    });
    if include_environment_files {
        let links = matches
            .into_keys()
            .chain(
                environment_bindings
                    .iter()
                    .filter(|file| file.environment_only)
                    .map(|file| (file.workload, file.occurrence)),
            )
            .collect();
        FormatLineage::from_systemd_environment_capture(
            format,
            coverage,
            links,
            names,
            EnvironmentFiles {
                services: environment_coverage,
                bindings: environment_bindings,
            },
        )
    } else if let Some(names) = names {
        FormatLineage::from_systemd_named_capture(
            format,
            coverage,
            matches.into_keys().collect(),
            names,
        )
    } else {
        FormatLineage::from_systemd_capture(format, coverage, matches.into_keys().collect())
    }
}

fn record_environment_file(
    value: &str,
    targets: &BTreeMap<&OsStr, u16>,
    matches: &mut BTreeMap<u16, EnvironmentFileRequirement>,
    coverage: &mut EnvironmentFileCoverage,
) {
    use EnvironmentFileRequirement::{Optional, Required};

    if value.is_empty() {
        *coverage = EnvironmentFileCoverage::default();
        matches.clear();
        return;
    }
    let Some((path, requirement)) = literal_environment_path(value) else {
        coverage.deferred += 1;
        return;
    };
    let Some(&target) = targets.get(OsStr::new(path)) else {
        match requirement {
            Required => coverage.unmatched_required += 1,
            Optional => coverage.unmatched_optional += 1,
        }
        return;
    };
    let recorded = matches.entry(target).or_insert(requirement);
    if requirement == Required {
        *recorded = Required;
    }
}

fn literal_environment_path(value: &str) -> Option<(&str, EnvironmentFileRequirement)> {
    let (path, requirement) = match value.strip_prefix('-') {
        Some(path) => (path, EnvironmentFileRequirement::Optional),
        None => (value, EnvironmentFileRequirement::Required),
    };
    (path.starts_with('/')
        && !path.contains(['%', '*', '?', '[', ']', '"', '\'', '\\'])
        && !path.chars().any(|c| c.is_whitespace() || c.is_control()))
    .then_some((path, requirement))
}
