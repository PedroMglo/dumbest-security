use super::{
    catalog_dirs, index_capture_paths, read_selection, source_versions, versioned_worker_output,
    OfflineGuard, SelectedFile, SqliteGraphCatalog,
};
use ds_domain::{
    file_objects::history::Capture,
    graph::{capture_order, timestamp},
    openpgp::{
        workloads::{self, transfer::Source, Focus, Review},
        OpenPgpSnapshot, MAX_RECORDED_FILES, MAX_SNAPSHOT_BYTES,
    },
    scan_lineage::ReferenceReceipt,
    snapshot::{Snapshot, DOMAIN},
    RunId,
};
use ds_pki::openpgp::{
    compare_recorded, inspect_recorded, RecordedComparison, RecordedFileInventory, MAX_INPUT,
};
use serde_json::json;
use std::{
    ffi::OsString,
    path::PathBuf,
    process::{Command, Stdio},
};

pub mod ownertrust;

pub const WORKER: &str = "__recorded-openpgp-worker";
pub const COMPARISON_WORKER: &str = "__recorded-openpgp-comparison-worker";
const MAX_REPLY: usize = 2 * MAX_SNAPSHOT_BYTES;
const MAX_FILE_INDEX_BYTES: usize = 128;

#[derive(Default)]
struct WorkloadOptions {
    effective_at: Option<String>,
    known_at: Option<String>,
    through: Option<i64>,
}

enum Output {
    Inventory,
    Snapshot,
    Workloads(WorkloadOptions, bool),
    Source(u32),
}

enum ApprovedOutput {
    Inventory,
    Snapshot,
    Workloads {
        options: WorkloadOptions,
        export: bool,
        through: i64,
        receipt: Option<ReferenceReceipt>,
    },
    Source {
        scan_run: u32,
        scan: Snapshot,
    },
}

pub fn gnupg_keyrings(mut args: impl Iterator<Item = OsString>, compare: bool) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let configuration = RunId::parse(args.next()?.to_str()?)?;
    let later = if compare {
        Some(RunId::parse(args.next()?.to_str()?)?)
    } else {
        None
    };
    let inventory = RunId::parse(args.next()?.to_str()?)?;
    let export = match args.next()?.to_str()? {
        "snapshot" => true,
        "report" => false,
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    if let Some(later) = later {
        let comparison = catalog
            .compare_gnupg_keyrings(&configuration, &later, &inventory)
            .ok()?;
        return if export {
            String::from_utf8(comparison.encode()?).ok()
        } else {
            serde_json::to_string(&ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: comparison.report()?,
            })
            .ok()
        };
    }
    let review = catalog
        .review_gnupg_keyrings(&configuration, &inventory)
        .ok()?;
    if export {
        String::from_utf8(review.encode()?).ok()
    } else {
        serde_json::to_string(&ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: review.report()?,
        })
        .ok()
    }
}

pub fn export_pair_source(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let scans = [
        args.next()?.to_str()?.parse().ok()?,
        args.next()?.to_str()?.parse().ok()?,
    ];
    if scans[0] == 0 || scans[1] == 0 || scans[0] == scans[1] || args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let source = catalog.export_openpgp_pair_source(&run, scans).ok()?;
    String::from_utf8(source.encode()?).ok()
}

impl WorkloadOptions {
    fn read(args: &mut impl Iterator<Item = OsString>) -> Option<Self> {
        let mut options = Self::default();
        loop {
            match args.next()?.to_str()? {
                "--" => return Some(options),
                "--as-of" if options.effective_at.is_none() => {
                    options.effective_at = Some(args.next()?.into_string().ok()?);
                }
                "--known-at" if options.known_at.is_none() => {
                    options.known_at = Some(args.next()?.into_string().ok()?);
                }
                "--references-through" if options.through.is_none() => {
                    options.through = Some(args.next()?.to_str()?.parse().ok()?);
                }
                _ => return None,
            }
        }
    }
}

pub fn observe(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let observed_at = args.next()?.into_string().ok()?;
    timestamp(&observed_at).ok()?;
    let mode = args.next()?;
    let output = match mode.to_str()? {
        "snapshot" => Output::Snapshot,
        "inventory" => Output::Inventory,
        "workload-report" => Output::Workloads(WorkloadOptions::read(&mut args)?, false),
        "workload-snapshot" => Output::Workloads(WorkloadOptions::read(&mut args)?, true),
        "source" => {
            let scan_run: u32 = args.next()?.to_str()?.parse().ok()?;
            if scan_run == 0 {
                return None;
            }
            Output::Source(scan_run)
        }
        _ => return None,
    };
    if !matches!(output, Output::Workloads(..)) && args.next()? != "--" {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let selected = read_selection(&mut args, &cwd, MAX_RECORDED_FILES)?;
    if args.next().is_some() {
        return None;
    }
    let paths = selected
        .iter()
        .map(|file| file.path.as_path())
        .collect::<Vec<_>>();
    let inputs = selected.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    if !matches!(output, Output::Inventory | Output::Workloads(_, false)) {
        guard.require_snapshot_output().ok()?;
    }
    let versions = source_versions(&guard, (&dir, &keys), &paths, MAX_INPUT)?;
    let child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(WORKER)
        .arg(&observed_at)
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let ((approved, output), reply) =
        versioned_worker_output(child, &versions, &[], MAX_REPLY, || {
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            match output {
                Output::Workloads(options, export) => {
                    let review = catalog
                        .check_occurrence_openpgp_workloads(
                            &run,
                            &inputs,
                            &versions,
                            &observed_at,
                            options.through,
                        )
                        .ok()?;
                    Some((
                        review.selection,
                        ApprovedOutput::Workloads {
                            options,
                            export,
                            through: review.through,
                            receipt: review.receipt,
                        },
                    ))
                }
                Output::Source(scan_run) => {
                    let (selection, scan) = catalog
                        .check_occurrence_openpgp_source(&run, &inputs, &versions, &observed_at)
                        .ok()?;
                    Some((selection, ApprovedOutput::Source { scan_run, scan }))
                }
                Output::Inventory | Output::Snapshot => {
                    let selection = catalog
                        .check_occurrence_openpgp_inputs(&run, &inputs, &versions, &observed_at)
                        .ok()?;
                    let approved = if matches!(output, Output::Inventory) {
                        ApprovedOutput::Inventory
                    } else {
                        ApprovedOutput::Snapshot
                    };
                    Some((selection, approved))
                }
            }
        })?;
    let snapshot = recorded_snapshot(approved, &observed_at, serde_json::from_slice(&reply).ok()?)?;
    match output {
        ApprovedOutput::Inventory => Some(
            json!({"schema_version":1,"synthetic":true,"result":snapshot.recorded_inventory()?})
                .to_string(),
        ),
        ApprovedOutput::Snapshot => String::from_utf8(snapshot.encode()?).ok(),
        ApprovedOutput::Source { scan_run, scan } => {
            String::from_utf8(Source::new(scan_run, scan, snapshot)?.encode()?).ok()
        }
        ApprovedOutput::Workloads {
            options,
            export,
            through,
            receipt,
        } => {
            let review = Review::new(
                snapshot,
                options.effective_at.as_deref(),
                options.known_at.as_deref(),
                through,
                receipt,
            )?;
            if export {
                String::from_utf8(review.encode()?).ok()
            } else {
                workload_report(&review)
            }
        }
    }
}

pub fn from_workload_review(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let query = args.next();
    let subject = match query.as_deref() {
        Some(_) => Some(args.next()?),
        None => None,
    };
    if args.next().is_some() {
        return None;
    }
    let focus = match (query.as_deref(), subject.as_deref()) {
        (None, None) => None,
        (Some(query), Some(subject)) => Some(match query.to_str()? {
            "key" => Focus::Key(subject.to_str()?),
            "workload" => Focus::Workload(subject.to_str()?.parse().ok()?),
            _ => return None,
        }),
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    let bytes = guard
        .restrict_to_snapshot_pipe()
        .ok()?
        .read(workloads::MAX_BYTES)?;
    let review = Review::decode(&bytes)?;
    let Some(focus) = focus else {
        return workload_report(&review);
    };
    let report = review.report()?;
    let files = report.evidence(focus)?;
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: json!({
            "focus": focus,
            "capture": report.capture,
            "observed_at": report.observed_at,
            "effective_at": report.effective_at,
            "known_at": report.known_at,
            "references_through": report.references_through,
            "reference_coverage": report.reference_coverage,
            "files": files,
            "key_usage_unverified": report.key_usage_unverified,
        }),
    })
    .ok()
}

fn workload_report(review: &Review) -> Option<String> {
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: review.report()?,
    })
    .ok()
}

pub fn compare_workloads(mut args: impl Iterator<Item = OsString>, replay: bool) -> Option<String> {
    use ds_domain::openpgp::workloads::comparison::{Comparison, MAX_BYTES};

    let export = match args.next() {
        None => false,
        Some(flag) if !replay && flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
    let comparison = if replay {
        Comparison::decode(&bytes)?
    } else {
        Comparison::from_records(&bytes)?
    };
    if export {
        return String::from_utf8(comparison.encode()?).ok();
    }
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: comparison.report()?,
    })
    .ok()
}

pub fn compare(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let earlier_run = RunId::parse(args.next()?.to_str()?)?;
    let earlier_at = args.next()?.into_string().ok()?;
    let later_run = RunId::parse(args.next()?.to_str()?)?;
    let later_at = args.next()?.into_string().ok()?;
    let compared_at = args.next()?.into_string().ok()?;
    let at = [earlier_at.as_str(), later_at.as_str()];
    capture_order(at[0], at[1], &compared_at)?;
    let export = match args.next()?.to_str()? {
        "snapshot" => true,
        "comparison" => false,
        _ => return None,
    };
    if earlier_run == later_run || args.next()? != "--" {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let earlier = read_selection(&mut args, &cwd, MAX_RECORDED_FILES)?;
    if args.next()? != "--" {
        return None;
    }
    let later = read_selection(&mut args, &cwd, MAX_RECORDED_FILES)?;
    if args.next().is_some() {
        return None;
    }
    let (paths, indices) = index_capture_paths([&earlier, &later]);
    let earlier = earlier.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let later = later.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let versions = source_versions(&guard, (&dir, &keys), &paths, MAX_INPUT)?;
    let selected = indices
        .iter()
        .flatten()
        .map(|&index| &versions[index])
        .collect::<Vec<_>>();
    let child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(COMPARISON_WORKER)
        .arg(&compared_at)
        .args(at)
        .arg(serde_json::to_string(&indices).ok()?)
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let ([first, second], reply) =
        versioned_worker_output(child, &versions, &[], 2 * MAX_REPLY, || {
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            catalog
                .check_occurrence_openpgp_pair(
                    [(&earlier_run, &earlier), (&later_run, &later)],
                    &selected,
                    at,
                )
                .ok()
        })?;
    let RecordedComparison {
        files: [earlier, later],
        matches,
    } = serde_json::from_slice(&reply).ok()?;
    let snapshot = OpenPgpSnapshot::between_recorded(
        recorded_snapshot(first, &earlier_at, earlier)?,
        recorded_snapshot(second, &later_at, later)?,
        &compared_at,
        matches,
    )?;
    if export {
        String::from_utf8(snapshot.encode()?).ok()
    } else {
        Some(
            json!({"schema_version":1,"synthetic":true,"result":snapshot.comparison()?})
                .to_string(),
        )
    }
}

fn recorded_snapshot(
    (capture, ordinals): (Capture, Vec<u32>),
    observed_at: &str,
    files: Vec<RecordedFileInventory>,
) -> Option<OpenPgpSnapshot> {
    if ordinals.len() != files.len() {
        return None;
    }
    OpenPgpSnapshot::from_recorded_files(
        capture,
        observed_at,
        ordinals
            .into_iter()
            .zip(files)
            .map(|(ordinal, file)| (ordinal, file.inventory, file.groups)),
    )
}

pub fn worker(mut args: impl Iterator<Item = OsString>, compare: bool) -> Option<String> {
    let observed_at = args.next()?.into_string().ok()?;
    timestamp(&observed_at).ok()?;
    let pair = if compare {
        let at = [
            args.next()?.into_string().ok()?,
            args.next()?.into_string().ok()?,
        ];
        capture_order(&at[0], &at[1], &observed_at)?;
        let indices = args.next()?.into_string().ok()?;
        if indices.len() > MAX_FILE_INDEX_BYTES {
            return None;
        }
        Some((at, serde_json::from_str::<[Vec<usize>; 2]>(&indices).ok()?))
    } else {
        None
    };
    let limit = if compare {
        2 * MAX_RECORDED_FILES
    } else {
        MAX_RECORDED_FILES
    };
    let paths = args.map(PathBuf::from).take(limit + 1).collect::<Vec<_>>();
    if !(1..=limit).contains(&paths.len()) || paths.iter().any(|path| !path.is_absolute()) {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let files = guard
        .restrict_to_versioned_local_files(&paths, MAX_INPUT)
        .ok()?;
    if let Some((at, indices)) = pair {
        serde_json::to_string(&compare_recorded(
            files,
            indices.each_ref().map(Vec::as_slice),
            at.each_ref().map(String::as_str),
            &observed_at,
        )?)
        .ok()
    } else {
        serde_json::to_string(&inspect_recorded(files, &observed_at)?).ok()
    }
}
