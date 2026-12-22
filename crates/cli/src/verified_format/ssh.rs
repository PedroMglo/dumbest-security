use super::{
    catalog_dirs, index_capture_paths, read_selection, source_versions, versioned_worker_output,
    OfflineGuard, SelectedFile, SqliteGraphCatalog,
};
use ds_domain::{
    file_objects::history::Capture,
    graph::{capture_order, timestamp},
    snapshot::DOMAIN,
    ssh::{
        configuration::{comparison::ComparisonKind, Kind as ConfigurationKind},
        workloads::{Review, ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES},
        InputKind, RecordedSshSources, SshFile, MAX_RECORDED_FILES, MAX_SNAPSHOT_BYTES,
    },
    RunId,
};
use ds_pki::ssh::{
    compare_recorded, inspect_recorded, RecordedComparison, RecordedInventory, MAX_INPUT,
};
use serde_json::json;
use std::{
    ffi::OsString,
    path::PathBuf,
    process::{Command, Stdio},
};

pub const WORKER: &str = "__recorded-ssh-worker";
pub const COMPARISON_WORKER: &str = "__recorded-ssh-comparison-worker";
const MAX_REPLY: usize = 2 * MAX_SNAPSHOT_BYTES;
const MAX_FILE_INDEX_BYTES: usize = 128;

pub enum Configuration {
    Review(ConfigurationKind),
    Compare(ComparisonKind),
}

pub fn configuration(
    mut args: impl Iterator<Item = OsString>,
    operation: Configuration,
) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let configuration = RunId::parse(args.next()?.to_str()?)?;
    let later = if matches!(operation, Configuration::Compare(_)) {
        Some(RunId::parse(args.next()?.to_str()?)?)
    } else {
        None
    };
    let inventory = RunId::parse(args.next()?.to_str()?)?;
    let mode = args.next()?;
    let export = match mode.to_str()? {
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
    if let Configuration::Compare(kind) = operation {
        let comparison = catalog
            .compare_ssh_configuration(&configuration, &later?, &inventory, kind)
            .ok()?;
        return if export {
            String::from_utf8(comparison.encode()?).ok()
        } else {
            Some(configuration_report(serde_json::to_value(comparison.report()?).ok()?).to_string())
        };
    }
    let Configuration::Review(kind) = operation else {
        return None;
    };
    let review = catalog
        .review_ssh_configuration(&configuration, &inventory, kind)
        .ok()?;
    if export {
        String::from_utf8(review.encode()?).ok()
    } else {
        Some(configuration_report(serde_json::to_value(review.report()?).ok()?).to_string())
    }
}

pub(crate) fn configuration_report(result: serde_json::Value) -> serde_json::Value {
    json!({"schema_version": ds_sdk::CONTRACT_VERSION, "synthetic": true, "result": result})
}

pub fn review_workloads(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let export = match args.next() {
        None => false,
        Some(flag) if flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let request = ReviewRequest::decode(&guard.read_local_selection(MAX_REVIEW_REQUEST_BYTES)?)?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let review = catalog.review_ssh_workloads(&run, &request).ok()?;
    if export {
        String::from_utf8(review.encode()?).ok()
    } else {
        workload_report(&review)
    }
}

pub fn export_source(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let scan_run = args.next()?.to_str()?.parse().ok()?;
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let source = catalog.export_ssh_source(&run, scan_run).ok()?;
    String::from_utf8(source.encode()?).ok()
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
    let source = catalog.export_ssh_pair_source(&run, scans).ok()?;
    String::from_utf8(source.encode()?).ok()
}

pub fn from_workload_review(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
    workload_report(&Review::decode(&bytes)?)
}

fn workload_report(review: &Review) -> Option<String> {
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: review.report()?,
    })
    .ok()
}

pub fn observe(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let observed_at = args.next()?.into_string().ok()?;
    timestamp(&observed_at).ok()?;
    let kind_arg = args.next()?;
    let kind = InputKind::parse(kind_arg.to_str()?)?;
    let export = match args.next()?.to_str()? {
        "snapshot" => true,
        "inventory" => false,
        _ => return None,
    };
    if args.next()? != "--" {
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
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let versions = source_versions(&guard, (&dir, &keys), &paths, MAX_INPUT)?;
    let child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(WORKER)
        .arg(&observed_at)
        .arg(kind_arg)
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let ((capture, ordinals), reply) =
        versioned_worker_output(child, &versions, &[], MAX_REPLY, || {
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            catalog
                .check_occurrence_ssh_inputs(&run, &inputs, &versions, &observed_at)
                .ok()
        })?;
    let RecordedInventory {
        snapshot,
        file_lines,
    } = serde_json::from_slice(&reply).ok()?;
    if snapshot.input_kind() != kind || snapshot.observed_at() != observed_at {
        return None;
    }
    let snapshot =
        snapshot.with_recorded_sources(recorded_sources(capture, ordinals, file_lines)?)?;
    if export {
        String::from_utf8(snapshot.encode()?).ok()
    } else {
        Some(
            json!({"schema_version":1,"synthetic":true,"result":snapshot.inventory()?}).to_string(),
        )
    }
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
    let kind_arg = args.next()?;
    let kind = InputKind::parse(kind_arg.to_str()?)?;
    if kind == InputKind::Certificates {
        return None;
    }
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
    let first = earlier.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let second = later.iter().map(SelectedFile::input).collect::<Vec<_>>();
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
        .arg(kind_arg)
        .args(at)
        .arg(serde_json::to_string(&indices).ok()?)
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (approved, reply) = versioned_worker_output(child, &versions, &[], MAX_REPLY, || {
        guard.restrict_catalog(&dir, &keys, false).ok()?;
        let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
        catalog
            .check_occurrence_ssh_pair(
                [(&earlier_run, &first), (&later_run, &second)],
                &selected,
                at,
            )
            .ok()
    })?;
    let RecordedComparison {
        snapshot,
        file_lines: [earlier_lines, later_lines],
    } = serde_json::from_slice(&reply).ok()?;
    if snapshot.capture_times()? != at
        || snapshot.input_kind() != kind
        || snapshot.observed_at() != compared_at
    {
        return None;
    }
    let [(earlier, earlier_ordinals), (later, later_ordinals)] = approved;
    let snapshot = snapshot.with_recorded_captures([
        recorded_sources(earlier, earlier_ordinals, earlier_lines)?,
        recorded_sources(later, later_ordinals, later_lines)?,
    ])?;
    if export {
        String::from_utf8(snapshot.encode()?).ok()
    } else {
        Some(
            json!({"schema_version":1,"synthetic":true,"result":snapshot.comparison()?})
                .to_string(),
        )
    }
}

fn recorded_sources(
    capture: Capture,
    ordinals: Vec<u32>,
    file_lines: Vec<Vec<u16>>,
) -> Option<RecordedSshSources> {
    if ordinals.len() != file_lines.len() {
        return None;
    }
    let files = ordinals
        .into_iter()
        .zip(file_lines)
        .map(|(ordinal, lines)| SshFile { ordinal, lines })
        .collect();
    Some(RecordedSshSources { capture, files })
}

pub fn worker(mut args: impl Iterator<Item = OsString>, compare: bool) -> Option<String> {
    let observed_at = args.next()?;
    let observed_at = observed_at.to_str()?;
    let kind = InputKind::parse(args.next()?.to_str()?)?;
    let pair = if compare {
        let at = [
            args.next()?.into_string().ok()?,
            args.next()?.into_string().ok()?,
        ];
        capture_order(&at[0], &at[1], observed_at)?;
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
    if paths.len() > limit || paths.iter().any(|path| !path.is_absolute()) {
        return None;
    }
    timestamp(observed_at).ok()?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let files = guard
        .restrict_to_versioned_local_files(&paths, MAX_INPUT)
        .ok()?;
    if let Some((at, indices)) = pair {
        serde_json::to_string(&compare_recorded(
            files,
            indices.each_ref().map(Vec::as_slice),
            kind,
            at.each_ref().map(String::as_str),
            observed_at,
        )?)
        .ok()
    } else {
        serde_json::to_string(&inspect_recorded(files, kind, observed_at)?).ok()
    }
}
