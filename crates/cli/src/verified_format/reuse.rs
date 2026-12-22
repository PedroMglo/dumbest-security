use super::{
    catalog_dirs, source_versions, versioned_worker_output, OfflineGuard, SqliteGraphCatalog,
};
use ds_discovery::{credential_reuse::compare_recorded_files, normalize};
use ds_domain::{
    credential_reuse::{CredentialKind, ReuseSnapshot, MAX_RECORDS},
    formats::MAX_FORMAT_INPUT_BYTES,
    graph::timestamp,
    snapshot::DOMAIN,
    RunId,
};
use ds_storage::graph::identities::OccurrenceReuseInput;
use serde_json::json;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const WORKER: &str = "__recorded-reuse-worker";
const MAX_REPLY: usize = 4 * MAX_RECORDS + 2;

pub fn export_source(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
    let scans = [
        args.next()?.to_str()?.parse().ok()?,
        args.next()?.to_str()?.parse().ok()?,
    ];
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let source = catalog.export_reuse_source(&report, scans).ok()?;
    String::from_utf8(source.encode()?).ok()
}

struct Selection {
    occurrence: String,
    kind: CredentialKind,
    path: PathBuf,
}

impl Selection {
    fn request(&self) -> OccurrenceReuseInput<'_> {
        OccurrenceReuseInput {
            occurrence: &self.occurrence,
            path: &self.path,
        }
    }
}

pub fn compare(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let earlier_run = RunId::parse(args.next()?.to_str()?)?;
    let later_run = RunId::parse(args.next()?.to_str()?)?;
    if earlier_run == later_run {
        return None;
    }
    let compared = args.next()?.into_string().ok()?;
    timestamp(&compared).ok()?.timestamp_nanos_opt()?;
    let first = args.next()?;
    let export = first == "--snapshot";
    if (if export { args.next()? } else { first }) != "--" {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let earlier = read_selection(&mut args, &cwd, MAX_RECORDS - 1)?;
    if args.next()? != "--" {
        return None;
    }
    let later = read_selection(&mut args, &cwd, MAX_RECORDS - earlier.len())?;
    if args.next().is_some() {
        return None;
    }
    let selected: Vec<_> = earlier.iter().chain(&later).collect();
    let paths = selected
        .iter()
        .map(|file| file.path.as_path())
        .collect::<Vec<_>>();
    let kinds = selected.iter().map(|file| file.kind).collect::<Vec<_>>();
    let first = earlier.iter().map(Selection::request).collect::<Vec<_>>();
    let second = later.iter().map(Selection::request).collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let versions = source_versions(&guard, (&dir, &keys), &paths, MAX_FORMAT_INPUT_BYTES)?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.env_clear().arg(WORKER).arg(first.len().to_string());
    for selection in &selected {
        cmd.arg(selection.kind.label()).arg(&selection.path);
    }
    let child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (approved, reply) = versioned_worker_output(child, &versions, &[], MAX_REPLY, || {
        guard.restrict_catalog(&dir, &keys, false).ok()?;
        let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
        catalog
            .check_occurrence_reuse_inputs(
                [(&earlier_run, &first), (&later_run, &second)],
                &versions,
                &compared,
            )
            .ok()
    })?;
    let representatives: Vec<u8> = serde_json::from_slice(&reply).ok()?;
    let snapshot = ReuseSnapshot::recorded(
        &compared,
        approved.captured_at.each_ref().map(String::as_str),
        approved.origins,
        &kinds,
        &representatives,
    )?;
    if export {
        return String::from_utf8(snapshot.encode()?).ok();
    }
    let graph = snapshot.graph()?;
    Some(matches(&snapshot, &graph).to_string())
}

pub(crate) fn matches(
    snapshot: &ReuseSnapshot,
    graph: &ds_domain::graph::ValidatedGraph,
) -> serde_json::Value {
    let mut result = json!({"matches":graph.graph().relationships});
    if let Some(report) = snapshot.recorded_report() {
        result["recorded_origins"] = json!(report.origins);
        result["recorded_matches"] = json!(report.matches);
    }
    json!({"schema_version":1,"synthetic":true,"result":result})
}

fn read_selection(
    args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    cwd: &Path,
    limit: usize,
) -> Option<Vec<Selection>> {
    let mut selected = Vec::new();
    while let Some(occurrence) = args.next_if(|argument| argument != "--") {
        if selected.len() == limit {
            return None;
        }
        selected.push(Selection {
            occurrence: occurrence.into_string().ok()?,
            kind: CredentialKind::from_label(args.next()?.to_str()?)?,
            path: normalize(Path::new(&args.next()?), cwd)?,
        });
    }
    (!selected.is_empty()).then_some(selected)
}

pub fn worker(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let split = args.next()?.to_str()?.parse().ok()?;
    let mut kinds = Vec::new();
    let mut paths = Vec::new();
    while let Some(kind) = args.next() {
        if kinds.len() == MAX_RECORDS {
            return None;
        }
        kinds.push(CredentialKind::from_label(kind.to_str()?)?);
        let path = PathBuf::from(args.next()?);
        if !path.is_absolute() {
            return None;
        }
        paths.push(path);
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let file = guard
        .restrict_to_versioned_local_files(&paths, MAX_FORMAT_INPUT_BYTES)
        .ok()?;
    serde_json::to_string(&compare_recorded_files(file, &kinds, split)?).ok()
}
