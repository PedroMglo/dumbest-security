//! Check the recorded files in a catalog child before the vault worker reads its inputs.
pub mod comparison;

use super::{catalog_dirs, read_selection, source_versions, versioned_worker_output, SelectedFile};
use ds_discovery::kdbx;
use ds_domain::{
    graph::timestamp,
    keepass::{
        workloads::{
            comparison as workload_comparison, Review, ReviewRequest, MAX_REVIEW_REQUEST_BYTES,
        },
        RecordedKeepassSource,
    },
    snapshot::DOMAIN,
    RunId,
};
use ds_isolation::{FileVersion, OfflineGuard};
use ds_storage::graph::SqliteGraphCatalog;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const APPROVAL_WORKER: &str = "__recorded-keepass-approval";
const MAX_APPROVAL_BYTES: usize = 512;

struct Selection {
    dir: PathBuf,
    keys: PathBuf,
    run: RunId,
    observed_at: String,
    legacy: bool,
    files: Vec<SelectedFile>,
}

impl Selection {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let (dir, keys) = catalog_dirs(&mut args)?;
        let run = RunId::parse(args.next()?.to_str()?)?;
        let observed_at = args.next()?.into_string().ok()?;
        if observed_at.len() > 64 {
            return None;
        }
        timestamp(&observed_at).ok()?;
        let legacy = match args.next()?.to_str()? {
            "kdbx4" => false,
            "kdbx3" => true,
            _ => return None,
        };
        if args.next()? != "--" {
            return None;
        }
        let cwd = std::env::current_dir().ok()?;
        let mut args = args.peekable();
        let files = read_selection(&mut args, &cwd, 2)?;
        if args.next().is_some() {
            return None;
        }
        Some(Self {
            dir,
            keys,
            run,
            observed_at,
            legacy,
            files,
        })
    }

    fn versions(&self, guard: &OfflineGuard) -> Option<Vec<FileVersion>> {
        let paths = self
            .files
            .iter()
            .map(|file| file.path.as_path())
            .collect::<Vec<&Path>>();
        let versions = source_versions(
            guard,
            (&self.dir, &self.keys),
            &paths,
            kdbx::MAX_DATABASE_BYTES,
        )?;
        if versions
            .get(1)
            .is_some_and(|key| key.size() > kdbx::MAX_KEY_FILE_BYTES as u64)
        {
            return None;
        }
        Some(versions)
    }
}

pub fn observe(args: impl Iterator<Item = OsString>) -> Option<String> {
    let selection = Selection::parse(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let versions = selection.versions(&guard)?;
    let mut command = Command::new("/proc/self/exe");
    command
        .env_clear()
        .arg(APPROVAL_WORKER)
        .arg(&selection.dir)
        .arg(&selection.keys)
        .args([DOMAIN, selection.run.as_str(), &selection.observed_at])
        .arg(if selection.legacy { "kdbx3" } else { "kdbx4" })
        .arg("--")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for file in &selection.files {
        command.arg(&file.occurrence).arg(&file.path);
    }
    let (_, reply) = versioned_worker_output(
        command.spawn().ok()?,
        &versions,
        &[],
        MAX_APPROVAL_BYTES,
        || Some(()),
    )?;
    let source = serde_json::from_slice::<RecordedKeepassSource>(&reply).ok()?;
    let vault = (
        selection.files[0].path.as_path(),
        kdbx::MAX_DATABASE_BYTES,
        &versions[0],
    );
    let input = match (
        selection.files.get(1),
        versions.get(1),
        source.key_file_ordinal,
    ) {
        (Some(file), Some(version), Some(_)) => {
            let key = (file.path.as_path(), kdbx::MAX_KEY_FILE_BYTES, version);
            kdbx::VaultInput::KeyFile(
                guard
                    .restrict_to_approved_files_and_pipe([vault, key])
                    .ok()?,
            )
        }
        (None, None, None) => {
            kdbx::VaultInput::Password(guard.restrict_to_approved_files_and_pipe([vault]).ok()?)
        }
        _ => return None,
    };
    let inventory = if selection.legacy {
        kdbx::legacy_inventory_file(input)?
    } else {
        kdbx::inventory_file(input)?
    };
    let snapshot = inventory
        .snapshot(&selection.observed_at)?
        .with_recorded_source(source)?;
    String::from_utf8(snapshot.encode()?).ok()
}

pub fn approve(args: impl Iterator<Item = OsString>) -> Option<String> {
    let selection = Selection::parse(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let versions = selection.versions(&guard)?;
    guard.require_version_selection(&versions).ok()?;
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog =
        SqliteGraphCatalog::local(&guard, &selection.dir, &selection.keys, DOMAIN, false).ok()?;
    let inputs = selection
        .files
        .iter()
        .map(SelectedFile::input)
        .collect::<Vec<_>>();
    let source = catalog
        .check_occurrence_keepass_inputs(&selection.run, &inputs, &versions, &selection.observed_at)
        .ok()?;
    serde_json::to_string(&source).ok()
}

pub fn export_source(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
    let scan_run = args.next()?.to_str()?.parse().ok()?;
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let source = catalog.export_keepass_source(&report, scan_run).ok()?;
    String::from_utf8(source.encode()?).ok()
}

pub fn review_workloads(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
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
    let review = catalog.review_keepass_workloads(&report, &request).ok()?;
    if export {
        String::from_utf8(review.encode()?).ok()
    } else {
        Some(workload_response(&review)?.to_string())
    }
}

pub fn workload_response(review: &Review) -> Option<serde_json::Value> {
    serde_json::to_value(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: review.report()?,
    })
    .ok()
}

pub fn compare_workloads(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let export = match args.next() {
        None => false,
        Some(flag) if flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let bytes = guard
        .restrict_to_snapshot_pipe()
        .ok()?
        .read(workload_comparison::MAX_BYTES)?;
    let comparison = workload_comparison::Comparison::from_records(&bytes)?;
    if export {
        String::from_utf8(comparison.encode()?).ok()
    } else {
        Some(workload_comparison_response(&comparison)?.to_string())
    }
}

pub fn workload_comparison_response(
    comparison: &workload_comparison::Comparison,
) -> Option<serde_json::Value> {
    serde_json::to_value(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: comparison.report()?,
    })
    .ok()
}
