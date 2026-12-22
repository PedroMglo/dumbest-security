use super::{
    catalog_dirs, index_capture_paths, read_selection, source_versions, versioned_worker_output,
    OfflineGuard, SelectedFile, SqliteGraphCatalog, MAX_INPUT,
};
use ds_domain::{
    graph::{capture_order, timestamp},
    openpgp::gnupg::ownertrust::{comparison, Review, MAX_BYTES},
    snapshot::DOMAIN,
    RunId,
};
use ds_isolation::FileVersion;
use std::{
    ffi::OsString,
    path::PathBuf,
    process::{Command, Stdio},
};

pub const WORKER: &str = "__recorded-gnupg-ownertrust-worker";
pub const COMPARISON_WORKER: &str = "__recorded-gnupg-ownertrust-comparison-worker";

pub fn compare(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    enum Output {
        Report,
        Snapshot,
        Save(RunId),
    }
    let (dir, keys) = catalog_dirs(&mut args)?;
    let earlier_run = RunId::parse(args.next()?.to_str()?)?;
    let earlier_at = args.next()?.into_string().ok()?;
    let later_run = RunId::parse(args.next()?.to_str()?)?;
    let later_at = args.next()?.into_string().ok()?;
    let compared_at = args.next()?.into_string().ok()?;
    let dates = [earlier_at.as_str(), later_at.as_str(), compared_at.as_str()];
    capture_order(dates[0], dates[1], dates[2])?;
    let output = match args.next()?.to_str()? {
        "report" => Output::Report,
        "snapshot" => Output::Snapshot,
        "save" => Output::Save(RunId::parse(args.next()?.to_str()?)?),
        _ => return None,
    };
    if earlier_run == later_run || args.next()? != "--" {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let earlier: [SelectedFile; 2] = read_selection(&mut args, &cwd, 2)?.try_into().ok()?;
    if args.next()? != "--" {
        return None;
    }
    let later: [SelectedFile; 2] = read_selection(&mut args, &cwd, 2)?.try_into().ok()?;
    if args.next().is_some() {
        return None;
    }
    let (paths, [first_indices, second_indices]) = index_capture_paths([&earlier, &later]);
    let indices: [[usize; 2]; 2] = [
        first_indices.try_into().ok()?,
        second_indices.try_into().ok()?,
    ];
    let first = earlier.each_ref().map(SelectedFile::input);
    let second = later.each_ref().map(SelectedFile::input);
    let selection = [(&earlier_run, &first), (&later_run, &second)];
    let guard = OfflineGuard::enter().ok()?;
    if matches!(output, Output::Snapshot) {
        guard.require_snapshot_output().ok()?;
    }
    let versions = source_versions(&guard, (&dir, &keys), &paths, MAX_INPUT)?;
    let checked =
        [indices[0][0], indices[0][1], indices[1][0], indices[1][1]].map(|index| &versions[index]);
    let child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(COMPARISON_WORKER)
        .args(dates)
        .arg(serde_json::to_string(&indices).ok()?)
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let writable = matches!(output, Output::Save(_));
    let ((mut catalog, sources), reply) =
        versioned_worker_output(child, &versions, &[], comparison::MAX_BYTES, || {
            guard.restrict_catalog(&dir, &keys, writable).ok()?;
            let catalog = if writable {
                SqliteGraphCatalog::edit_existing(&guard, &dir, &keys, DOMAIN)
            } else {
                SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false)
            }
            .ok()?;
            let sources = catalog
                .check_occurrence_gnupg_ownertrust_pair(
                    selection,
                    &checked,
                    [dates[0], dates[1]],
                    writable,
                )
                .ok()?;
            Some((catalog, sources))
        })?;
    let comparison = comparison::Comparison::decode(reply.strip_suffix(b"\n")?)?;
    if comparison.dates()? != dates {
        return None;
    }
    match output {
        Output::Report => comparison_report(&comparison.with_recorded_sources(sources)?),
        Output::Snapshot => {
            String::from_utf8(comparison.with_recorded_sources(sources)?.encode()?).ok()
        }
        Output::Save(archive) => comparison_report(
            &catalog
                .record_gnupg_ownertrust_comparison(&archive, selection, &checked, comparison)
                .ok()?,
        ),
    }
}

pub fn get_comparison(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    enum Output {
        Report,
        Snapshot,
        Source([u32; 2]),
    }
    let (dir, keys) = catalog_dirs(&mut args)?;
    let archive = RunId::parse(args.next()?.to_str()?)?;
    let output = match args.next()?.to_str()? {
        "report" => Output::Report,
        "snapshot" => Output::Snapshot,
        "source" => {
            let scans = [
                args.next()?.to_str()?.parse().ok()?,
                args.next()?.to_str()?.parse().ok()?,
            ];
            if scans.contains(&0) || scans[0] == scans[1] {
                return None;
            }
            Output::Source(scans)
        }
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    if !matches!(output, Output::Report) {
        guard.require_snapshot_output().ok()?;
    }
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    match output {
        Output::Report => {
            comparison_report(&catalog.read_gnupg_ownertrust_comparison(&archive).ok()??)
        }
        Output::Snapshot => String::from_utf8(
            catalog
                .read_gnupg_ownertrust_comparison(&archive)
                .ok()??
                .encode()?,
        )
        .ok(),
        Output::Source(scans) => String::from_utf8(
            catalog
                .export_gnupg_ownertrust_comparison_source(&archive, scans)
                .ok()?
                .encode()?,
        )
        .ok(),
    }
}

pub fn list_comparisons(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let after = match args.next() {
        Some(value) => Some(RunId::parse(value.to_str()?)?),
        None => None,
    };
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    serde_json::to_string(
        &catalog
            .list_gnupg_ownertrust_comparisons(after.as_ref())
            .ok()?,
    )
    .ok()
}

fn comparison_report(comparison: &comparison::Comparison) -> Option<String> {
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: comparison.report()?,
    })
    .ok()
}

pub fn comparison_worker(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let dates = [args.next()?, args.next()?, args.next()?];
    let dates = [dates[0].to_str()?, dates[1].to_str()?, dates[2].to_str()?];
    capture_order(dates[0], dates[1], dates[2])?;
    let raw = args.next()?;
    let raw = raw.to_str()?;
    if raw.len() > 32 {
        return None;
    }
    let indices = serde_json::from_str::<[[usize; 2]; 2]>(raw).ok()?;
    let paths = args.map(PathBuf::from).take(5).collect::<Vec<_>>();
    if !(2..=4).contains(&paths.len()) || paths.iter().any(|path| !path.is_absolute()) {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let files = guard
        .restrict_to_versioned_local_files(&paths, MAX_INPUT)
        .ok()?;
    let comparison = ds_pki::openpgp::ownertrust::compare_recorded(files, indices, dates)?;
    String::from_utf8(comparison.encode()?).ok()
}

pub fn observe(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let scan = RunId::parse(args.next()?.to_str()?)?;
    let at = args.next()?.into_string().ok()?;
    timestamp(&at).ok()?;
    let archive = RunId::parse(args.next()?.to_str()?)?;
    if args.next()? != "--" {
        return None;
    }
    let mut args = args.peekable();
    let cwd = std::env::current_dir().ok()?;
    let selected: [SelectedFile; 2] = read_selection(&mut args, &cwd, 2)?.try_into().ok()?;
    if args.next().is_some() {
        return None;
    }
    let paths = selected.each_ref().map(|file| file.path.as_path());
    let inputs = selected.each_ref().map(SelectedFile::input);
    let guard = OfflineGuard::enter().ok()?;
    let versions: [FileVersion; 2] = source_versions(&guard, (&dir, &keys), &paths, MAX_INPUT)?
        .try_into()
        .ok()?;
    let child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(WORKER)
        .arg(&at)
        .args(paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (mut catalog, reply) =
        versioned_worker_output(child, &versions[..], &[], MAX_BYTES, || {
            guard.restrict_catalog(&dir, &keys, true).ok()?;
            let catalog = SqliteGraphCatalog::edit_existing(&guard, &dir, &keys, DOMAIN).ok()?;
            catalog
                .approve_gnupg_ownertrust(&scan, &inputs, &versions, &at)
                .ok()?;
            Some(catalog)
        })?;
    let review = Review::decode(reply.strip_suffix(b"\n")?)?;
    if review.observed_at()? != at {
        return None;
    }
    report(
        &catalog
            .record_gnupg_ownertrust(&archive, &scan, &inputs, &versions, review)
            .ok()?,
    )
}

pub fn worker(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let at = args.next()?.into_string().ok()?;
    timestamp(&at).ok()?;
    let paths = [PathBuf::from(args.next()?), PathBuf::from(args.next()?)];
    if args.next().is_some() || paths.iter().any(|path| !path.is_absolute()) {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let files = guard
        .restrict_to_versioned_local_files(&paths, MAX_INPUT)
        .ok()?;
    let review = ds_pki::openpgp::ownertrust::inspect_recorded(files, &at)?;
    String::from_utf8(review.encode()?).ok()
}

pub fn get(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    enum Output {
        Report,
        Snapshot,
        Source(u32),
    }
    let (dir, keys) = catalog_dirs(&mut args)?;
    let archive = RunId::parse(args.next()?.to_str()?)?;
    let output = match args.next()?.to_str()? {
        "report" => Output::Report,
        "snapshot" => Output::Snapshot,
        "source" => {
            let scan_number = args.next()?.to_str()?.parse().ok()?;
            if scan_number == 0 {
                return None;
            }
            Output::Source(scan_number)
        }
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    if !matches!(output, Output::Report) {
        guard.require_snapshot_output().ok()?;
    }
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    match output {
        Output::Report => report(&catalog.read_gnupg_ownertrust(&archive).ok()??),
        Output::Snapshot => {
            String::from_utf8(catalog.read_gnupg_ownertrust(&archive).ok()??.encode()?).ok()
        }
        Output::Source(scan_number) => {
            let source = catalog
                .export_gnupg_ownertrust_source(&archive, scan_number)
                .ok()?;
            String::from_utf8(source.encode()?).ok()
        }
    }
}

fn report(review: &Review) -> Option<String> {
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: review.report()?,
    })
    .ok()
}
