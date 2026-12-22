use super::{
    catalog_dirs, index_capture_paths, read_selection, source_versions,
    versioned_worker_output_with_context, SelectedFile, SqliteGraphCatalog,
};
use ds_discovery::kubernetes::{inspect_recorded_pair, snapshot_recorded, RecordedPairSelection};
use ds_domain::{
    formats::lineage::RecordedFormatSources,
    graph::{capture_order, timestamp},
    kubernetes::{
        comparison::{self, Comparison},
        Snapshot, MAX_BYTES, MAX_INPUT_BYTES, MAX_OBJECTS,
    },
    snapshot::DOMAIN,
    RunId,
};
use ds_isolation::OfflineGuard;
use std::{
    ffi::OsString,
    path::PathBuf,
    process::{Command, Stdio},
};

pub const WORKER: &str = "__recorded-kubernetes-worker";
pub const COMPARISON_WORKER: &str = "__recorded-kubernetes-comparison-worker";

pub fn observe(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let observed_at = args.next()?.into_string().ok()?;
    timestamp(&observed_at).ok()?;
    if args.next()? != "--" {
        return None;
    }
    let mut args = args.peekable();
    let selection = read_selection(&mut args, &std::env::current_dir().ok()?, MAX_OBJECTS)?;
    if args.next().is_some() {
        return None;
    }
    let paths = selection
        .iter()
        .map(|file| file.path.as_path())
        .collect::<Vec<_>>();
    let inputs = selection
        .iter()
        .map(SelectedFile::input)
        .collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let versions = source_versions(&guard, (&dir, &keys), &paths, MAX_INPUT_BYTES)?;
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
    let (sources, reply) =
        versioned_worker_output_with_context(child, &versions, MAX_BYTES, || {
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            let (capture, ordinals) = catalog
                .check_occurrence_kubernetes_inputs(&run, &inputs, &versions, &observed_at)
                .ok()?;
            if ordinals.len() != paths.len() {
                return None;
            }
            let sources = RecordedFormatSources { capture, ordinals };
            let context = serde_json::to_vec(&sources).ok()?;
            Some((sources, context))
        })?;
    let wire = reply.strip_suffix(b"\n")?;
    let snapshot = Snapshot::decode_stored(wire)?;
    if snapshot.observed_at() != observed_at
        || snapshot.recorded_sources() != Some(&sources)
        || snapshot.object_sources().is_none()
    {
        return None;
    }
    String::from_utf8(wire.to_vec()).ok()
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
        "changes" => false,
        _ => return None,
    };
    if earlier_run == later_run || args.next()? != "--" {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let earlier = read_selection(&mut args, &cwd, MAX_OBJECTS)?;
    if args.next()? != "--" {
        return None;
    }
    let later = read_selection(&mut args, &cwd, MAX_OBJECTS)?;
    if args.next().is_some() {
        return None;
    }
    let (paths, slots) = index_capture_paths([&earlier, &later]);
    if paths.len() > MAX_OBJECTS {
        return None;
    }
    let earlier = earlier.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let later = later.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let versions = source_versions(&guard, (&dir, &keys), &paths, MAX_INPUT_BYTES)?;
    let selected = slots
        .iter()
        .flatten()
        .map(|&slot| &versions[slot])
        .collect::<Vec<_>>();
    let child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(COMPARISON_WORKER)
        .arg(&compared_at)
        .args(at)
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (sources, reply) =
        versioned_worker_output_with_context(child, &versions, comparison::MAX_BYTES + 1, || {
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            let sources = catalog
                .check_occurrence_kubernetes_pair(
                    [(&earlier_run, &earlier), (&later_run, &later)],
                    &selected,
                    at,
                )
                .ok()?
                .map(|(capture, ordinals)| RecordedFormatSources { capture, ordinals });
            let selection = RecordedPairSelection { sources, slots };
            let context = serde_json::to_vec(&selection).ok()?;
            Some((selection.sources, context))
        })?;
    let wire = reply.strip_suffix(b"\n")?;
    let comparison = Comparison::decode_stored(wire)?;
    if comparison.compared_at() != compared_at
        || !comparison.endpoints().iter().zip(at).zip(&sources).all(
            |((snapshot, observed_at), source)| {
                snapshot.observed_at() == observed_at
                    && snapshot.recorded_sources() == Some(source)
                    && snapshot.object_sources().is_some()
            },
        )
    {
        return None;
    }
    if export {
        String::from_utf8(wire.to_vec()).ok()
    } else {
        let changes = ds_sdk::kubernetes::comparison::compare(&comparison)?;
        serde_json::to_string(&ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: changes,
        })
        .ok()
    }
}

fn worker_paths(args: impl Iterator<Item = OsString>) -> Option<Vec<PathBuf>> {
    let paths = args
        .take(MAX_OBJECTS + 1)
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    if !(1..=MAX_OBJECTS).contains(&paths.len()) || paths.iter().any(|path| !path.is_absolute()) {
        return None;
    }
    Some(paths)
}

pub fn worker(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let at = args.next()?;
    let at = at.to_str()?;
    timestamp(at).ok()?;
    let paths = worker_paths(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let files = guard
        .restrict_to_versioned_local_files(&paths, MAX_INPUT_BYTES)
        .ok()?;
    String::from_utf8(snapshot_recorded(files, at)?.encode()?).ok()
}

pub fn comparison_worker(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let compared_at = args.next()?;
    let times = [args.next()?, args.next()?];
    let times = [times[0].to_str()?, times[1].to_str()?];
    let compared_at = compared_at.to_str()?;
    capture_order(times[0], times[1], compared_at)?;
    let paths = worker_paths(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let files = guard
        .restrict_to_versioned_local_files(&paths, MAX_INPUT_BYTES)
        .ok()?;
    String::from_utf8(inspect_recorded_pair(files, times, compared_at)?.encode()?).ok()
}
