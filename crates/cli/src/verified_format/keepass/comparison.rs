use crate::verified_format::{
    catalog_dirs, index_capture_paths, read_selection, source_versions, versioned_worker_output,
    SelectedFile,
};
use ds_discovery::kdbx::{self, Capture, ComparisonInput, MAX_DATABASE_BYTES, MAX_KEY_FILE_BYTES};
use ds_domain::{graph::capture_order, keepass::RecordedKeepassSource, snapshot::DOMAIN, RunId};
use ds_isolation::{FileVersion, OfflineGuard};
use ds_storage::graph::SqliteGraphCatalog;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const WORKER: &str = "__recorded-keepass-pair-approval";
const MAX_REPLY: usize = 2 * super::MAX_APPROVAL_BYTES + 3;

struct Selection {
    dir: PathBuf,
    keys: PathBuf,
    runs: [RunId; 2],
    times: [String; 2],
    compared_at: String,
    separate_passwords: bool,
    files: [Vec<SelectedFile>; 2],
}

impl Selection {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let (dir, keys) = catalog_dirs(&mut args)?;
        let first = RunId::parse(args.next()?.to_str()?)?;
        let earlier = args.next()?.into_string().ok()?;
        let second = RunId::parse(args.next()?.to_str()?)?;
        let later = args.next()?.into_string().ok()?;
        let compared_at = args.next()?.into_string().ok()?;
        capture_order(&earlier, &later, &compared_at)?;
        if first == second {
            return None;
        }
        let mut args = args.peekable();
        let separate_passwords = args.next_if(|arg| arg == "--separate-passwords").is_some();
        let cwd = std::env::current_dir().ok()?;
        if args.next()? != "--" {
            return None;
        }
        let first_files = read_selection(&mut args, &cwd, 2)?;
        if args.next()? != "--" {
            return None;
        }
        let second_files = read_selection(&mut args, &cwd, 2)?;
        if args.next().is_some() {
            return None;
        }
        let vaults = [&first_files[0].path, &second_files[0].path];
        if vaults[0] == vaults[1]
            || [first_files.get(1), second_files.get(1)]
                .into_iter()
                .flatten()
                .any(|key| vaults.contains(&&key.path))
        {
            return None;
        }
        Some(Self {
            dir,
            keys,
            runs: [first, second],
            times: [earlier, later],
            compared_at,
            separate_passwords,
            files: [first_files, second_files],
        })
    }

    fn approval_command(&self) -> Command {
        let mut command = Command::new("/proc/self/exe");
        command
            .env_clear()
            .arg(WORKER)
            .arg(&self.dir)
            .arg(&self.keys)
            .args([
                DOMAIN,
                self.runs[0].as_str(),
                &self.times[0],
                self.runs[1].as_str(),
                &self.times[1],
                &self.compared_at,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if self.separate_passwords {
            command.arg("--separate-passwords");
        }
        for files in &self.files {
            command.arg("--");
            for file in files {
                command.arg(&file.occurrence).arg(&file.path);
            }
        }
        command
    }

    fn versions(
        &self,
        guard: &OfflineGuard,
        paths: &[&Path],
        slots: &[Vec<usize>; 2],
    ) -> Option<Vec<FileVersion>> {
        let versions = source_versions(guard, (&self.dir, &self.keys), paths, MAX_DATABASE_BYTES)?;
        if slots.iter().any(|side| {
            side.get(1)
                .is_some_and(|&key| versions[key].size() > MAX_KEY_FILE_BYTES as u64)
        }) {
            return None;
        }
        Some(versions)
    }
}

pub fn compare(args: impl Iterator<Item = OsString>) -> Option<String> {
    let selection = Selection::parse(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let (paths, slots) = index_capture_paths([&selection.files[0], &selection.files[1]]);
    let versions = selection.versions(&guard, &paths, &slots)?;
    let (_, reply) = versioned_worker_output(
        selection.approval_command().spawn().ok()?,
        &versions,
        &[],
        MAX_REPLY,
        || Some(()),
    )?;
    let sources: [RecordedKeepassSource; 2] = serde_json::from_slice(&reply).ok()?;
    let file = |slot, limit| (paths[slot], limit, &versions[slot]);
    let vaults = slots
        .each_ref()
        .map(|side| file(side[0], MAX_DATABASE_BYTES));
    let [earlier, later] = vaults;
    let keys = slots.each_ref().map(|side| side.get(1).copied());
    let key = |slot| file(slot, MAX_KEY_FILE_BYTES);
    for (source, slot) in sources.iter().zip(keys) {
        if source.key_file_ordinal.is_some() != slot.is_some() {
            return None;
        }
    }
    let input = match keys {
        [None, None] => {
            ComparisonInput::Password(guard.restrict_to_approved_files_and_pipe(vaults).ok()?)
        }
        [Some(first), Some(second)] if first == second => ComparisonInput::KeyFile(
            guard
                .restrict_to_approved_files_and_pipe([earlier, later, key(first)])
                .ok()?,
        ),
        [Some(first), Some(second)] => ComparisonInput::KeyFiles(
            guard
                .restrict_to_approved_files_and_pipe([earlier, later, key(first), key(second)])
                .ok()?,
        ),
        [Some(slot), None] => ComparisonInput::CaptureKeyFile(
            guard
                .restrict_to_approved_files_and_pipe([earlier, later, key(slot)])
                .ok()?,
            Capture::Earlier,
        ),
        [None, Some(slot)] => ComparisonInput::CaptureKeyFile(
            guard
                .restrict_to_approved_files_and_pipe([earlier, later, key(slot)])
                .ok()?,
            Capture::Later,
        ),
    };
    let times = selection.times.each_ref().map(String::as_str);
    let comparison = if selection.separate_passwords {
        kdbx::compare_files_with_separate_passwords(input, times, &selection.compared_at)?
    } else {
        kdbx::compare_files(input, times, &selection.compared_at)?
    };
    String::from_utf8(comparison.with_recorded_sources(sources)?.encode()?).ok()
}

pub fn approve(args: impl Iterator<Item = OsString>) -> Option<String> {
    let selection = Selection::parse(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let (paths, slots) = index_capture_paths([&selection.files[0], &selection.files[1]]);
    let versions = selection.versions(&guard, &paths, &slots)?;
    guard.require_version_selection(&versions).ok()?;
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog =
        SqliteGraphCatalog::local(&guard, &selection.dir, &selection.keys, DOMAIN, false).ok()?;
    let [first, second] = selection
        .files
        .each_ref()
        .map(|files| files.iter().map(SelectedFile::input).collect::<Vec<_>>());
    let ordered = slots
        .iter()
        .flatten()
        .map(|&index| &versions[index])
        .collect::<Vec<_>>();
    let sources = catalog
        .check_occurrence_keepass_pair(
            [(&selection.runs[0], &first), (&selection.runs[1], &second)],
            &ordered,
            selection.times.each_ref().map(String::as_str),
        )
        .ok()?;
    serde_json::to_string(&sources).ok()
}
