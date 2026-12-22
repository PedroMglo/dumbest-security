//! Read a closed selection once and resolve references against its path index.
use super::{detect, detect_prefix, sample_buffers, snapshot_from_hints, Hint, MAX_INPUT};
use crate::{config_value, normalize};
use ds_domain::formats::{
    lineage::{FileReference, FormatLineage},
    lineage_file_limit, CredentialValueKind, FormatSnapshot, MAX_SAMPLES,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

pub(super) fn project_selected(
    guard: LocalFilesGuard<'_>,
    project: impl FnOnce(&[(&Path, &[u8])]) -> Option<FormatLineage>,
) -> Option<FormatLineage> {
    project_selected_with_config_limit(guard, MAX_INPUT, project)
}

pub(super) fn project_selected_with_config_limit(
    guard: LocalFilesGuard<'_>,
    config_limit: usize,
    project: impl FnOnce(&[(&Path, &[u8])]) -> Option<FormatLineage>,
) -> Option<FormatLineage> {
    let count = guard.file_count();
    if !(1..=MAX_SAMPLES).contains(&count) {
        return None;
    }
    let mut buffers = selection_buffers(guard.sample_buffer_sizes(), config_limit)?;
    let files = guard.read_samples_into(buffers.iter_mut().map(Vec::as_mut_slice))?;
    if files.iter().any(|file| file.prefix_only) {
        return None;
    }
    let samples = files
        .iter()
        .zip(buffers.iter())
        .map(|(file, bytes)| (file.path.as_path(), &bytes[..file.bytes_read]))
        .collect::<Vec<_>>();
    project(&samples)
}

/// Supply the same ordered paths used to pin the approved selection.
pub(super) fn project_recorded(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    project: impl FnOnce(&[(&Path, &[u8])]) -> Option<FormatLineage>,
) -> Option<FormatLineage> {
    project_recorded_with_config_limit(guard, paths, MAX_INPUT, project)
}

pub(super) fn project_recorded_with_config_limit(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    config_limit: usize,
    project: impl FnOnce(&[(&Path, &[u8])]) -> Option<FormatLineage>,
) -> Option<FormatLineage> {
    let count = guard.file_count();
    if count != paths.len() || !(1..=MAX_SAMPLES).contains(&count) {
        return None;
    }
    let mut buffers = selection_buffers(guard.sample_buffer_sizes(), config_limit)?;
    let lengths = guard.read_into(buffers.iter_mut().map(Vec::as_mut_slice))?;
    let samples = paths
        .iter()
        .zip(buffers.iter().zip(lengths))
        .map(|(path, (bytes, len))| Some((path.as_ref(), bytes.get(..len)?)))
        .collect::<Option<Vec<_>>>()?;
    project(&samples)
}

pub(super) fn project_recorded_with_prefixes(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    config_limit: usize,
    project: impl FnOnce(&[(&Path, &[u8])], Vec<usize>) -> Option<FormatLineage>,
) -> Option<FormatLineage> {
    let count = guard.file_count();
    if count != paths.len()
        || !(1..=MAX_SAMPLES).contains(&count)
        || guard.file_sizes().next()? > config_limit as u64
    {
        return None;
    }
    let mut buffers = selection_buffers(guard.sample_buffer_sizes(), config_limit)?;
    let lengths = guard.read_samples_into(buffers.iter_mut().map(Vec::as_mut_slice))?;
    if lengths.first()?.1 {
        return None;
    }
    let mut prefixes = Vec::new();
    let samples = paths
        .iter()
        .zip(buffers.iter())
        .zip(lengths)
        .enumerate()
        .map(|(index, ((path, bytes), (len, prefix)))| {
            if prefix {
                prefixes.push(index);
            }
            Some((path.as_ref(), bytes.get(..len)?))
        })
        .collect::<Option<Vec<_>>>()?;
    project(&samples, prefixes)
}

pub(super) fn selection_buffers(
    sizes: impl ExactSizeIterator<Item = Option<usize>>,
    config_limit: usize,
) -> Option<Zeroizing<Vec<Vec<u8>>>> {
    config_limit.checked_add(1)?;
    sample_buffers(sizes, |position| {
        lineage_file_limit(config_limit, position) + 1
    })
}

pub(super) fn format_snapshot(
    files: &[(&Path, &[u8])],
    config: Hint,
    at: &str,
) -> Option<FormatSnapshot> {
    let hints =
        std::iter::once(config).chain(files.iter().skip(1).map(|&(_, content)| detect(content)));
    snapshot_from_hints(at, hints, None, Vec::new())
}

pub(super) fn format_snapshot_with_prefixes(
    files: &[(&Path, &[u8])],
    config: Hint,
    at: &str,
    prefixes: Vec<usize>,
) -> Option<FormatSnapshot> {
    if prefixes.is_empty() {
        return format_snapshot(files, config, at);
    }
    let tail = files
        .iter()
        .enumerate()
        .skip(1)
        .map(|(index, &(_, content))| {
            if prefixes.binary_search(&index).is_ok() {
                detect_prefix(content)
            } else {
                detect(content)
            }
        });
    let hints = std::iter::once(config).chain(tail).collect::<Vec<_>>();
    snapshot_from_hints(at, hints, None, prefixes)
}

pub(super) fn targets<'a>(files: &[(&'a Path, &[u8])]) -> Option<BTreeMap<&'a Path, u16>> {
    let &(config_path, _) = files.first()?;
    let targets: BTreeMap<_, _> = files
        .iter()
        .enumerate()
        .skip(1)
        .map(|(position, &(path, _))| (path, position as u16))
        .collect();
    (targets.len() == files.len() - 1 && !targets.contains_key(config_path)).then_some(targets)
}

pub(super) fn file_reference(
    value: Option<&str>,
    base: Option<&Path>,
    targets: &BTreeMap<&Path, u16>,
) -> FileReference {
    let Some(value) = value else {
        return FileReference::Deferred {};
    };
    match config_value::text(value) {
        CredentialValueKind::Empty => FileReference::Empty {},
        CredentialValueKind::Literal => {
            let path = Path::new(value);
            if value.starts_with('~')
                || value.starts_with("//")
                || value.ends_with('/')
                || value.ends_with("/.")
                || value.contains("://")
                || value.contains(['*', '?', '[', ']', '\\'])
                || value != value.trim()
                || path.file_name().is_none()
            {
                return FileReference::Deferred {};
            }
            let directory = if path.is_absolute() {
                Some(Path::new("/"))
            } else {
                base
            };
            let Some(normalized) = directory.and_then(|directory| normalize(path, directory))
            else {
                return FileReference::Deferred {};
            };
            match targets.get(normalized.as_path()) {
                Some(&occurrence) => FileReference::Selected { occurrence },
                None => FileReference::Unselected {},
            }
        }
        _ => FileReference::Deferred {},
    }
}
