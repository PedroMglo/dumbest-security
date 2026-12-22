//! Match npm file references against the closed, already read selection.
use super::{settings, FileRole};
use crate::formats::{
    credential_patterns, decode_text,
    selected_file_lineage::{
        file_reference, format_snapshot, project_recorded, project_selected, targets,
    },
    Format, Hint,
};
use ds_domain::formats::lineage::{
    npm_registry::{NpmRegistryFiles, RegistryFiles},
    FormatLineage,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

/// The configuration is position zero. Only the remaining selected paths can
/// satisfy a file reference. The optional base supplies a working directory.
pub fn project_npm_registry_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    if base.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    project_selected(guard, |samples| project(samples, at, base))
}

/// Supply the same ordered paths used to pin the approved selection.
pub fn project_recorded_npm_registry_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    if base.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    project_recorded(guard, paths, |samples| project(samples, at, base))
}

fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    let &(_, config_bytes) = files.first()?;
    let targets = targets(files)?;
    let mut decoded = Zeroizing::new(String::new());
    let source = decode_text(config_bytes, &mut decoded)?.trim_start_matches('\u{feff}');
    let mut scopes = BTreeMap::new();
    let mut registries = Vec::new();
    let parsed = settings(source, |scope, role, value| {
        let index = *scopes.entry(scope).or_insert_with(|| {
            registries.push(RegistryFiles::default());
            registries.len() - 1
        });
        let registry = &mut registries[index];
        let value = value.filter(|value| *value != "undefined");
        let binding = Some(file_reference(value, base, &targets));
        match role {
            FileRole::Certificate => registry.certfile = binding,
            FileRole::Key => registry.keyfile = binding,
        }
    })?;
    let mut hint = Hint::new(Format::NpmRegistryAuth, parsed.fields);
    hint.credential_patterns = credential_patterns::detect(source);
    let format = format_snapshot(files, hint, at)?;
    FormatLineage::from_npm_registry_files(format, NpmRegistryFiles { registries })
}
