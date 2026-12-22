//! Resolve pip TLS declarations against the pinned file selection.
use super::{parse, pip_key};
use crate::formats::{
    detect,
    selected_file_lineage::{
        file_reference, format_snapshot, project_recorded, project_selected, targets,
    },
    Format,
};
use ds_domain::formats::lineage::{
    pip_tls_files::{PipSection, PipTlsFiles, PipTlsSettings},
    FileReference, FormatLineage,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::path::{Component, Path};

pub fn project_pip_tls_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |samples| project(samples, at, base))
}

pub fn project_recorded_pip_tls_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |samples| project(samples, at, base))
}

fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    let &(_, bytes) = files.first()?;
    let hint = detect(bytes);
    if hint.format != Format::PipIndexConfig {
        return None;
    }
    let targets = targets(files)?;
    let source = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}');
    let resolve = |value: &str| {
        if value.contains(['"', '\''])
            || value.contains("%(")
            || Path::new(value)
                .components()
                .any(|part| part == Component::ParentDir)
        {
            return FileReference::Deferred {};
        }
        file_reference(Some(value), base, &targets)
    };

    let mut sections = Vec::new();
    for section in parse(source)? {
        let Some(section_kind) = PipSection::from_name(section.name) else {
            continue;
        };
        let mut settings = PipTlsSettings {
            section: section_kind,
            cert: None,
            client_cert: None,
        };
        for option in &section.options {
            let binding = match pip_key(option.key).as_str() {
                "cert" => &mut settings.cert,
                "client-cert" => &mut settings.client_cert,
                _ => continue,
            };
            if binding.is_some() {
                return None;
            }
            *binding = Some(option.scalar().map_or(FileReference::Deferred {}, resolve));
        }
        if settings.cert.is_some() || settings.client_cert.is_some() {
            sections.push(settings);
        }
    }
    sections.sort_unstable_by_key(|settings| settings.section);
    FormatLineage::from_pip_tls_files(format_snapshot(files, hint, at)?, PipTlsFiles { sections })
}
