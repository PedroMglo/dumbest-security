use super::{inspect, value_kind};
use crate::formats::{
    credential_patterns, decode_text,
    selected_file_lineage::{
        file_reference, format_snapshot, project_recorded, project_selected, targets,
    },
    Format, Hint,
};
use ds_domain::formats::{
    lineage::{
        maven_files::{MavenServerFiles, ServerKey},
        FileReference, FormatLineage,
    },
    CredentialValueKind,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::path::Path;
use zeroize::Zeroizing;

pub fn project_maven_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |samples| project(samples, at, base))
}

pub fn project_recorded_maven_lineage(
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
    let targets = targets(files)?;
    let mut decoded = Zeroizing::new(String::new());
    let source = decode_text(bytes, &mut decoded)?.trim_start_matches('\u{feff}');
    if source
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return None;
    }
    let utf16 = bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff");
    let mut keys = Vec::new();
    let parsed = inspect(source, utf16, |server, value| {
        let private_key = match value_kind(value, true) {
            CredentialValueKind::Empty => FileReference::Empty {},
            CredentialValueKind::Unclassified => FileReference::Deferred {},
            _ => match file_reference(Some(value), base, &targets) {
                FileReference::Empty {} => FileReference::Deferred {},
                binding => binding,
            },
        };
        keys.push(ServerKey {
            server,
            private_key,
        });
    })?
    .ok()?;
    let mut hint = Hint::new(Format::MavenSettings, parsed.fields);
    hint.credential_patterns = credential_patterns::detect(source);
    let format = format_snapshot(files, hint, at)?;
    FormatLineage::from_maven_server_files(
        format,
        MavenServerFiles {
            servers: parsed.servers,
            keys,
        },
    )
}
