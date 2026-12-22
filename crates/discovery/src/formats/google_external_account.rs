//! Static observation of file-backed Google external account configurations.
use ds_domain::formats::lineage::google_external_account::TokenFormat;
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    ExternalAccount,
}

#[derive(Deserialize)]
struct Config {
    #[serde(rename = "type")]
    _kind: Kind,
    #[serde(deserialize_with = "nonblank")]
    audience: bool,
    #[serde(deserialize_with = "nonblank")]
    subject_token_type: bool,
    credential_source: FileSource,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSource {
    #[serde(deserialize_with = "text")]
    file: Zeroizing<String>,
    #[serde(default)]
    format: SourceFormat,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceFormat {
    #[serde(default, rename = "type")]
    kind: TokenFormat,
    #[serde(default, deserialize_with = "nonblank")]
    subject_token_field_name: bool,
}

fn text<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

fn nonblank<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(!text(d)?.trim().is_empty())
}

fn parse_validated(input: &str) -> Option<FileSource> {
    let config: Config = serde_json::from_str(input).ok()?;
    let source = config.credential_source;
    (config.audience
        && config.subject_token_type
        && !source.file.trim().is_empty()
        && !source.file.chars().any(char::is_control)
        && (source.format.kind != TokenFormat::Json || source.format.subject_token_field_name))
        .then_some(source)
}

pub(super) fn has_file_source(validated_json: &str) -> bool {
    parse_validated(validated_json).is_some()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage {
    use super::parse_validated;
    use crate::formats::{
        decode_text, detect,
        selected_file_lineage::{
            file_reference, format_snapshot, project_recorded, project_selected, targets,
        },
        Format,
    };
    use ds_domain::formats::lineage::{
        google_external_account::GoogleExternalAccountFiles, FormatLineage,
    };
    use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
    use std::path::{Component, Path};
    use zeroize::Zeroizing;

    fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
        let selection = targets(files)?;
        let input = files.first()?.1;
        let hint = detect(input);
        if hint.format != Format::GoogleExternalAccountJson {
            return None;
        }
        let mut decoded = Zeroizing::new(String::new());
        let input = decode_text(input, &mut decoded)?.trim_start_matches('\u{feff}');
        let source = parse_validated(input)?;
        let literal_file = Path::new(source.file.as_str())
            .components()
            .all(|component| component != Component::ParentDir)
            .then(|| source.file.as_str());
        let token_file = file_reference(literal_file, base, &selection);
        let format = format_snapshot(files, hint, at)?;
        FormatLineage::from_google_external_account(
            format,
            GoogleExternalAccountFiles {
                token_format: source.format.kind,
                token_file,
            },
        )
    }

    pub fn project_google_external_account_lineage(
        guard: LocalFilesGuard<'_>,
        at: &str,
        base: Option<&Path>,
    ) -> Option<FormatLineage> {
        project_selected(guard, |files| project(files, at, base))
    }

    pub fn project_recorded_google_external_account_lineage(
        guard: VersionedLocalFilesGuard<'_>,
        paths: &[impl AsRef<Path>],
        at: &str,
        base: Option<&Path>,
    ) -> Option<FormatLineage> {
        project_recorded(guard, paths, |files| project(files, at, base))
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{
    project_google_external_account_lineage, project_recorded_google_external_account_lineage,
};
