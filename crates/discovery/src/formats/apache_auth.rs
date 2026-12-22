//! Recognize Apache AuthUserFile declarations and resolve only selected files.
use super::{Format, Hint};
use crate::config_value::assignment_value;
use ds_domain::{
    formats::{lineage::apache_auth_files::Scope, CredentialValueKind},
    scan_lineage::MAX_REFERENCES,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::{
        detect,
        selected_file_lineage::{
            file_reference, format_snapshot, project_recorded, project_selected, targets,
        },
    },
    ds_domain::formats::lineage::{
        apache_auth_files::{ApacheAuthFiles, Declaration},
        FileReference, FormatLineage,
    },
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::Path,
};

const MAX_SECTION_DEPTH: usize = 16;
pub(super) const MAX_SAMPLE_LINES: usize = 256;

struct AuthFile<'a> {
    scope: Scope,
    path: Option<&'a str>,
}

#[derive(Default)]
struct Config<'a> {
    files: Vec<AuthFile<'a>>,
    server_root_declared: bool,
}

pub(super) fn detect_config(input: &str) -> Option<Hint> {
    inspect(input)?;
    Some(Hint::new(
        Format::ApacheAuthConfig,
        CredentialValueKind::Reference.into(),
    ))
}

fn inspect(input: &str) -> Option<Config<'_>> {
    let input = input.trim_start_matches('\u{feff}');
    if !input.lines().any(|line| {
        directive(line.trim_ascii_start())
            .0
            .eq_ignore_ascii_case("AuthUserFile")
    }) {
        return None;
    }
    let mut config = Config::default();
    walk_config(input, MAX_SAMPLE_LINES, |name, arguments, scope| {
        if name.eq_ignore_ascii_case("ServerRoot") {
            config.server_root_declared = true;
        }
        if name.eq_ignore_ascii_case("AuthUserFile") {
            if arguments.is_empty() || config.files.len() >= MAX_REFERENCES {
                return None;
            }
            config.files.push(AuthFile {
                scope,
                path: (arguments.trim() == arguments)
                    .then(|| assignment_value(arguments))
                    .flatten(),
            });
        }
        Some(())
    })?;
    (!config.files.is_empty()).then_some(config)
}

pub(super) fn walk_config<'a>(
    input: &'a str,
    max_lines: usize,
    mut visit: impl FnMut(&'a str, &'a str, Scope) -> Option<()>,
) -> Option<()> {
    let mut sections = Vec::new();
    for (index, line) in input.lines().enumerate() {
        let line = line.trim_ascii();
        if index >= max_lines || line.ends_with('\\') || line.contains('\r') {
            return None;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(section) = line.strip_prefix('<') {
            let section = section.strip_suffix('>')?;
            if let Some(closing) = section.strip_prefix('/') {
                let (name, _) = sections.pop()?;
                if !closing.eq_ignore_ascii_case(name) {
                    return None;
                }
            } else {
                let (name, arguments) = directive(section);
                let scope = section_scope(name);
                if !valid_name(name)
                    || sections.len() >= MAX_SECTION_DEPTH
                    || matches!(
                        scope,
                        Scope::Directory | Scope::Location | Scope::Files | Scope::VirtualHost
                    ) && arguments.is_empty()
                {
                    return None;
                }
                sections.push((name, scope));
            }
            continue;
        }
        let (name, arguments) = directive(line);
        if !valid_name(name) {
            return None;
        }
        let scope = if sections
            .iter()
            .any(|(_, scope)| *scope == Scope::Conditional)
        {
            Scope::Conditional
        } else {
            sections.last().map_or(Scope::Global, |&(_, scope)| scope)
        };
        visit(name, arguments, scope)?;
    }
    sections.is_empty().then_some(())
}

pub(super) fn directive(line: &str) -> (&str, &str) {
    line.split_once(|c: char| c.is_ascii_whitespace())
        .map_or((line, ""), |(name, arguments)| {
            (name, arguments.trim_ascii())
        })
}

fn valid_name(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn section_scope(name: &str) -> Scope {
    for (labels, scope) in [
        (&["Directory", "DirectoryMatch"][..], Scope::Directory),
        (&["Location", "LocationMatch"][..], Scope::Location),
        (&["Files", "FilesMatch"][..], Scope::Files),
        (&["VirtualHost"][..], Scope::VirtualHost),
        (
            &[
                "If",
                "IfModule",
                "IfDefine",
                "IfVersion",
                "ElseIf",
                "Else",
                "Macro",
            ][..],
            Scope::Conditional,
        ),
    ] {
        if labels.iter().any(|label| name.eq_ignore_ascii_case(label)) {
            return scope;
        }
    }
    Scope::Other
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_apache_auth_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |files| project(files, at, base))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_apache_auth_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |files| project(files, at, base))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|dir| !dir.is_absolute()) {
        return None;
    }
    let bytes = files.first()?.1;
    let hint = detect(bytes);
    if hint.format != Format::ApacheAuthConfig {
        return None;
    }
    let config = inspect(std::str::from_utf8(bytes).ok()?)?;
    let base = base.filter(|_| !config.server_root_declared);
    let targets = targets(files)?;
    let format = format_snapshot(files, hint, at)?;
    let declarations = config
        .files
        .into_iter()
        .map(|directive| {
            let file = match file_reference(directive.path, base, &targets) {
                FileReference::Selected { occurrence }
                    if format
                        .sample_evidence(occurrence as u8)
                        .and_then(|sample| sample.observations.first().copied())
                        != Some(Format::Htpasswd.label()) =>
                {
                    FileReference::Deferred {}
                }
                file => file,
            };
            Declaration {
                scope: directive.scope,
                file,
            }
        })
        .collect();
    FormatLineage::from_apache_auth_files(format, ApacheAuthFiles { declarations })
}
