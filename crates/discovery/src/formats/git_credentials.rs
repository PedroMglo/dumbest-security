//! Bounded Git configuration fragments. Helpers remain inert text.
use super::{ini, uri, Format, Hint};
use ds_domain::{
    formats::{lineage::git_credential_files::Scope, CredentialValueKind, CredentialValueKinds},
    scan_lineage::MAX_REFERENCES,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::selected_file_lineage::{
        file_reference, format_snapshot, project_recorded, project_selected, targets,
    },
    ds_domain::formats::lineage::{
        git_credential_files::{Declaration, GitCredentialFiles, Helper},
        FormatLineage,
    },
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::Path,
};

const MAX_LINES: usize = 256;

enum Section {
    Credential(Scope),
    Http,
    Remote,
    Include,
    Other,
}

enum HelperValue<'a> {
    Reset,
    Other,
    Store(Option<&'a str>),
}

#[derive(Default)]
struct Config<'a> {
    helpers: Vec<(Scope, HelperValue<'a>)>,
    includes_declared: bool,
    inline_values: CredentialValueKinds,
}

pub(super) fn detect_config(input: &str) -> Option<Hint> {
    let config = inspect(input)?;
    (!config.helpers.is_empty() || !config.inline_values.is_empty()).then(|| hint(&config))
}

fn hint(config: &Config<'_>) -> Hint {
    let has_file = config
        .helpers
        .iter()
        .any(|(_, helper)| matches!(helper, HelperValue::Store(Some(_))));
    let mut kinds = config.inline_values;
    if has_file {
        kinds |= CredentialValueKind::Reference.into();
    }
    Hint::new(Format::GitCredentialConfig, kinds)
}

fn inspect(input: &str) -> Option<Config<'_>> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if !ini::settings_lines(input)
        .next()?
        .trim_ascii_start()
        .starts_with('[')
    {
        return None;
    }
    let mut config = Config::default();
    let mut section = Section::Other;
    for (index, line) in input.lines().enumerate() {
        if index >= MAX_LINES
            || line
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return None;
        }
        let line = before_comment(line)?.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = section_kind(ini::section_body(line)?)?;
            continue;
        }
        let (key, value) = line.split_once('=').map_or((line, "true"), |(key, value)| {
            (key.trim_ascii_end(), value.trim_ascii())
        });
        if !key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
        match section {
            Section::Include if key.eq_ignore_ascii_case("path") => {
                config.includes_declared = true;
            }
            Section::Credential(scope) if key.eq_ignore_ascii_case("helper") => {
                if config.helpers.len() >= MAX_REFERENCES {
                    return None;
                }
                config.helpers.push((scope, helper(value)));
            }
            Section::Http if key.eq_ignore_ascii_case("extraheader") => {
                if let Some(kind) = authorization_header(unquote(value)) {
                    config.inline_values |= kind.into();
                }
            }
            Section::Remote
                if key.eq_ignore_ascii_case("url") || key.eq_ignore_ascii_case("pushurl") =>
            {
                if let Some(empty) = uri::http_credential_password_is_empty(unquote(value)) {
                    let kind = if empty {
                        CredentialValueKind::Empty
                    } else {
                        CredentialValueKind::Literal
                    };
                    config.inline_values |= kind.into();
                }
            }
            _ => {}
        }
    }
    Some(config)
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

fn authorization_header(value: &str) -> Option<CredentialValueKind> {
    let (name, value) = value.split_once(':')?;
    if !name.eq_ignore_ascii_case("authorization")
        && !name.eq_ignore_ascii_case("proxy-authorization")
    {
        return None;
    }
    let mut words = value.split_ascii_whitespace();
    let Some(scheme) = words.next() else {
        return Some(CredentialValueKind::Empty);
    };
    let token = words.next().unwrap_or_default().trim_end_matches('=');
    let credential_shape = !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
        && words.next().is_none();
    Some(
        if credential_shape
            && (scheme.eq_ignore_ascii_case("basic") || scheme.eq_ignore_ascii_case("bearer"))
        {
            CredentialValueKind::Literal
        } else {
            CredentialValueKind::Unclassified
        },
    )
}

fn before_comment(line: &str) -> Option<&str> {
    let mut quoted = false;
    let mut escaped = false;
    for (index, byte) in line.bytes().enumerate() {
        if escaped {
            escaped = false;
        } else {
            match byte {
                b'\\' => escaped = true,
                b'"' => quoted = !quoted,
                b'#' | b';' if !quoted => return Some(&line[..index]),
                _ => {}
            }
        }
    }
    (!quoted && !escaped).then_some(line)
}

fn section_kind(body: &str) -> Option<Section> {
    let (name, subsection) =
        match body.split_once(|character: char| character.is_ascii_whitespace()) {
            Some((name, subsection)) => {
                let quoted = subsection
                    .trim_ascii()
                    .strip_prefix('"')?
                    .strip_suffix('"')?;
                let mut bytes = quoted.bytes();
                while let Some(byte) = bytes.next() {
                    match byte {
                        b'\\' => {
                            bytes.next()?;
                        }
                        b'"' => return None,
                        _ => {}
                    }
                }
                (name, true)
            }
            None => match body.split_once('.') {
                Some((name, suffix)) if !suffix.is_empty() => {
                    if !suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-.".contains(&byte))
                    {
                        return None;
                    }
                    (name, true)
                }
                Some(_) => return None,
                None => (body, false),
            },
        };
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return None;
    }
    Some(if name.eq_ignore_ascii_case("credential") {
        Section::Credential(if subsection {
            Scope::UrlScoped
        } else {
            Scope::Unscoped
        })
    } else if name.eq_ignore_ascii_case("http") {
        Section::Http
    } else if subsection && name.eq_ignore_ascii_case("remote") {
        Section::Remote
    } else if name.eq_ignore_ascii_case("include") || name.eq_ignore_ascii_case("includeIf") {
        Section::Include
    } else {
        Section::Other
    })
}

fn helper(value: &str) -> HelperValue<'_> {
    let value = unquote(value);
    if value.is_empty() {
        return HelperValue::Reset;
    }
    let Some(arguments) = value.strip_prefix("store") else {
        return HelperValue::Other;
    };
    if !arguments.is_empty() && !arguments.as_bytes()[0].is_ascii_whitespace() {
        return HelperValue::Other;
    }
    let Some(arguments) = arguments.trim_ascii_start().strip_prefix("--file") else {
        return HelperValue::Store(None);
    };
    let path = if let Some(path) = arguments.strip_prefix('=') {
        path
    } else if arguments
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_whitespace)
    {
        arguments.trim_ascii_start()
    } else {
        return HelperValue::Store(None);
    };
    let (path, quoted) = match path
        .strip_prefix('\'')
        .and_then(|path| path.strip_suffix('\''))
    {
        Some(path) => (path, true),
        None => (path, false),
    };
    let literal = !path.is_empty()
        && !path.starts_with('-')
        && !path.split('/').any(|component| component == "..")
        && path.chars().all(|character| {
            character.is_alphanumeric()
                || "/._-+@:%=".contains(character)
                || (quoted && character == ' ')
        });
    HelperValue::Store(literal.then_some(path))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_git_credential_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |files| project(files, at, base))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_git_credential_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |files| project(files, at, base))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    let config = inspect(std::str::from_utf8(files.first()?.1).ok()?)?;
    if config.helpers.is_empty() {
        return None;
    }
    let format = format_snapshot(files, hint(&config), at)?;
    let targets = targets(files)?;
    let declarations = config
        .helpers
        .into_iter()
        .map(|(scope, value)| {
            let helper = match value {
                HelperValue::Reset => Helper::Reset {},
                HelperValue::Other => Helper::Other {},
                HelperValue::Store(path) => Helper::Store {
                    file: file_reference(path, base, &targets),
                },
            };
            Declaration { scope, helper }
        })
        .collect();
    FormatLineage::from_git_credential_files(
        format,
        GitCredentialFiles {
            includes_declared: config.includes_declared,
            declarations,
        },
    )
}
