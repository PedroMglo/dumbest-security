//! Recognize a single PostgreSQL configuration fragment without loading includes.
use super::{Format, Hint};
use ds_domain::formats::{
    lineage::postgres_tls_files::{DeclaredTls, Role},
    CredentialValueKind,
};
use std::collections::BTreeMap;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::selected_file_lineage::{
        file_reference, format_snapshot, project_recorded_with_config_limit,
        project_selected_with_config_limit, targets,
    },
    ds_domain::formats::{
        lineage::{
            postgres_tls_files::{PostgresTlsFiles, Setting},
            FormatLineage,
        },
        MAX_POSTGRES_TLS_CONFIG_BYTES,
    },
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::Path,
};

#[derive(Default)]
struct Config<'a> {
    tls: DeclaredTls,
    has_includes: bool,
    files: BTreeMap<Role, Value<'a>>,
}

enum Value<'a> {
    Literal(&'a str),
    Deferred,
}

impl<'a> Value<'a> {
    fn literal(self) -> Option<&'a str> {
        match self {
            Self::Literal(value) => Some(value),
            Self::Deferred => None,
        }
    }
}

fn hint() -> Hint {
    Hint::new(
        Format::PostgresTlsConfig,
        CredentialValueKind::Reference.into(),
    )
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    input
        .lines()
        .any(|line| role(setting_name(line.trim_ascii_start())).is_some())
        .then_some(())?;
    inspect(input)?;
    Some(hint())
}

fn role(name: &str) -> Option<Role> {
    [
        ("ssl_cert_file", Role::Certificate),
        ("ssl_key_file", Role::PrivateKey),
        ("ssl_ca_file", Role::ClientCa),
        ("ssl_crl_file", Role::RevocationList),
    ]
    .into_iter()
    .find_map(|(key, role)| name.eq_ignore_ascii_case(key).then_some(role))
}

fn setting_name(line: &str) -> &str {
    line.split(|c: char| c == '=' || c.is_ascii_whitespace())
        .next()
        .unwrap_or_default()
}

fn inspect(input: &str) -> Option<Config<'_>> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut config = Config::default();
    for line in input.lines() {
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return None;
        }
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name = setting_name(line);
        if !name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        {
            return None;
        }
        let rest = line[name.len()..].trim_ascii_start();
        let value = parse_value(rest.strip_prefix('=').unwrap_or(rest).trim_ascii_start())?;
        if let Some(role) = role(name) {
            config.files.insert(role, value);
        } else if name.eq_ignore_ascii_case("ssl") {
            config.tls = match value.literal() {
                Some(value)
                    if ["on", "true", "yes", "1"]
                        .iter()
                        .any(|word| value.eq_ignore_ascii_case(word)) =>
                {
                    DeclaredTls::Enabled
                }
                Some(value)
                    if ["off", "false", "no", "0"]
                        .iter()
                        .any(|word| value.eq_ignore_ascii_case(word)) =>
                {
                    DeclaredTls::Disabled
                }
                _ => DeclaredTls::Unresolved,
            };
        } else if ["include", "include_if_exists", "include_dir"]
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key))
        {
            config.has_includes = true;
        }
    }
    (!config.files.is_empty()).then_some(config)
}

fn parse_value(input: &str) -> Option<Value<'_>> {
    let Some(quoted) = input.strip_prefix('\'') else {
        let bare = input.split('#').next()?.trim_ascii_end();
        if bare.is_empty()
            || bare
                .contains(|c: char| c.is_ascii_whitespace() || matches!(c, '\'' | '"' | '\\' | '='))
        {
            return None;
        }
        return Some(
            if bare.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'+')
            }) {
                Value::Literal(bare)
            } else {
                Value::Deferred
            },
        );
    };
    let mut escaped = false;
    let mut chars = quoted.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next()?;
                escaped = true;
            }
            '\'' if chars.next_if(|&(_, next)| next == '\'').is_some() => escaped = true,
            '\'' => {
                let tail = quoted[index + 1..].trim_ascii_start();
                if tail.is_empty() || tail.starts_with('#') {
                    return Some(if escaped {
                        Value::Deferred
                    } else {
                        Value::Literal(&quoted[..index])
                    });
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_postgres_tls_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected_with_config_limit(guard, MAX_POSTGRES_TLS_CONFIG_BYTES, |files| {
        project(files, at, base)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_postgres_tls_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded_with_config_limit(guard, paths, MAX_POSTGRES_TLS_CONFIG_BYTES, |files| {
        project(files, at, base)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|dir| !dir.is_absolute()) {
        return None;
    }
    let config = inspect(std::str::from_utf8(files.first()?.1).ok()?)?;
    let targets = targets(files)?;
    let format = format_snapshot(files, hint(), at)?;
    let settings = config
        .files
        .into_iter()
        .map(|(role, value)| Setting {
            role,
            file: file_reference(
                value
                    .literal()
                    .filter(|value| value.is_empty() || !value.trim().is_empty()),
                base,
                &targets,
            ),
        })
        .collect();
    FormatLineage::from_postgres_tls_files(
        format,
        PostgresTlsFiles {
            tls: config.tls,
            has_includes: config.has_includes,
            settings,
        },
    )
}
