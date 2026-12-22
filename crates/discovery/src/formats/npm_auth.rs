//! Static registry-scoped npm authentication settings from a flat INI sample.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_npm_registry_lineage, project_recorded_npm_registry_lineage};

use super::{config_value, uri, Format, Hint, MAX_KEY_BYTES, MAX_MAP_ENTRIES};
use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};
use std::collections::BTreeSet;

struct Settings<'a> {
    fields: CredentialValueKinds,
    token_count: usize,
    literal_token: Option<&'a str>,
}

#[derive(Clone, Copy)]
enum FileRole {
    Certificate,
    Key,
}

pub(super) fn detect(text: &str) -> Option<Hint> {
    Some(Hint::new(
        Format::NpmRegistryAuth,
        settings(text, |_, _, _| {})?.fields,
    ))
}

pub(crate) fn literal_token(text: &str) -> Option<&str> {
    let settings = settings(text, |_, _, _| {})?;
    (settings.token_count == 1).then_some(settings.literal_token)?
}

fn settings<'a>(
    text: &'a str,
    mut file: impl FnMut(&'a str, FileRole, Option<&'a str>),
) -> Option<Settings<'a>> {
    if !text.contains("//")
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return None;
    }
    let mut keys = BTreeSet::new();
    let mut found = false;
    let mut result = Settings {
        fields: CredentialValueKinds::default(),
        token_count: 0,
        literal_token: None,
    };
    for (index, line) in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']))
        .enumerate()
    {
        let (key, value) = line.split_once('=')?;
        let key = key.trim();
        if index >= MAX_MAP_ENTRIES || key.len() > MAX_KEY_BYTES {
            return None;
        }
        let Some(scope) = key.strip_prefix("//") else {
            ordinary_key(key).then_some(())?;
            if matches!(key, "_authToken" | "_authToken[]") {
                result.token_count += 1;
            }
            continue;
        };
        let (registry, setting) = scope.rsplit_once(':')?;
        let (host, path) = registry.split_once('/').unwrap_or((registry, ""));
        if !uri::host_port(host)
            || !uri::registry_path(path)
            || !plain_key(setting)
            || !keys.insert(key)
        {
            return None;
        }
        let is_path = match setting {
            "_authToken" | "_auth" | "_password" => false,
            "keyfile" => true,
            "certfile" => {
                file(registry, FileRole::Certificate, static_value(value));
                found = true;
                continue;
            }
            "username" | "email" | "cafile" => {
                found = true;
                continue;
            }
            _ => continue,
        };
        found = true;
        let value = static_value(value);
        if is_path {
            file(registry, FileRole::Key, value);
        }
        let kind = value.map_or(CredentialValueKind::Unclassified, |value| {
            match (config_value::text(value), is_path) {
                (CredentialValueKind::Literal, true) => CredentialValueKind::Reference,
                (_, _) if optional_reference(value) => CredentialValueKind::Reference,
                (CredentialValueKind::Literal, false) if value.contains(char::is_whitespace) => {
                    CredentialValueKind::Unclassified
                }
                (kind, _) => kind,
            }
        });
        result.fields |= kind.into();
        if setting == "_authToken" {
            result.token_count += 1;
            if kind == CredentialValueKind::Literal {
                result.literal_token = value;
            }
        }
    }
    found.then_some(result)
}

fn plain_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

fn ordinary_key(key: &str) -> bool {
    let key = key.strip_suffix("[]").unwrap_or(key);
    if let Some(scope) = key.strip_prefix('@') {
        scope.strip_suffix(":registry").is_some_and(plain_key)
    } else {
        plain_key(key)
    }
}

fn static_value(value: &str) -> Option<&str> {
    let value = value.trim();
    let contents = if value.starts_with(['\'', '"']) {
        config_value::assignment_value(value)?
    } else {
        let content = value.split(['#', ';']).next()?.trim_end();
        if content.contains(['\'', '"', '\\']) {
            return None;
        }
        content
    };
    (!contents.chars().any(char::is_control) && !matches!(contents, "true" | "false" | "null"))
        .then_some(contents)
}

fn optional_reference(value: &str) -> bool {
    value
        .strip_prefix("${")
        .and_then(|value| value.strip_suffix("?}"))
        .is_some_and(config_value::is_name)
}
