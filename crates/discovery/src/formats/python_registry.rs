//! Static Python package registry settings. Borrow configuration text in the worker.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_pip_tls_lineage, project_recorded_pip_tls_lineage};

use super::{
    config_value,
    ini::{self, identifier, Section},
    uri, Format, Hint,
};
use ds_domain::formats::{
    lineage::pip_tls_files::PipSection, CredentialValueKind, CredentialValueKinds,
};
use std::collections::BTreeSet;

const MAX_AUTHORITY_BYTES: usize = 1024;
const DISTUTILS: &str = "distutils";
const DEFAULT_REPOS: &[&str] = &["pypi", "testpypi"];

pub(super) fn detect(text: &str) -> Option<Hint> {
    let first = ini::settings_lines(text).next()?;
    section_name(first.trim())?;
    let sections = parse(text)?;
    match (publishing(&sections), installation(&sections)) {
        (Some(fields), None) => Some(Hint::new(Format::Pypirc, fields)),
        (None, Some(fields)) => Some(Hint::new(Format::PipIndexConfig, fields)),
        _ => None,
    }
}

fn section_name(line: &str) -> Option<&str> {
    let name = ini::section_body(line)?;
    identifier(name).then_some(name)
}

fn parse(text: &str) -> Option<Vec<Section<'_>>> {
    ini::parse(text, section_name)
}

fn publishing(sections: &[Section<'_>]) -> Option<CredentialValueKinds> {
    let indexes = sections
        .iter()
        .find(|section| section.name == DISTUTILS)
        .and_then(|section| {
            section
                .options
                .iter()
                .find(|option| option.key.eq_ignore_ascii_case("index-servers"))
        });
    let Some(indexes) = indexes else {
        let mut defaults = sections
            .iter()
            .filter(|section| {
                DEFAULT_REPOS.contains(&section.name)
                    && section.options.iter().any(|option| {
                        ["repository", "username", "password"]
                            .iter()
                            .any(|key| option.key.eq_ignore_ascii_case(key))
                    })
            })
            .peekable();
        defaults.peek()?;
        return defaults.try_fold(CredentialValueKinds::default(), |mut fields, repo| {
            fields |= publishing_fields(repo)?;
            Some(fields)
        });
    };
    let mut names = BTreeSet::new();
    let mut fields = CredentialValueKinds::default();
    for name in indexes.words() {
        if name == DISTUTILS || !names.insert(name) {
            return None;
        }
        if let Some(entry) = sections.iter().find(|section| section.name == name) {
            fields |= publishing_fields(entry)?;
        } else if !DEFAULT_REPOS.contains(&name) {
            return None;
        }
    }
    (!names.is_empty()).then_some(fields)
}

fn publishing_fields(entry: &Section<'_>) -> Option<CredentialValueKinds> {
    let mut fields = CredentialValueKinds::default();
    for option in &entry.options {
        if option.key.eq_ignore_ascii_case("password") {
            let kind = option
                .scalar()
                .map_or(CredentialValueKind::Unclassified, password);
            fields |= kind.into();
        } else if option.key.eq_ignore_ascii_case("repository") {
            let url = option.scalar()?;
            if config_value::reference(url).is_none() {
                fields |= index_url(url)?;
            }
        }
    }
    Some(fields)
}

fn password(value: &str) -> CredentialValueKind {
    if value
        .strip_prefix("%(")
        .and_then(|body| body.strip_suffix(")s"))
        .is_some_and(config_value::is_name)
    {
        return CredentialValueKind::Reference;
    }
    if value.contains("%(") {
        return CredentialValueKind::Unclassified;
    }
    config_value::text(value)
}

fn installation(sections: &[Section<'_>]) -> Option<CredentialValueKinds> {
    let mut found = false;
    let mut fields = CredentialValueKinds::default();
    for section in sections
        .iter()
        .filter(|section| PipSection::from_name(section.name).is_some())
    {
        let mut keys = BTreeSet::new();
        for option in &section.options {
            let key = pip_key(option.key);
            let single = match key.as_str() {
                "index-url" => true,
                "extra-index-url" => false,
                _ => continue,
            };
            if !keys.insert(key) {
                return None;
            }
            let mut urls = option.words().peekable();
            let Some(first) = urls.next() else {
                continue;
            };
            if single && urls.peek().is_some() {
                return None;
            }
            found = true;
            for url in std::iter::once(first).chain(urls) {
                fields |= index_url(url)?;
            }
        }
    }
    found.then_some(fields)
}

fn pip_key(key: &str) -> String {
    key.strip_prefix("--")
        .unwrap_or(key)
        .to_ascii_lowercase()
        .replace('_', "-")
}

fn index_url(text: &str) -> Option<CredentialValueKinds> {
    let (scheme, rest) = text.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        || rest.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '\\' | '"' | '\'' | '<' | '>' | '`')
        })
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.len() > MAX_AUTHORITY_BYTES {
        return None;
    }
    let Some((auth, host)) = authority.split_once('@') else {
        return uri::host_port(authority).then(CredentialValueKinds::default);
    };
    if !uri::host_port(host) {
        return None;
    }
    let part = |value| uri::user_info_field(value) || config_value::reference(value).is_some();
    let kind = match auth.split_once(':') {
        Some((user, password))
            if (user.is_empty() || part(user)) && (password.is_empty() || part(password)) =>
        {
            config_value::text(password)
        }
        None if part(auth) => {
            if config_value::reference(auth).is_some() {
                CredentialValueKind::Reference
            } else {
                CredentialValueKind::Unclassified
            }
        }
        _ => return None,
    };
    Some(kind.into())
}
