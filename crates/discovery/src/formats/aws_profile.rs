//! Static AWS profile evidence. Provider selectors are never evaluated.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_aws_profile_lineage, project_recorded_aws_profile_lineage};

use super::{
    config_value, ini, CredentialValueKind, CredentialValueKinds, Format, Hint, MAX_KEY_BYTES,
};
use std::collections::BTreeSet;

const CREDENTIAL_KEYS: &[&str] = &[
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "aws_security_token",
];

const PROVIDER_KEYS: &[&str] = &[
    "credential_process",
    "credential_source",
    "role_arn",
    "source_profile",
    "sso_session",
    "web_identity_token_file",
];

fn section_name(line: &str) -> Option<&str> {
    let name = ini::section_body(line)?;
    if name.len() > MAX_KEY_BYTES {
        return None;
    }
    let identifier = name.split_once(' ').map_or(name, |(prefix, suffix)| {
        if matches!(prefix, "profile" | "sso-session" | "services") {
            suffix
        } else {
            name
        }
    });
    ini::identifier(identifier).then_some(name)
}

pub(super) fn detect(text: &str) -> Option<Hint> {
    let mut lines = ini::settings_lines(text);
    section_name(lines.next()?.trim())?;
    if !lines
        .filter_map(|line| line.split_once(['=', ':']))
        .any(|(key, _)| option_key(key.trim(), PROVIDER_KEYS).is_some())
    {
        return None;
    }
    let mut found = false;
    let mut kinds = CredentialValueKinds::default();
    for profile in profiles(text)? {
        let provider_keys = if profile.config { PROVIDER_KEYS } else { &[] };
        for option in profile.options {
            let Some(key) = option_key(option.key, provider_keys) else {
                continue;
            };
            let value = option.scalar()?;
            found = true;
            let kind = match key {
                // This field identifies an access key and contains no secret component.
                "aws_access_key_id" => continue,
                "aws_secret_access_key" | "aws_session_token" | "aws_security_token" => {
                    config_value::assignment(value)
                }
                _ => provider_reference(key, value),
            };
            kinds |= kind.into();
        }
    }
    found.then(|| Hint::new(Format::AwsSharedProfile, kinds))
}

struct Profile<'a> {
    name: &'a str,
    config: bool,
    options: Vec<ini::Setting<'a>>,
}

fn profiles(text: &str) -> Option<Vec<Profile<'_>>> {
    let mut profile_names = BTreeSet::new();
    ini::parse(text, section_name)?
        .into_iter()
        .filter(|section| {
            !section.name.starts_with("sso-session ") && !section.name.starts_with("services ")
        })
        .map(|section| {
            let configured = section.name.strip_prefix("profile ");
            let name = configured.unwrap_or(section.name);
            profile_names.insert(name).then_some(Profile {
                name,
                config: configured.is_some() || name == "default",
                options: section.options,
            })
        })
        .collect()
}

fn option_key(key: &str, providers: &[&'static str]) -> Option<&'static str> {
    CREDENTIAL_KEYS
        .iter()
        .chain(providers)
        .copied()
        .find(|candidate| key.eq_ignore_ascii_case(candidate))
}

fn provider_reference(key: &str, value: &str) -> CredentialValueKind {
    use CredentialValueKind::*;
    if value.is_empty() {
        return Empty;
    }
    let recognized = match key {
        "source_profile" | "sso_session" => ini::identifier(value),
        "credential_source" => matches!(
            value,
            "Environment" | "Ec2InstanceMetadata" | "EcsContainer"
        ),
        "role_arn" => value.starts_with("arn:") && !value.contains(char::is_whitespace),
        "web_identity_token_file" => matches!(config_value::assignment(value), Literal | Reference),
        "credential_process" => true,
        _ => false,
    };
    if recognized {
        Reference
    } else {
        Unclassified
    }
}
