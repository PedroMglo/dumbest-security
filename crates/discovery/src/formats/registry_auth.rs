//! Redacted observations from a bounded, already validated JSON document.
use super::{config_value, decode_credential_bytes, CredentialValueKind, CredentialValueKinds};
use data_encoding::BASE64;
use ds_domain::formats::registry_auth::{
    RegistryAuthDetails, RegistryEntry, MAX_REPORTED_REGISTRIES,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ds_domain::kubernetes::{RegistrySecretKind, MAX_REGISTRY_ENTRIES};
use ds_domain::wire::Object;
use serde::{de::Error, Deserialize, Deserializer};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(super) fn candidate_key(key: &str) -> bool {
    matches!(key, "auths" | "credsStore" | "credHelpers")
}

type Entries = BTreeMap<String, Object<AuthEntry>>;

#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    auths: Entries,
    #[serde(default, rename = "credsStore", deserialize_with = "helper")]
    default_helper: CredentialValueKinds,
    #[serde(default, rename = "credHelpers")]
    helpers: BTreeMap<String, Helper>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthEntry {
    #[serde(default, deserialize_with = "auth")]
    auth: CredentialValueKinds,
    #[serde(default, deserialize_with = "inline")]
    password: CredentialValueKinds,
    #[serde(
        default,
        rename = "identitytoken",
        alias = "identityToken",
        deserialize_with = "inline"
    )]
    identity_token: CredentialValueKinds,
    #[serde(
        default,
        rename = "registrytoken",
        alias = "registryToken",
        deserialize_with = "inline"
    )]
    registry_token: CredentialValueKinds,
    #[serde(default, rename = "username", deserialize_with = "discard_text")]
    _username: (),
    #[serde(default, rename = "email", deserialize_with = "discard_text")]
    _email: (),
    #[serde(
        default,
        rename = "serveraddress",
        alias = "serverAddress",
        deserialize_with = "discard_text"
    )]
    _server_address: (),
}

impl AuthEntry {
    fn kinds(self) -> CredentialValueKinds {
        let mut kinds = self.auth;
        kinds |= self.password;
        kinds |= self.identity_token;
        kinds |= self.registry_token;
        kinds
    }

    fn details(&self) -> RegistryEntry {
        RegistryEntry {
            auth_entry: true,
            auth: self.auth,
            password: self.password,
            identity_token: self.identity_token,
            registry_token: self.registry_token,
            helper: false,
        }
    }
}

#[derive(Deserialize)]
struct Helper(#[serde(deserialize_with = "helper")] CredentialValueKinds);

fn valid_registry_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Called only after the common JSON pass has checked the syntax, duplicate
/// keys and document budgets. Keep decoded auth data in the source worker.
pub(super) fn detect_validated_json(
    text: &str,
) -> Option<(CredentialValueKinds, RegistryAuthDetails)> {
    let config: Config = serde_json::from_str(text).ok()?;
    if config
        .auths
        .keys()
        .chain(config.helpers.keys())
        .any(|name| !valid_registry_name(name))
    {
        return None;
    }
    auth_details(config.auths, config.helpers, config.default_helper)
}

/// Detect an unwrapped registry map after the common bounded JSON pass.
pub(super) fn detect_validated_dockercfg(
    text: &str,
) -> Option<(CredentialValueKinds, RegistryAuthDetails)> {
    let entries: Entries = serde_json::from_str(text).ok()?;
    if !entries.values().any(|Object(entry)| !entry.auth.is_empty())
        || !entries.keys().all(|name| legacy_registry_name(name))
    {
        return None;
    }
    auth_details(entries, BTreeMap::new(), CredentialValueKinds::default())
}

fn auth_details(
    auths: Entries,
    helpers: BTreeMap<String, Helper>,
    default_helper: CredentialValueKinds,
) -> Option<(CredentialValueKinds, RegistryAuthDetails)> {
    let mut details = RegistryAuthDetails {
        auth_entries: u16::try_from(auths.len()).ok()?,
        default_helper: !default_helper.is_empty(),
        ..Default::default()
    };
    let mut kinds = default_helper;
    let mut entries = BTreeMap::new();
    for (selector, Object(entry)) in auths {
        let detail = entry.details();
        kinds |= entry.kinds();
        entries.insert(selector, detail);
    }
    for (selector, Helper(helper)) in helpers {
        if !helper.is_empty() {
            kinds |= helper;
            details.registry_helpers += 1;
            entries.entry(selector).or_default().helper = true;
        }
    }
    if entries.is_empty() && !details.default_helper {
        return None;
    }
    details.registry_count = u16::try_from(entries.len()).ok()?;
    details.entries = entries
        .into_values()
        .take(MAX_REPORTED_REGISTRIES)
        .collect();
    Some((kinds, details))
}

fn legacy_registry_name(name: &str) -> bool {
    if !valid_registry_name(name) {
        return false;
    }
    let authority = name
        .strip_prefix("https://")
        .or_else(|| name.strip_prefix("http://"))
        .unwrap_or(name)
        .split('/')
        .next()
        .unwrap_or("");
    if let Some(ipv6) = authority.strip_prefix('[') {
        return ipv6.split_once(']').is_some_and(|(address, suffix)| {
            address.parse::<std::net::Ipv6Addr>().is_ok()
                && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port))
        });
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    (host.eq_ignore_ascii_case("localhost") || host.contains('.') || port.is_some())
        && port.is_none_or(valid_port)
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
        })
}

fn valid_port(port: &str) -> bool {
    port.bytes().all(|ch| ch.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|value| value != 0)
}

fn entry_kinds(entries: Entries) -> CredentialValueKinds {
    let mut kinds = CredentialValueKinds::default();
    for Object(entry) in entries.into_values() {
        kinds |= entry.kinds();
    }
    kinds
}

/// Inspect the declared registry entries of an already checked pull-Secret payload.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn pull_entries(
    text: &str,
    kind: RegistrySecretKind,
) -> Option<(u16, CredentialValueKinds)> {
    #[derive(Deserialize)]
    struct PullConfig {
        auths: Entries,
    }

    let entries: Entries = match kind {
        RegistrySecretKind::DockerConfigJson => {
            serde_json::from_str::<PullConfig>(text).ok()?.auths
        }
        RegistrySecretKind::DockerCfg => serde_json::from_str(text).ok()?,
    };
    if entries.len() > usize::from(MAX_REGISTRY_ENTRIES)
        || entries.keys().any(|name| !valid_registry_name(name))
    {
        return None;
    }
    let count = u16::try_from(entries.len()).ok()?;
    Some((count, entry_kinds(entries)))
}

fn auth<'de, D: Deserializer<'de>>(d: D) -> Result<CredentialValueKinds, D::Error> {
    use CredentialValueKind::*;
    let value = Zeroizing::new(String::deserialize(d)?);
    if value.is_empty() {
        return Ok(Empty.into());
    }
    let Some(decoded) = decode_credential_bytes(&BASE64, &value) else {
        return Ok(Unclassified.into());
    };
    let record = std::str::from_utf8(&decoded)
        .ok()
        .filter(|s| !s.chars().any(char::is_control));
    let kind = match record.and_then(|s| s.split_once(':')) {
        Some((user, "")) if !user.is_empty() => Empty,
        Some((user, _)) if !user.is_empty() => Literal,
        _ => Unclassified,
    };
    Ok(kind.into())
}

fn inline<'de, D: Deserializer<'de>>(d: D) -> Result<CredentialValueKinds, D::Error> {
    let value = Zeroizing::new(String::deserialize(d)?);
    Ok(config_value::text(&value).into())
}

fn helper<'de, D: Deserializer<'de>>(d: D) -> Result<CredentialValueKinds, D::Error> {
    let name = Zeroizing::new(String::deserialize(d)?);
    if name.is_empty() {
        return Ok(CredentialValueKinds::default());
    }
    if name.len() > 128
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(D::Error::custom("unsupported helper label"));
    }
    Ok(CredentialValueKind::Reference.into())
}

fn discard_text<'de, D: Deserializer<'de>>(d: D) -> Result<(), D::Error> {
    let _value = Zeroizing::new(String::deserialize(d)?);
    Ok(())
}
