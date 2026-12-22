//! WireGuard and wg-quick configuration hints. Values remain in the source buffer.
use super::{Format, Hint};
use crate::config_value;
use ds_domain::formats::{CredentialPattern, CredentialPatterns, CredentialValueKinds};

enum Section {
    Interface,
    Peer {
        public_key: bool,
        preshared_key: bool,
    },
}

const INTERFACE_FIELDS: &[&str] = &[
    "ListenPort",
    "FwMark",
    "Address",
    "DNS",
    "MTU",
    "Table",
    "PreUp",
    "PostUp",
    "PreDown",
    "PostDown",
    "SaveConfig",
];
const PEER_FIELDS: &[&str] = &["AllowedIPs", "Endpoint", "PersistentKeepalive"];

pub(super) fn detect(text: &str) -> Option<Hint> {
    let mut section = None;
    let mut private_key = false;
    let mut kinds = CredentialValueKinds::default();
    let mut patterns = CredentialPatterns::default();
    for line in text.lines() {
        let line = line
            .split_once('#')
            .map_or(line, |(value, _)| value)
            .trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") && section.is_none() {
            section = Some(Section::Interface);
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") && peer_can_follow(&section) {
            section = Some(Section::Peer {
                public_key: false,
                preshared_key: false,
            });
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let key = key.trim_ascii();
        let value = value.trim_ascii();
        let (seen, pattern) = match section.as_mut()? {
            Section::Interface if key.eq_ignore_ascii_case("PrivateKey") => {
                (&mut private_key, CredentialPattern::WireguardPrivateKey)
            }
            Section::Interface if field_in(key, INTERFACE_FIELDS) => continue,
            Section::Peer { public_key, .. } if key.eq_ignore_ascii_case("PublicKey") => {
                if *public_key {
                    return None;
                }
                *public_key = true;
                continue;
            }
            Section::Peer { preshared_key, .. } if key.eq_ignore_ascii_case("PresharedKey") => {
                (preshared_key, CredentialPattern::WireguardPresharedKey)
            }
            Section::Peer { .. } if field_in(key, PEER_FIELDS) => continue,
            _ => return None,
        };
        if *seen {
            return None;
        }
        *seen = true;
        kinds |= config_value::text(value).into();
        if base64_key_shape(value) {
            patterns.insert(pattern);
        }
    }
    let recognized = match section {
        Some(Section::Interface) => private_key,
        Some(Section::Peer { public_key, .. }) => public_key,
        None => false,
    };
    if !recognized {
        return None;
    }
    let mut hint = Hint::new(Format::WireguardConfig, kinds);
    hint.credential_patterns = patterns;
    Some(hint)
}

fn peer_can_follow(section: &Option<Section>) -> bool {
    matches!(
        section,
        Some(
            Section::Interface
                | Section::Peer {
                    public_key: true,
                    ..
                }
        )
    )
}

fn field_in(key: &str, fields: &[&str]) -> bool {
    fields.iter().any(|field| field.eq_ignore_ascii_case(key))
}

fn base64_key_shape(value: &str) -> bool {
    value.len() == 44
        && value.strip_suffix('=').is_some_and(|body| {
            body.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        })
}
