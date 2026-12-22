//! Inspection of NetworkManager keyfiles as bounded, static declarations.
use super::{Format, Hint};
use ds_domain::formats::lineage::{
    networkmanager_files::{Declaration, Material, NetworkManagerFiles, Role},
    FileReference,
};
use std::collections::BTreeMap;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::selected_file_lineage::{
        file_reference, format_snapshot, project_recorded, project_selected, targets,
    },
    ds_domain::formats::lineage::FormatLineage,
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::Path,
};

const MAX_LINES: usize = 256;
const OPENVPN_SERVICE: &str = "org.freedesktop.NetworkManager.openvpn";

type Settings<'a> = BTreeMap<&'a str, &'a str>;
type Keyfile<'a> = BTreeMap<&'a str, Settings<'a>>;

fn keyfile(input: &str) -> Option<Keyfile<'_>> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut groups = BTreeMap::new();
    let mut settings: Option<&mut Settings<'_>> = None;
    for (index, line) in input.lines().enumerate() {
        if index >= MAX_LINES || line.chars().any(|c| c.is_control() && c != '\t') {
            return None;
        }
        let line = line.trim_ascii_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .trim_ascii_end()
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            if name.is_empty() || name.contains(['[', ']']) || groups.contains_key(name) {
                return None;
            }
            settings = Some(groups.entry(name).or_insert_with(BTreeMap::new));
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let key = key.trim_ascii_end();
        if key.is_empty()
            || settings
                .as_mut()?
                .insert(key, value.trim_ascii_start())
                .is_some()
        {
            return None;
        }
    }
    Some(groups)
}

fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn eap_secret(key: &str) -> bool {
    matches!(
        key,
        "password"
            | "password-raw"
            | "pin"
            | "ca-cert-password"
            | "client-cert-password"
            | "private-key-password"
            | "phase2-ca-cert-password"
            | "phase2-client-cert-password"
            | "phase2-private-key-password"
    )
}

fn wifi_secret(key: &str) -> bool {
    matches!(
        key,
        "psk" | "leap-password" | "wep-key0" | "wep-key1" | "wep-key2" | "wep-key3"
    )
}

fn declares_embedded(value: &str) -> bool {
    value.strip_prefix("data:;base64,").is_some_and(|data| {
        !data.is_empty()
            && data
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    })
}

fn material(role: Role, value: &str, resolve: &impl Fn(&str) -> FileReference) -> Material {
    if role.allows_non_file() {
        if value
            .strip_prefix("pkcs11:")
            .is_some_and(|uri| !uri.is_empty())
        {
            return Material::Provider {};
        }
        if declares_embedded(value) {
            return Material::Embedded {};
        }
    }
    Material::File {
        reference: if value.is_empty() {
            FileReference::Empty {}
        } else {
            resolve(value)
        },
    }
}

fn inspect(input: &str, resolve: impl Fn(&str) -> FileReference) -> Option<NetworkManagerFiles> {
    let groups = keyfile(input)?;
    let connection = groups.get("connection")?;
    let kind = *connection.get("type")?;
    if connection.get("id")?.is_empty()
        || !canonical_uuid(connection.get("uuid")?)
        || !matches!(
            kind,
            "802-3-ethernet"
                | "ethernet"
                | "802-11-wireless"
                | "wifi"
                | "vpn"
                | "wireguard"
                | "vlan"
                | "bridge"
                | "bond"
                | "infiniband"
                | "bluetooth"
                | "gsm"
                | "cdma"
                | "pppoe"
                | "tun"
                | "dummy"
        )
    {
        return None;
    }
    let mut files = NetworkManagerFiles {
        system_ca_certificates: false,
        has_inline_credentials: false,
        has_empty_credentials: false,
        declarations: Vec::new(),
    };
    let wifi = matches!(kind, "wifi" | "802-11-wireless");
    if wifi
        && groups.contains_key("wifi-security")
        && groups.contains_key("802-11-wireless-security")
    {
        return None;
    }
    for (group, settings) in groups {
        let openvpn = group == "vpn"
            && kind == "vpn"
            && settings.get("service-type") == Some(&OPENVPN_SERVICE);
        for (key, value) in settings {
            if let Some(role) = Role::from_key(group, key).filter(|_| group == "802-1x" || openvpn)
            {
                files.declarations.push(Declaration {
                    role,
                    material: material(role, value, &resolve),
                });
            }
            if (group == "802-1x" && eap_secret(key))
                || (wifi
                    && matches!(group, "wifi-security" | "802-11-wireless-security")
                    && wifi_secret(key))
                || (kind == "vpn" && group == "vpn-secrets")
                || (kind == "wireguard" && group == "wireguard" && key == "private-key")
            {
                files.has_inline_credentials |= !value.is_empty();
                files.has_empty_credentials |= value.is_empty();
            }
            if group == "802-1x" && key == "system-ca-certs" && value == "true" {
                files.system_ca_certificates = true;
            }
        }
    }
    files
        .declarations
        .sort_by_key(|declaration| declaration.role);
    Some(files)
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    let files = inspect(input, |_| FileReference::Deferred {})?;
    Some(Hint::new(
        Format::NetworkManagerKeyfile,
        files.credential_kinds(),
    ))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_networkmanager_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
) -> Option<FormatLineage> {
    project_selected(guard, |files| project(files, at))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_networkmanager_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |files| project(files, at))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(files: &[(&Path, &[u8])], at: &str) -> Option<FormatLineage> {
    let targets = targets(files)?;
    let profile = inspect(std::str::from_utf8(files.first()?.1).ok()?, |value| {
        let path = value.strip_prefix("file://").map_or(Some(value), |path| {
            (!path.contains(['%', '#', '?'])).then_some(path)
        });
        let path =
            path.filter(|path| path.starts_with('/') && !path.split('/').any(|part| part == ".."));
        file_reference(path, None, &targets)
    })?;
    let hint = Hint::new(Format::NetworkManagerKeyfile, profile.credential_kinds());
    FormatLineage::from_networkmanager_files(format_snapshot(files, hint, at)?, profile)
}
