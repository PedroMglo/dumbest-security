//! Recognize a bounded subset of GnuPG option files, retaining only evidence labels.
use super::{config_value, CredentialValueKind, CredentialValueKinds, Format, Hint};
use ds_domain::formats::lineage::gnupg_files::FileRole;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_gnupg_lineage, project_recorded_gnupg_lineage};

const MAX_DIRECTIVES: usize = 128;
const MAX_LINE_BYTES: usize = 4096;

#[derive(Clone, Copy)]
enum Argument {
    Flag,
    Value,
    Seconds,
    Reference,
    File(FileRole),
    Descriptor,
    Passphrase,
    TrustModel,
    PinentryMode,
    KeyIdFormat,
    OptionList,
}

fn directive(name: &str) -> Option<(Option<Format>, Argument)> {
    use Argument::*;
    use Format::{GnuPgAgentConfig as Agent, GnuPgConfig as Gpg};
    Some(match name {
        "verbose" | "quiet" | "batch" => (None, Flag),
        "debug-level" | "log-file" => (None, Value),
        "armor" | "no-armor" | "no-batch" | "no-verbose" => (Some(Gpg), Flag),
        "no-default-keyring"
        | "no-keyring"
        | "use-agent"
        | "with-fingerprint"
        | "default-recipient-self"
        | "no-emit-version" => (Some(Gpg), Flag),
        "keyring" => (Some(Gpg), File(FileRole::Keyring)),
        "primary-keyring" => (Some(Gpg), File(FileRole::PrimaryKeyring)),
        "trustdb-name" => (Some(Gpg), File(FileRole::TrustDatabase)),
        "default-key" | "local-user" | "default-recipient" | "trusted-key" | "encrypt-to"
        | "passphrase-file" => (Some(Gpg), Reference),
        "passphrase-fd" => (Some(Gpg), Descriptor),
        "passphrase" => (Some(Gpg), Passphrase),
        "trust-model" => (Some(Gpg), TrustModel),
        "pinentry-mode" => (Some(Gpg), PinentryMode),
        "keyid-format" => (Some(Gpg), KeyIdFormat),
        "keyserver" => (Some(Gpg), Value),
        "personal-cipher-preferences"
        | "personal-digest-preferences"
        | "personal-compress-preferences"
        | "default-preference-list"
        | "list-options"
        | "verify-options" => (Some(Gpg), OptionList),
        "pinentry-program" | "scdaemon-program" => (Some(Agent), Reference),
        "enable-ssh-support"
        | "allow-preset-passphrase"
        | "disable-scdaemon"
        | "no-allow-external-cache"
        | "allow-loopback-pinentry"
        | "no-allow-loopback-pinentry"
        | "ignore-cache-for-signing" => (Some(Agent), Flag),
        "default-cache-ttl"
        | "max-cache-ttl"
        | "default-cache-ttl-ssh"
        | "max-cache-ttl-ssh"
        | "pinentry-timeout" => (Some(Agent), Seconds),
        "extra-socket" | "browser-socket" | "ssh-fingerprint-digest" => (Some(Agent), Value),
        _ => return None,
    })
}

fn is_separator(character: char) -> bool {
    matches!(character, ' ' | '\t')
}

fn evidence(argument: Argument, raw: &str) -> Option<Option<CredentialValueKind>> {
    use Argument::*;
    use CredentialValueKind::{Empty, Literal};

    match argument {
        Flag => raw.is_empty().then_some(None),
        Seconds => raw
            .parse::<u32>()
            .ok()
            .filter(|_| raw.bytes().all(|b| b.is_ascii_digit()))
            .map(|_| None),
        Descriptor => raw
            .parse::<i32>()
            .ok()
            .filter(|_| raw.bytes().all(|b| b.is_ascii_digit()))
            .map(|_| Some(CredentialValueKind::Reference)),
        TrustModel => matches!(
            raw,
            "auto" | "pgp" | "classic" | "tofu" | "tofu+pgp" | "direct" | "always"
        )
        .then_some(None),
        PinentryMode => {
            matches!(raw, "default" | "ask" | "cancel" | "error" | "loopback").then_some(None)
        }
        KeyIdFormat => {
            matches!(raw, "none" | "short" | "0xshort" | "long" | "0xlong").then_some(None)
        }
        OptionList => (raw.bytes().any(|b| b.is_ascii_alphanumeric())
            && raw.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b',' | b' ' | b'\t')
            }))
        .then_some(None),
        Value | Reference | File(_) | Passphrase => {
            if raw.is_empty() {
                return None;
            }
            let value = config_value::assignment_value(raw)?;
            match argument {
                Passphrase => Some(Some(if value.is_empty() { Empty } else { Literal })),
                Reference | File(_) => {
                    (!value.trim().is_empty()).then_some(Some(CredentialValueKind::Reference))
                }
                _ => (!value.is_empty()).then_some(None),
            }
        }
    }
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    parse(input, |_, _, _| {})
}

fn parse(input: &str, mut observe: impl FnMut(&str, Option<FileRole>, &str)) -> Option<Hint> {
    let mut format = None;
    let mut specific = false;
    let mut kinds = CredentialValueKinds::default();
    let mut directives = 0;
    for raw_line in input.lines() {
        let line = raw_line.trim_matches(is_separator);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        directives += 1;
        if directives > MAX_DIRECTIVES || raw_line.len() > MAX_LINE_BYTES || line.contains('\r') {
            return None;
        }
        let split = line.find(is_separator).unwrap_or(line.len());
        let (keyword, raw) = line.split_at(split);
        let (family, argument) = directive(keyword)?;
        if let Some(family) = family {
            if format.is_some_and(|format| format != family) {
                return None;
            }
            format = Some(family);
            specific |= !matches!(keyword, "armor" | "no-armor" | "no-batch" | "no-verbose");
        }
        let value = raw.trim_start_matches(is_separator);
        if let Some(kind) = evidence(argument, value)? {
            kinds |= kind.into();
        }
        let role = match argument {
            Argument::File(role) => Some(role),
            _ => None,
        };
        observe(keyword, role, value);
    }
    specific.then_some(Hint::new(format?, kinds))
}
