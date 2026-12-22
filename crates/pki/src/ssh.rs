//! OpenSSH public-key observations from one sealed synthetic input.
use crate::key_inventory::KeyIndex;
use data_encoding::BASE64;
use ds_domain::ssh::{
    Algorithm, HostEvidence, HostRole, KeyObservation, SshSnapshot, MAX_INPUT_BYTES, MAX_RECORDS,
};
use ds_isolation::PipeGuard;
use ssh_key::known_hosts::Marker;
use zeroize::Zeroizing;

mod certificate;
mod private_envelope;
pub use certificate::recognize_text_certificates;
pub use private_envelope::{recognize_private_key_envelope, PRIVATE_KEY_PEM_BEGIN};

pub use ds_domain::ssh::InputKind;

pub const MAX_INPUT: usize = MAX_INPUT_BYTES;
const MAX_LINE: usize = 8192;

fn algorithm(name: &str) -> Option<Algorithm> {
    match name {
        "ssh-ed25519" => Some(Algorithm::Ed25519),
        "ssh-rsa" => Some(Algorithm::Rsa),
        "ecdsa-sha2-nistp256" => Some(Algorithm::EcdsaP256),
        "ecdsa-sha2-nistp384" => Some(Algorithm::EcdsaP384),
        "ecdsa-sha2-nistp521" => Some(Algorithm::EcdsaP521),
        "sk-ssh-ed25519@openssh.com" => Some(Algorithm::FidoEd25519),
        "sk-ecdsa-sha2-nistp256@openssh.com" => Some(Algorithm::FidoEcdsaP256),
        _ => None,
    }
}

pub fn inspect_pipe(guard: PipeGuard<'_>, kind: InputKind, at: &str) -> Option<SshSnapshot> {
    let bytes = Zeroizing::new(guard.read(MAX_INPUT)?);
    project(&bytes, kind, at)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_file(
    guard: ds_isolation::LocalFileGuard<'_>,
    kind: InputKind,
    at: &str,
) -> Option<SshSnapshot> {
    let mut bytes = crate::zeroed_bytes(MAX_INPUT + 1).ok()?;
    let size = guard.read_into(&mut bytes)?;
    project(&bytes[..size], kind, at)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_pair(
    guard: ds_isolation::LocalFilesGuard<'_>,
    kind: InputKind,
    [earlier_at, later_at]: [&str; 2],
    compared_at: &str,
) -> Option<SshSnapshot> {
    if kind == InputKind::Certificates {
        return None;
    }
    let mut earlier = crate::zeroed_bytes(MAX_INPUT + 1).ok()?;
    let mut later = crate::zeroed_bytes(MAX_INPUT + 1).ok()?;
    let [earlier_size, later_size] = guard.read_pair_into([&mut earlier, &mut later])?;
    let mut index = KeyIndex::default();
    let mut earlier = observe(&earlier[..earlier_size], kind, &mut index)?;
    let later = observe(&later[..later_size], kind, &mut index)?;
    earlier.hosts.extend(later.hosts);
    pair_snapshot(
        compared_at,
        kind,
        [(earlier_at, earlier.entries), (later_at, later.entries)],
        earlier.hosts,
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedInventory {
    pub snapshot: SshSnapshot,
    pub file_lines: Vec<Vec<u16>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedComparison {
    pub snapshot: SshSnapshot,
    pub file_lines: [Vec<Vec<u16>>; 2],
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_recorded(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    kind: InputKind,
    at: &str,
) -> Option<RecordedInventory> {
    if !ds_domain::ssh::recorded_sizes_fit(guard.file_sizes())
        || guard.file_sizes().any(|size| size == 0)
    {
        return None;
    }
    let mut buffers = crate::projection::recorded_file_buffers(guard.file_sizes())?;
    let lengths = guard.read_into(buffers.iter_mut().map(|buffer| buffer.as_mut_slice()))?;
    let samples = buffers
        .iter()
        .zip(lengths)
        .map(|(buffer, len)| &buffer[..len]);
    if kind == InputKind::Certificates {
        let (snapshot, file_lines) = certificate::inventory(samples, at)?;
        return Some(RecordedInventory {
            snapshot,
            file_lines,
        });
    }
    let batch = observe_recorded_files(samples, kind, &mut KeyIndex::default())?;
    if batch.file_lines.iter().any(Vec::is_empty) {
        return None;
    }
    let snapshot = snapshot(at, kind, batch.entries, batch.hosts)?;
    Some(RecordedInventory {
        snapshot,
        file_lines: batch.file_lines,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn compare_recorded(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    [earlier, later]: [&[usize]; 2],
    kind: InputKind,
    [earlier_at, later_at]: [&str; 2],
    compared_at: &str,
) -> Option<RecordedComparison> {
    use crate::projection::{check_recorded_pair, recorded_file_buffers};
    use ds_domain::{graph::capture_order, ssh::recorded_sizes_fit};

    if kind == InputKind::Certificates {
        return None;
    }
    capture_order(earlier_at, later_at, compared_at)?;
    let sizes = guard.file_sizes().collect::<Vec<_>>();
    check_recorded_pair(&sizes, [earlier, later], |selected| {
        recorded_sizes_fit(selected.iter().copied())
    })?;
    let mut buffers = recorded_file_buffers(sizes.into_iter())?;
    let lengths = guard.read_into(buffers.iter_mut().map(|buffer| buffer.as_mut_slice()))?;
    let sample = |&index: &usize| &buffers[index][..lengths[index]];
    let mut index = KeyIndex::default();
    let mut first = observe_recorded_files(earlier.iter().map(sample), kind, &mut index)?;
    let second = observe_recorded_files(later.iter().map(sample), kind, &mut index)?;
    first.hosts.extend(second.hosts);
    let snapshot = pair_snapshot(
        compared_at,
        kind,
        [(earlier_at, first.entries), (later_at, second.entries)],
        first.hosts,
    )?;
    Some(RecordedComparison {
        snapshot,
        file_lines: [first.file_lines, second.file_lines],
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct ObservedBatch {
    entries: Vec<KeyObservation>,
    hosts: Vec<HostEvidence>,
    file_lines: Vec<Vec<u16>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn observe_recorded_files<'a>(
    samples: impl Iterator<Item = &'a [u8]>,
    kind: InputKind,
    index: &mut KeyIndex,
) -> Option<ObservedBatch> {
    let mut entries = Vec::new();
    let mut hosts = Vec::new();
    let mut file_lines = Vec::new();
    for sample in samples {
        let observed = observe(sample, kind, index)?;
        if observed.entries.len() > MAX_RECORDS - entries.len() {
            return None;
        }
        entries.extend(observed.entries);
        hosts.extend(observed.hosts);
        file_lines.push(observed.lines);
    }
    Some(ObservedBatch {
        entries,
        hosts,
        file_lines,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn pair_snapshot(
    compared_at: &str,
    kind: InputKind,
    captures: [(&str, Vec<KeyObservation>); 2],
    hosts: Vec<HostEvidence>,
) -> Option<SshSnapshot> {
    if kind == InputKind::KnownHosts {
        SshSnapshot::known_hosts_between(compared_at, captures, hosts)
    } else {
        SshSnapshot::between(compared_at, kind, captures)
    }
}

fn after_quoted(quoted: &str) -> Option<&str> {
    let mut bytes = quoted.bytes().enumerate();
    while let Some((index, byte)) = bytes.next() {
        match byte {
            b'\\' => {
                bytes.next()?;
            }
            b'"' => return Some(&quoted[index + 1..]),
            _ => (),
        }
    }
    None
}

// Locate one opaque options field while respecting quoted whitespace.
fn split_options(line: &str) -> Option<(&str, &str)> {
    let mut rest = line;
    loop {
        let delimiter = rest.find(['"', ' ', '\t'])?;
        if rest.as_bytes()[delimiter] == b'"' {
            rest = after_quoted(&rest[delimiter + 1..])?;
        } else {
            let keys = &rest[delimiter..];
            return Some((&line[..line.len() - keys.len()], keys));
        }
    }
}

// Auto-detection needs stronger evidence than the explicit inventory mode.
// Recognize option names and delimiters without evaluating the quoted values.
fn recognize_options(mut options: &str) -> Option<()> {
    const FLAGS: &[&str] = &[
        "agent-forwarding",
        "cert-authority",
        "no-agent-forwarding",
        "no-port-forwarding",
        "no-pty",
        "no-touch-required",
        "no-user-rc",
        "no-x11-forwarding",
        "port-forwarding",
        "pty",
        "restrict",
        "user-rc",
        "verify-required",
        "x11-forwarding",
    ];
    const WITH_VALUE: &[&str] = &[
        "command",
        "environment",
        "expiry-time",
        "from",
        "permitlisten",
        "permitopen",
        "principals",
        "tunnel",
    ];
    loop {
        let end = options.find([',', '=']).unwrap_or(options.len());
        let (name, mut rest) = options.split_at(end);
        if WITH_VALUE
            .iter()
            .any(|label| name.eq_ignore_ascii_case(label))
        {
            rest = after_quoted(rest.strip_prefix("=\"")?)?;
        } else if !FLAGS.iter().any(|label| name.eq_ignore_ascii_case(label)) {
            return None;
        }
        if rest.is_empty() {
            return Some(());
        }
        options = rest.strip_prefix(',')?;
    }
}

fn wire_u32(input: &mut &[u8]) -> Option<u32> {
    let (length, rest) = input.split_first_chunk::<4>()?;
    *input = rest;
    Some(u32::from_be_bytes(*length))
}

fn wire_field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::try_from(wire_u32(input)?).ok()?;
    let (field, rest) = input.split_at_checked(length)?;
    *input = rest;
    Some(field)
}

fn canonical_public_blob(blob: &[u8], name: &[u8]) -> Option<()> {
    let mut wire = blob;
    if wire_field(&mut wire)? != name {
        return None;
    }
    // Supported public keys contain only length-prefixed fields.
    while !wire.is_empty() {
        wire_field(&mut wire)?;
    }
    (ssh_key::PublicKey::from_bytes(blob).ok()?.to_bytes().ok()? == blob).then_some(())
}

struct ParsedKey<'a> {
    blob: Vec<u8>,
    algorithm: Algorithm,
    options: Option<&'a str>,
    host: Option<HostEvidence>,
}

fn host_pattern_is_valid(pattern: &str) -> bool {
    let pattern = pattern.strip_prefix('!').unwrap_or(pattern);
    let host = if let Some(address) = pattern.strip_prefix('[') {
        let Some((host, port)) = address.rsplit_once("]:") else {
            return false;
        };
        if !port.bytes().all(|byte| byte.is_ascii_digit())
            || !port.parse::<u16>().is_ok_and(|port| port != 0)
        {
            return false;
        }
        host
    } else {
        pattern
    };
    !host.is_empty()
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'-' | b'_' | b':' | b'%' | b'*' | b'?')
        })
}

fn hashed_host_is_valid(hosts: &str) -> Option<()> {
    let (salt, hash) = hosts.strip_prefix("|1|")?.split_once('|')?;
    for field in [salt, hash] {
        if field.len() != 28 {
            return None;
        }
        let decoded = Zeroizing::new(BASE64.decode(field.as_bytes()).ok()?);
        if decoded.len() != 20 {
            return None;
        }
    }
    Some(())
}

fn split_host_record(line: &str) -> Option<(&str, HostEvidence)> {
    let (role, line) = if line.starts_with('@') {
        let (marker, rest) = line.split_once([' ', '\t'])?;
        let role = match marker.parse::<Marker>().ok()? {
            Marker::CertAuthority => HostRole::CertAuthority,
            Marker::Revoked => HostRole::Revoked,
        };
        (role, rest.trim_start_matches([' ', '\t']))
    } else {
        (HostRole::Key, line)
    };
    let (hosts, keys) = line.split_once([' ', '\t'])?;
    let hashed = hosts.starts_with('|');
    if hashed {
        hashed_host_is_valid(hosts)?;
    } else if !hosts.split(',').all(host_pattern_is_valid) {
        return None;
    }
    Some((keys, HostEvidence(role, hashed)))
}

fn parse_key(line: &str, kind: InputKind) -> Option<ParsedKey<'_>> {
    let (line, host) = if kind == InputKind::KnownHosts {
        let (keys, host) = split_host_record(line)?;
        (keys, Some(host))
    } else {
        (line, None)
    };
    let mut fields = line.split_ascii_whitespace();
    let first = fields.next()?;
    let (name, algorithm, options) = match algorithm(first) {
        Some(algorithm) => (first, algorithm, None),
        None if kind == InputKind::AuthorizedKeys => {
            let (options, keys) = split_options(line)?;
            fields = keys.split_ascii_whitespace();
            let name = fields.next()?;
            (name, algorithm(name)?, Some(options))
        }
        None => return None,
    };
    let encoded = fields.next()?;
    let blob = BASE64.decode(encoded.as_bytes()).ok()?;
    if BASE64.encode(&blob) != encoded {
        return None;
    }
    canonical_public_blob(&blob, name.as_bytes())?;
    Some(ParsedKey {
        blob,
        algorithm,
        options,
        host,
    })
}

fn for_each_record(text: &str, mut visit: impl FnMut(usize, &str) -> Option<()>) -> Option<usize> {
    if text.len() > MAX_INPUT {
        return None;
    }
    let mut count = 0;
    for (index, line) in text.lines().enumerate() {
        if line.len() > MAX_LINE || line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return None;
        }
        let line = line.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if count == MAX_RECORDS {
            return None;
        }
        visit(index + 1, line)?;
        count += 1;
    }
    Some(count)
}

/// Recognize the fixed version-1 OpenSSH key revocation list header.
pub fn recognize_krl_header(input: &[u8]) -> bool {
    let Some(header) = input.strip_prefix(b"SSHKRL\n\0\0\0\0\x01") else {
        return false;
    };
    if header.get(16..24) != Some(&[0; 8]) {
        return false;
    }
    let mut fields = &header[24..];
    wire_field(&mut fields).is_some() && wire_field(&mut fields).is_some()
}

#[cfg(test)]
#[test]
fn recognizes_only_complete_supported_krl_headers() {
    let header = [b"SSHKRL\n\0\0\0\0\x01".as_slice(), &[0u8; 32]].concat();
    assert!(recognize_krl_header(&header));
    for end in 0..header.len() {
        assert!(!recognize_krl_header(&header[..end]));
    }
    for index in [11, 35, 40] {
        let mut malformed = header.clone();
        malformed[index] = 2;
        assert!(!recognize_krl_header(&malformed));
    }
}

/// Recognize a complete SSH public-key sample using the inventory decoder.
/// AuthorizedKeys requires a recognized options field on at least one entry.
/// Hosts require a host field and supported public key on every entry.
pub fn recognize_text_keys(text: &str) -> Option<InputKind> {
    let mut kind = InputKind::Public;
    let public_or_authorized = for_each_record(text, |_, line| {
        if let Some(options) = parse_key(line, InputKind::AuthorizedKeys)?.options {
            recognize_options(options)?;
            kind = InputKind::AuthorizedKeys;
        }
        Some(())
    });
    if public_or_authorized.is_some_and(|count| count != 0) {
        return Some(kind);
    }
    let mut host_evidence = false;
    for_each_record(text, |_, line| {
        let HostEvidence(role, hashed) = parse_key(line, InputKind::KnownHosts)?.host?;
        let first = line.split_ascii_whitespace().next()?;
        host_evidence |=
            role != HostRole::Key || hashed || first.contains(['.', ':', ',', '*', '?', '!']);
        Some(())
    })?;
    host_evidence.then_some(InputKind::KnownHosts)
}

fn project(bytes: &[u8], kind: InputKind, at: &str) -> Option<SshSnapshot> {
    if kind == InputKind::Certificates {
        return Some(certificate::inventory(std::iter::once(bytes), at)?.0);
    }
    let ObservedKeys { entries, hosts, .. } = observe(bytes, kind, &mut KeyIndex::default())?;
    snapshot(at, kind, entries, hosts)
}

fn snapshot(
    at: &str,
    kind: InputKind,
    entries: Vec<KeyObservation>,
    hosts: Vec<HostEvidence>,
) -> Option<SshSnapshot> {
    if kind == InputKind::KnownHosts {
        SshSnapshot::known_hosts(at, entries, hosts)
    } else {
        SshSnapshot::new(at, kind, entries)
    }
}

struct ObservedKeys {
    entries: Vec<KeyObservation>,
    hosts: Vec<HostEvidence>,
    lines: Vec<u16>,
}

fn observe(bytes: &[u8], kind: InputKind, index: &mut KeyIndex) -> Option<ObservedKeys> {
    let mut entries = Vec::new();
    let mut hosts = Vec::new();
    let mut lines = Vec::new();
    for_each_record(std::str::from_utf8(bytes).ok()?, |number, line| {
        let ParsedKey {
            blob,
            algorithm,
            options,
            host,
        } = parse_key(line, kind)?;
        entries.push(KeyObservation {
            key: index.observe(blob)?,
            algorithm,
            options_present: options.is_some(),
        });
        hosts.extend(host);
        lines.push(u16::try_from(number).ok()?);
        Some(())
    })?;
    Some(ObservedKeys {
        entries,
        hosts,
        lines,
    })
}
