//! Public OpenPGP packet observations from a sealed synthetic input.
mod binding;
mod keybox;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod ownertrust;

use crate::key_inventory::KeyIndex;
use data_encoding::BASE64;
use ds_domain::{
    formats::openpgp::{keybox_header, packet},
    graph::timestamp,
    openpgp::{
        Algorithm, BindingObservation, Encoding, KeyboxCoverage, OpenPgpSnapshot,
        PacketObservation, Role, MAX_INPUT_BYTES, MAX_KEYS, MAX_PACKETS,
    },
};
use ds_isolation::PipeGuard;
use zeroize::Zeroizing;

pub const MAX_INPUT: usize = MAX_INPUT_BYTES;
const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";

pub fn inspect_pipe(guard: PipeGuard<'_>, at: &str) -> Option<OpenPgpSnapshot> {
    let buffer = Zeroizing::new(guard.read(MAX_INPUT)?);
    project(&buffer, at)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_file(guard: ds_isolation::LocalFileGuard<'_>, at: &str) -> Option<OpenPgpSnapshot> {
    let mut buffer = crate::zeroed_bytes(MAX_INPUT + 1).ok()?;
    let size = guard.read_into(&mut buffer)?;
    project(buffer.get(..size)?, at)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_pair(
    guard: ds_isolation::LocalFilesGuard<'_>,
    [earlier_at, later_at]: [&str; 2],
    compared_at: &str,
) -> Option<OpenPgpSnapshot> {
    let mut earlier = crate::zeroed_bytes(MAX_INPUT + 1).ok()?;
    let mut later = crate::zeroed_bytes(MAX_INPUT + 1).ok()?;
    let [earlier_size, later_size] = guard.read_pair_into([&mut earlier, &mut later])?;
    let earlier = read_capture(&earlier[..earlier_size], earlier_at)?;
    let later = read_capture(&later[..later_size], later_at)?;
    let matches = earlier.inventory.index.matches(&later.inventory.index);
    OpenPgpSnapshot::between(
        earlier.into_snapshot(earlier_at)?,
        later.into_snapshot(later_at)?,
        compared_at,
        matches,
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedFileInventory {
    #[serde(deserialize_with = "ds_domain::wire::record")]
    pub inventory: OpenPgpSnapshot,
    pub groups: Vec<u8>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedComparison {
    pub files: [Vec<RecordedFileInventory>; 2],
    pub matches: Vec<[u8; 2]>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_recorded(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    at: &str,
) -> Option<Vec<RecordedFileInventory>> {
    if !ds_domain::openpgp::recorded_sizes_fit(guard.file_sizes()) {
        return None;
    }
    let mut buffers = crate::projection::recorded_file_buffers(guard.file_sizes())?;
    let lengths = guard.read_into(buffers.iter_mut().map(|buffer| buffer.as_mut_slice()))?;
    let (files, _) = observe_recorded_files(
        buffers
            .iter()
            .zip(lengths)
            .map(|(buffer, size)| &buffer[..size]),
        at,
    )?;
    Some(files)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn compare_recorded(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    [earlier, later]: [&[usize]; 2],
    [earlier_at, later_at]: [&str; 2],
    compared_at: &str,
) -> Option<RecordedComparison> {
    use crate::projection::{check_recorded_pair, recorded_file_buffers};
    use ds_domain::{graph::capture_order, openpgp::recorded_sizes_fit};

    capture_order(earlier_at, later_at, compared_at)?;
    let sizes = guard.file_sizes().collect::<Vec<_>>();
    check_recorded_pair(&sizes, [earlier, later], |selected| {
        recorded_sizes_fit(selected.iter().copied())
    })?;
    let mut buffers = recorded_file_buffers(sizes.into_iter())?;
    let lengths = guard.read_into(buffers.iter_mut().map(|buffer| buffer.as_mut_slice()))?;
    let sample = |&index: &usize| &buffers[index][..lengths[index]];
    let (first, earlier_keys) = observe_recorded_files(earlier.iter().map(sample), earlier_at)?;
    let (second, later_keys) = observe_recorded_files(later.iter().map(sample), later_at)?;
    Some(RecordedComparison {
        files: [first, second],
        matches: earlier_keys.matches(&later_keys),
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn observe_recorded_files<'a>(
    samples: impl Iterator<Item = &'a [u8]>,
    at: &str,
) -> Option<(Vec<RecordedFileInventory>, KeyIndex)> {
    let mut merged = KeyIndex::default();
    let mut remaining = MAX_KEYS;
    let files = samples
        .map(|sample| {
            let mut capture = read_capture(sample, at)?;
            remaining = remaining.checked_sub(capture.inventory.entries.len())?;
            let groups = merged.merge(std::mem::take(&mut capture.inventory.index))?;
            Some(RecordedFileInventory {
                inventory: capture.into_snapshot(at)?,
                groups,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some((files, merged))
}

fn decode_armor(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut lines = std::str::from_utf8(input).ok()?.lines();
    if lines.next()? != BEGIN {
        return None;
    }
    // Accept the display-only headers commonly used in synthetic exports.
    loop {
        let line = lines.next()?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(": ")?;
        if !matches!(name, "Version" | "Comment")
            || value.len() > 1024
            || !value.bytes().all(|byte| matches!(byte, b' '..=b'~'))
        {
            return None;
        }
    }
    let mut encoded = Zeroizing::new(Vec::new());
    encoded.try_reserve_exact(input.len()).ok()?;
    loop {
        let line = lines.next()?;
        if line == END {
            break;
        }
        if let Some(legacy_crc) = line.strip_prefix('=') {
            // Read only the shape of the optional legacy CRC trailer.
            if legacy_crc.len() != 4
                || BASE64.decode_mut(legacy_crc.as_bytes(), &mut [0; 3]).ok()? != 3
                || lines.next()? != END
            {
                return None;
            }
            break;
        }
        if line.is_empty() || line.len() > 76 || !line.is_ascii() {
            return None;
        }
        encoded.extend_from_slice(line.as_bytes());
    }
    if !lines.all(str::is_empty) || encoded.is_empty() {
        return None;
    }
    if let Some(padding) = encoded.iter().position(|&byte| byte == b'=') {
        if !matches!(&encoded[padding..], b"=" | b"==") {
            return None;
        }
    }
    let mut bytes = crate::zeroed_bytes(BASE64.decode_len(encoded.len()).ok()?).ok()?;
    let size = BASE64.decode_mut(&encoded, &mut bytes).ok()?;
    bytes.truncate(size);
    Some(bytes)
}

fn mpi<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (bits, rest) = input.split_first_chunk::<2>()?;
    let bits = usize::from(u16::from_be_bytes(*bits));
    let (value, remaining) = rest.split_at_checked(bits.div_ceil(8))?;
    if value.first()?.leading_zeros() as usize + bits != value.len() * 8 {
        return None;
    }
    *input = remaining;
    Some(value)
}

#[derive(Clone, Copy)]
enum CurveFamily {
    Nist,
    LegacyEd25519,
    LegacyX25519,
}

fn curve(material: &mut &[u8]) -> Option<(CurveFamily, usize)> {
    use CurveFamily::{LegacyEd25519, LegacyX25519, Nist};
    let (&size, rest) = material.split_first()?;
    let (oid, remaining) = rest.split_at_checked(usize::from(size))?;
    let curve = match oid {
        b"\x2a\x86\x48\xce\x3d\x03\x01\x07" => (Nist, 65),
        b"\x2b\x81\x04\x00\x22" => (Nist, 97),
        b"\x2b\x81\x04\x00\x23" => (Nist, 133),
        b"\x2b\x06\x01\x04\x01\xda\x47\x0f\x01" => (LegacyEd25519, 33),
        b"\x2b\x06\x01\x04\x01\x97\x55\x01\x05\x01" => (LegacyX25519, 33),
        _ => return None,
    };
    *material = remaining;
    Some(curve)
}

fn algorithm(id: u8, version: u8, mut material: &[u8]) -> Option<Algorithm> {
    let algorithm = match id {
        1..=3 => {
            mpi(&mut material)?;
            mpi(&mut material)?;
            Algorithm::Rsa
        }
        18 | 19 | 22 => {
            let (kind, width) = curve(&mut material)?;
            let point = mpi(&mut material)?;
            if point.len() != width {
                return None;
            }
            match (id, version, kind, point[0]) {
                (18, 4, CurveFamily::Nist, 4) | (18, 4, CurveFamily::LegacyX25519, 0x40) => {
                    if !matches!(material, [3, 1, 8..=10, 7..=9]) {
                        return None;
                    }
                    return Some(Algorithm::Ecdh);
                }
                (19, _, CurveFamily::Nist, 4) => Algorithm::Ecdsa,
                (22, 4, CurveFamily::LegacyEd25519, 0x40) => Algorithm::LegacyEd25519,
                _ => return None,
            }
        }
        25 if version == 6 && material.len() == 32 => return Some(Algorithm::X25519),
        26 if version == 6 && material.len() == 56 => return Some(Algorithm::X448),
        27 if version == 6 && material.len() == 32 => return Some(Algorithm::Ed25519),
        28 if version == 6 && material.len() == 57 => return Some(Algorithm::Ed448),
        _ => return None,
    };
    material.is_empty().then_some(algorithm)
}

fn key_material(body: &[u8], role: Role) -> Option<(u8, Algorithm, u32)> {
    let [version, a, b, c, d, id, material @ ..] = body else {
        return None;
    };
    if matches!(role, Role::Primary) && matches!(id, 2 | 18 | 25 | 26) {
        return None;
    }
    let material = match version {
        4 => material,
        6 => {
            let (length, material) = material.split_first_chunk::<4>()?;
            if usize::try_from(u32::from_be_bytes(*length)).ok()? != material.len() {
                return None;
            }
            material
        }
        _ => return None,
    };
    Some((
        *version,
        algorithm(*id, *version, material)?,
        u32::from_be_bytes([*a, *b, *c, *d]),
    ))
}

#[derive(Default)]
struct PublicInventory {
    index: KeyIndex,
    entries: Vec<PacketObservation>,
    bindings: Vec<BindingObservation>,
    packets: usize,
}

impl PublicInventory {
    fn keyblock(&mut self, mut remaining: &[u8], blob: Option<u8>, observed: i64) -> Option<usize> {
        if remaining.is_empty() {
            return None;
        }
        let before = self.entries.len();
        let mut primary = None;
        let mut subkey = None;
        for position in 0..MAX_PACKETS - self.packets {
            if remaining.is_empty() {
                break;
            }
            let (packet, rest) = packet(remaining)?;
            remaining = rest;
            self.packets += 1;
            let position = u8::try_from(position).ok()?;
            let role = match packet.tag {
                6 if position == 0 || blob.is_none() => Role::Primary,
                14 if position > 0 => Role::Subkey,
                2 if position > 0 && !packet.body.is_empty() => {
                    if let (Some(primary), Some(subkey)) = (primary, subkey) {
                        self.check_binding(primary, subkey, packet.body, position, observed);
                    }
                    continue;
                }
                // User data cannot extend the current subkey's signature run.
                13 | 17 if position > 0 && !packet.body.is_empty() => {
                    subkey = None;
                    continue;
                }
                // GnuPG can include local trust packets in its stored copy.
                12 if position > 0 && blob.is_some() && !packet.body.is_empty() => continue,
                _ => return None,
            };
            if self.entries.len() == MAX_KEYS {
                return None;
            }
            let (version, algorithm, created_unix_seconds) = key_material(packet.body, role)?;
            let slot = (u8::try_from(self.entries.len()).ok()?, packet.body);
            match role {
                Role::Primary => {
                    primary = Some(slot);
                    subkey = None;
                }
                Role::Subkey => subkey = Some(slot),
            }
            self.entries.push(PacketObservation {
                key: self.index.observe(packet.body.to_vec())?,
                blob,
                packet: position,
                role,
                version,
                algorithm,
                created_unix_seconds,
            });
        }
        remaining.is_empty().then_some(self.entries.len() - before)
    }

    fn check_binding(
        &mut self,
        (primary, signer): (u8, &[u8]),
        (subkey, signed): (u8, &[u8]),
        signature: &[u8],
        signature_packet: u8,
        observed: i64,
    ) {
        if self.entries[usize::from(primary)].key == self.entries[usize::from(subkey)].key
            || self
                .bindings
                .last()
                .is_some_and(|binding| binding.subkey == subkey)
        {
            return;
        }
        if let Some((created_unix_seconds, back_signature)) =
            binding::check(signer, signed, signature, observed)
        {
            self.bindings.push(BindingObservation {
                primary,
                subkey,
                signature_packet,
                created_unix_seconds,
                back_signature,
            });
        }
    }
}

fn project(input: &[u8], at: &str) -> Option<OpenPgpSnapshot> {
    read_capture(input, at)?.into_snapshot(at)
}

struct Capture {
    inventory: PublicInventory,
    encoding: Encoding,
    coverage: Option<KeyboxCoverage>,
}

impl Capture {
    fn into_snapshot(self, at: &str) -> Option<OpenPgpSnapshot> {
        OpenPgpSnapshot::new(at, self.encoding, self.inventory.entries, self.coverage)?
            .with_bindings(self.inventory.bindings)
    }
}

fn read_capture(input: &[u8], at: &str) -> Option<Capture> {
    if input.len() > MAX_INPUT || input.is_empty() {
        return None;
    }
    let mut inventory = PublicInventory::default();
    let observed = timestamp(at).ok()?.timestamp();
    if keybox_header(input) {
        let (blocks, coverage) = keybox::keyblocks(input)?;
        for block in blocks {
            if inventory.keyblock(block.bytes, Some(block.position), observed)? != block.count {
                return None;
            }
        }
        return Some(Capture {
            inventory,
            encoding: Encoding::Keybox,
            coverage: Some(coverage),
        });
    }
    let armor = if input.starts_with(BEGIN.as_bytes()) {
        Some(decode_armor(input)?)
    } else {
        None
    };
    let (encoding, bytes) = match &armor {
        Some(binary) => (Encoding::Armor, binary.as_slice()),
        None => (Encoding::Binary, input),
    };
    inventory.keyblock(bytes, None, observed)?;
    Some(Capture {
        inventory,
        encoding,
        coverage: None,
    })
}
