//! Redacted KDBX outer-header observations in a sealed synthetic worker.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod authentication;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use authentication::{authenticate_file, VaultInput, MAX_DATABASE_BYTES};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod inventory;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use inventory::{
    compare_files, compare_files_with_separate_passwords, inventory_file, legacy_inventory_file,
    Capture, ComparisonInput,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod key_file;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use key_file::MAX_KEY_FILE_BYTES;

use ds_domain::{
    graph::{
        timestamp, validate, Coverage, Graph, Method, Node, Observation, ScanRun, SourceType,
        ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
};
use ds_isolation::PipeGuard;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(crate) const SIGNATURE: [u8; 8] = *b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5";
pub const MAX_INPUT: usize = 8192;
const SOURCE: &str = "source.kdbx";
const RUN: &str = "run.kdbx";
const OCCURRENCE: &str = "occ.kdbx";

const AES256_CBC: &[u8; 16] = b"\x31\xc1\xf2\xe6\xbf\x71\x43\x50\xbe\x58\x05\x21\x6a\xfc\x5a\xff";
const CHACHA20: &[u8; 16] = b"\xd6\x03\x8a\x2b\x8b\x6f\x4c\xb5\xa5\x24\x33\x9a\x31\xdb\xb5\x9a";
const AES_KDF: &[u8; 16] = b"\xc9\xd9\xf3\x9a\x62\x8a\x44\x60\xbf\x74\x0d\x08\xc1\x8a\x4f\xea";
const ARGON2D: &[u8; 16] = b"\xef\x63\x6d\xdf\x8c\x29\x44\x4b\x91\xf7\xa9\xa4\x03\xe3\x0a\x0c";
const ARGON2ID: &[u8; 16] = b"\x9e\x29\x8b\x19\x56\xdb\x47\x73\xb2\x3d\xfc\x3e\xc6\xf0\xa1\xe6";

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Cipher {
    Aes256Cbc,
    #[serde(rename = "chacha20")]
    ChaCha20,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Compression {
    None,
    Gzip,
}

#[derive(Serialize)]
struct Argon2Parameters {
    version: u32,
    iterations: u64,
    memory_bytes: u64,
    parallelism: u32,
}

#[derive(Serialize)]
#[serde(tag = "algorithm", rename_all = "snake_case")]
enum KeyDerivation {
    AesKdf { rounds: u64 },
    Argon2d(Argon2Parameters),
    Argon2id(Argon2Parameters),
}

#[derive(Serialize)]
pub struct Header {
    major_version: u8,
    minor_version: u8,
    cipher: Cipher,
    compression: Compression,
    kdf: KeyDerivation,
    public_custom_data_present: bool,
    header_checksum_matches: Option<bool>,
    header_hmac_checked: bool,
}

pub fn inspect_pipe(guard: PipeGuard<'_>) -> Option<Header> {
    inspect(&guard.read(MAX_INPUT)?)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_file(guard: ds_isolation::LocalFileGuard<'_>) -> Option<Header> {
    inspect(&guard.read()?)
}

impl Header {
    pub fn graph(&self, at: &str) -> Option<ValidatedGraph> {
        timestamp(at).ok()?;
        validate(
            Graph {
                schema_version: 1,
                nodes: vec![
                    Node::Source {
                        id: SOURCE.into(),
                        source_type: SourceType::Other,
                        domain_id: DOMAIN.into(),
                    },
                    Node::Occurrence {
                        id: OCCURRENCE.into(),
                        source_id: SOURCE.into(),
                        locator_id: "header.00".into(),
                        version_id: None,
                    },
                ],
                scan_runs: vec![ScanRun {
                    id: RUN.into(),
                    source_id: SOURCE.into(),
                    started_at: at.into(),
                    completed_at: Some(at.into()),
                    coverage: Coverage::Partial,
                }],
                observations: vec![Observation {
                    id: "observation.kdbx-header".into(),
                    scan_run_id: RUN.into(),
                    observed_at: at.into(),
                    subject_id: OCCURRENCE.into(),
                    method: Method::SyntheticTest,
                    rule_id: if self.header_hmac_checked {
                        "kdbx.authenticated-envelope.v1"
                    } else {
                        "kdbx.outer-header.v1"
                    }
                    .into(),
                }],
                relationships: vec![],
            },
            DOMAIN,
            ValidationMode::Synthetic,
        )
        .ok()
    }
}

fn sized<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = input.split_first_chunk::<4>()?;
    let (value, rest) =
        rest.split_at_checked(usize::try_from(i32::from_le_bytes(*length)).ok()?)?;
    *input = rest;
    Some(value)
}

fn outer_value<'a>(input: &mut &'a [u8], major: u8) -> Option<&'a [u8]> {
    if major == 4 {
        return sized(input);
    }
    let (length, rest) = input.split_first_chunk::<2>()?;
    let (value, rest) = rest.split_at_checked(usize::from(u16::from_le_bytes(*length)))?;
    *input = rest;
    Some(value)
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
struct ParsedHeader<'a> {
    report: Header,
    frame: &'a [u8],
    master_seed: &'a [u8; 32],
    iv: &'a [u8],
    kdf_salt: &'a [u8],
    legacy_stream_start: Option<&'a [u8; 32]>,
}

fn inspect(input: &[u8]) -> Option<Header> {
    Some(parse_header(input)?.report)
}

fn parse_header(input: &[u8]) -> Option<ParsedHeader<'_>> {
    if input.len() > MAX_INPUT {
        return None;
    }
    let [minor, 0, major, 0, rest @ ..] = input.strip_prefix(&SIGNATURE)? else {
        return None;
    };
    if !matches!((major, minor), (3, 1) | (4, 0..=1)) {
        return None;
    }
    let mut rest = rest;
    let mut fields = [None; 13];
    loop {
        let (&id, tail) = rest.split_first()?;
        rest = tail;
        let value = outer_value(&mut rest, *major)?;
        match (major, id) {
            (_, 0) if value == b"\r\n\r\n" => break,
            (_, 2..=4 | 7) | (3, 1 | 5 | 6 | 8..=10) | (4, 11 | 12) => {
                if fields[usize::from(id)].replace(value).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let cipher = match (fields[2]?, fields[7]?.len()) {
        (id, 16) if id == AES256_CBC => Cipher::Aes256Cbc,
        (id, 12) if id == CHACHA20 => Cipher::ChaCha20,
        _ => return None,
    };
    let compression = match fields[3]? {
        [0, 0, 0, 0] => Compression::None,
        [1, 0, 0, 0] => Compression::Gzip,
        _ => return None,
    };
    let master_seed = <&[u8; 32]>::try_from(fields[4]?).ok()?;
    let frame = &input[..input.len() - rest.len()];
    let (kdf, kdf_salt, header_checksum_matches, legacy_stream_start) = if *major == 4 {
        // Require space for the SHA-256 and HMAC fields. Only check the unkeyed hash.
        if rest.len() < 64 || Sha256::digest(frame)[..] != rest[..32] {
            return None;
        }
        let (kdf, salt) = parse_kdf(fields[11]?)?;
        (kdf, salt, Some(true), None)
    } else {
        let rounds = u64::from_le_bytes(fields[6]?.try_into().ok()?);
        let salt = fields[5]?;
        let stream_start = <&[u8; 32]>::try_from(fields[9]?).ok()?;
        if salt.len() != 32
            || fields[8]?.is_empty()
            || !matches!(fields[10]?, [0..=3, 0, 0, 0])
            || rounds == 0
        {
            return None;
        }
        (
            KeyDerivation::AesKdf { rounds },
            salt,
            None,
            Some(stream_start),
        )
    };
    Some(ParsedHeader {
        report: Header {
            major_version: *major,
            minor_version: *minor,
            cipher,
            compression,
            kdf,
            public_custom_data_present: fields[12].is_some(),
            header_checksum_matches,
            header_hmac_checked: false,
        },
        frame,
        master_seed,
        iv: fields[7]?,
        kdf_salt,
        legacy_stream_start,
    })
}

fn parse_kdf(input: &[u8]) -> Option<(KeyDerivation, &[u8])> {
    let mut rest = input.strip_prefix(b"\0\x01")?;
    let mut items = BTreeMap::new();
    loop {
        let (&kind, tail) = rest.split_first()?;
        rest = tail;
        if kind == 0 {
            if !rest.is_empty() {
                return None;
            }
            break;
        }
        let key = sized(&mut rest)?;
        let value = sized(&mut rest)?;
        if !matches!(
            (key, kind),
            (b"$UUID" | b"S", 0x42) | (b"R" | b"I" | b"M", 5) | (b"V" | b"P", 4)
        ) || items.insert(key, value).is_some()
        {
            return None;
        }
    }
    let uuid = *items.get(b"$UUID".as_slice())?;
    let salt = *items.get(b"S".as_slice())?;
    let number = |name: &[u8]| Some(u64::from_le_bytes((*items.get(name)?).try_into().ok()?));
    if uuid == AES_KDF {
        let rounds = number(b"R")?;
        return (items.len() == 3 && rounds > 0 && salt.len() == 32)
            .then_some((KeyDerivation::AesKdf { rounds }, salt));
    }
    if ![ARGON2D.as_slice(), ARGON2ID.as_slice()].contains(&uuid)
        || items.len() != 6
        || salt.len() < 8
    {
        return None;
    }
    let small_number = |name: &[u8]| Some(u32::from_le_bytes((*items.get(name)?).try_into().ok()?));
    let parameters = Argon2Parameters {
        version: small_number(b"V")?,
        iterations: number(b"I")?,
        memory_bytes: number(b"M")?,
        parallelism: small_number(b"P")?,
    };
    if !matches!(parameters.version, 0x10 | 0x13)
        || !(1..=0xffff_ffff).contains(&parameters.iterations)
        || !(8192..=0x7fff_ffff).contains(&parameters.memory_bytes)
        || !(1..=0x00ff_ffff).contains(&parameters.parallelism)
    {
        return None;
    }
    Some((
        if uuid == ARGON2D {
            KeyDerivation::Argon2d(parameters)
        } else {
            KeyDerivation::Argon2id(parameters)
        },
        salt,
    ))
}
