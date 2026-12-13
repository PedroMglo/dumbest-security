//! Experimental, memory-only classification. No paths, reader, value
//! projection, template execution, decompression or credential verification.
//! Only the standalone synthetic worker exercises this module.
#![forbid(unsafe_code)]
use ds_isolation::MemoryGuard;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use std::fmt;

pub const RULE_VERSION: u32 = 1;
pub const MAX_INPUT: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    KdbxHeader,
    SqliteHeader,
    ZipHeader,
    GzipHeader,
    CertificateArmor,
    PrivateKeyArmor,
    OpenPgpArmor,
    JsonObject,
    AssignmentText,
    OtherText,
    Opaque,
    Malformed,
    Limit,
}

/// This bit indicates a recognized field label only. A placeholder, empty
/// field or reference can also produce a hint. Never infer a usable value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hint {
    pub format: Format,
    pub potential_credential_field: bool,
}

fn field(key: &str) -> bool {
    ["password", "token", "api_key", "secret"]
        .iter()
        .any(|label| key.eq_ignore_ascii_case(label))
}

struct Labels;
impl<'de> Visitor<'de> for Labels {
    type Value = bool;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut hit = false;
        while let Some(key) = map.next_key::<String>()? {
            hit |= field(&key);
            map.next_value::<IgnoredAny>()?;
        }
        Ok(hit)
    }
}

pub fn classify(_guard: &MemoryGuard, input: &[u8]) -> Hint {
    use Format::*;
    let only = |format| Hint {
        format,
        potential_credential_field: false,
    };
    if input.len() > MAX_INPUT {
        return only(Limit);
    }
    const MAGIC: &[(&[u8], Format)] = &[
        (b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", KdbxHeader),
        (b"SQLite format 3\0", SqliteHeader),
        (b"PK\x03\x04", ZipHeader),
        (b"\x1f\x8b\x08", GzipHeader),
    ];
    for &(signature, format) in MAGIC {
        if input.starts_with(signature) {
            return only(format);
        }
    }
    let Ok(text) = std::str::from_utf8(input) else {
        return only(Opaque);
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return only(Opaque);
    }
    let text = text.trim_start_matches('\u{feff}').trim();
    match text.lines().next() {
        Some("-----BEGIN CERTIFICATE-----") => return only(CertificateArmor),
        Some(
            "-----BEGIN PRIVATE KEY-----"
            | "-----BEGIN ENCRYPTED PRIVATE KEY-----"
            | "-----BEGIN OPENSSH PRIVATE KEY-----",
        ) => return only(PrivateKeyArmor),
        Some("-----BEGIN PGP PUBLIC KEY BLOCK-----" | "-----BEGIN PGP MESSAGE-----") => {
            return only(OpenPgpArmor)
        }
        _ => {}
    }
    if text.starts_with('{') {
        let mut de = serde_json::Deserializer::from_str(text);
        return match de.deserialize_map(Labels) {
            Ok(hit) if de.end().is_ok() => Hint {
                format: JsonObject,
                potential_credential_field: hit,
            },
            _ => only(Malformed),
        };
    }
    let mut result = only(OtherText);
    for line in text.lines() {
        let line = line.trim();
        let Some((key, _)) = line.strip_prefix("export ").unwrap_or(line).split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty()
            || key.as_bytes()[0].is_ascii_digit()
            || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            continue;
        }
        result.format = AssignmentText;
        result.potential_credential_field |= field(key);
    }
    result
}
