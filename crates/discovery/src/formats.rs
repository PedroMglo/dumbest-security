//! Experimental, memory-only classification. No paths, reader, value
//! projection, template execution, decompression or credential verification.
//! Use only in sealed synthetic workers.
#![forbid(unsafe_code)]
use ds_isolation::{MemoryGuard, PipeGuard};
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use std::fmt;

mod structured;

pub const RULE_VERSION: u32 = 4;
pub const MAX_INPUT: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    KdbxHeader,
    SqliteHeader,
    ZipHeader,
    GzipHeader,
    CertificateArmor,
    PrivateKeyArmor,
    OpenPgpArmor,
    JsonObject,
    JsonArray,
    Yaml,
    Toml,
    Ini,
    AssignmentText,
    OtherText,
    Opaque,
    Malformed,
    Limit,
}

/// This bit indicates a recognized field label only. A placeholder, empty
/// field or reference can also produce a hint. Never infer a usable value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Hint {
    pub format: Format,
    pub potential_credential_field: bool,
}

fn field(key: &str) -> bool {
    ["password", "token", "api_key", "secret", "access_token"]
        .iter()
        .any(|label| key.eq_ignore_ascii_case(label))
}

// Use streaming deserialization. Keep only the keys of active maps for
// duplicate detection. Never export a value tree or evaluate field values.
#[derive(Clone, Copy)]
struct Labels(u8);
impl<'de> DeserializeSeed<'de> for Labels {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        if self.0 > 16 {
            return Err(serde::de::Error::custom("depth"));
        }
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Labels {
    type Value = bool;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded configuration")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut keys = std::collections::BTreeSet::new();
        let mut hit = false;
        while let Some(key) = map.next_key::<String>()? {
            hit |= field(&key);
            if keys.len() >= 128 || key.len() > 256 || !keys.insert(key) {
                return Err(serde::de::Error::custom("map"));
            }
            hit |= map.next_value_seed(Labels(self.0 + 1))?;
        }
        Ok(hit)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        let mut hit = false;
        let mut n = 0;
        while let Some(item) = seq.next_element_seed(Labels(self.0 + 1))? {
            n += 1;
            if n > 256 {
                return Err(serde::de::Error::custom("array"));
            }
            hit |= item;
        }
        Ok(hit)
    }
    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_str<E>(self, _: &str) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }
}

pub fn classify(_guard: &MemoryGuard, input: &[u8]) -> Hint {
    detect(input)
}

pub fn classify_synthetic_pipe(guard: PipeGuard<'_>) -> Option<Hint> {
    Some(detect(&guard.read(MAX_INPUT)?))
}

fn detect(input: &[u8]) -> Hint {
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
    if let Some(hint) = structured::detect(text) {
        return hint;
    }
    if text.starts_with(['{', '[']) {
        let mut de = serde_json::Deserializer::from_str(text);
        return match Labels(0).deserialize(&mut de) {
            Ok(hit) if de.end().is_ok() => Hint {
                format: if text.starts_with('{') {
                    JsonObject
                } else {
                    JsonArray
                },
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
