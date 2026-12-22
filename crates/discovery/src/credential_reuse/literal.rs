//! Select literal specimens from fully read, version-checked synthetic files.
use super::{Batch, CredentialKind, MAX_RECORDS, MAX_VALUE};
use crate::{
    config_value,
    formats::{is_java_store_password, java_property_literal, npm_auth, MAX_INPUT},
};
use ds_domain::formats::CredentialValueKind;
use ds_isolation::VersionedLocalFilesGuard;
use serde::{
    de::{self, IgnoredAny, MapAccess, Visitor},
    Deserializer,
};
use std::{collections::BTreeSet, fmt};
use zeroize::Zeroizing;

pub fn compare_recorded_files(
    guard: VersionedLocalFilesGuard<'_>,
    kinds: &[CredentialKind],
    split: usize,
) -> Option<Vec<u8>> {
    if kinds.len() != guard.file_count()
        || kinds.len() > MAX_RECORDS
        || !(1..kinds.len()).contains(&split)
    {
        return None;
    }
    let stride = MAX_INPUT + 1;
    let mut buffer = Zeroizing::new(vec![0; kinds.len() * stride]);
    let sizes = guard.read_into(buffer.chunks_exact_mut(stride))?;
    let mut batch = Batch::new();
    for ((bytes, size), &kind) in buffer.chunks_exact(stride).zip(sizes).zip(kinds) {
        add_from_file(&mut batch, bytes.get(..size)?, kind)?;
    }
    drop(buffer);
    Some(
        batch
            .compare(Some(split))?
            .into_iter()
            .map(|slot| slot.representative)
            .collect(),
    )
}

fn add_from_file(batch: &mut Batch, bytes: &[u8], kind: CredentialKind) -> Option<()> {
    if let Some(value) = choose(bytes, kind) {
        return batch.add_literal(kind, value.as_bytes());
    }
    let decoded = java_property_literal(bytes, MAX_VALUE, |key| {
        field_kind(key) == Some(kind)
            || (kind == CredentialKind::Password && is_java_store_password(key))
    })?;
    batch.add_literal(kind, decoded.as_bytes())
}

fn choose(bytes: &[u8], kind: CredentialKind) -> Option<&str> {
    let source = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}')
        .trim();
    let value = if source.starts_with('{') {
        // JSON inputs use borrowed strings. Refuse escapes before parsing so
        // the decoder never has to allocate a decoded specimen buffer.
        if source.contains('\\') {
            return None;
        }
        let mut decoder = serde_json::Deserializer::from_str(source);
        let value = decoder.deserialize_map(JsonLiteral(kind)).ok()??;
        decoder.end().ok()?;
        value
    } else {
        assignment_literal(source, kind).or_else(|| {
            (kind == CredentialKind::Token)
                .then(|| npm_auth::literal_token(source))
                .flatten()
        })?
    };
    (!value.is_empty()
        && value.len() <= MAX_VALUE
        && !value.chars().any(char::is_control)
        && config_value::text(value) == CredentialValueKind::Literal)
        .then_some(value)
}

fn field_kind(key: &str) -> Option<CredentialKind> {
    if key.len() > 128
        || !key
            .split(['_', '-', '.'])
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    {
        return None;
    }
    let last = key.rsplit(['_', '-', '.']).next()?;
    if ["password", "passwd", "passphrase"]
        .iter()
        .any(|name| last.eq_ignore_ascii_case(name))
    {
        Some(CredentialKind::Password)
    } else if ["token", "accesstoken", "refreshtoken"]
        .iter()
        .any(|name| last.eq_ignore_ascii_case(name))
    {
        Some(CredentialKind::Token)
    } else {
        None
    }
}

struct JsonLiteral(CredentialKind);

impl<'de> Visitor<'de> for JsonLiteral {
    type Value = Option<&'de str>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("one synthetic JSON configuration object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut keys = BTreeSet::new();
        let mut selected = None;
        while let Some(key) = map.next_key::<&str>()? {
            if keys.len() >= 128 || !keys.insert(key) {
                return Err(de::Error::custom("invalid configuration fields"));
            }
            if field_kind(key) == Some(self.0) {
                if selected.is_some() {
                    return Err(de::Error::custom("ambiguous specimen"));
                }
                selected = Some(map.next_value::<&str>()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(selected)
    }
}

fn assignment_literal(source: &str, kind: CredentialKind) -> Option<&str> {
    let mut keys = BTreeSet::new();
    let mut selected = None;
    for line in source.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .strip_prefix("export ")
            .unwrap_or(line)
            .split_once('=')?;
        let key = key.trim();
        if keys.len() >= 128 || !config_value::is_name(key) || !keys.insert(key) {
            return None;
        }
        let value = config_value::assignment_value(value)?;
        if field_kind(key) == Some(kind) && selected.replace(value).is_some() {
            return None;
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrows_only_exact_unambiguous_literals() {
        let token = CredentialKind::Token;
        assert_eq!(
            choose(
                br#"{"mode": {"token": "nested"}, "API_TOKEN":"  literal  "}"#,
                token
            ),
            Some("  literal  ")
        );
        assert_eq!(
            choose(
                b"# test\nexport ACCESS_TOKEN='  literal  '\r\nMODE=quest",
                token
            ),
            Some("  literal  ")
        );
        assert_eq!(
            choose(
                b"//packages.invalid/tool/:_authToken=SYNTHETIC-token # note",
                token
            ),
            Some("SYNTHETIC-token")
        );
        for invalid in [
            br#"{"token":"${REF}"}"#.as_slice(),
            br#"{"token":"abc","AccessToken":"abc"}"#,
            br#"{"token":"abc","mode":1,"mode":2}"#,
            br#"{"token":"\u0061bc"}"#,
            br#"{"token":["abc"]}"#,
            br#"{"token":"abc"}{}"#,
            br#"{"token":"abc","mode":[]"#,
            b"TOKEN=x\nTOKEN=x",
            b"TOKEN=x # ambiguous",
            b"TOKEN=foo\nMODE='multi\nline'",
            b"PASSWORD=other",
            b"TOKEN=",
            b"//packages.invalid/:_authToken=${SYNTHETIC_TOKEN?}",
            b"//packages.invalid/:_authToken=synthetic\\#suffix",
            b"//packages.invalid/:_auth=not-a-single-token",
            b"//packages.invalid/:_authToken=null",
            b"//packages.invalid/:_authToken=synthetic\n_authToken=other",
            b"//packages.invalid/:_authToken=synthetic\n//other.invalid/:_authToken=other",
        ] {
            assert!(choose(invalid, token).is_none());
        }
    }

    #[test]
    fn refuses_ambiguous_or_unusable_property_specimens() {
        let kind = CredentialKind::Password;
        for invalid in [
            br#"app.smtp.password="CANARY""#.as_slice(), // TOML is not Java-style properties.
            b"app.smtp.password: CANARY", // YAML has its own quoting and value semantics.
            b"app.smtp.password=",
            b"app.smtp.password=${SYNTHETIC_REFERENCE}",
            b"app.smtp.password=${REFERENCE:CANARY}",
            b"app.smtp.password=CANARY\napp.db.password=${SYNTHETIC_REFERENCE}",
            b"app.smtp.password=CANARY\napp.smtp.pass\\u0077ord=duplicate",
            br"app.smtp.password=CANARY\u000a",
            b"app.smtp.token=CANARY",
        ] {
            assert!(add_from_file(&mut Batch::new(), invalid, kind).is_none());
        }
        let specimen = |bytes| format!("app.smtp.password={}", "x".repeat(bytes));
        assert!(add_from_file(&mut Batch::new(), specimen(MAX_VALUE).as_bytes(), kind).is_some());
        assert!(
            add_from_file(&mut Batch::new(), specimen(MAX_VALUE + 1).as_bytes(), kind).is_none()
        );
    }
}
