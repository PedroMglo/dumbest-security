//! Lexical observations for bounded whole-text samples. Never return tokens,
//! decoded claims, usernames, signatures or source positions.
use super::{decode_credential_bytes, uri};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use ds_domain::formats::{CredentialPattern, CredentialPatterns};
use serde::{
    de::{IgnoredAny, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use std::fmt;

const MAX_TOKEN: usize = 4096;
const MAX_JOSE_HEADER: usize = 512;

pub(super) fn detect(text: &str) -> CredentialPatterns {
    let mut patterns = CredentialPatterns::default();
    for pattern in text.lines().filter_map(authorization) {
        patterns.insert(pattern);
    }
    let token_byte = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if text.as_bytes().contains(&b'.')
        && text.split_inclusive(|c| !token_byte(c)).any(|token| {
            !token.ends_with('=') && compact_jwt(token.trim_end_matches(|c| !token_byte(c)))
        })
    {
        patterns.insert(CredentialPattern::CompactJwt);
    }
    if uri::has_user_password(text) {
        patterns.insert(CredentialPattern::UriUserPassword);
    }
    patterns
}

fn authorization(line: &str) -> Option<CredentialPattern> {
    let (name, value) = line.trim_ascii_start().split_once(':')?;
    if !name.eq_ignore_ascii_case("authorization") {
        return None;
    }
    authorization_value(value)
}

pub(super) fn authorization_value(value: &str) -> Option<CredentialPattern> {
    let mut parts = value.split_ascii_whitespace();
    let scheme = parts.next()?;
    let payload = parts.next()?;
    if payload.len() > MAX_TOKEN || parts.next().is_some() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        let token = payload.trim_end_matches('=');
        return (!token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)))
        .then_some(CredentialPattern::HttpBearer);
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = decode_credential_bytes(&BASE64, payload)?;
        let colon = decoded.iter().position(|&b| b == b':')?;
        return (colon != 0
            && colon + 1 < decoded.len()
            && !decoded.iter().any(u8::is_ascii_control))
        .then_some(CredentialPattern::HttpBasic);
    }
    None
}

#[derive(Deserialize)]
struct JoseHeader<'a> {
    alg: &'a str,
    #[serde(default)]
    b64: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    crit: bool,
}

fn present<'de, D: Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(input).map(|_| true)
}

fn compact_jwt(token: &str) -> bool {
    if token.len() > MAX_TOKEN {
        return false;
    }
    let Some((header, rest)) = token.split_once('.') else {
        return false;
    };
    let Some((payload, signature)) = rest.split_once('.') else {
        return false;
    };
    if header.is_empty()
        || header.len() > MAX_JOSE_HEADER
        || payload.is_empty()
        || signature.is_empty()
    {
        return false;
    }
    let Some(header) = decode_credential_bytes(&BASE64URL_NOPAD, header) else {
        return false;
    };
    if header
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        != Some(b'{')
    {
        return false;
    }
    let Ok(header) = serde_json::from_slice::<JoseHeader<'_>>(&header) else {
        return false;
    };
    if header.b64 == Some(false)
        || header.crit
        || !matches!(
            header.alg,
            "HS256"
                | "HS384"
                | "HS512"
                | "RS256"
                | "RS384"
                | "RS512"
                | "PS256"
                | "PS384"
                | "PS512"
                | "ES256"
                | "ES384"
                | "ES512"
                | "ES256K"
                | "EdDSA"
                | "Ed25519"
                | "Ed448"
        )
    {
        return false;
    }
    let Some(payload) = decode_credential_bytes(&BASE64URL_NOPAD, payload) else {
        return false;
    };
    let mut parser = serde_json::Deserializer::from_slice(&payload);
    parser.deserialize_map(JsonObject).is_ok()
        && parser.end().is_ok()
        && decode_credential_bytes(&BASE64URL_NOPAD, signature).is_some()
}

struct JsonObject;

impl<'de> Visitor<'de> for JsonObject {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }
}
