//! Recognize bounded Apache password-verifier records by syntax.
use super::MAX_RECORDS;
use crate::formats::{decode_credential_bytes, DocumentError, Format, Hint};
use data_encoding::BASE64;
use ds_domain::formats::CredentialValueKind;
use std::collections::BTreeSet;

pub(in crate::formats) fn detect(text: &str) -> Option<Hint> {
    let mut users = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (user, verifier) = line.split_once(':')?;
        if user.is_empty()
            || user.len() > 255
            || user.trim_ascii() != user
            || !user.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            || !valid_verifier(verifier)
            || !users.insert(user)
        {
            return None;
        }
        if users.len() > MAX_RECORDS {
            return Some(Hint::document(Format::Htpasswd, Err(DocumentError::Limit)));
        }
    }
    (!users.is_empty())
        .then(|| Hint::new(Format::Htpasswd, CredentialValueKind::Unclassified.into()))
}

fn valid_verifier(verifier: &str) -> bool {
    if let Some(encoded) = verifier.strip_prefix("{SHA}") {
        return encoded.len() == 28
            && decode_credential_bytes(&BASE64, encoded).is_some_and(|digest| digest.len() == 20);
    }
    let mut fields = verifier.split('$');
    let (Some(""), Some(scheme), Some(parameters), Some(value), extra) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return false;
    };
    match (scheme, extra) {
        ("2a" | "2b" | "2y", None) => valid_bcrypt(parameters, value),
        ("apr1", None) => valid_crypt(parameters, value, 8, 22),
        ("5" | "6", extra) => {
            let (salt, digest) = match extra {
                None => (parameters, value),
                Some(digest) if valid_rounds(parameters) && fields.next().is_none() => {
                    (value, digest)
                }
                _ => return false,
            };
            valid_crypt(salt, digest, 16, if scheme == "5" { 43 } else { 86 })
        }
        _ => false,
    }
}

fn valid_bcrypt(cost: &str, body: &str) -> bool {
    let bytes = body.as_bytes();
    cost.len() == 2
        && cost.bytes().all(|b| b.is_ascii_digit())
        && cost
            .parse::<u8>()
            .is_ok_and(|cost| (4..=31).contains(&cost))
        && bytes.len() == 53
        && crypt_alphabet(body)
        && b".Oeu".contains(&bytes[21])
        && b".CGKOSWaeimquy26".contains(&bytes[52])
}

fn valid_crypt(salt: &str, digest: &str, max_salt: usize, digest_len: usize) -> bool {
    (1..=max_salt).contains(&salt.len())
        && crypt_alphabet(salt)
        && digest.len() == digest_len
        && crypt_alphabet(digest)
}

fn valid_rounds(value: &str) -> bool {
    value.strip_prefix("rounds=").is_some_and(|count| {
        (4..=9).contains(&count.len())
            && count.bytes().all(|b| b.is_ascii_digit())
            && count
                .parse::<u32>()
                .is_ok_and(|rounds| (1_000..=999_999_999).contains(&rounds))
    })
}

fn crypt_alphabet(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/'))
}
