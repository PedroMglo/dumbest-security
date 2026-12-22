//! Structural observations from one bounded OpenSSH private-key envelope.
use super::{algorithm, canonical_public_blob, wire_field, wire_u32};
use crate::decode_pem_blocks;
use ds_domain::formats::{Format, MAX_FORMAT_INPUT_BYTES};
use ssh_key::Cipher;

pub const PRIVATE_KEY_PEM_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const AUTH_MAGIC: &[u8] = b"openssh-key-v1\0";
const MAX_PUBLIC_KEYS: u32 = 12;

pub fn recognize_private_key_envelope(input: &str) -> Option<Format> {
    if input.len() > MAX_FORMAT_INPUT_BYTES {
        return None;
    }
    let decoded = decode_pem_blocks(
        input.as_bytes(),
        PRIVATE_KEY_PEM_BEGIN,
        PEM_END,
        1,
        MAX_FORMAT_INPUT_BYTES,
    )
    .ok()?
    .pop()?;
    envelope(&decoded)
}

fn envelope(input: &[u8]) -> Option<Format> {
    let mut fields = input.strip_prefix(AUTH_MAGIC)?;
    let cipher = Cipher::new(std::str::from_utf8(wire_field(&mut fields)?).ok()?).ok()?;
    let kdf = wire_field(&mut fields)?;
    let mut options = wire_field(&mut fields)?;
    let format = match (cipher.is_none(), kdf) {
        (true, b"none") if options.is_empty() => Format::OpensshPrivateKey,
        (false, b"bcrypt") => {
            if wire_field(&mut options)?.is_empty()
                || wire_u32(&mut options)? == 0
                || !options.is_empty()
            {
                return None;
            }
            Format::OpensshEncryptedPrivateKey
        }
        _ => return None,
    };
    let count = wire_u32(&mut fields)?;
    if !(1..=MAX_PUBLIC_KEYS).contains(&count) {
        return None;
    }
    for _ in 0..count {
        let public = wire_field(&mut fields)?;
        let mut public_fields = public;
        let name = wire_field(&mut public_fields)?;
        algorithm(std::str::from_utf8(name).ok()?)?;
        canonical_public_blob(public, name)?;
    }
    // Only the encoded length and, for AEAD ciphers, the trailing tag matter here.
    let payload = wire_field(&mut fields)?;
    let tag_bytes = if cipher.has_tag() { 16 } else { 0 };
    (payload.len() >= 16
        && payload.len().is_multiple_of(cipher.block_size())
        && fields.len() == tag_bytes)
        .then_some(format)
}
