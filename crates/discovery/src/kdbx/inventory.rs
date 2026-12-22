//! Vault metadata within the sealed worker.
mod comparison;
mod legacy;
mod xml;

pub use comparison::{
    compare_files, compare_files_with_separate_passwords, Capture, ComparisonInput,
};
pub use legacy::legacy_inventory_file;

use super::{
    authentication::{
        authenticate, with_input, AuthenticatedEnvelope, VaultInput, VerifiedEnvelope,
    },
    sized, Cipher, Compression,
};
use aes::{
    cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit},
    Aes256,
};
use chacha20::{cipher::StreamCipher, ChaCha20};
use ds_domain::keepass::{Inventory as Metadata, KeepassSnapshot, MAX_ATTACHMENTS};
use ds_isolation::read_bounded;
use flate2::bufread::GzDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_EXPANDED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Serialize)]
pub struct Inventory {
    envelope: InventoryEnvelope,
    #[serde(flatten)]
    metadata: Metadata,
}

#[derive(Serialize)]
#[serde(untagged)]
enum InventoryEnvelope {
    Authenticated(AuthenticatedEnvelope),
    Legacy(legacy::CheckedLegacyEnvelope),
}

pub fn inventory_file<'a>(input: impl Into<VaultInput<'a>>) -> Option<Inventory> {
    with_input(input.into(), |database, composite| {
        let (report, parsed) = read_verified(authenticate(database, composite)?)?;
        Some(Inventory {
            envelope: InventoryEnvelope::Authenticated(report),
            metadata: parsed.metadata,
        })
    })
}

fn read_verified(
    verified: VerifiedEnvelope<'_>,
) -> Option<(AuthenticatedEnvelope, xml::ParsedInventory)> {
    // The entire envelope and all blocks have already passed authentication.
    let plaintext = decrypt(
        verified.report.header.cipher,
        verified.master_seed,
        &verified.transformed_key,
        verified.iv,
        verified.ciphertext()?,
    )?;
    let contents = uncompress(verified.report.header.compression, plaintext)?;
    let (attachments, xml) = inner_header(&contents)?;
    Some((
        verified.report,
        xml::read(xml, xml::Layout::V4 { attachments })?,
    ))
}

fn decrypt(
    cipher: Cipher,
    master_seed: &[u8; 32],
    transformed_key: &[u8; 32],
    iv: &[u8],
    mut bytes: Zeroizing<Vec<u8>>,
) -> Option<Zeroizing<Vec<u8>>> {
    let key = Zeroizing::new(<[u8; 32]>::from(
        Sha256::new()
            .chain_update(master_seed)
            .chain_update(transformed_key)
            .finalize(),
    ));
    match cipher {
        Cipher::Aes256Cbc => {
            let cipher = cbc::Decryptor::<Aes256>::new_from_slices(key.as_ref(), iv).ok()?;
            let len = cipher.decrypt_padded::<Pkcs7>(&mut bytes).ok()?.len();
            // Erase the removed padding before shortening a zeroizing Vec.
            bytes[len..].fill(0);
            bytes.truncate(len);
        }
        Cipher::ChaCha20 => {
            let mut cipher = ChaCha20::new_from_slices(key.as_ref(), iv).ok()?;
            cipher.try_apply_keystream(&mut bytes).ok()?;
        }
    }
    Some(bytes)
}

fn uncompress(
    compression: Compression,
    plaintext: Zeroizing<Vec<u8>>,
) -> Option<Zeroizing<Vec<u8>>> {
    match compression {
        Compression::None => Some(plaintext),
        Compression::Gzip => expand(&plaintext),
    }
}

fn expand(compressed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut decoder = GzDecoder::new(compressed);
    let bytes = Zeroizing::new(read_bounded(&mut decoder, MAX_EXPANDED_BYTES)?);
    decoder.into_inner().is_empty().then_some(bytes)
}

fn inner_header(mut input: &[u8]) -> Option<(usize, &[u8])> {
    let mut mode = None;
    let mut key_size = None;
    let mut attachments = 0;
    loop {
        let (&id, tail) = input.split_first()?;
        input = tail;
        let field = sized(&mut input)?;
        match id {
            0 if field.is_empty() => break,
            1 if mode.is_none() => mode = Some(u32::from_le_bytes(field.try_into().ok()?)),
            2 if key_size.is_none() => key_size = Some(field.len()),
            3 if attachments < MAX_ATTACHMENTS
                && field.first().is_some_and(|&flags| flags <= 1) =>
            {
                attachments += 1
            }
            _ => return None,
        }
    }
    matches!((mode?, key_size?), (2, 1..=64) | (3, 64)).then_some((attachments, input))
}

impl Inventory {
    pub fn snapshot(self, at: &str) -> Option<KeepassSnapshot> {
        match self.envelope {
            InventoryEnvelope::Authenticated(_) => KeepassSnapshot::new(at, self.metadata),
            InventoryEnvelope::Legacy(_) => {
                KeepassSnapshot::from_legacy_inventory(at, self.metadata)
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression as GzipLevel};
    use std::io::Write;

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut writer = GzEncoder::new(Vec::new(), GzipLevel::fast());
        writer.write_all(bytes).unwrap();
        writer.finish().unwrap()
    }

    #[test]
    fn expansion_is_bounded_and_requires_one_complete_member() {
        let bytes = gzip(b"synthetic plaintext");
        assert_eq!(expand(&bytes).unwrap().as_slice(), b"synthetic plaintext");
        assert!(expand(&bytes[..bytes.len() - 1]).is_none());
        let mut invalid_crc = bytes.clone();
        let crc = invalid_crc.len() - 8;
        invalid_crc[crc] ^= 1;
        assert!(expand(&invalid_crc).is_none());
        assert!(expand(&[bytes.as_slice(), b"trailing"].concat()).is_none());
        assert!(expand(&[bytes.as_slice(), &bytes].concat()).is_none());
        let max = gzip(&vec![0; MAX_EXPANDED_BYTES]);
        assert_eq!(expand(&max).unwrap().len(), MAX_EXPANDED_BYTES);
        assert!(expand(&gzip(&vec![0; MAX_EXPANDED_BYTES + 1])).is_none());
    }

    #[test]
    fn inner_header_skips_only_bounded_attachments_and_requires_document_boundary() {
        let frame = |out: &mut Vec<u8>, id, value: &[u8]| {
            out.push(id);
            out.extend_from_slice(&(value.len() as u32).to_le_bytes());
            out.extend_from_slice(value);
        };
        let mut valid = Vec::new();
        frame(&mut valid, 1, &3u32.to_le_bytes());
        frame(&mut valid, 2, &[1; 64]);
        frame(&mut valid, 3, b"\0CANARY");
        let mut complete = valid.clone();
        frame(&mut complete, 0, b"");
        complete.extend_from_slice(b"synthetic XML");
        assert_eq!(
            inner_header(&complete),
            Some((1, b"synthetic XML".as_slice()))
        );
        assert!(inner_header(&valid).is_none());
        let mut too_many = valid.clone();
        for _ in 0..MAX_ATTACHMENTS {
            frame(&mut too_many, 3, b"\0");
        }
        frame(&mut too_many, 0, b"");
        assert!(inner_header(&too_many).is_none());
        let mut duplicate = valid;
        frame(&mut duplicate, 2, &[1; 64]);
        frame(&mut duplicate, 0, b"");
        assert!(inner_header(&duplicate).is_none());
    }
}
