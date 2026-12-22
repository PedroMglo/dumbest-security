//! Explicit KDBX 3.1 integrity checks on decrypted synthetic input.
use super::{decrypt, uncompress, xml, Inventory, InventoryEnvelope};
use crate::kdbx::{
    authentication::{transform_aes, with_input, VaultInput, MAX_BLOCKS},
    parse_header, sized, Cipher, Header, KeyDerivation, MAX_INPUT,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_LEGACY_AES_ROUNDS: u64 = 20_000_000;

#[derive(Serialize)]
pub(super) struct CheckedLegacyEnvelope {
    header: Header,
    plaintext_blocks_checked: u32,
    stream_start_matches: bool,
}

pub fn legacy_inventory_file<'a>(input: impl Into<VaultInput<'a>>) -> Option<Inventory> {
    with_input(input.into(), read)
}

fn read(database: &[u8], composite: Zeroizing<[u8; 32]>) -> Option<Inventory> {
    let parsed = parse_header(&database[..database.len().min(MAX_INPUT)])?;
    let mut header = parsed.report;
    let expected_start = parsed.legacy_stream_start?;
    let KeyDerivation::AesKdf { rounds } = header.kdf else {
        return None;
    };
    if !matches!(header.cipher, Cipher::Aes256Cbc) || rounds > MAX_LEGACY_AES_ROUNDS {
        return None;
    }
    let ciphertext = database.get(parsed.frame.len()..)?;
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    let transformed = transform_aes(composite, parsed.kdf_salt.try_into().ok()?, rounds)?;
    let mut encrypted = Zeroizing::new(Vec::new());
    encrypted.try_reserve_exact(ciphertext.len()).ok()?;
    encrypted.extend_from_slice(ciphertext);
    let plaintext = decrypt(
        header.cipher,
        parsed.master_seed,
        &transformed,
        parsed.iv,
        encrypted,
    )?;
    let (start, remaining) = plaintext.split_first_chunk::<32>()?;
    if !bool::from(start.ct_eq(expected_start)) {
        return None;
    }
    let (contents, plaintext_blocks_checked) = checked_plaintext(remaining)?;
    let contents = uncompress(header.compression, contents)?;
    let parsed = xml::read(
        &contents,
        xml::Layout::Legacy {
            header_hash: Sha256::digest(parsed.frame).into(),
        },
    )?;
    header.header_checksum_matches = Some(true);
    Some(Inventory {
        envelope: InventoryEnvelope::Legacy(CheckedLegacyEnvelope {
            header,
            plaintext_blocks_checked,
            stream_start_matches: true,
        }),
        metadata: parsed.metadata,
    })
}

fn checked_plaintext(mut bytes: &[u8]) -> Option<(Zeroizing<Vec<u8>>, u32)> {
    let mut contents = Zeroizing::new(Vec::new());
    contents.try_reserve_exact(bytes.len()).ok()?;
    for index in 0..=MAX_BLOCKS {
        let (position, rest) = bytes.split_first_chunk::<4>()?;
        let (hash, rest) = rest.split_first_chunk::<32>()?;
        if u32::from_le_bytes(*position) != index {
            return None;
        }
        bytes = rest;
        let payload = sized(&mut bytes)?;
        if payload.is_empty() {
            return (index > 0 && *hash == [0; 32] && bytes.is_empty())
                .then_some((contents, index));
        }
        if Sha256::digest(payload)[..] != hash[..] {
            return None;
        }
        contents.extend_from_slice(payload);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(index: u32, data: &[u8]) -> Vec<u8> {
        let hash: [u8; 32] = if data.is_empty() {
            [0; 32]
        } else {
            Sha256::digest(data).into()
        };
        [
            &index.to_le_bytes()[..],
            &hash,
            &u32::try_from(data.len()).unwrap().to_le_bytes(),
            data,
        ]
        .concat()
    }

    #[test]
    fn validates_legacy_block_order_checksums_and_terminal_boundary() {
        let first = block(0, b"synthetic ");
        let second = block(1, b"plaintext");
        let terminator = block(2, b"");
        let contents = [&first[..], &second, &terminator].concat();
        let (payload, blocks) = checked_plaintext(&contents).unwrap();
        assert_eq!(payload.as_slice(), b"synthetic plaintext");
        assert_eq!(blocks, 2);

        let mut modified = first.clone();
        *modified.last_mut().unwrap() ^= 1;
        let mut wrong_terminal = terminator.clone();
        wrong_terminal[4] ^= 1;
        for invalid in [
            [&second[..], &first, &terminator].concat(),
            [&modified[..], &second, &terminator].concat(),
            [&first[..], &second, &wrong_terminal].concat(),
            [&first[..], &second].concat(),
            [&contents[..], b"extra"].concat(),
            contents[..contents.len() - 1].to_vec(),
            block(0, b""),
        ] {
            assert!(checked_plaintext(&invalid).is_none());
        }
    }
}
