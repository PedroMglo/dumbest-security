//! Read bounded GnuPG Keybox record framing without using its stored indexes.
use ds_domain::{
    formats::openpgp::{keybox_header, KEYBOX_HEADER_BYTES},
    openpgp::{KeyboxCoverage, MAX_BLOBS},
};
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};

#[cfg(test)]
mod tests;

const CHECKSUM_BYTES: usize = 20;

pub(super) struct KeyBlock<'a> {
    pub(super) position: u8,
    pub(super) count: usize,
    pub(super) bytes: &'a [u8],
}

fn read_u16(input: &mut &[u8]) -> Option<usize> {
    let (value, remaining) = input.split_first_chunk::<2>()?;
    *input = remaining;
    Some(usize::from(u16::from_be_bytes(*value)))
}

fn read_u32(input: &mut &[u8]) -> Option<usize> {
    let (value, remaining) = input.split_first_chunk::<4>()?;
    *input = remaining;
    usize::try_from(u32::from_be_bytes(*value)).ok()
}

fn skip_table(input: &mut &[u8], minimum_width: usize) -> Option<usize> {
    let count = read_u16(input)?;
    let width = read_u16(input)?;
    if width < minimum_width {
        return None;
    }
    *input = input.get(count.checked_mul(width)?..)?;
    Some(count)
}

fn public_blob(blob: &[u8], position: u8) -> Option<KeyBlock<'_>> {
    let (data, checksum) = blob.split_at_checked(blob.len().checked_sub(CHECKSUM_BYTES)?)?;
    let [_, _, _, _, kind, version, flags_high, flags_low, rest @ ..] = data else {
        return None;
    };
    let min_key_width = match version {
        1 => 28,
        2 => 56,
        _ => return None,
    };
    // The ephemeral bit describes storage. Secret or unknown flags are refused.
    if u16::from_be_bytes([*flags_high, *flags_low]) & !2 != 0 {
        return None;
    }
    let mut metadata = rest;
    let offset = read_u32(&mut metadata)?;
    let length = read_u32(&mut metadata)?;
    let bytes = data.get(offset..)?;
    if bytes.is_empty() || bytes.len() != length {
        return None;
    }
    // Bound the indexes before checking any table lengths. Offset values inside
    // the tables (including key IDs and user IDs) are never dereferenced.
    const INDEX_START: usize = 16;
    metadata = data.get(INDEX_START..offset)?;
    let count = skip_table(&mut metadata, min_key_width)?;
    if count == 0 || (*kind == 3 && count != 1) {
        return None;
    }
    let serial = read_u16(&mut metadata)?;
    metadata = metadata.get(serial..)?;
    skip_table(&mut metadata, 12)?;
    skip_table(&mut metadata, 4)?;
    // Skip trust/validity fields and three timestamps before the reserved area.
    metadata = metadata.get(16..)?;
    let reserved = read_u32(&mut metadata)?;
    metadata.get(reserved..)?;

    // The legacy checksum detects damage to a blob. It makes no trust claim.
    if digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref() != checksum {
        return None;
    }
    Some(KeyBlock {
        position,
        count,
        bytes,
    })
}

pub(super) fn keyblocks(input: &[u8]) -> Option<(Vec<KeyBlock<'_>>, KeyboxCoverage)> {
    if !keybox_header(input) {
        return None;
    }
    let mut coverage = KeyboxCoverage::default();
    let mut blocks = Vec::new();
    let mut remaining = &input[KEYBOX_HEADER_BYTES..];
    for position in 0..MAX_BLOBS {
        if remaining.is_empty() {
            return Some((blocks, coverage));
        }
        let (length, _) = remaining.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let (blob, rest) = remaining.split_at_checked(length)?;
        remaining = rest;
        let position = u8::try_from(position).ok()?;
        match *blob.get(4)? {
            0 => coverage.skipped_deleted_blobs += 1,
            2 => {
                blocks.push(public_blob(blob, position)?);
                coverage.openpgp_blobs += 1;
            }
            3 => {
                public_blob(blob, position)?;
                coverage.skipped_x509_blobs += 1;
            }
            _ => return None,
        }
    }
    remaining.is_empty().then_some((blocks, coverage))
}
