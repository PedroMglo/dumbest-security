//! Recognize a leading key packet or keybox header without visiting its payload.
use super::Format;
use ds_domain::formats::openpgp::{keybox_header, packet};

pub(super) fn binary_header(input: &[u8]) -> Option<Format> {
    // The version 1 first blob is 32 bytes. Flags can vary between keyboxes.
    if keybox_header(input) {
        return Some(Format::GnuPgKeyboxHeader);
    }

    // RFC 9580, sections 4.2 and 5.5. Observe the first primary-key packet.
    let (key, _) = packet(input)?;
    let format = match key.tag {
        5 => Format::OpenPgpSecretKeyHeader,
        6 => Format::OpenPgpPublicKeyHeader,
        _ => return None,
    };

    let [version, _, _, _, _, algorithm, material @ ..] = key.body else {
        return None;
    };
    let minimum = match algorithm {
        1..=3 | 16..=19 | 22 => 6,
        25 | 27 => 32,
        26 => 56,
        28 => 57,
        _ => return None,
    };
    let secret = format == Format::OpenPgpSecretKeyHeader;
    let plausible = match version {
        4 => material.len() >= minimum + usize::from(secret),
        6 => {
            let (count, material) = material.split_first_chunk::<4>()?;
            let public_length = usize::try_from(u32::from_be_bytes(*count)).ok()?;
            public_length >= minimum
                && (*algorithm < 25 || public_length == minimum)
                && if secret {
                    public_length < material.len()
                } else {
                    public_length == material.len()
                }
        }
        _ => false,
    };
    plausible.then_some(format)
}
