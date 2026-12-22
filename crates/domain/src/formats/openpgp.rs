//! Bounded definite-length packet framing shared by detection and inventory.

pub struct Packet<'a> {
    pub tag: u8,
    pub body: &'a [u8],
}

pub const KEYBOX_HEADER_BYTES: usize = 32;

/// Recognize a current GnuPG Keybox file header without reading any blobs.
pub fn keybox_header(input: &[u8]) -> bool {
    input.len() >= KEYBOX_HEADER_BYTES
        && input.starts_with(b"\0\0\0\x20\x01\x01")
        && &input[8..12] == b"KBXf"
}

/// Read one complete packet without interpreting its body.
pub fn packet(input: &[u8]) -> Option<(Packet<'_>, &[u8])> {
    let (&header, bytes) = input.split_first()?;
    let (tag, legacy_length_type) = match header >> 6 {
        3 => (header & 0x3f, None),
        2 => ((header >> 2) & 0x0f, Some(header & 3)),
        _ => return None,
    };
    let (length, rest) = match (legacy_length_type, bytes) {
        (None, [n @ 0..=191, rest @ ..]) | (Some(0), [n, rest @ ..]) => (u32::from(*n), rest),
        (None, [n @ 192..=223, low, rest @ ..]) => {
            ((u32::from(*n) - 192) * 256 + u32::from(*low) + 192, rest)
        }
        (Some(1), [a, b, rest @ ..]) => (u32::from(u16::from_be_bytes([*a, *b])), rest),
        (None, [255, a, b, c, d, rest @ ..]) | (Some(2), [a, b, c, d, rest @ ..]) => {
            (u32::from_be_bytes([*a, *b, *c, *d]), rest)
        }
        _ => return None,
    };
    let (body, remaining) = rest.split_at_checked(usize::try_from(length).ok()?)?;
    Some((Packet { tag, body }, remaining))
}
