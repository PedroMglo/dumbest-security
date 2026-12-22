//! Whole-file Java KeyStore framing and borrowed public certificate records.
use super::{Refusal, MAX_BUNDLE, MAX_DER, MAX_ITEMS};
use ds_domain::formats::MAX_FORMAT_INPUT_BYTES;
use pkcs8::{
    der::{
        asn1::{OctetStringRef, SequenceRef},
        Decode, Reader, SliceReader,
    },
    AlgorithmIdentifierRef,
};
use std::borrow::Cow;

const MAGIC: &[u8] = b"\xfe\xed\xfe\xed";
const INTEGRITY_BYTES: usize = 20;

/// Recognize a bounded JKS container with X.509 entries. The digest is opaque.
pub fn recognize_jks(input: &[u8]) -> bool {
    input.len() <= MAX_FORMAT_INPUT_BYTES
        && visit_certificates(input, |bytes| super::parse(bytes).map(|_| ())).is_ok()
}

pub(super) fn has_magic(input: &[u8]) -> bool {
    input.starts_with(MAGIC)
}

pub(super) fn certificates(input: &[u8]) -> Result<Vec<Cow<'_, [u8]>>, Refusal> {
    if input.len() > MAX_BUNDLE {
        return Err(Refusal::Size);
    }
    let mut certificates = Vec::new();
    visit_certificates(input, |bytes| {
        if bytes.len() > MAX_DER || certificates.len() == MAX_ITEMS {
            return Err(Refusal::Size);
        }
        certificates.push(Cow::Borrowed(bytes));
        Ok(())
    })?;
    Ok(certificates)
}

fn header(input: &[u8]) -> Option<(u32, u32, &[u8])> {
    let payload = input.strip_prefix(MAGIC)?;
    let mut records = payload.get(..payload.len().checked_sub(INTEGRITY_BYTES)?)?;
    let version = u32_field(&mut records)?;
    if !matches!(version, 1 | 2) {
        return None;
    }
    Some((version, u32_field(&mut records)?, records))
}

fn visit_certificates<'a>(
    input: &'a [u8],
    mut visit: impl FnMut(&'a [u8]) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let (version, count, mut records) = header(input).ok_or(Refusal::Malformed)?;
    for _ in 0..count {
        let tag = u32_field(&mut records).ok_or(Refusal::Malformed)?;
        utf_field(&mut records).ok_or(Refusal::Malformed)?;
        take(&mut records, 8).ok_or(Refusal::Malformed)?; // Creation time in milliseconds.
        match tag {
            1 => {
                blob(&mut records)
                    .and_then(encrypted_private_key)
                    .ok_or(Refusal::Malformed)?;
                let chain_len = u32_field(&mut records).ok_or(Refusal::Malformed)?;
                for _ in 0..chain_len {
                    visit(certificate(&mut records, version).ok_or(Refusal::Malformed)?)?;
                }
            }
            2 => visit(certificate(&mut records, version).ok_or(Refusal::Malformed)?)?,
            _ => return Err(Refusal::Malformed),
        }
    }
    records.is_empty().then_some(()).ok_or(Refusal::Malformed)
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (field, rest) = input.split_at_checked(size)?;
    *input = rest;
    Some(field)
}

fn u32_field(input: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(take(input, 4)?.try_into().ok()?))
}

fn blob<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32_field(input)? as usize;
    take(input, len)
}

fn utf_field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u16::from_be_bytes(take(input, 2)?.try_into().ok()?) as usize;
    let field = take(input, len)?;
    valid_modified_utf(field).then_some(field)
}

fn valid_modified_utf(mut field: &[u8]) -> bool {
    // Java encodes UTF-16 code units, including surrogate units and a two-byte NUL.
    while !field.is_empty() {
        field = match field {
            [0x01..=0x7f, tail @ ..]
            | [0xc0, 0x80, tail @ ..]
            | [0xc2..=0xdf, 0x80..=0xbf, tail @ ..]
            | [0xe0, 0xa0..=0xbf, 0x80..=0xbf, tail @ ..]
            | [0xe1..=0xef, 0x80..=0xbf, 0x80..=0xbf, tail @ ..] => tail,
            _ => return false,
        };
    }
    true
}

fn encrypted_private_key(input: &[u8]) -> Option<()> {
    let record = <&SequenceRef>::from_der(input).ok()?;
    let mut fields = SliceReader::new(record.as_bytes()).ok()?;
    fields.decode::<AlgorithmIdentifierRef>().ok()?;
    let data: &OctetStringRef = fields.decode().ok()?;
    if data.is_empty() {
        return None;
    }
    fields.finish().ok()
}

fn certificate<'a>(input: &mut &'a [u8], version: u32) -> Option<&'a [u8]> {
    if version == 2 {
        let kind = utf_field(input)?;
        if !kind.eq_ignore_ascii_case(b"X.509") && !kind.eq_ignore_ascii_case(b"X509") {
            return None;
        }
    }
    let der = blob(input)?;
    (!der.is_empty()).then_some(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRUSTSTORE: &[u8] = include_bytes!("../../../fixtures/synthetic-jks-trust-v1.bin");

    #[test]
    fn recognizes_both_versions_and_a_protected_key_with_a_chain() {
        assert!(recognize_jks(TRUSTSTORE));
        let version_two_type = b"\x00\x05X.509";
        let cert_type = TRUSTSTORE
            .windows(version_two_type.len())
            .position(|field| field == version_two_type)
            .unwrap();
        let mut legacy = TRUSTSTORE.to_vec();
        legacy[7] = 1;
        legacy.drain(cert_type..cert_type + version_two_type.len());
        assert!(recognize_jks(&legacy));

        let pair = |envelope: &[u8]| {
            let mut pair = TRUSTSTORE[..cert_type].to_vec();
            pair[12..16].copy_from_slice(&1u32.to_be_bytes());
            pair.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
            pair.extend_from_slice(envelope);
            pair.extend_from_slice(&1u32.to_be_bytes());
            pair.extend_from_slice(&TRUSTSTORE[cert_type..]);
            pair
        };
        // DER AlgorithmIdentifier and an opaque synthetic encrypted-data field.
        assert!(recognize_jks(&pair(
            b"\x30\x08\x30\x03\x06\x01\x2a\x04\x01\xaa"
        )));
        assert!(!recognize_jks(&pair(
            b"\x30\x07\x30\x03\x06\x01\x2a\x04\x00"
        )));
    }

    #[test]
    fn refuses_incomplete_records_and_invalid_framing() {
        for end in 0..TRUSTSTORE.len() {
            assert!(!recognize_jks(&TRUSTSTORE[..end]), "accepted {end} bytes");
        }
        let mut overlong = TRUSTSTORE.to_vec();
        overlong.push(0);
        assert!(!recognize_jks(&overlong));
        for (index, value) in [(0, 0xce), (7, 3), (11, 0xff), (15, 3), (18, 0)] {
            let mut invalid = TRUSTSTORE.to_vec();
            invalid[index] = value;
            assert!(!recognize_jks(&invalid), "accepted changed byte {index}");
        }
        assert!(valid_modified_utf(b"\xc0\x80\xed\xa0\xbd\xed\xb8\x80"));
        assert!(!valid_modified_utf(b"\xe0\x80\x80"));
        assert!(!valid_modified_utf("😀".as_bytes()));
    }

    #[test]
    fn inventory_has_independent_byte_and_certificate_budgets() {
        let alias_length = u16::from_be_bytes(TRUSTSTORE[16..18].try_into().unwrap()) as usize;
        let mut larger_truststore = TRUSTSTORE[..16].to_vec();
        larger_truststore.extend_from_slice(&(MAX_FORMAT_INPUT_BYTES as u16).to_be_bytes());
        larger_truststore.resize(18 + MAX_FORMAT_INPUT_BYTES, b'a');
        larger_truststore.extend_from_slice(&TRUSTSTORE[18 + alias_length..]);
        assert!(!recognize_jks(&larger_truststore));
        assert_eq!(certificates(&larger_truststore).unwrap().len(), 1);

        let tail = TRUSTSTORE.len() - INTEGRITY_BYTES;
        let mut repeated = TRUSTSTORE[..8].to_vec();
        repeated.extend_from_slice(&((MAX_ITEMS + 1) as u32).to_be_bytes());
        repeated.extend_from_slice(&TRUSTSTORE[12..tail].repeat(MAX_ITEMS + 1));
        repeated.extend_from_slice(&TRUSTSTORE[tail..]);
        assert!(recognize_jks(&repeated));
        assert!(matches!(certificates(&repeated), Err(Refusal::Size)));

        larger_truststore.resize(MAX_BUNDLE + 1, 0);
        assert!(matches!(
            certificates(&larger_truststore),
            Err(Refusal::Size)
        ));
    }
}
