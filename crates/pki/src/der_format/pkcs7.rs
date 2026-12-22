//! Public certificate extraction from the certificate-only SignedData profile.
use super::{content_info, CONTEXT_ZERO, DATA};
use crate::{decode_pem_blocks, parse, MAX_BUNDLE, MAX_DER, MAX_ITEMS};
use pkcs8::der::{
    asn1::{AnyRef, ObjectIdentifier, SequenceRef},
    Decode, Reader, SliceReader, Tag, Tagged,
};
use std::borrow::Cow;
use zeroize::Zeroizing;

const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");

fn pem_end(begin: &str) -> Option<&'static str> {
    match begin {
        "-----BEGIN PKCS7-----" => Some("-----END PKCS7-----"),
        "-----BEGIN CMS-----" => Some("-----END CMS-----"),
        _ => None,
    }
}

pub fn is_pem_header(line: &str) -> bool {
    pem_end(line).is_some()
}

fn decode_pem(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let begin = std::str::from_utf8(input)
        .ok()?
        .lines()
        .find(|line| !line.is_empty())?;
    decode_pem_blocks(input, begin, pem_end(begin)?, 1, MAX_BUNDLE)
        .ok()?
        .pop()
}

pub fn recognize_pem(input: &[u8]) -> bool {
    if input.len() > MAX_DER {
        return false;
    }
    decode_pem(input)
        .and_then(|bytes| certificates(<&SequenceRef>::from_der(&bytes).ok()?).map(|_| ()))
        .is_some()
}

pub(crate) fn public_inventory(input: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    if input.len() > MAX_BUNDLE {
        return None;
    }
    if input.first() == Some(&0x30) {
        let envelope = <&SequenceRef>::from_der(input).ok()?;
        return Some(
            certificates(envelope)?
                .into_iter()
                .map(Cow::Borrowed)
                .collect(),
        );
    }
    let bytes = decode_pem(input)?;
    let envelope = <&SequenceRef>::from_der(&bytes).ok()?;
    Some(
        certificates(envelope)?
            .into_iter()
            .map(|certificate| Cow::Owned(certificate.to_vec()))
            .collect(),
    )
}

pub(super) fn certificates(envelope: &SequenceRef) -> Option<Vec<&[u8]>> {
    let (kind, content) = content_info(envelope)?;
    if kind != SIGNED_DATA {
        return None;
    }
    let data: &SequenceRef = content.decode_as().ok()?;
    let mut fields = SliceReader::new(data.as_bytes()).ok()?;
    if fields.decode::<u8>().ok()? != 1 || !empty_set(fields.decode().ok()?) {
        return None;
    }
    let embedded: &SequenceRef = fields.decode().ok()?;
    let mut embedded = SliceReader::new(embedded.as_bytes()).ok()?;
    if embedded.decode::<ObjectIdentifier>().ok()? != DATA {
        return None;
    }
    embedded.finish().ok()?;

    let set: AnyRef<'_> = fields.decode().ok()?;
    if set.tag() != CONTEXT_ZERO || !empty_set(fields.decode().ok()?) {
        return None;
    }
    fields.finish().ok()?;

    let mut items = SliceReader::new(set.value()).ok()?;
    let mut certificates = Vec::new();
    while !items.is_finished() {
        if certificates.len() == MAX_ITEMS {
            return None;
        }
        let certificate = items.tlv_bytes().ok()?;
        parse(certificate).ok()?;
        certificates.push(certificate);
    }
    (!certificates.is_empty()).then_some(certificates)
}

fn empty_set(set: AnyRef<'_>) -> bool {
    set.tag() == Tag::Set && set.value().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkcs8::der::Encode;

    const FIXTURE: &[u8] =
        include_bytes!("../../../../fixtures/synthetic-pkcs7-certificates-v1.bin");

    fn encode(value: &impl Encode) -> Vec<u8> {
        let mut bytes = vec![0; usize::try_from(value.encoded_len().unwrap()).unwrap()];
        value.encode_to_slice(&mut bytes).unwrap();
        bytes
    }

    fn wrap(tag: Tag, data: &[u8]) -> Vec<u8> {
        encode(&AnyRef::new(tag, data).unwrap())
    }

    fn signed_data(certificates: &[u8], extra: &[u8], signers: &[u8]) -> Vec<u8> {
        let inner = [
            encode(&1u8),
            wrap(Tag::Set, &[]),
            wrap(Tag::Sequence, &encode(&DATA)),
            wrap(CONTEXT_ZERO, certificates),
            extra.to_vec(),
            wrap(Tag::Set, signers),
        ]
        .concat();
        wrap(
            Tag::Sequence,
            &[
                encode(&SIGNED_DATA),
                wrap(CONTEXT_ZERO, &wrap(Tag::Sequence, &inner)),
            ]
            .concat(),
        )
    }

    #[test]
    fn certificate_only_bundle_requires_complete_supported_framing() {
        let inventory = public_inventory(FIXTURE).unwrap();
        assert_eq!(inventory.len(), 2);
        assert!(inventory
            .iter()
            .all(|certificate| matches!(certificate, Cow::Borrowed(_))));
        for end in 0..FIXTURE.len() {
            assert!(public_inventory(&FIXTURE[..end]).is_none());
        }
        let certificate = inventory[0].as_ref();
        let over_limit = certificate.repeat(MAX_ITEMS + 1);
        for invalid in [
            [FIXTURE, &[0]].concat(),
            signed_data(&[], &[], &[]),
            signed_data(&[0x30, 0x00], &[], &[]),
            signed_data(certificate, &[0xa1, 0x00], &[]),
            signed_data(certificate, &[], &[0x30, 0x00]),
            signed_data(&over_limit, &[], &[]),
        ] {
            assert!(public_inventory(&invalid).is_none());
        }
        assert_eq!(
            public_inventory(&signed_data(&certificate.repeat(MAX_ITEMS), &[], &[]))
                .unwrap()
                .len(),
            MAX_ITEMS,
        );
    }
}
