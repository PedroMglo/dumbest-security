//! Public certificate extraction from OpenSSL's TRUSTED CERTIFICATE armor.
use super::{first_pem_line, pem_comment, CONTEXT_ZERO};
use crate::{
    parse, visit_pem_blocks, Refusal, CERTIFICATE_PEM_BEGIN, CERTIFICATE_PEM_END, MAX_BUNDLE,
    MAX_DER, MAX_ITEMS,
};
use pkcs8::{
    der::{
        asn1::{AnyRef, ObjectIdentifier, OctetStringRef, SequenceRef, Utf8StringRef},
        Decode, Reader, SliceReader, Tag, TagNumber,
    },
    AlgorithmIdentifierRef,
};
use std::borrow::Cow;
use zeroize::{Zeroize, Zeroizing};

const BEGIN: &str = "-----BEGIN TRUSTED CERTIFICATE-----";
const END: &str = "-----END TRUSTED CERTIFICATE-----";
const OTHER_ALGORITHMS: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(1),
};

pub fn starts_with_pem<'a>(lines: impl Iterator<Item = &'a str>) -> bool {
    first_pem_line(lines) == Some(BEGIN)
}

pub fn recognize_pem(input: &[u8]) -> bool {
    input.len() <= MAX_DER && has_trusted_armor(input) && visit(input, MAX_ITEMS, |_| {}).is_ok()
}

pub(crate) fn public_inventory(input: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    if input.len() > MAX_BUNDLE || !has_trusted_armor(input) {
        return None;
    }
    let mut certificates = Vec::new();
    visit(input, MAX_ITEMS, |mut bytes| {
        certificates.push(Cow::Owned(std::mem::take(&mut *bytes)));
    })
    .ok()?;
    Some(certificates)
}

fn has_trusted_armor(input: &[u8]) -> bool {
    std::str::from_utf8(input).is_ok_and(|text| text.lines().any(|line| line == BEGIN))
}

pub(crate) fn visit(
    input: &[u8],
    max_items: usize,
    mut certificate: impl FnMut(Zeroizing<Vec<u8>>),
) -> Result<(), Refusal> {
    visit_pem_blocks(
        input,
        max_items,
        MAX_DER,
        pem_comment,
        |line| match line {
            BEGIN => Some((END, true)),
            CERTIFICATE_PEM_BEGIN => Some((CERTIFICATE_PEM_END, false)),
            _ => None,
        },
        |trusted, mut bytes| {
            if trusted {
                let certificate_len = certificate_length(&bytes).ok_or(Refusal::Malformed)?;
                bytes[certificate_len..].zeroize();
                bytes.truncate(certificate_len);
            } else {
                parse(&bytes)?;
            }
            certificate(bytes);
            Ok(())
        },
    )
}

fn certificate_length(input: &[u8]) -> Option<usize> {
    let mut reader = SliceReader::new(input).ok()?;
    let certificate = reader.tlv_bytes().ok()?;
    parse(certificate).ok()?;
    if !reader.is_finished() {
        let auxiliary: &SequenceRef = reader.decode().ok()?;
        check_auxiliary(auxiliary)?;
    }
    reader.finish().ok()?;
    Some(certificate.len())
}

fn check_auxiliary(auxiliary: &SequenceRef) -> Option<()> {
    let mut fields = SliceReader::new(auxiliary.as_bytes()).ok()?;
    if Tag::peek(&fields).ok() == Some(Tag::Sequence) {
        let trust: &SequenceRef = fields.decode().ok()?;
        check_items::<ObjectIdentifier>(trust.as_bytes())?;
    }
    if Tag::peek(&fields).ok() == Some(CONTEXT_ZERO) {
        let reject: AnyRef<'_> = fields.decode().ok()?;
        check_items::<ObjectIdentifier>(reject.value())?;
    }
    if Tag::peek(&fields).ok() == Some(Tag::Utf8String) {
        fields.decode::<Utf8StringRef<'_>>().ok()?;
    }
    if Tag::peek(&fields).ok() == Some(Tag::OctetString) {
        fields.decode::<&OctetStringRef>().ok()?;
    }
    if Tag::peek(&fields).ok() == Some(OTHER_ALGORITHMS) {
        let algorithms: AnyRef<'_> = fields.decode().ok()?;
        check_items::<AlgorithmIdentifierRef<'_>>(algorithms.value())?;
    }
    fields.finish().ok()?;
    Some(())
}

fn check_items<'a, T: Decode<'a>>(input: &'a [u8]) -> Option<()> {
    let mut reader = SliceReader::new(input).ok()?;
    while !reader.is_finished() {
        reader.decode::<T>().ok()?;
    }
    reader.finish().ok()?;
    Some(())
}
