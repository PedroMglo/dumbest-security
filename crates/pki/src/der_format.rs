//! Shape checks for complete DER and PEM files after offline source selection.
use crate::{
    decode_pem_blocks, owned_pem_certificate, parse, parse_request, visit_pem_blocks, Refusal,
    CERTIFICATE_PEM_BEGIN, CERTIFICATE_PEM_END, MAX_DER, MAX_ITEMS,
};
use ds_domain::formats::Format;
use ds_domain::x509::{instant, CertificateValidity};
use pkcs8::{
    der::{
        asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef, SequenceRef},
        Decode, Error, Reader, SliceReader, Tag, TagNumber, Tagged,
    },
    AlgorithmIdentifierRef, PrivateKeyInfoRef, SubjectPublicKeyInfoRef,
};
use std::borrow::Cow;
use zeroize::Zeroizing;

mod openssl_aux;
mod pkcs12;
mod pkcs7;
pub(super) use openssl_aux::public_inventory as openssl_trusted_inventory;
pub(super) use openssl_aux::visit as visit_public_pem;
pub use openssl_aux::{
    recognize_pem as recognize_openssl_trusted_pem,
    starts_with_pem as starts_with_openssl_trusted_pem,
};
pub(super) use pkcs12::public_inventory as pkcs12_inventory;
pub(super) use pkcs7::public_inventory as pkcs7_inventory;
pub use pkcs7::{is_pem_header as is_pkcs7_pem_header, recognize_pem as recognize_pkcs7_pem};

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const CONTEXT_ZERO: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(0),
};

fn content_info(info: &SequenceRef) -> Option<(ObjectIdentifier, AnyRef<'_>)> {
    let mut fields = SliceReader::new(info.as_bytes()).ok()?;
    let kind = fields.decode().ok()?;
    let content = explicit_content(fields.decode().ok()?)?;
    fields.finish().ok()?;
    Some((kind, content))
}

fn explicit_content(value: AnyRef<'_>) -> Option<AnyRef<'_>> {
    if value.tag() != CONTEXT_ZERO {
        return None;
    }
    AnyRef::from_der(value.value()).ok()
}

fn request_pem_end(begin: &str) -> Option<&'static str> {
    match begin {
        "-----BEGIN CERTIFICATE REQUEST-----" => Some("-----END CERTIFICATE REQUEST-----"),
        "-----BEGIN NEW CERTIFICATE REQUEST-----" => Some("-----END NEW CERTIFICATE REQUEST-----"),
        _ => None,
    }
}

pub fn is_request_pem_header(line: &str) -> bool {
    request_pem_end(line).is_some()
}

/// A checked public certificate held only in the isolated parser's memory.
pub struct PemCertificate {
    der: Zeroizing<Vec<u8>>,
    validity: CertificateValidity,
}

impl PemCertificate {
    pub fn validity(&self) -> CertificateValidity {
        self.validity
    }

    pub fn same_der(&self, other: &Self) -> bool {
        self.der.as_slice() == other.der.as_slice()
    }
}

/// Read a certificate-only PEM field after the caller has confined its source.
pub fn decode_certificate_pem(input: &[u8]) -> Option<Vec<PemCertificate>> {
    if input.len() > crate::MAX_BUNDLE {
        return None;
    }
    let mut certificates = Vec::new();
    visit_pem_blocks(
        input,
        MAX_ITEMS,
        MAX_DER,
        |_| false,
        |line| (line == CERTIFICATE_PEM_BEGIN).then_some((CERTIFICATE_PEM_END, ())),
        |(), bytes| {
            let certificate = parse(&bytes)?;
            let not_before = certificate.validity().not_before.timestamp();
            let not_after = certificate.validity().not_after.timestamp();
            instant(not_before).ok_or(Refusal::InvalidProjection)?;
            instant(not_after).ok_or(Refusal::InvalidProjection)?;
            certificates.push(PemCertificate {
                der: bytes,
                validity: CertificateValidity {
                    not_before,
                    not_after,
                },
            });
            Ok(())
        },
    )
    .ok()?;
    (!certificates.is_empty()).then_some(certificates)
}

pub(super) fn pem_comment(line: &str) -> bool {
    line.starts_with('#') && line.chars().all(|c| !c.is_control() || c == '\t')
}

/// Check the first nonblank, uncommented line for a certificate opening marker.
pub fn starts_with_certificate_pem<'a>(lines: impl Iterator<Item = &'a str>) -> bool {
    first_pem_line(lines) == Some(CERTIFICATE_PEM_BEGIN)
}

fn first_pem_line<'a>(mut lines: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    lines.find(|line| !line.is_empty() && !pem_comment(line))
}

fn certificate_or_key_pem_header(line: &str) -> Option<(&'static str, Format)> {
    match line {
        CERTIFICATE_PEM_BEGIN => Some((CERTIFICATE_PEM_END, Format::CertificateDer)),
        "-----BEGIN PRIVATE KEY-----" => {
            Some(("-----END PRIVATE KEY-----", Format::Pkcs8PrivateKeyDer))
        }
        "-----BEGIN ENCRYPTED PRIVATE KEY-----" => Some((
            "-----END ENCRYPTED PRIVATE KEY-----",
            Format::EncryptedPkcs8Der,
        )),
        _ => None,
    }
}

/// Recognize up to twelve certificates and at most one PKCS#8 key envelope.
pub fn recognize_certificate_or_key_pem(input: &[u8]) -> Option<Format> {
    use Format::*;
    if input.len() > MAX_DER {
        return None;
    }
    let (certificates, key) = visit_certificate_or_key_pem(input, |bytes| {
        (recognize(&bytes) == Some(CertificateDer))
            .then_some(())
            .ok_or(Refusal::Malformed)
    })
    .ok()?;
    match (certificates > 0, key) {
        (true, None) => Some(CertificatePem),
        (false, Some(Pkcs8PrivateKeyDer)) => Some(Pkcs8PrivateKeyPem),
        (false, Some(EncryptedPkcs8Der)) => Some(EncryptedPkcs8Pem),
        (true, Some(Pkcs8PrivateKeyDer)) => Some(CertificateWithPkcs8KeyPem),
        (true, Some(EncryptedPkcs8Der)) => Some(CertificateWithEncryptedPkcs8KeyPem),
        _ => None,
    }
}

/// Read only the public certificate blocks and discard any checked key envelope.
pub(super) fn pem_inventory(input: &[u8]) -> Result<Vec<Cow<'_, [u8]>>, Refusal> {
    if input.is_empty() || input.len() > crate::MAX_BUNDLE {
        return Err(Refusal::Size);
    }
    let mut certificates = Vec::new();
    visit_certificate_or_key_pem(input, |bytes| {
        certificates.push(owned_pem_certificate(bytes)?);
        Ok(())
    })?;
    if certificates.is_empty() {
        return Err(Refusal::Malformed);
    }
    Ok(certificates)
}

fn visit_certificate_or_key_pem(
    input: &[u8],
    mut certificate: impl FnMut(Zeroizing<Vec<u8>>) -> Result<(), Refusal>,
) -> Result<(usize, Option<Format>), Refusal> {
    let text = std::str::from_utf8(input).map_err(|_| Refusal::Malformed)?;
    let begin = first_pem_line(text.lines()).ok_or(Refusal::Malformed)?;
    certificate_or_key_pem_header(begin).ok_or(Refusal::Malformed)?;
    let annotated = text.lines().any(pem_comment);
    let mut certificates = 0;
    let mut key = None;
    visit_pem_blocks(
        input,
        MAX_ITEMS + 1,
        MAX_DER,
        pem_comment,
        |line| {
            certificate_or_key_pem_header(line)
                .filter(|(_, kind)| !annotated || *kind == Format::CertificateDer)
        },
        |kind, bytes| {
            if kind == Format::CertificateDer {
                certificates += 1;
                if certificates > MAX_ITEMS {
                    return Err(Refusal::Size);
                }
                certificate(bytes)?;
            } else if key.is_some() || recognize(&bytes) != Some(kind) {
                return Err(Refusal::Malformed);
            } else {
                key = Some(kind);
            }
            Ok(())
        },
    )?;
    Ok((certificates, key))
}

/// Recognize a single bounded PEM request by the same DER structure as a binary request.
pub fn recognize_request_pem(input: &[u8], begin: &str) -> Option<Format> {
    let der = decode_request_pem(input, begin)?;
    (recognize(&der) == Some(Format::CertificateRequestDer))
        .then_some(Format::CertificateRequestPem)
}

pub(super) fn decode_request_pem(input: &[u8], begin: &str) -> Option<Zeroizing<Vec<u8>>> {
    if input.len() > MAX_DER {
        return None;
    }
    let end = request_pem_end(begin)?;
    decode_pem_blocks(input, begin, end, 1, MAX_DER).ok()?.pop()
}

/// Recognize a single bounded DER envelope. This returns a format label only.
pub fn recognize(input: &[u8]) -> Option<Format> {
    if input.first() != Some(&0x30) || input.len() > MAX_DER {
        return None;
    }
    let envelope = <&SequenceRef>::from_der(input).ok()?;
    match envelope.as_bytes().first()? {
        0x06 => pkcs7::certificates(envelope).map(|_| Format::Pkcs7CertificateBundleDer),
        // PFX and PrivateKeyInfo start with a version INTEGER.
        0x02 => {
            if pkcs12::recognize(envelope).is_some() {
                return Some(Format::Pkcs12Der);
            }
            let key = PrivateKeyInfoRef::from_der(input).ok()?;
            (!key.private_key.is_empty()).then_some(Format::Pkcs8PrivateKeyDer)
        }
        0x30 => {
            if let Ok(key) = SubjectPublicKeyInfoRef::from_der(input) {
                let bits = key.subject_public_key;
                return (bits.unused_bits() == 0 && !bits.is_empty())
                    .then_some(Format::SpkiPublicKeyDer);
            }
            if pbes2_envelope(envelope).is_some() {
                return Some(Format::EncryptedPkcs8Der);
            }
            signed_envelope(envelope)?;
            if parse(input).is_ok() {
                Some(Format::CertificateDer)
            } else if parse_request(input).is_ok() {
                Some(Format::CertificateRequestDer)
            } else if crate::crl::parse_envelope(input).is_ok() {
                Some(Format::X509CrlDer)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn pbes2_envelope(envelope: &SequenceRef) -> Option<()> {
    const PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
    let mut fields = SliceReader::new(envelope.as_bytes()).ok()?;
    let algorithm: AlgorithmIdentifierRef<'_> = fields.decode().ok()?;
    // An AlgorithmIdentifier and OCTET STRING also occur together in DigestInfo.
    if algorithm.oid != PBES2 {
        return None;
    }
    let encrypted_data: &OctetStringRef = fields.decode().ok()?;
    if encrypted_data.is_empty() {
        return None;
    }
    fields.finish().ok()?;
    algorithm
        .parameters?
        .sequence(|parameters| {
            parameters.decode::<AlgorithmIdentifierRef>()?;
            parameters.decode::<AlgorithmIdentifierRef>()?;
            Ok::<(), Error>(())
        })
        .ok()
}

fn signed_envelope(envelope: &SequenceRef) -> Option<()> {
    let mut fields = SliceReader::new(envelope.as_bytes()).ok()?;
    fields.decode::<&SequenceRef>().ok()?;
    fields.decode::<AlgorithmIdentifierRef>().ok()?;
    let signature: BitStringRef<'_> = fields.decode().ok()?;
    if signature.unused_bits() != 0 || signature.is_empty() {
        return None;
    }
    fields.finish().ok()
}
