#![forbid(unsafe_code)]
//! Public X.509 evidence in an already sealed computation worker.
//! The caller supplies the bytes, evaluation time and any trust policy.
//! Output contains synthetic evidence and bundle positions.
pub mod crl;
pub mod der_format;
mod java_keystore;
mod key_inventory;
pub mod openpgp;
mod projection;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod request;
pub mod ssh;
mod trust;
pub use ds_domain::x509::{Algorithm, Certificate, ExtendedUsage, Window, MAX_ITEMS};
use ds_isolation::MemoryGuard;
pub use java_keystore::recognize_jks;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use projection::{
    compare_recorded_certificates, compare_recorded_pem_pages, inspect_recorded_certificates,
    inspect_recorded_pem_page, inspect_synthetic_comparison, inspect_synthetic_snapshot_file,
    verify_recorded_certificates, verify_recorded_certificates_with_crls,
    verify_recorded_certificates_with_pkcs8_envelope, RecordedComparison, RecordedInventory,
    RecordedInventoryPage, RecordedVerification,
};
pub use projection::{
    inspect_synthetic_context, inspect_synthetic_context_pipe,
    inspect_synthetic_context_snapshot_pipe, inspect_synthetic_graph, inspect_synthetic_pipe,
    inspect_synthetic_snapshot_pipe,
};
use serde::Serialize;
use std::borrow::Cow;
pub use trust::{
    inspect_synthetic_certificate_pipe, inspect_synthetic_server, inspect_synthetic_server_pipe,
    CertificateInspection, CertificateVerification, PathValidation, ServerInspection,
    ServerValidation, ServerVerification, MAX_RECORDED_POLICY_BYTES,
    MAX_RECORDED_POLICY_HEADER_BYTES,
};
use x509_parser::{
    certification_request::X509CertificationRequest,
    oid_registry::{OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS1_RSAENCRYPTION, OID_SIG_ED25519},
    prelude::*,
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_DER: usize = 16 * 1024;
pub const MAX_BUNDLE: usize = ds_domain::x509::MAX_BUNDLE_BYTES;
const CERTIFICATE_PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const CERTIFICATE_PEM_END: &str = "-----END CERTIFICATE-----";

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Size,
    ResourceLimit,
    Malformed,
    Duplicate,
    UnverifiedRequest,
    InvalidProjection,
}

fn zeroed_bytes(len: usize) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(len)
        .map_err(|_| Refusal::ResourceLimit)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

fn algorithm(key: &SubjectPublicKeyInfo<'_>) -> Algorithm {
    let id = &key.algorithm.algorithm;
    if id == &OID_PKCS1_RSAENCRYPTION {
        Algorithm::Rsa
    } else if id == &OID_KEY_TYPE_EC_PUBLIC_KEY {
        Algorithm::Ec
    } else if id == &OID_SIG_ED25519 {
        Algorithm::Ed25519
    } else {
        Algorithm::Other
    }
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    pub certificates: Vec<Certificate>,
    pub trust_evaluated: bool,
    pub revocation_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread_encrypted_safes: Option<std::num::NonZeroU16>,
}

fn parse(bytes: &[u8]) -> Result<X509Certificate<'_>, Refusal> {
    if bytes.is_empty() || bytes.len() > MAX_DER {
        return Err(Refusal::Size);
    }
    let (tail, c) = X509Certificate::from_der(bytes).map_err(|_| Refusal::Malformed)?;
    if !tail.is_empty()
        || c.signature_algorithm != c.tbs_certificate.signature
        || c.signature_value.unused_bits != 0
        || c.public_key().subject_public_key.unused_bits != 0
        || c.public_key().subject_public_key.data.is_empty()
        || c.validity().not_before > c.validity().not_after
        || c.extensions().len() > 64
    {
        return Err(Refusal::Malformed);
    }
    let mut seen = std::collections::BTreeSet::new();
    for e in c.extensions() {
        if !seen.insert(e.oid.as_bytes())
            || matches!(e.parsed_extension(), ParsedExtension::ParseError { .. })
        {
            return Err(Refusal::Malformed);
        }
    }
    Ok(c)
}

fn project(der: &[Cow<'_, [u8]>], at: i64) -> Result<Inventory, Refusal> {
    project_bundle(der, at).map(|(inventory, _)| inventory)
}

fn project_bundle<'a>(
    der: &'a [Cow<'_, [u8]>],
    at: i64,
) -> Result<(Inventory, Vec<X509Certificate<'a>>), Refusal> {
    project_bundle_with_limit(der, at, MAX_BUNDLE)
}

fn project_bundle_with_limit<'a>(
    der: &'a [Cow<'_, [u8]>],
    at: i64,
    max_bytes: usize,
) -> Result<(Inventory, Vec<X509Certificate<'a>>), Refusal> {
    if der.is_empty()
        || der.len() > MAX_ITEMS
        || der.iter().map(|d| d.len()).sum::<usize>() > max_bytes
    {
        return Err(Refusal::Size);
    }
    let mut certificates = Vec::new();
    let mut parsed = Vec::new();
    for (i, d) in der.iter().enumerate() {
        if der[..i].contains(d) {
            return Err(Refusal::Duplicate);
        }
        let c = parse(d)?;
        let not_before = c.validity().not_before.timestamp();
        let not_after = c.validity().not_after.timestamp();
        let alternative_names = c
            .subject_alternative_name()
            .map_err(|_| Refusal::Malformed)?
            .map_or(0, |names| names.value.general_names.len());
        if alternative_names > 128 {
            return Err(Refusal::Size);
        }
        certificates.push(Certificate {
            key_algorithm: algorithm(c.public_key()),
            not_before,
            not_after,
            // RFC 5280 includes both endpoints at second resolution.
            window: Window::at(not_before, not_after, at),
            ca: c
                .basic_constraints()
                .map_err(|_| Refusal::Malformed)?
                .is_some_and(|b| b.value.ca),
            key_usage_bits: c
                .key_usage()
                .map_err(|_| Refusal::Malformed)?
                .map(|u| u.value.flags),
            extended_usage: c
                .extended_key_usage()
                .map_err(|_| Refusal::Malformed)?
                .map(|e| {
                    let u = e.value;
                    ExtendedUsage {
                        any: u.any,
                        server_auth: u.server_auth,
                        client_auth: u.client_auth,
                        code_signing: u.code_signing,
                        email_protection: u.email_protection,
                        time_stamping: u.time_stamping,
                        ocsp_signing: u.ocsp_signing,
                        other_count: u.other.len(),
                    }
                }),
            alternative_names,
            self_signature_verified: c.subject().as_raw() == c.issuer().as_raw()
                && c.verify_signature(None).is_ok(),
            unsupported_critical_extension: c.extensions().iter().any(|e| {
                e.critical
                    && matches!(
                        e.parsed_extension(),
                        ParsedExtension::UnsupportedExtension { .. }
                    )
            }),
            matching_signers: Vec::new(),
            identical_spki: Vec::new(),
        });
        parsed.push(c);
    }
    for (i, c) in parsed.iter().enumerate() {
        for (j, other) in parsed.iter().enumerate() {
            if i == j {
                continue;
            }
            if c.public_key().raw == other.public_key().raw {
                certificates[i].identical_spki.push(j);
            }
            // Name equality alone never implies a signature. No issuer selection,
            // trust policy, CA authorization or hostname validation here.
            if c.issuer().as_raw() == other.subject().as_raw()
                && c.verify_signature(Some(other.public_key())).is_ok()
            {
                certificates[i].matching_signers.push(j);
            }
        }
    }
    Ok((
        Inventory {
            certificates,
            trust_evaluated: false,
            revocation_checked: false,
            unread_encrypted_safes: None,
        },
        parsed,
    ))
}

/// A DER certificate, PEM certificate inventory or public store inventory.
pub fn inspect(_guard: &MemoryGuard, input: &[u8], at: i64) -> Result<Inventory, Refusal> {
    inspect_input(input, at)
}

fn inspect_input(input: &[u8], at: i64) -> Result<Inventory, Refusal> {
    let (certificates, unread) = decode_inventory_source(input)?;
    let mut inventory = project_inventory(&certificates, at, unread.is_some())?;
    inventory.unread_encrypted_safes = unread;
    Ok(inventory)
}

fn project_inventory(
    certificates: &[Cow<'_, [u8]>],
    at: i64,
    allow_empty: bool,
) -> Result<Inventory, Refusal> {
    if certificates.is_empty() && allow_empty {
        Ok(Inventory {
            certificates: Vec::new(),
            trust_evaluated: false,
            revocation_checked: false,
            unread_encrypted_safes: None,
        })
    } else {
        project(certificates, at)
    }
}

type InventorySource<'a> = (Vec<Cow<'a, [u8]>>, Option<std::num::NonZeroU16>);

fn decode_inventory_source(input: &[u8]) -> Result<InventorySource<'_>, Refusal> {
    if java_keystore::has_magic(input) {
        java_keystore::certificates(input).map(|certificates| (certificates, None))
    } else if let Some((certificates, unread)) = der_format::pkcs12_inventory(input) {
        Ok((
            certificates.into_iter().map(Cow::Borrowed).collect(),
            std::num::NonZeroU16::new(unread),
        ))
    } else if let Some(certificates) = der_format::pkcs7_inventory(input) {
        Ok((certificates, None))
    } else if let Some(certificates) = der_format::openssl_trusted_inventory(input) {
        Ok((certificates, None))
    } else {
        decode_certificate_file(input, true).map(|certificates| (certificates, None))
    }
}

fn decode_comparable_source(input: &[u8]) -> Result<Vec<Cow<'_, [u8]>>, Refusal> {
    let (certificates, unread) = decode_inventory_source(input)?;
    if unread.is_some() {
        return Err(Refusal::InvalidProjection);
    }
    Ok(certificates)
}

fn decode_bundle(input: &[u8]) -> Result<Vec<Cow<'_, [u8]>>, Refusal> {
    if input.is_empty() || input.len() > MAX_BUNDLE {
        return Err(Refusal::Size);
    }
    if input.first() == Some(&0x30) {
        return Ok(vec![Cow::Borrowed(input)]);
    }
    let mut certificates = Vec::new();
    visit_pem_blocks(
        input,
        MAX_ITEMS,
        MAX_DER,
        der_format::pem_comment,
        |line| (line == CERTIFICATE_PEM_BEGIN).then_some((CERTIFICATE_PEM_END, ())),
        |(), bytes| {
            certificates.push(owned_pem_certificate(bytes)?);
            Ok(())
        },
    )?;
    Ok(certificates)
}

fn decode_certificate_file(input: &[u8], allow_pkcs8: bool) -> Result<Vec<Cow<'_, [u8]>>, Refusal> {
    if allow_pkcs8 && input.first() != Some(&0x30) {
        der_format::pem_inventory(input)
    } else {
        decode_bundle(input)
    }
}

fn owned_pem_certificate(mut bytes: Zeroizing<Vec<u8>>) -> Result<Cow<'static, [u8]>, Refusal> {
    // Validate the payload before releasing storage that is cleared on drop.
    parse(&bytes)?;
    Ok(Cow::Owned(std::mem::take(&mut *bytes)))
}

fn decode_pem_blocks(
    input: &[u8],
    begin: &str,
    end: &str,
    max_items: usize,
    max_der: usize,
) -> Result<Vec<Zeroizing<Vec<u8>>>, Refusal> {
    let mut items = Vec::new();
    visit_pem_blocks(
        input,
        max_items,
        max_der,
        |_| false,
        |line| (line == begin).then_some((end, ())),
        |(), bytes| {
            items.push(bytes);
            Ok(())
        },
    )?;
    Ok(items)
}

fn visit_pem_blocks<'a, T: Copy>(
    input: &[u8],
    max_items: usize,
    max_der: usize,
    is_comment: impl Fn(&str) -> bool,
    marker: impl Fn(&str) -> Option<(&'a str, T)>,
    mut visit: impl FnMut(T, Zeroizing<Vec<u8>>) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let text = std::str::from_utf8(input).map_err(|_| Refusal::Malformed)?;
    let max_encoded = max_der.div_ceil(3) * 4;
    let mut encoded = Zeroizing::new(Vec::new());
    encoded
        .try_reserve_exact(input.len().min(max_encoded))
        .map_err(|_| Refusal::ResourceLimit)?;
    let mut inside = None;
    let mut blocks = 0;
    for line in text.lines() {
        match (inside, line) {
            (None, "") => {}
            (None, line) if is_comment(line) => {}
            (None, line) => {
                let header = marker(line).ok_or(Refusal::Malformed)?;
                if blocks == max_items {
                    return Err(Refusal::Size);
                }
                inside = Some(header);
            }
            (Some((end, kind)), line) if line == end => {
                let encoding = data_encoding::BASE64;
                let length = encoding
                    .decode_len(encoded.len())
                    .map_err(|_| Refusal::Malformed)?;
                let mut decoded = zeroed_bytes(length)?;
                let length = encoding
                    .decode_mut(&encoded, &mut decoded)
                    .map_err(|_| Refusal::Malformed)?;
                if length == 0 || length > max_der {
                    return Err(Refusal::Size);
                }
                decoded.truncate(length);
                encoded.zeroize();
                visit(kind, decoded)?;
                blocks += 1;
                inside = None;
            }
            (Some(_), line) if !line.is_empty() && line.len() <= 76 && !line.starts_with('-') => {
                if encoded.len() + line.len() > max_encoded {
                    return Err(Refusal::Size);
                }
                encoded.extend_from_slice(line.as_bytes());
            }
            _ => return Err(Refusal::Malformed),
        }
    }
    if inside.is_some() {
        return Err(Refusal::Malformed);
    }
    Ok(())
}

/// A valid proof of possession in a DER request says nothing about issuance.
pub fn request_algorithm(_guard: &MemoryGuard, der: &[u8]) -> Result<Algorithm, Refusal> {
    Ok(algorithm(
        &verified_request(der)?
            .certification_request_info
            .subject_pki,
    ))
}

fn verified_request(der: &[u8]) -> Result<X509CertificationRequest<'_>, Refusal> {
    let csr = parse_request(der)?;
    csr.verify_signature()
        .map_err(|_| Refusal::UnverifiedRequest)?;
    Ok(csr)
}

fn parse_request(der: &[u8]) -> Result<X509CertificationRequest<'_>, Refusal> {
    if der.is_empty() || der.len() > MAX_DER {
        return Err(Refusal::Size);
    }
    let (tail, csr) = X509CertificationRequest::from_der(der).map_err(|_| Refusal::Malformed)?;
    let info = &csr.certification_request_info;
    if !tail.is_empty()
        || info.version != X509Version::V1
        || info.attributes().len() > 32
        || csr.signature_value.unused_bits != 0
    {
        return Err(Refusal::Malformed);
    }
    Ok(csr)
}
