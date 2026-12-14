#![forbid(unsafe_code)]
//! Public X.509 evidence in an already sealed computation worker.
//! The caller supplies both the bytes and evaluation time. No trust store,
//! network, locator, raw names, serials, public keys or fingerprints in output.
mod projection;
use ds_isolation::MemoryGuard;
pub use projection::{
    inspect_synthetic_context, inspect_synthetic_context_pipe, inspect_synthetic_graph,
    inspect_synthetic_pipe,
};
use serde::Serialize;
use x509_parser::{
    certification_request::X509CertificationRequest,
    oid_registry::{OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS1_RSAENCRYPTION, OID_SIG_ED25519},
    prelude::*,
};

pub const MAX_ITEMS: usize = 12;
pub const MAX_DER: usize = 16 * 1024;
pub const MAX_BUNDLE: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Size,
    Malformed,
    Duplicate,
    UnverifiedRequest,
    InvalidProjection,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    Rsa,
    Ec,
    Ed25519,
    Other,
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

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Window {
    Future,
    Within,
    Expired,
}

#[derive(Debug, Serialize)]
pub struct ExtendedUsage {
    pub any: bool,
    pub server_auth: bool,
    pub client_auth: bool,
    pub code_signing: bool,
    pub email_protection: bool,
    pub time_stamping: bool,
    pub ocsp_signing: bool,
    pub other_count: usize,
}

#[derive(Debug, Serialize)]
pub struct Certificate {
    pub extended_usage: Option<ExtendedUsage>,
    pub key_algorithm: Algorithm,
    pub not_before: i64,
    pub not_after: i64,
    pub window: Window,
    pub ca: bool,
    pub key_usage_bits: Option<u16>,
    pub alternative_names: usize,
    pub self_signature_verified: bool,
    pub unsupported_critical_extension: bool,
    /// Zero-based bundle positions. Multiple matches remain ambiguous.
    pub matching_signers: Vec<usize>,
    pub identical_spki: Vec<usize>,
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    pub certificates: Vec<Certificate>,
    pub trust_evaluated: bool,
    pub revocation_checked: bool,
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

fn project(der: &[&[u8]], at: i64) -> Result<Inventory, Refusal> {
    if der.is_empty()
        || der.len() > MAX_ITEMS
        || der.iter().map(|d| d.len()).sum::<usize>() > MAX_BUNDLE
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
            window: if at < not_before {
                Window::Future
            } else if at > not_after {
                Window::Expired
            } else {
                Window::Within
            },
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
    Ok(Inventory {
        certificates,
        trust_evaluated: false,
        revocation_checked: false,
    })
}

/// Single DER certificate or strict certificate-only PEM bundle.
pub fn inspect(_guard: &MemoryGuard, input: &[u8], at: i64) -> Result<Inventory, Refusal> {
    inspect_input(input, at)
}

fn inspect_input(input: &[u8], at: i64) -> Result<Inventory, Refusal> {
    if input.is_empty() || input.len() > MAX_BUNDLE {
        return Err(Refusal::Size);
    }
    if input.first() == Some(&0x30) {
        return project(&[input], at);
    }
    let text = std::str::from_utf8(input).map_err(|_| Refusal::Malformed)?;
    let mut items = Vec::new();
    let mut encoded = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        match (inside, line) {
            (false, "") => {}
            (false, "-----BEGIN CERTIFICATE-----") => {
                if items.len() == MAX_ITEMS {
                    return Err(Refusal::Size);
                }
                inside = true;
            }
            (true, "-----END CERTIFICATE-----") => {
                let d = data_encoding::BASE64
                    .decode(&encoded)
                    .map_err(|_| Refusal::Malformed)?;
                if d.is_empty() || d.len() > MAX_DER {
                    return Err(Refusal::Size);
                }
                items.push(d);
                encoded.clear();
                inside = false;
            }
            (true, line) if !line.is_empty() && line.len() <= 76 && !line.starts_with('-') => {
                encoded.extend_from_slice(line.as_bytes());
                if encoded.len() > MAX_DER.div_ceil(3) * 4 {
                    return Err(Refusal::Size);
                }
            }
            _ => return Err(Refusal::Malformed),
        }
    }
    if inside {
        return Err(Refusal::Malformed);
    }
    project(&items.iter().map(Vec::as_slice).collect::<Vec<_>>(), at)
}

/// A valid proof of possession in a DER request says nothing about issuance.
pub fn request_algorithm(_guard: &MemoryGuard, der: &[u8]) -> Result<Algorithm, Refusal> {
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
    csr.verify_signature()
        .map_err(|_| Refusal::UnverifiedRequest)?;
    Ok(algorithm(&info.subject_pki))
}
