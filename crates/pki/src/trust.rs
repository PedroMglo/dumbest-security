//! Offline TLS certificate validation under an explicit synthetic trust policy.
mod revocation;

use super::{
    decode_bundle, parse, project,
    projection::{check_references, split_context, MAX_CONTEXT},
    Certificate, Inventory, Refusal, Window, MAX_BUNDLE,
};
use ds_domain::{
    graph::ValidatedGraph,
    wire::record,
    x509::{
        instant, CertificateReferences, RevocationEvidence, VerifiedUsage, X509Snapshot,
        MAX_CRL_BUNDLE_BYTES,
    },
};
use ds_isolation::{MemoryGuard, PipeGuard};
use revocation::{parse_crls, read_crls, split_crls, Crls};
use rustls_pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use serde::{Deserialize, Deserializer, Serialize};
use std::{borrow::Cow, collections::BTreeSet, ptr, time::Duration};
use webpki::{
    anchor_from_trusted_cert, EndEntityCert, Error, ExpirationPolicy, RevocationCheckDepth,
    RevocationOptionsBuilder, UnknownStatusPolicy, ALL_VERIFICATION_ALGS,
};
use x509_parser::{
    extensions::{GeneralName, KeyUsage, ParsedExtension},
    x509::X509Version,
};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum PathValidation {
    Verified { path: Vec<usize> },
    AnchorRejected,
    PathRejected,
    NameMismatch,
    Revoked,
    RevocationUnavailable,
}

#[derive(Serialize)]
pub struct CertificateVerification {
    pub observed_at: String,
    pub leaf: usize,
    pub revocation_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<VerifiedUsage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_references: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_evidence: Option<RevocationEvidence>,
    #[serde(flatten)]
    pub validation: PathValidation,
}

pub struct CertificateInspection {
    pub report: CertificateVerification,
    pub graph: Option<ValidatedGraph>,
    pub snapshot: Option<X509Snapshot>,
}

pub const MAX_RECORDED_POLICY_HEADER_BYTES: usize = MAX_CONTEXT + 1;
pub const MAX_RECORDED_POLICY_BYTES: usize =
    MAX_RECORDED_POLICY_HEADER_BYTES + MAX_CRL_BUNDLE_BYTES;

pub(super) enum CertificateInput<'a> {
    Bundle(&'a [u8]),
    Recorded {
        certificates: Vec<Cow<'a, [u8]>>,
        crls: &'a [u8],
    },
    RecordedCrls {
        certificates: Vec<Cow<'a, [u8]>>,
        crls: &'a [Cow<'a, [u8]>],
    },
}

pub use {
    CertificateInspection as ServerInspection, CertificateVerification as ServerVerification,
    PathValidation as ServerValidation,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema_version: u8,
    leaf: usize,
    anchors: Vec<usize>,
    #[serde(default, deserialize_with = "decode_present")]
    server_name: Option<String>,
    #[serde(default, deserialize_with = "decode_present")]
    client_uri: Option<String>,
    #[serde(default, deserialize_with = "decode_present")]
    crl_sizes: Option<Vec<usize>>,
    #[serde(default, deserialize_with = "decode_references")]
    references: Option<CertificateReferences>,
}

fn decode_references<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<CertificateReferences>, D::Error> {
    record(d).map(Some)
}

fn decode_present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

enum Purpose<'a> {
    Server(ServerName<'a>),
    ClientUri(&'a str),
}

impl Purpose<'_> {
    fn usage(&self) -> Option<VerifiedUsage> {
        match self {
            Self::Server(_) => None,
            Self::ClientUri(_) => Some(VerifiedUsage::TlsClientUri),
        }
    }
}

fn valid_workload_uri(uri: &str) -> bool {
    let Some((domain, path)) = uri
        .strip_prefix("spiffe://")
        .and_then(|id| id.split_once('/'))
    else {
        return false;
    };
    uri.len() <= 512
        && !domain.ends_with('.')
        && !domain.bytes().any(|byte| byte.is_ascii_uppercase())
        && DnsName::try_from(domain).is_ok()
        && path.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        })
}

pub fn inspect_synthetic_server(
    _guard: &MemoryGuard,
    header: &[u8],
    bytes: &[u8],
    observed: i64,
) -> Result<ServerInspection, Refusal> {
    inspect_certificate(header, CertificateInput::Bundle(bytes), observed, false)
}

pub fn inspect_synthetic_server_pipe(
    guard: PipeGuard<'_>,
    observed: i64,
) -> Option<ServerInspection> {
    inspect_pipe(guard, observed, false)
}

pub fn inspect_synthetic_certificate_pipe(
    guard: PipeGuard<'_>,
    observed: i64,
) -> Option<CertificateInspection> {
    inspect_pipe(guard, observed, true)
}

fn inspect_pipe(
    guard: PipeGuard<'_>,
    observed: i64,
    allow_client: bool,
) -> Option<CertificateInspection> {
    let message = guard.read(MAX_RECORDED_POLICY_BYTES + MAX_BUNDLE)?;
    let (header, bytes) = split_context(&message)?;
    inspect_certificate(
        header,
        CertificateInput::Bundle(bytes),
        observed,
        allow_client,
    )
    .ok()
}

pub(super) fn inspect_certificate(
    header: &[u8],
    input: CertificateInput<'_>,
    observed: i64,
    allow_client: bool,
) -> Result<CertificateInspection, Refusal> {
    if header.len() > MAX_CONTEXT {
        return Err(Refusal::Size);
    }
    if header.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Refusal::Malformed);
    }
    let req: Request = serde_json::from_slice(header).map_err(|_| Refusal::Malformed)?;
    if req.anchors.is_empty()
        || (req.schema_version <= 3 && req.references.is_some())
        || (req.schema_version == 4 && req.references.is_none())
        || ((req.schema_version == 6) != matches!(input, CertificateInput::RecordedCrls { .. }))
    {
        return Err(Refusal::Malformed);
    }
    let purpose = match (
        req.schema_version,
        req.server_name.as_deref(),
        req.client_uri.as_deref(),
        req.crl_sizes.as_ref(),
    ) {
        (1 | 6, Some(name), None, None)
        | (2 | 5, Some(name), None, Some(_))
        | (4, Some(name), None, _)
            if name.len() <= 253 =>
        {
            Purpose::Server(ServerName::try_from(name).map_err(|_| Refusal::Malformed)?)
        }
        (3 | 4, None, Some(uri), _) if allow_client && valid_workload_uri(uri) => {
            Purpose::ClientUri(uri)
        }
        (5, None, Some(uri), Some(_)) if allow_client && valid_workload_uri(uri) => {
            Purpose::ClientUri(uri)
        }
        (6, None, Some(uri), None) if allow_client && valid_workload_uri(uri) => {
            Purpose::ClientUri(uri)
        }
        _ => return Err(Refusal::Malformed),
    };
    let (certificates, crls) = match input {
        CertificateInput::Bundle(bytes) => {
            let (bytes, crls) = match req.crl_sizes.as_deref() {
                Some(sizes) => {
                    let (certificates, crls) = split_crls(bytes, sizes, observed)?;
                    (certificates, Some(crls))
                }
                None => (bytes, None),
            };
            (decode_bundle(bytes)?, crls)
        }
        CertificateInput::Recorded { certificates, crls } => {
            let lists = match req.crl_sizes.as_deref() {
                Some(sizes) => Some(read_crls(crls, sizes, observed)?),
                None if crls.is_empty() => None,
                _ => return Err(Refusal::Malformed),
            };
            (certificates, lists)
        }
        CertificateInput::RecordedCrls { certificates, crls } => (
            certificates,
            Some(parse_crls(crls.iter().map(|der| der.as_ref()), observed)?),
        ),
    };
    let time = UnixTime::since_unix_epoch(Duration::from_secs(
        u64::try_from(observed).map_err(|_| Refusal::InvalidProjection)?,
    ));
    let observed_at = instant(observed).ok_or(Refusal::InvalidProjection)?;
    if let Some(references) = &req.references {
        check_references(references, certificates.len())?;
    }
    let inventory = project(&certificates, observed)?;
    let validation = verify_path(
        &certificates,
        &inventory,
        &req,
        &purpose,
        time,
        crls.as_ref(),
    )?;
    let revocation_checked = crls.is_some()
        && matches!(
            validation,
            PathValidation::Verified { .. } | PathValidation::Revoked
        );
    let evidence = if let Some(crls) = crls
        .as_ref()
        .filter(|_| matches!(req.schema_version, 5 | 6))
    {
        match &validation {
            PathValidation::Verified { path } => Some(
                crls.path_evidence(&certificates, path, purpose.usage(), false)
                    .ok_or(Refusal::InvalidProjection)?,
            ),
            PathValidation::Revoked => {
                // This path is used only to attribute a refusal. It cannot become
                // a verified result. Check the complete signed evidence on it.
                match verify_path(&certificates, &inventory, &req, &purpose, time, None)? {
                    PathValidation::Verified { path } => crls
                        .path_evidence(&certificates, &path, purpose.usage(), true)
                        .filter(|evidence| {
                            evidence
                                .checks
                                .iter()
                                .any(|check| check.revoked_at.is_some())
                        }),
                    _ => None,
                }
            }
            _ => None,
        }
    } else {
        None
    };
    let snapshot = match &validation {
        PathValidation::Verified { path } => Some(
            X509Snapshot::new(observed, inventory.certificates)
                .and_then(|report| match purpose.usage() {
                    None => report.with_verified_path(path.clone(), revocation_checked),
                    Some(VerifiedUsage::TlsClientUri) => {
                        report.with_verified_client_path(path.clone(), revocation_checked)
                    }
                })
                .and_then(|report| match req.references {
                    Some(references) => report.with_verified_references(references),
                    None => Some(report),
                })
                .ok_or(Refusal::InvalidProjection)?,
        ),
        PathValidation::Revoked if evidence.is_some() => Some(
            X509Snapshot::new(observed, inventory.certificates)
                .and_then(|report| match req.references {
                    Some(references) => {
                        report.with_references(references.stores, references.deployments)
                    }
                    None => Some(report),
                })
                .ok_or(Refusal::InvalidProjection)?,
        ),
        _ => None,
    };
    let snapshot = match (snapshot, &evidence) {
        (Some(snapshot), Some(evidence)) => Some(
            snapshot
                .with_revocation_evidence(evidence.clone())
                .ok_or(Refusal::InvalidProjection)?,
        ),
        (snapshot, _) => snapshot,
    };
    let graph = snapshot
        .as_ref()
        .filter(|_| matches!(validation, PathValidation::Verified { .. }))
        .map(|report| report.graph().ok_or(Refusal::InvalidProjection))
        .transpose()?;
    let declared_references = snapshot
        .as_ref()
        .and_then(X509Snapshot::references)
        .map(CertificateReferences::count);
    Ok(CertificateInspection {
        report: CertificateVerification {
            observed_at,
            leaf: req.leaf,
            revocation_checked,
            usage: purpose.usage(),
            declared_references,
            revocation_evidence: evidence,
            validation,
        },
        graph,
        snapshot,
    })
}

fn signing_ca(certificate: &Certificate) -> bool {
    certificate.ca
        && certificate
            .key_usage_bits
            .is_none_or(|flags| KeyUsage { flags }.key_cert_sign())
}

fn usable_anchor(der: &[u8], certificate: &Certificate) -> Result<bool, Refusal> {
    if certificate.window != Window::Within
        || !certificate.self_signature_verified
        || !signing_ca(certificate)
    {
        return Ok(false);
    }
    // The path verifier keeps anchor name constraints. Refuse policy encoded
    // only in the root certificate that it would otherwise leave unenforced.
    let root = parse(der)?;
    let constrained_depth = root
        .basic_constraints()
        .map_err(|_| Refusal::Malformed)?
        .is_some_and(|constraints| constraints.value.path_len_constraint.is_some());
    let extended_usage = root
        .extended_key_usage()
        .map_err(|_| Refusal::Malformed)?
        .is_some();
    let unsupported_critical = root.extensions().iter().any(|extension| {
        extension.critical
            && !matches!(
                extension.parsed_extension(),
                ParsedExtension::BasicConstraints(_)
                    | ParsedExtension::KeyUsage(_)
                    | ParsedExtension::NameConstraints(_)
            )
    });
    Ok(root.version() == X509Version::V3
        && !constrained_depth
        && !extended_usage
        && !unsupported_critical)
}

fn verify_path(
    der: &[Cow<'_, [u8]>],
    inventory: &Inventory,
    req: &Request,
    purpose: &Purpose<'_>,
    time: UnixTime,
    crls: Option<&Crls<'_>>,
) -> Result<PathValidation, Refusal> {
    let leaf_info = inventory
        .certificates
        .get(req.leaf)
        .ok_or(Refusal::InvalidProjection)?;
    let selected: BTreeSet<_> = req.anchors.iter().copied().collect();
    if selected.len() != req.anchors.len() {
        return Err(Refusal::Duplicate);
    }
    if selected.contains(&req.leaf) || selected.iter().any(|&index| index >= der.len()) {
        return Err(Refusal::InvalidProjection);
    }
    let roots: Vec<_> = selected
        .iter()
        .map(|&index| CertificateDer::from(der[index].as_ref()))
        .collect();
    let mut anchors = Vec::with_capacity(roots.len());
    for (root, &index) in roots.iter().zip(&selected) {
        let certificate = &inventory.certificates[index];
        // WebPKI does not retain a trust anchor's key usage.
        if !usable_anchor(root.as_ref(), certificate)?
            || (crls.is_some()
                && certificate
                    .key_usage_bits
                    .is_some_and(|flags| !KeyUsage { flags }.crl_sign()))
        {
            return Ok(PathValidation::AnchorRejected);
        }
        let Ok(anchor) = anchor_from_trusted_cert(root) else {
            return Ok(PathValidation::AnchorRejected);
        };
        anchors.push(anchor);
    }
    if leaf_info
        .key_usage_bits
        .is_some_and(|flags| !KeyUsage { flags }.digital_signature())
    {
        return Ok(PathValidation::PathRejected);
    }
    let usage = match purpose {
        Purpose::Server(_) => webpki::KeyUsage::server_auth(),
        Purpose::ClientUri(_) => {
            if leaf_info.ca
                || !leaf_info
                    .extended_usage
                    .as_ref()
                    .is_some_and(|usage| usage.client_auth)
            {
                return Ok(PathValidation::PathRejected);
            }
            webpki::KeyUsage::client_auth()
        }
    };
    let leaf_der = CertificateDer::from(der[req.leaf].as_ref());
    let Ok(leaf) = EndEntityCert::try_from(&leaf_der) else {
        return Ok(PathValidation::PathRejected);
    };
    let intermediates: Vec<_> = der
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            *index != req.leaf
                && !selected.contains(index)
                && signing_ca(&inventory.certificates[*index])
        })
        .map(|(_, certificate)| CertificateDer::from(certificate.as_ref()))
        .collect();
    if crls.is_some_and(|crls| !crls.current) {
        return Ok(PathValidation::RevocationUnavailable);
    }
    let lists: Option<Vec<_>> = crls.map(|crls| crls.lists.iter().collect());
    let revocation = lists
        .as_deref()
        .map(|lists| {
            RevocationOptionsBuilder::new(lists)
                .map(|builder| {
                    builder
                        .with_depth(RevocationCheckDepth::Chain)
                        .with_status_policy(UnknownStatusPolicy::Deny)
                        .with_expiration_policy(ExpirationPolicy::Enforce)
                        .build()
                })
                .map_err(|_| Refusal::InvalidProjection)
        })
        .transpose()?;
    let verified = match leaf.verify_for_usage(
        ALL_VERIFICATION_ALGS,
        &anchors,
        &intermediates,
        time,
        usage,
        revocation,
        None,
    ) {
        Ok(path) => path,
        Err(Error::CertRevoked) => return Ok(PathValidation::Revoked),
        Err(
            Error::UnknownRevocationStatus
            | Error::CrlExpired { .. }
            | Error::InvalidCrlSignatureForPublicKey
            | Error::IssuerNotCrlSigner
            | Error::UnsupportedCrlSignatureAlgorithmContext(_)
            | Error::UnsupportedCrlSignatureAlgorithmForPublicKeyContext(_),
        ) => {
            return Ok(PathValidation::RevocationUnavailable);
        }
        Err(_) => return Ok(PathValidation::PathRejected),
    };
    match purpose {
        Purpose::Server(name) => match leaf.verify_is_valid_for_subject_name(name) {
            Ok(()) => (),
            Err(Error::CertNotValidForName(_)) => return Ok(PathValidation::NameMismatch),
            Err(_) => return Ok(PathValidation::PathRejected),
        },
        Purpose::ClientUri(uri) => {
            let parsed = parse(leaf_der.as_ref())?;
            let san = match parsed.subject_alternative_name() {
                Ok(Some(san)) => san,
                Ok(None) => return Ok(PathValidation::NameMismatch),
                Err(_) => return Ok(PathValidation::PathRejected),
            };
            let mut presented = san
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::URI(uri) => Some(*uri),
                    _ => None,
                });
            if presented.next() != Some(*uri) || presented.next().is_some() {
                return Ok(PathValidation::NameMismatch);
            }
        }
    }
    let anchor = anchors
        .iter()
        .zip(&selected)
        .find_map(|(anchor, &index)| ptr::eq(anchor, verified.anchor()).then_some(index))
        .ok_or(Refusal::InvalidProjection)?;
    let mut path = vec![req.leaf];
    for cert in verified.intermediate_certificates() {
        let certificate = cert.der();
        let index = der
            .iter()
            .position(|bytes| bytes.as_ref() == certificate.as_ref())
            .ok_or(Refusal::InvalidProjection)?;
        path.push(index);
    }
    path.push(anchor);
    Ok(PathValidation::Verified { path })
}
