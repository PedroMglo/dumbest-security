//! Redacted observations from synthetic public certificate bundles.
pub mod apache_tls;
pub mod comparison;
pub mod java_tls;
pub mod nginx_tls;
pub mod postgres_tls;
mod projection;
pub mod request;
mod revocation;
mod sources;
pub mod systemd;
mod tls_configuration;
mod tls_crl;
pub mod tls_key_history;
pub mod workloads;

pub use revocation::comparison as revocation_comparison;
pub use revocation::{CrlCheck, RevocationEvidence, RevocationReport};
pub use sources::{
    recorded_crl_sizes_fit, BundlePage, CertificateFile, CertificatePosition,
    RecordedCertificateSources,
};
pub use tls_configuration::{
    DeclaredTlsKeyFile, TlsFileTarget, TlsKeyDeclarationChange, TlsKeyDeclarationCounts,
    TlsKeyRole, WorkloadRequest as TlsWorkloadRequest, WORKLOAD_REQUEST_BYTES,
};

use crate::{
    wire::{record, records, Object},
    RunId,
};
use chrono::{DateTime, Datelike, SecondsFormat};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::num::NonZeroU16;

pub const MAX_ITEMS: usize = 12;
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024;
pub const MAX_PEM_BUNDLE_BYTES: usize = 1024 * 1024;
pub const MAX_PEM_BUNDLE_CERTIFICATES: u16 = 512;
pub const MAX_CRL_BYTES: usize = 16 * 1024;
pub const MAX_CRL_BUNDLE_BYTES: usize = 64 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 8192;
pub const X509_PAGE_SIZE: usize = 100;
const RECORDED_CRL_BUNDLE_VERSION: u8 = 10;
const RECORDED_PEM_BUNDLE_PAGE_VERSION: u8 = 11;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    Rsa,
    Ec,
    Ed25519,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Window {
    Future,
    Within,
    Expired,
}

impl Window {
    pub fn at(not_before: i64, not_after: i64, observed: i64) -> Self {
        if observed < not_before {
            Self::Future
        } else if observed > not_after {
            Self::Expired
        } else {
            Self::Within
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateValidity {
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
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

fn optional_usage<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ExtendedUsage>, D::Error> {
    Option::<Object<ExtendedUsage>>::deserialize(d).map(|value| value.map(|Object(usage)| usage))
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    #[serde(deserialize_with = "optional_usage")]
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
    /// Bundle positions. Multiple candidate signers can be valid.
    pub matching_signers: Vec<usize>,
    pub identical_spki: Vec<usize>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateReferences {
    pub stores: Vec<(u16, u8)>,
    pub deployments: Vec<(u16, u8)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceError {
    Empty,
    Limit,
    InvalidPosition,
    Duplicate,
}

impl CertificateReferences {
    pub fn count(&self) -> usize {
        self.stores.len() + self.deployments.len()
    }

    pub fn validate(&self, certificates: usize) -> Result<(), ReferenceError> {
        match self.count() {
            0 => return Err(ReferenceError::Empty),
            1..=64 => (),
            _ => return Err(ReferenceError::Limit),
        }
        for entries in [&self.stores, &self.deployments] {
            let mut seen = BTreeSet::new();
            for &(slot, position) in entries {
                if slot == 0 || usize::from(position) >= certificates {
                    return Err(ReferenceError::InvalidPosition);
                }
                if !seen.insert((slot, position)) {
                    return Err(ReferenceError::Duplicate);
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPath {
    pub path: Vec<usize>,
    pub revocation_checked: bool,
    #[serde(
        default,
        deserialize_with = "decode_verified_usage",
        skip_serializing_if = "Option::is_none"
    )]
    pub usage: Option<VerifiedUsage>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedUsage {
    TlsClientUri,
}

fn decode_verified_usage<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<VerifiedUsage>, D::Error> {
    VerifiedUsage::deserialize(d).map(Some)
}

fn optional_record<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    record(d).map(Some)
}

fn decode_crl_files<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u32>>, D::Error> {
    Vec::deserialize(d).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum Pkcs12Coverage {
    Standalone {
        unread_encrypted_safes: NonZeroU16,
    },
    Recorded {
        #[serde(deserialize_with = "records")]
        files: Vec<Pkcs12FileCoverage>,
    },
}

impl Pkcs12Coverage {
    pub fn unread_encrypted_safes_at(&self, ordinal: u32) -> Option<NonZeroU16> {
        let Self::Recorded { files } = self else {
            return None;
        };
        files
            .iter()
            .find(|file| file.ordinal == ordinal)
            .map(|file| file.unread_encrypted_safes)
    }

    fn total_unread_encrypted_safes(&self) -> u32 {
        match self {
            Self::Standalone {
                unread_encrypted_safes,
            } => unread_encrypted_safes.get().into(),
            Self::Recorded { files } => files
                .iter()
                .map(|file| u32::from(file.unread_encrypted_safes.get()))
                .sum(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pkcs12FileCoverage {
    pub ordinal: u32,
    pub unread_encrypted_safes: NonZeroU16,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct X509Snapshot {
    schema_version: u8,
    observed_at: i64,
    #[serde(deserialize_with = "records")]
    certificates: Vec<Certificate>,
    #[serde(
        default,
        deserialize_with = "optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    references: Option<CertificateReferences>,
    #[serde(
        default,
        deserialize_with = "optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    verified_path: Option<VerifiedPath>,
    #[serde(
        default,
        deserialize_with = "optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    revocation_evidence: Option<RevocationEvidence>,
    #[serde(
        default,
        deserialize_with = "optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    recorded_sources: Option<RecordedCertificateSources>,
    #[serde(
        default,
        deserialize_with = "decode_crl_files",
        skip_serializing_if = "Option::is_none"
    )]
    recorded_crl_files: Option<Vec<u32>>,
    #[serde(
        default,
        deserialize_with = "optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    java_tls_stores: Option<java_tls::JavaTlsStores>,
    #[serde(
        default,
        deserialize_with = "optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pkcs12_coverage: Option<Pkcs12Coverage>,
}

pub fn instant(seconds: i64) -> Option<String> {
    DateTime::from_timestamp(seconds, 0)
        .filter(|t| (1..=9999).contains(&t.year()))
        .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true))
}

impl X509Snapshot {
    pub fn new(observed_at: i64, certificates: Vec<Certificate>) -> Option<Self> {
        let report = Self::inventory(observed_at, certificates);
        report.validate()?;
        Some(report)
    }

    fn inventory(observed_at: i64, certificates: Vec<Certificate>) -> Self {
        Self {
            schema_version: 1,
            observed_at,
            certificates,
            references: None,
            verified_path: None,
            revocation_evidence: None,
            recorded_sources: None,
            recorded_crl_files: None,
            java_tls_stores: None,
            pkcs12_coverage: None,
        }
    }

    pub fn new_partial_pkcs12_inventory(
        observed_at: i64,
        certificates: Vec<Certificate>,
        coverage: Pkcs12Coverage,
        sources: Option<RecordedCertificateSources>,
    ) -> Option<Self> {
        let mut report = Self::inventory(observed_at, certificates);
        report.schema_version = 9;
        report.recorded_sources = sources;
        report.pkcs12_coverage = Some(coverage);
        report.validate()?;
        Some(report)
    }

    pub fn pkcs12_coverage(&self) -> Option<&Pkcs12Coverage> {
        self.pkcs12_coverage.as_ref()
    }

    pub fn with_references(
        mut self,
        stores: Vec<(u16, u8)>,
        deployments: Vec<(u16, u8)>,
    ) -> Option<Self> {
        if self.verified_path.is_some() {
            return None;
        }
        self.references = Some(CertificateReferences {
            stores,
            deployments,
        });
        self.validate()?;
        Some(self)
    }

    /// Record explicit declarations alongside a path verified in the same bundle.
    pub fn with_verified_references(mut self, references: CertificateReferences) -> Option<Self> {
        if self.verified_path.is_none() || self.references.is_some() {
            return None;
        }
        self.schema_version = 3;
        self.references = Some(references);
        self.validate()?;
        Some(self)
    }

    pub fn with_verified_path(self, path: Vec<usize>, revocation_checked: bool) -> Option<Self> {
        self.record_verified_path(VerifiedPath {
            path,
            revocation_checked,
            usage: None,
        })
    }

    pub fn with_verified_client_path(
        mut self,
        path: Vec<usize>,
        revocation_checked: bool,
    ) -> Option<Self> {
        self.schema_version = 2;
        self.record_verified_path(VerifiedPath {
            path,
            revocation_checked,
            usage: Some(VerifiedUsage::TlsClientUri),
        })
    }

    fn record_verified_path(mut self, verified: VerifiedPath) -> Option<Self> {
        if self.references.is_some() {
            return None;
        }
        self.verified_path = Some(verified);
        self.validate()?;
        Some(self)
    }

    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    pub fn verified_path(&self) -> Option<&VerifiedPath> {
        self.verified_path.as_ref()
    }

    pub fn references(&self) -> Option<&CertificateReferences> {
        self.references.as_ref()
    }

    fn validate(&self) -> Option<()> {
        let count = self.certificates.len();
        let gaps = match (&self.pkcs12_coverage, &self.recorded_sources) {
            (None, _) | (Some(Pkcs12Coverage::Standalone { .. }), None) => &[][..],
            (Some(Pkcs12Coverage::Recorded { files }), Some(sources)) => {
                if !(1..=MAX_ITEMS).contains(&files.len())
                    || files
                        .windows(2)
                        .any(|pair| pair[0].ordinal >= pair[1].ordinal)
                    || files
                        .iter()
                        .any(|gap| !sources.files.iter().any(|file| file.ordinal == gap.ordinal))
                {
                    return None;
                }
                files
            }
            _ => return None,
        };
        let version = match (
            &self.references,
            &self.verified_path,
            &self.revocation_evidence,
            &self.recorded_sources,
        ) {
            (None, None, None, Some(sources)) => {
                if sources.bundle_page.is_some() {
                    if self.java_tls_stores.is_some() || self.pkcs12_coverage.is_some() {
                        return None;
                    }
                    sources.validate_bundle_page(self.observed_at, count)?;
                    RECORDED_PEM_BUNDLE_PAGE_VERSION
                } else {
                    sources.validate_with_gaps(self.observed_at, count, gaps)?;
                    if let Some(java) = &self.java_tls_stores {
                        java.validate(sources, gaps)?;
                        8
                    } else {
                        5
                    }
                }
            }
            (_, _, Some(evidence), Some(sources)) if self.recorded_crl_files.is_some() => {
                sources.validate(self.observed_at, count)?;
                let files = self.recorded_crl_files()?;
                sources.validate_crl_files(files, evidence)?;
                if files.windows(2).any(|pair| pair[0] == pair[1]) {
                    RECORDED_CRL_BUNDLE_VERSION
                } else {
                    7
                }
            }
            (_, Some(_), _, Some(sources)) | (_, _, Some(_), Some(sources)) => {
                sources.validate(self.observed_at, count)?;
                6
            }
            (_, _, _, Some(_)) => return None,
            (_, _, Some(_), None) => 4,
            (Some(_), Some(_), None, None) => 3,
            (
                _,
                Some(VerifiedPath {
                    usage: Some(VerifiedUsage::TlsClientUri),
                    ..
                }),
                None,
                None,
            ) => 2,
            _ => 1,
        };
        let wire_version = if self.pkcs12_coverage.is_some() {
            if self.verified_path.is_some()
                || self.revocation_evidence.is_some()
                || !matches!(version, 1 | 5 | 8)
            {
                return None;
            }
            9
        } else {
            version
        };
        if self.schema_version != wire_version
            || (self.recorded_crl_files.is_some()
                && !matches!(version, 7 | RECORDED_CRL_BUNDLE_VERSION))
            || (self.java_tls_stores.is_some() && version != 8)
            || count > MAX_ITEMS
            || (count == 0 && self.pkcs12_coverage.is_none())
        {
            return None;
        }
        instant(self.observed_at)?;
        for (index, certificate) in self.certificates.iter().enumerate() {
            let valid_positions = |positions: &[usize]| {
                positions
                    .iter()
                    .all(|&position| position < count && position != index)
                    && positions.windows(2).all(|pair| pair[0] < pair[1])
            };
            instant(certificate.not_before)?;
            instant(certificate.not_after.checked_add(1)?)?;
            if certificate.not_before > certificate.not_after
                || certificate.window
                    != Window::at(
                        certificate.not_before,
                        certificate.not_after,
                        self.observed_at,
                    )
                || certificate.alternative_names > 128
                || certificate
                    .extended_usage
                    .as_ref()
                    .is_some_and(|usage| usage.other_count > 8192)
                || !valid_positions(&certificate.matching_signers)
                || !valid_positions(&certificate.identical_spki)
            {
                return None;
            }
        }
        for (index, certificate) in self.certificates.iter().enumerate() {
            for &peer in &certificate.identical_spki {
                let equivalent = &self.certificates[peer];
                if equivalent.key_algorithm != certificate.key_algorithm
                    || equivalent.identical_spki.len() != certificate.identical_spki.len()
                    || !equivalent.identical_spki.contains(&index)
                    || certificate
                        .identical_spki
                        .iter()
                        .any(|other| *other != peer && !equivalent.identical_spki.contains(other))
                {
                    return None;
                }
            }
        }
        if let Some(references) = &self.references {
            references.validate(count).ok()?;
        }
        if let Some(verified) = &self.verified_path {
            self.validate_path(&verified.path, verified.revocation_checked, verified.usage)?;
        }
        if let Some(evidence) = &self.revocation_evidence {
            evidence.validate(self)?;
        }
        Some(())
    }

    fn validate_path(
        &self,
        path: &[usize],
        revocation_checked: bool,
        usage: Option<VerifiedUsage>,
    ) -> Option<()> {
        const DIGITAL_SIGNATURE: u16 = 1;
        const KEY_CERT_SIGN: u16 = 1 << 5;
        const CRL_SIGN: u16 = 1 << 6;
        if !(2..=self.certificates.len()).contains(&path.len()) || self.observed_at < 0 {
            return None;
        }
        let mut distinct = BTreeSet::new();
        for (step, &index) in path.iter().enumerate() {
            let certificate = self.certificates.get(index)?;
            let required_usage = if step == 0 {
                DIGITAL_SIGNATURE
            } else {
                KEY_CERT_SIGN
            };
            if !distinct.insert(index)
                || certificate.window != Window::Within
                || (step != 0 && !certificate.ca)
                || certificate
                    .key_usage_bits
                    .is_some_and(|usage| usage & required_usage == 0)
            {
                return None;
            }
            if usage == Some(VerifiedUsage::TlsClientUri) {
                let client_auth = certificate
                    .extended_usage
                    .as_ref()
                    .map(|usage| usage.client_auth);
                let usable = if step == 0 {
                    !certificate.ca
                        && certificate.alternative_names > 0
                        && client_auth == Some(true)
                } else {
                    client_auth != Some(false)
                };
                if !usable {
                    return None;
                }
            }
        }
        let anchor = &self.certificates[*path.last()?];
        (anchor.self_signature_verified
            && (usage.is_none() || anchor.extended_usage.is_none())
            && (!revocation_checked
                || anchor
                    .key_usage_bits
                    .is_none_or(|usage| usage & CRL_SIGN != 0)))
        .then_some(())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return None;
        }
        let Object(report) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        report.validate()?;
        Some(report)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_SNAPSHOT_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let report = Self::decode(bytes)?;
        (report.encode()? == bytes).then_some(report)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<X509RunSummary> {
        let report = Self::decode_stored(bytes)?;
        Some(X509RunSummary {
            run: run.as_str().into(),
            observed_at: instant(report.observed_at)?,
            snapshot_version: report.schema_version,
            certificates: report.certificates.len(),
            unread_encrypted_safes: report
                .pkcs12_coverage()
                .map(Pkcs12Coverage::total_unread_encrypted_safes),
            candidate_signatures: report
                .certificates
                .iter()
                .map(|cert| cert.matching_signers.len())
                .sum(),
            declared_references: report
                .references
                .as_ref()
                .map_or(0, CertificateReferences::count),
            verified_path_length: report.verified_path.as_ref().map(|path| path.path.len()),
            verified_usage: report.verified_path.as_ref().and_then(|path| path.usage),
            revocation_checked: report
                .verified_path
                .is_some_and(|path| path.revocation_checked)
                || report.revocation_evidence.is_some(),
            revoked_certificates: report.revocation_evidence.as_ref().map(|evidence| {
                evidence
                    .checks
                    .iter()
                    .filter(|check| check.revoked_at.is_some())
                    .count()
            }),
        })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct X509RunSummary {
    pub run: String,
    pub observed_at: String,
    pub snapshot_version: u8,
    pub certificates: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread_encrypted_safes: Option<u32>,
    pub candidate_signatures: usize,
    pub declared_references: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_path_length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_usage: Option<VerifiedUsage>,
    pub revocation_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_certificates: Option<usize>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct X509Page {
    pub schema_version: u8,
    pub runs: Vec<X509RunSummary>,
    pub next_after: Option<String>,
}

impl X509Page {
    pub fn from_window(mut runs: Vec<X509RunSummary>) -> Option<Self> {
        if runs.len() > X509_PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > X509_PAGE_SIZE {
            runs.truncate(X509_PAGE_SIZE);
            runs.last().map(|run| run.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

pub trait X509Store {
    type Error;

    fn put_x509(&mut self, run: &RunId, snapshot: &X509Snapshot) -> Result<(), Self::Error>;
    fn read_x509(&mut self, run: &RunId) -> Result<Option<X509Snapshot>, Self::Error>;
    fn list_x509(&mut self, after: Option<&RunId>) -> Result<X509Page, Self::Error>;
}
