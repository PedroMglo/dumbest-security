//! Capture-scoped provenance for certificates parsed from tracked files.
use super::{
    Pkcs12FileCoverage, RevocationEvidence, X509Snapshot, MAX_CRL_BUNDLE_BYTES, MAX_CRL_BYTES,
    MAX_ITEMS, MAX_PEM_BUNDLE_CERTIFICATES, RECORDED_CRL_BUNDLE_VERSION,
    RECORDED_PEM_BUNDLE_PAGE_VERSION,
};
use crate::{file_objects::history::Capture, graph::timestamp, wire};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedCertificateSources {
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    #[serde(deserialize_with = "wire::records")]
    pub files: Vec<CertificateFile>,
    #[serde(
        default,
        deserialize_with = "wire::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub bundle_page: Option<BundlePage>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BundlePage {
    pub start: u16,
    pub total: u16,
}

impl BundlePage {
    pub fn accepts_start(start: u16) -> bool {
        start < MAX_PEM_BUNDLE_CERTIFICATES && usize::from(start).is_multiple_of(MAX_ITEMS)
    }

    pub fn member_count(self) -> Option<usize> {
        (Self::accepts_start(self.start)
            && self.start < self.total
            && self.total <= MAX_PEM_BUNDLE_CERTIFICATES)
            .then(|| usize::from(self.total - self.start).min(MAX_ITEMS))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateFile {
    pub ordinal: u32,
    /// Bundle members in file order. Repeated DER points to one version.
    pub certificates: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CertificatePosition {
    pub capture: i64,
    pub ordinal: u32,
    pub in_file: usize,
    pub certificate: u8,
}

impl CertificatePosition {
    pub fn occurrence_id(self) -> String {
        format!("occurrence.{:05}.{}", self.ordinal, self.in_file)
    }

    pub fn locator_id(self) -> String {
        format!(
            "capture.{}.occ.{:05}.certificate.{}",
            self.capture, self.ordinal, self.in_file
        )
    }
}

impl RecordedCertificateSources {
    pub fn file_resource_id(&self, ordinal: u32) -> String {
        format!("file.{}.occ.{ordinal:05}", self.capture.sequence)
    }

    pub(super) fn validate_crl_files(
        &self,
        files: &[u32],
        evidence: &RevocationEvidence,
    ) -> Option<()> {
        let mut positions = self
            .files
            .iter()
            .map(|file| file.ordinal)
            .collect::<BTreeSet<_>>();
        ((1..=MAX_ITEMS).contains(&files.len())
            && files.chunk_by(|left, right| left == right).all(|group| {
                let ordinal = group[0];
                ordinal < self.capture.candidates && positions.insert(ordinal)
            })
            && evidence.checks.iter().all(|check| check.list < files.len()))
        .then_some(())
    }

    pub(super) fn validate(&self, observed: i64, certificates: usize) -> Option<()> {
        self.validate_with_gaps(observed, certificates, &[])
    }

    pub(super) fn validate_with_gaps(
        &self,
        observed: i64,
        certificates: usize,
        encrypted_files: &[Pkcs12FileCoverage],
    ) -> Option<()> {
        if self.bundle_page.is_some() {
            return None;
        }
        self.validate_members(observed, certificates, encrypted_files)
    }

    pub(super) fn validate_bundle_page(&self, observed: i64, certificates: usize) -> Option<()> {
        let [file] = self.files.as_slice() else {
            return None;
        };
        (file.certificates.len() == self.bundle_page?.member_count()?).then_some(())?;
        self.validate_members(observed, certificates, &[])
    }

    fn validate_members(
        &self,
        observed: i64,
        certificates: usize,
        encrypted_files: &[Pkcs12FileCoverage],
    ) -> Option<()> {
        if !self.capture.valid() || !(1..=MAX_ITEMS).contains(&self.files.len()) {
            return None;
        }
        let captured = timestamp(&self.capture.completed_at).ok()?;
        if observed < 0 || captured > DateTime::from_timestamp(observed, 0)?.fixed_offset() {
            return None;
        }
        let mut files = BTreeSet::new();
        let mut total = 0;
        let mut next = 0;
        for file in &self.files {
            if file.ordinal >= self.capture.candidates
                || !files.insert(file.ordinal)
                || (file.certificates.is_empty()
                    && !encrypted_files
                        .iter()
                        .any(|gap| gap.ordinal == file.ordinal))
                || file.certificates.len() > MAX_ITEMS - total
            {
                return None;
            }
            total += file.certificates.len();
            for certificate in file.certificates.iter().copied().map(usize::from) {
                if certificate >= certificates || certificate > next {
                    return None;
                }
                if certificate == next {
                    next += 1;
                }
            }
        }
        (next == certificates).then_some(())
    }

    pub fn checked_certificate_count(&self, observed: i64) -> Option<usize> {
        let count = self
            .positions()
            .map(|position| usize::from(position.certificate) + 1)
            .max()?;
        (count <= MAX_ITEMS).then_some(())?;
        self.validate(observed, count)?;
        Some(count)
    }

    pub fn positions(&self) -> impl Iterator<Item = CertificatePosition> + '_ {
        let capture = self.capture.sequence;
        let start = self.bundle_page.map_or(0, |page| usize::from(page.start));
        self.files.iter().flat_map(move |file| {
            file.certificates
                .iter()
                .copied()
                .enumerate()
                .map(move |(in_file, certificate)| CertificatePosition {
                    capture,
                    ordinal: file.ordinal,
                    in_file: start + in_file,
                    certificate,
                })
        })
    }
}

impl X509Snapshot {
    pub fn with_recorded_sources(mut self, sources: RecordedCertificateSources) -> Option<Self> {
        if self.recorded_sources.is_some() {
            return None;
        }
        self.schema_version = if sources.bundle_page.is_some() {
            RECORDED_PEM_BUNDLE_PAGE_VERSION
        } else if self.verified_path.is_some() || self.revocation_evidence.is_some() {
            6
        } else {
            5
        };
        self.recorded_sources = Some(sources);
        self.validate()?;
        Some(self)
    }

    pub fn recorded_sources(&self) -> Option<&RecordedCertificateSources> {
        self.recorded_sources.as_ref()
    }

    pub fn with_recorded_crl_files(self, files: Vec<u32>) -> Option<Self> {
        self.bind_recorded_crls(files, 7)
    }

    /// Bind lists in file selection order and PEM block order within each file.
    pub fn with_recorded_crl_lists(self, files: Vec<u32>, counts: Vec<u8>) -> Option<Self> {
        let total: usize = counts.iter().map(|&count| usize::from(count)).sum();
        if counts.len() != files.len()
            || !(1..=MAX_ITEMS).contains(&total)
            || counts.contains(&0)
            || files.iter().copied().collect::<BTreeSet<_>>().len() != files.len()
        {
            return None;
        }
        let version = if total > files.len() {
            RECORDED_CRL_BUNDLE_VERSION
        } else {
            7
        };
        let lists = files
            .into_iter()
            .zip(counts)
            .flat_map(|(ordinal, count)| std::iter::repeat_n(ordinal, usize::from(count)))
            .collect();
        self.bind_recorded_crls(lists, version)
    }

    fn bind_recorded_crls(mut self, files: Vec<u32>, version: u8) -> Option<Self> {
        if self.recorded_crl_files.is_some() {
            return None;
        }
        self.schema_version = version;
        self.recorded_crl_files = Some(files);
        self.validate()?;
        Some(self)
    }

    /// One ordinal per CRL in input order. Members of one file share its ordinal.
    pub fn recorded_crl_files(&self) -> Option<&[u32]> {
        self.recorded_crl_files.as_deref()
    }

    pub fn recorded_file_ordinals(&self) -> impl Iterator<Item = u32> + '_ {
        self.recorded_sources()
            .into_iter()
            .flat_map(|sources| sources.files.iter().map(|file| file.ordinal))
            .chain(self.recorded_crl_files().into_iter().flat_map(|files| {
                files
                    .chunk_by(|left, right| left == right)
                    .map(|group| group[0])
            }))
    }
}

pub fn recorded_crl_sizes_fit(mut sizes: impl ExactSizeIterator<Item = u64>) -> bool {
    (1..=MAX_ITEMS).contains(&sizes.len())
        && sizes
            .try_fold(0, |total, size| {
                (1..=MAX_CRL_BYTES as u64)
                    .contains(&size)
                    .then(|| total + size)
            })
            .is_some_and(|total| total <= MAX_CRL_BUNDLE_BYTES as u64)
}
