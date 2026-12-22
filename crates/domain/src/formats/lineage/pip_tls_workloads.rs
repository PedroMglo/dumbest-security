//! Declared workload references for one pip configuration and its selected TLS files.
pub mod comparison;

use super::{
    file_workloads,
    pip_tls_files::{PipSection, PipTlsFiles},
};
use crate::{file_objects::history::Capture, scan_lineage::reference_page::ReferenceSummary};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::PIP_TLS }>;
pub type FileReview<'a> = file_workloads::FileReview<'a, SectionUse>;

#[derive(Serialize)]
pub struct SectionUse {
    pub section: PipSection,
    pub role: &'static str,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub pip_tls_files: &'a PipTlsFiles,
    pub files: Vec<FileReview<'a>>,
    pub pip_tls_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let (dates, files) = self.file_report(|role| {
            Some(SectionUse {
                section: PipSection::from_workload(role.entry)?,
                role: role.name,
            })
        })?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            pip_tls_files: self.lineage().pip_tls_files()?,
            files,
            pip_tls_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}
