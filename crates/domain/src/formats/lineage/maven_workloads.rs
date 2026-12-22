//! Declared workload references for keys selected by Maven server declarations.
use super::{file_workloads, maven_files::MavenServerFiles};
use crate::{file_objects::history::Capture, scan_lineage::reference_page::ReferenceSummary};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::MAVEN }>;
pub type FileReview<'a> = file_workloads::FileReview<'a, ServerUse>;

#[derive(Serialize)]
pub struct ServerUse {
    pub server: u16,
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
    pub maven_server_files: &'a MavenServerFiles,
    pub files: Vec<FileReview<'a>>,
    pub server_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let (dates, files) = self.file_report(|role| {
            Some(ServerUse {
                server: role.entry,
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
            maven_server_files: self.lineage().maven_server_files()?,
            files,
            server_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}
