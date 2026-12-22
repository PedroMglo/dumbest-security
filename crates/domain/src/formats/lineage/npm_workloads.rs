//! Declared workload references for files selected by an npm configuration.
use super::{file_workloads, npm_registry::RegistryFiles};
use crate::{file_objects::history::Capture, scan_lineage::reference_page::ReferenceSummary};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::NPM }>;
pub type FileReview<'a> = file_workloads::FileReview<'a, RegistryUse>;

#[derive(Serialize)]
pub struct RegistryUse {
    pub registry: u16,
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
    pub registry_settings: &'a [RegistryFiles],
    pub files: Vec<FileReview<'a>>,
    pub npm_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let (dates, files) = self.file_report(|role| {
            Some(RegistryUse {
                registry: role.entry,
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
            registry_settings: &self.lineage().npm_registry_files()?.registries,
            files,
            npm_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}
