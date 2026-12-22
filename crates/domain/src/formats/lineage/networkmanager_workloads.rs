//! Join NetworkManager declarations to consumers of the recorded profile and files.
use super::{
    file_workloads,
    networkmanager_files::{NetworkManagerFiles, Role},
};
use crate::{file_objects::history::Capture, scan_lineage::reference_page::ReferenceSummary};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::NETWORKMANAGER }>;

#[derive(Serialize)]
pub struct Setting {
    pub declaration: u16,
    pub role: Role,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub networkmanager_files: &'a NetworkManagerFiles,
    pub files: Vec<file_workloads::FileReview<'a, Setting>>,
    pub declaration_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let networkmanager_files = self.lineage().networkmanager_files()?;
        let (dates, files) = self.file_report(|role| {
            let record = networkmanager_files
                .declarations
                .get(usize::from(role.entry.checked_sub(1)?))?;
            Some(Setting {
                declaration: role.entry,
                role: record.role,
            })
        })?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            networkmanager_files,
            files,
            declaration_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}
