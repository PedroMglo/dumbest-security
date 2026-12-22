//! Join selected Git store files and their configuration to a recorded capture.
use super::{
    file_workloads,
    git_credential_files::{GitCredentialFiles, Scope},
    FormatLineage,
};
use crate::{
    file_objects::history::Capture, graph::Graph, scan_lineage::reference_page::ReferenceSummary,
};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::GIT_CREDENTIAL }>;

#[derive(Serialize)]
pub struct Setting {
    pub declaration: u16,
    pub scope: Scope,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub git_credential_files: &'a GitCredentialFiles,
    pub files: Vec<file_workloads::FileReview<'a, Setting>>,
    pub declaration_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let git_credential_files = self.lineage().git_credential_files()?;
        let (dates, files) = self.file_report(|role| {
            let index = usize::from(role.entry.checked_sub(1)?);
            Some(Setting {
                declaration: role.entry,
                scope: git_credential_files.declarations.get(index)?.scope,
            })
        })?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            git_credential_files,
            files,
            declaration_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}

pub(super) fn append_file_links(lineage: &FormatLineage, graph: &mut Graph) -> Option<()> {
    file_workloads::append_configuration_file_links(
        graph,
        "git-credential",
        lineage.git_credential_files()?.targets(),
    )
}
