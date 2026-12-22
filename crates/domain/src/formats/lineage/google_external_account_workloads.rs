//! Review declared consumers of an external account config and its selected token file.
pub mod comparison;

use super::{file_workloads, google_external_account::GoogleExternalAccountFiles, FormatLineage};
use crate::{
    file_objects::history::Capture,
    graph::{Graph, Method},
    scan_lineage::reference_page::ReferenceSummary,
};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::GOOGLE_EXTERNAL_ACCOUNT }>;

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub google_external_account: &'a GoogleExternalAccountFiles,
    pub files: Vec<file_workloads::FileReview<'a, &'static str>>,
    pub declaration_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let google_external_account = self.lineage().google_external_account()?;
        let (dates, files) = self.file_report(|role| Some(role.name))?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            google_external_account,
            files,
            declaration_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}

pub(super) fn append_file_link(lineage: &FormatLineage, graph: &mut Graph) -> Option<()> {
    let Some(sample) = lineage.google_external_account()?.token_file.occurrence() else {
        return Some(());
    };
    let reference = format!("reference.1.{sample:05}");
    let mut link = graph
        .relationships
        .iter()
        .find(|edge| edge.id == reference)?
        .clone();
    let mut observation = graph
        .observations
        .iter()
        .find(|observation| observation.id == "observation.google-external-source.workload.1")?
        .clone();
    observation.id = "observation.google-token-file.00".into();
    observation.subject_id = "sample.00".into();
    observation.method = Method::StaticReference;
    link.id = format!("google-token-file.00.{sample:02}");
    link.from_id.clone_from(&observation.subject_id);
    link.observation_ids = vec![
        observation.id.clone(),
        format!("observation.format.{sample:02}"),
    ];
    graph.observations.push(observation);
    graph.relationships.push(link);
    Some(())
}
