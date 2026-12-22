//! Compare the declarations visible in two recorded pip TLS reviews.
pub mod storage;

use super::{PipSection, Review};
use crate::{
    file_objects::history::Capture,
    formats::lineage::{
        file_workloads::{self, comparison::ReviewEndpoint},
        FileReference,
    },
    scan_lineage::reference_page::ReferenceSummary,
};
use serde::Serialize;
use std::collections::BTreeMap;

pub use file_workloads::comparison::{
    Alignment, Change, DeclarationState, FileEvidence, WorkloadPair, MAX_BYTES,
};

pub type Comparison = file_workloads::comparison::Comparison<{ file_workloads::PIP_TLS }>;
pub type FileChange<'a> = file_workloads::comparison::FileChange<'a, FileRole>;
pub type WorkloadChange<'a> = file_workloads::comparison::WorkloadChange<'a, FileRole>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileRole {
    Configuration {},
    Cert { section: PipSection },
    ClientCert { section: PipSection },
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub pip_tls_links_effective: bool,
    pub declarations_outside_selection: usize,
    pub declarations_after_known_at: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub workloads: Vec<WorkloadChange<'a>>,
    pub runtime_use_unverified: bool,
}

impl Comparison {
    pub fn report(&self) -> Option<Report<'_>> {
        let projection = self.project(
            [roles(&self.earlier)?, roles(&self.later)?],
            FileRole::Configuration {},
        )?;
        let [earlier, later] = projection.endpoints.map(endpoint);
        Some(Report {
            earlier,
            later,
            workloads: projection.workloads,
            runtime_use_unverified: true,
        })
    }
}

fn roles(review: &Review) -> Option<BTreeMap<FileRole, FileReference>> {
    let mut roles = BTreeMap::from([(
        FileRole::Configuration {},
        FileReference::Selected { occurrence: 0 },
    )]);
    for row in &review.lineage().pip_tls_files()?.sections {
        roles.extend(
            [
                (
                    FileRole::Cert {
                        section: row.section,
                    },
                    row.cert,
                ),
                (
                    FileRole::ClientCert {
                        section: row.section,
                    },
                    row.client_cert,
                ),
            ]
            .into_iter()
            .filter_map(|(role, file)| Some((role, file?))),
        );
    }
    Some(roles)
}

fn endpoint(review: ReviewEndpoint<'_>) -> Endpoint<'_> {
    let dates = review.dates;
    Endpoint {
        capture: dates.capture,
        observed_at: dates.observed_at,
        effective_at: dates.effective_at,
        known_at: dates.known_at,
        references_through: dates.references_through,
        reference_coverage: dates.reference_coverage,
        pip_tls_links_effective: dates.links_effective,
        declarations_outside_selection: review.declarations_outside_selection,
        declarations_after_known_at: review.declarations_after_known_at,
    }
}
