//! Compare the declarations visible in two recorded external account reviews.
use super::{GoogleExternalAccountFiles, Review, ReviewRequest, MAX_REVIEW_REQUEST_BYTES};
use crate::{
    file_objects::history::Capture,
    formats::lineage::{
        file_workloads::{self, comparison::ReviewEndpoint},
        FileReference,
    },
    scan_lineage::{reference_page::ReferenceSummary, workload_alignment},
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use file_workloads::comparison::{
    Alignment, Change, DeclarationState, FileEvidence, WorkloadPair, MAX_BYTES,
};

pub type Comparison =
    file_workloads::comparison::Comparison<{ file_workloads::GOOGLE_EXTERNAL_ACCOUNT }>;

pub const MAX_REQUEST_BYTES: usize =
    workload_alignment::MAX_BYTES + 2 * MAX_REVIEW_REQUEST_BYTES + 256;

pub struct CatalogRequest {
    reports: [RunId; 2],
    reviews: [ReviewRequest; 2],
    alignment: Alignment,
}

impl CatalogRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema_version: u8,
            earlier_report: String,
            later_report: String,
            #[serde(deserialize_with = "wire::record")]
            earlier: ReviewRequest,
            #[serde(deserialize_with = "wire::record")]
            later: ReviewRequest,
            #[serde(deserialize_with = "wire::record")]
            alignment: Alignment,
        }

        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
        let reports = [
            RunId::parse(&wire.earlier_report)?,
            RunId::parse(&wire.later_report)?,
        ];
        let mut alignment = wire.alignment;
        alignment.sort();
        (wire.schema_version == 1
            && reports[0] != reports[1]
            && wire.earlier.valid()
            && wire.later.valid()
            && alignment.valid_pairs())
        .then_some(Self {
            reports,
            reviews: [wire.earlier, wire.later],
            alignment,
        })
    }

    pub fn reports(&self) -> &[RunId; 2] {
        &self.reports
    }

    pub fn compare<E>(
        self,
        mut review: impl FnMut(&RunId, &ReviewRequest) -> Result<Review, E>,
    ) -> Result<Option<Comparison>, E> {
        let earlier = review(&self.reports[0], &self.reviews[0])?;
        let later = review(&self.reports[1], &self.reviews[1])?;
        Ok(Comparison::new(earlier, later, self.alignment))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    Configuration,
    SubjectTokenFile,
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub google_external_account: &'a GoogleExternalAccountFiles,
    pub declaration_links_effective: bool,
    pub declarations_outside_selection: usize,
    pub declarations_after_known_at: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub workloads: Vec<file_workloads::WorkloadChange<'a, FileRole>>,
    pub absence_is_not_proof: bool,
    pub runtime_use_unverified: bool,
}

impl Comparison {
    pub fn report(&self) -> Option<Report<'_>> {
        let earlier = self.earlier.lineage().google_external_account()?;
        let later = self.later.lineage().google_external_account()?;
        let projection = self.project([roles(earlier), roles(later)], FileRole::Configuration)?;
        let [before, after] = projection.endpoints;
        Some(Report {
            earlier: endpoint(before, earlier),
            later: endpoint(after, later),
            workloads: projection.workloads,
            absence_is_not_proof: true,
            runtime_use_unverified: true,
        })
    }
}

fn roles(files: &GoogleExternalAccountFiles) -> BTreeMap<FileRole, FileReference> {
    BTreeMap::from([
        (
            FileRole::Configuration,
            FileReference::Selected { occurrence: 0 },
        ),
        (FileRole::SubjectTokenFile, files.token_file),
    ])
}

fn endpoint<'a>(
    review: ReviewEndpoint<'a>,
    google_external_account: &'a GoogleExternalAccountFiles,
) -> Endpoint<'a> {
    let dates = review.dates;
    Endpoint {
        capture: dates.capture,
        observed_at: dates.observed_at,
        effective_at: dates.effective_at,
        known_at: dates.known_at,
        references_through: dates.references_through,
        reference_coverage: dates.reference_coverage,
        google_external_account,
        declaration_links_effective: dates.links_effective,
        declarations_outside_selection: review.declarations_outside_selection,
        declarations_after_known_at: review.declarations_after_known_at,
    }
}
