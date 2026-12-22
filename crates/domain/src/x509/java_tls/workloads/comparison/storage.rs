//! Catalog storage for a portable Java TLS workload comparison.
use super::{Certificates, Comparison, Review, MAX_BYTES};
use crate::{
    scan_lineage::{reference_date, reference_page::ReviewRequest},
    wire::Object,
    x509::instant,
    RunId,
};
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 16;
pub const MAX_STORED_BYTES: usize = MAX_BYTES;
pub const MAX_REPLAY_REQUEST_BYTES: usize = 512;

pub struct ReplayRequest {
    pub certificates: RunId,
    inventories: [RunId; 2],
}

impl ReplayRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema_version: u8,
            certificates: String,
            earlier: String,
            later: String,
        }

        if bytes.len() > MAX_REPLAY_REQUEST_BYTES {
            return None;
        }
        let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
        if wire.schema_version != 1 || wire.earlier == wire.later {
            return None;
        }
        Some(Self {
            certificates: RunId::parse(&wire.certificates)?,
            inventories: [RunId::parse(&wire.earlier)?, RunId::parse(&wire.later)?],
        })
    }

    pub fn inventories(&self) -> &[RunId; 2] {
        &self.inventories
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSummary {
    pub sequence: i64,
    pub completed_at: String,
    pub configuration_observed_at: String,
    pub inventory_observed_at: String,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_receipt: Option<i64>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub aligned_files: usize,
    pub aligned_workloads: usize,
    pub earlier: CaptureSummary,
    pub later: CaptureSummary,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub runs: Vec<Summary>,
    pub next_after: Option<String>,
}

impl Comparison {
    pub fn replay_requests(&self) -> Option<[ReviewRequest; 2]> {
        let [earlier, later] = [&self.earlier, &self.later].map(|review| {
            ReviewRequest::new(
                Some(reference_date(review.effective_ns)),
                Some(reference_date(review.known_ns)),
                Some(review.references_through),
            )
        });
        Some([earlier?, later?])
    }

    pub fn matches_sources(
        &self,
        certificates: &Certificates,
        earlier: &Review,
        later: &Review,
    ) -> bool {
        &self.certificates == certificates && &self.earlier == earlier && &self.later == later
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let comparison = Self::decode(bytes)?;
        (serde_json::to_vec(&comparison).ok()? == bytes).then_some(comparison)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let comparison = Self::decode_stored(bytes)?;
        Some(Summary {
            run: run.as_str().into(),
            aligned_files: comparison.files.len(),
            aligned_workloads: comparison.workloads.workloads.len(),
            earlier: capture_summary(&comparison.earlier)?,
            later: capture_summary(&comparison.later)?,
        })
    }
}

fn capture_summary(review: &Review) -> Option<CaptureSummary> {
    let inventory = review.inventory();
    let capture = &inventory.recorded_sources()?.capture;
    Some(CaptureSummary {
        sequence: capture.sequence,
        completed_at: capture.completed_at.clone(),
        configuration_observed_at: inventory.java_tls_stores()?.observed_at.clone(),
        inventory_observed_at: instant(inventory.observed_at())?,
        effective_at: reference_date(review.effective_ns),
        known_at: reference_date(review.known_ns),
        references_through: review.references_through,
        reference_receipt: review.references.summary.receipt,
    })
}

impl Page {
    pub fn from_window(mut runs: Vec<Summary>) -> Option<Self> {
        if runs.len() > PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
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

pub trait Store {
    type Error;

    fn put_java_tls_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_java_tls_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_java_tls_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<Page, Self::Error>;
}
