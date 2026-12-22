//! Portable, immutable comparison archives with producer-scoped capture receipts.
use super::{Comparison, RecordedOpenPgpInventory, Review, MAX_BYTES};
use crate::{scan_lineage::reference_date, RunId};
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 16;
pub const MAX_STORED_BYTES: usize = MAX_BYTES - 1;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSummary {
    pub sequence: i64,
    pub observed_at: String,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_receipt: Option<i64>,
    pub recorded_files: usize,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub comparison_version: u8,
    pub compared_at: String,
    pub aligned_workloads: usize,
    pub earlier: CaptureSummary,
    pub later: CaptureSummary,
}

impl Comparison {
    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_STORED_BYTES {
            return None;
        }
        let comparison = Self::decode(bytes)?;
        (serde_json::to_vec(&comparison).ok()? == bytes).then_some(comparison)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let comparison = Self::decode_stored(bytes)?;
        let pair = comparison.key_packets.recorded_pair_inventory()?;
        Some(Summary {
            run: run.as_str().into(),
            comparison_version: comparison.schema_version,
            compared_at: pair.compared_at,
            aligned_workloads: comparison.alignment.workloads.len(),
            earlier: capture_summary(pair.earlier, &comparison.earlier),
            later: capture_summary(pair.later, &comparison.later),
        })
    }
}

fn capture_summary(inventory: RecordedOpenPgpInventory, review: &Review) -> CaptureSummary {
    CaptureSummary {
        sequence: inventory.capture.sequence,
        observed_at: inventory.observed_at,
        effective_at: reference_date(review.effective_ns),
        known_at: reference_date(review.known_ns),
        references_through: review.references_through,
        reference_receipt: review.references.summary.receipt,
        recorded_files: inventory.files.len(),
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub runs: Vec<Summary>,
    pub next_after: Option<String>,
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

    fn put_openpgp_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_openpgp_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_openpgp_workload_comparisons(&self, after: Option<&RunId>)
        -> Result<Page, Self::Error>;
}
