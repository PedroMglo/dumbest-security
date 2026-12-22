//! Canonical archives and bounded pages for portable workload comparisons.
use super::{Comparison, Dates, MAX_BYTES};
use crate::{scan_lineage::reference_page::ReviewRequest, wire::Object, RunId};
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 16;
pub const MAX_STORED_BYTES: usize = MAX_BYTES - 1;
pub const MAX_SOURCE_REQUEST_BYTES: usize = 512;

#[derive(Debug, PartialEq, Eq)]
pub struct SourceReports([RunId; 2]);

impl SourceReports {
    pub fn new(reports: [RunId; 2]) -> Option<Self> {
        (reports[0] != reports[1]).then_some(Self(reports))
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema_version: u8,
            earlier: String,
            later: String,
        }

        if bytes.len() > MAX_SOURCE_REQUEST_BYTES {
            return None;
        }
        let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
        (wire.schema_version == 1).then_some(())?;
        Self::new([RunId::parse(&wire.earlier)?, RunId::parse(&wire.later)?])
    }

    pub fn reports(&self) -> &[RunId; 2] {
        &self.0
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSummary {
    pub sequence: i64,
    pub completed_at: String,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_receipt: Option<i64>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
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

impl<const VERSION: u8> Comparison<VERSION> {
    pub fn replay_requests(&self) -> Option<[ReviewRequest; 2]> {
        Some([self.earlier.pinned_request()?, self.later.pinned_request()?])
    }

    pub fn matches_reviews(
        &self,
        earlier: &super::Review<VERSION>,
        later: &super::Review<VERSION>,
    ) -> bool {
        &self.earlier == earlier && &self.later == later
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_STORED_BYTES {
            return None;
        }
        let comparison = Self::decode(bytes)?;
        (serde_json::to_vec(&comparison).ok()? == bytes).then_some(comparison)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        Self::decode_stored(bytes)?.summary(run)
    }

    pub(in crate::formats::lineage) fn summary(&self, run: &RunId) -> Option<Summary> {
        let [earlier, later] = [&self.earlier, &self.later].map(|review| {
            review
                .file_report(|_| Some(()))
                .map(|(dates, _)| capture_summary(dates))
        });
        Some(Summary {
            run: run.as_str().into(),
            aligned_workloads: self.alignment.workloads.len(),
            earlier: earlier?,
            later: later?,
        })
    }
}

fn capture_summary(dates: Dates<'_>) -> CaptureSummary {
    CaptureSummary {
        sequence: dates.capture.sequence,
        completed_at: dates.capture.completed_at.clone(),
        effective_at: dates.effective_at,
        known_at: dates.known_at,
        references_through: dates.references_through,
        reference_receipt: dates.reference_coverage.receipt,
    }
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
