use super::{endpoint, Comparison, Review, MAX_BYTES};
use crate::{
    keepass::KeepassComparison,
    scan_lineage::{reference_date, reference_page::ReviewRequest},
    wire::Object,
    RunId,
};
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 16;
pub const MAX_STORED_BYTES: usize = MAX_BYTES - 1;
pub const MAX_REPLAY_REQUEST_BYTES: usize = 512;

pub struct ReplayRequest {
    pub inventory_comparison: RunId,
    inventories: [RunId; 2],
}

impl ReplayRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema_version: u8,
            inventory_comparison: String,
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
            inventory_comparison: RunId::parse(&wire.inventory_comparison)?,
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
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_receipt: Option<i64>,
    pub vault_ordinal: u32,
    pub key_file_ordinal: Option<u32>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub compared_at: String,
    pub matched_entries: usize,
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
        entries: &KeepassComparison,
        earlier: &Review,
        later: &Review,
    ) -> bool {
        &self.entries == entries && &self.earlier == earlier && &self.later == later
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_STORED_BYTES {
            return None;
        }
        let comparison = Self::decode(bytes)?;
        (serde_json::to_vec(&comparison).ok()? == bytes).then_some(comparison)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let comparison = Self::decode_stored(bytes)?;
        let entries = comparison.entries.membership()?;
        Some(Summary {
            run: run.as_str().into(),
            compared_at: entries.compared_at.into(),
            matched_entries: entries.both.len(),
            aligned_workloads: comparison.alignment.workloads.len(),
            earlier: capture_summary(&comparison.earlier)?,
            later: capture_summary(&comparison.later)?,
        })
    }
}

fn capture_summary(review: &Review) -> Option<CaptureSummary> {
    let endpoint = endpoint(review)?;
    Some(CaptureSummary {
        sequence: endpoint.source.capture.sequence,
        effective_at: endpoint.effective_at,
        known_at: endpoint.known_at,
        references_through: endpoint.references_through,
        reference_receipt: endpoint.reference_coverage.receipt,
        vault_ordinal: endpoint.source.vault_ordinal,
        key_file_ordinal: endpoint.source.key_file_ordinal,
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

    fn put_keepass_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_keepass_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_keepass_workload_comparisons(&self, after: Option<&RunId>)
        -> Result<Page, Self::Error>;
}
