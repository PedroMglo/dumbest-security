//! Portable identity comparisons accepted by the shared storage port.
use super::{ComparisonSnapshot, MAX_BYTES};
use crate::RunId;
use serde::{Deserialize, Serialize};

// Bound the total bytes fetched for a page, including its validated lookahead.
pub const PAGE_SIZE: usize = 4;

#[derive(Serialize)]
#[serde(transparent)]
pub struct StoredComparison(ComparisonSnapshot);

impl StoredComparison {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self(ComparisonSnapshot::decode(bytes)?))
    }

    pub fn snapshot(&self) -> &ComparisonSnapshot {
        &self.0
    }

    pub fn includes_verified_formats(&self) -> bool {
        self.0.verified_formats_through().is_some()
    }

    pub fn requires_catalog_replay(&self) -> bool {
        self.includes_verified_formats()
            || !self.0.workload_reviews().is_empty()
            || self.0.membership_decisions().is_some()
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        // Leave a byte for the newline added by the pipe writer.
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let report = Self::decode(bytes)?;
        (report.encode()?.as_slice() == bytes).then_some(report)
    }

    pub fn summary(&self, run: &RunId) -> Option<Summary> {
        let [earlier, later] = self.0.endpoints();
        let earlier_page = earlier.first()?;
        let first = earlier_page.context();
        Some(Summary {
            run: run.as_str().into(),
            asset: first.asset,
            earlier_ns: first.effective_ns,
            later_ns: later.first()?.context().effective_ns,
            through: first.through,
            references_through: first.references_through,
            formats_through: earlier_page.formats_through(),
            verified_formats_through: self.0.verified_formats_through(),
            workload_review_count: self.0.workload_reviews().len(),
            membership_decisions_complete: self
                .0
                .membership_decisions()
                .map(|proof| proof.items.is_some()),
            membership_pages_complete: earlier.last()?.context().next_after.is_none()
                && later.last()?.context().next_after.is_none(),
        })
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub asset: u32,
    pub earlier_ns: i64,
    pub later_ns: i64,
    pub through: i64,
    pub references_through: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formats_through: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_formats_through: Option<i64>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub workload_review_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership_decisions_complete: Option<bool>,
    pub membership_pages_complete: bool,
}

fn is_zero(number: &usize) -> bool {
    *number == 0
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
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
            Some(runs.last()?.run.clone())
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

    fn put_identity_comparison(
        &mut self,
        run: &RunId,
        pair: &StoredComparison,
    ) -> Result<(), Self::Error>;
    fn read_identity_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<StoredComparison>, Self::Error>;
    fn list_identity_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
