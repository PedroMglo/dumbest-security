//! Collections of immutable reuse reviews with producer-scoped identifiers.
use super::Review;
use crate::RunId;
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 100;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub review_version: u8,
    pub compared_at: String,
    pub through: i64,
    pub references_through: Option<i64>,
    pub reviewed_slots: usize,
    pub equal_pairs: usize,
    pub pairs_with_declared_identities: usize,
}

impl Review {
    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let review = Self::decode_stored(bytes)?;
        let mut equal_pairs = 0;
        let mut pairs_with_declared_identities = 0;
        for pair in review.pairs() {
            equal_pairs += 1;
            pairs_with_declared_identities += usize::from(pair.relationship.is_some());
        }
        Some(Summary {
            run: run.as_str().into(),
            review_version: review.data.schema_version,
            compared_at: review.compared_at().into(),
            through: review.through(),
            references_through: review
                .data
                .workload_references
                .as_ref()
                .map(|item| item.through),
            reviewed_slots: review.bindings().len(),
            equal_pairs,
            pairs_with_declared_identities,
        })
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

    fn put_reuse_review(&mut self, run: &RunId, review: &Review) -> Result<(), Self::Error>;
    fn read_reuse_review(&self, run: &RunId) -> Result<Option<Review>, Self::Error>;
    fn list_reuse_reviews(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
