//! Immutable archive of a redacted page from a producer's move review.
use super::{Assessment, Review, MAX_BYTES};
use crate::RunId;
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 16;
pub const MAX_STORED_BYTES: usize = MAX_BYTES - 1;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub review_version: u8,
    pub origin_capture: i64,
    pub origin_ordinal: u32,
    pub destination_capture: i64,
    pub destination_ordinal: u32,
    pub after_capture: i64,
    pub next_capture: Option<i64>,
    pub observations: usize,
    pub assessment: Assessment,
}

impl Review {
    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_STORED_BYTES {
            return None;
        }
        let review = Self::decode(bytes)?;
        (serde_json::to_vec(&review).ok()? == bytes).then_some(review)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let review = Self::decode_stored(bytes)?;
        Some(Summary {
            run: run.as_str().into(),
            review_version: review.schema_version,
            origin_capture: review.history.origin.sequence,
            origin_ordinal: review.history.occurrence.ordinal,
            destination_capture: review.destination.capture.sequence,
            destination_ordinal: review.destination.position.ordinal,
            after_capture: review.history.after,
            next_capture: review.history.next_after,
            observations: review.history.items.len(),
            assessment: review.report().assessment,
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

    fn put_move_review(&mut self, run: &RunId, review: &Review) -> Result<(), Self::Error>;
    fn read_move_review(&self, run: &RunId) -> Result<Option<Review>, Self::Error>;
    fn list_move_reviews(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
