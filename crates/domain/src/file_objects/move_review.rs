//! Recorded support for a pair of different locations in one local catalog.
pub mod storage;

use super::history::{Capture, FileObservation, Page, Position};
use crate::{
    graph::timestamp,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 18 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelativeLocation {
    Origin,
    Destination,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Assessment {
    IncompleteWindow,
    GapsInRecordedEvidence,
    EndpointsOnly,
    ObservedThroughout,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    #[serde(deserialize_with = "wire::record")]
    pub position: Position,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    pub history: Page,
    #[serde(deserialize_with = "wire::record")]
    pub destination: Destination,
    pub matched_locations: Vec<Option<RelativeLocation>>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    #[serde(flatten)]
    review: &'a Review,
    pub assessment: Assessment,
}

impl Review {
    pub fn new(
        history: Page,
        destination: Destination,
        matched_locations: Vec<Option<RelativeLocation>>,
    ) -> Option<Self> {
        let review = Self {
            schema_version: 1,
            history,
            destination,
            matched_locations,
        };
        review.valid().then_some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.valid().then_some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn valid(&self) -> bool {
        let Page {
            origin,
            through,
            after,
            items,
            next_after,
            ..
        } = &self.history;
        let target = &self.destination.capture;
        let position = self.destination.position;
        if self.schema_version != 1
            || self.history.schema_version != 1
            || !self.history.valid_page()
            || !target.valid()
            || origin.profile_registry_version != target.profile_registry_version
            || target.sequence != *through
            || *after >= *through
            || timestamp(&origin.completed_at).ok() >= timestamp(&target.completed_at).ok()
            || position.ordinal >= target.candidates
            || !position
                .profile
                .available_in(target.profile_registry_version)
            || self.matched_locations.len() != items.len()
        {
            return false;
        }
        if next_after.is_none()
            && !items.last().is_some_and(|entry| {
                entry.capture == *target
                    && entry.moved_position() == Some(position)
                    && self.matched_locations.last() == Some(&Some(RelativeLocation::Destination))
            })
        {
            return false;
        }
        items
            .iter()
            .zip(&self.matched_locations)
            .all(|(item, location)| match item.object {
                FileObservation::Matched { same_path, .. } => {
                    location.is_some_and(|side| same_path == (side == RelativeLocation::Origin))
                }
                _ => location.is_none(),
            })
    }

    pub fn report(&self) -> Report<'_> {
        let page = &self.history;
        let assessment = if page.after != page.origin.sequence || page.next_after.is_some() {
            Assessment::IncompleteWindow
        } else {
            let mut observed = timestamp(&page.origin.completed_at).ok();
            let continuous = page.origin.complete
                && page.items.iter().all(|item| {
                    let at = timestamp(&item.capture.completed_at).ok();
                    let ordered = observed < at;
                    observed = at;
                    ordered
                        && item.capture.complete
                        && matches!(item.object, FileObservation::Matched { .. })
                });
            if !continuous {
                Assessment::GapsInRecordedEvidence
            } else if page.items.len() == 1 {
                Assessment::EndpointsOnly
            } else {
                Assessment::ObservedThroughout
            }
        };
        Report {
            review: self,
            assessment,
        }
    }
}
