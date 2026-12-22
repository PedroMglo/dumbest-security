//! Recorded content observations attached to exact positions in a file history.
use super::{
    formats::{compare_samples, FormatRow},
    optional_record, Capture, FormatComparison, FormatUnavailable, Page, Position,
};
use crate::{
    formats::SampleEvidence,
    graph::timestamp,
    wire::{record, records},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedFormatObservation {
    pub sequence: i64,
    pub capture: i64,
    pub ordinal: u32,
    #[serde(deserialize_with = "record")]
    pub sample: SampleEvidence,
}

impl VerifiedFormatObservation {
    pub(crate) fn valid_sample(&self, through: i64) -> bool {
        (1..=through).contains(&self.sequence) && self.sample.position == 0 && self.sample.valid()
    }

    pub(crate) fn valid_at(&self, capture: &Capture, position: Position, through: i64) -> bool {
        self.valid_sample(through)
            && self.capture == capture.sequence
            && self.ordinal == position.ordinal
            && timestamp(&self.sample.observed_at).ok() >= timestamp(&capture.completed_at).ok()
    }
}

pub(crate) fn compare_verified_formats(
    earlier: Option<&VerifiedFormatObservation>,
    later: Option<&VerifiedFormatObservation>,
) -> FormatComparison {
    compare_archived_samples(
        earlier.map(|observation| &observation.sample),
        later.map(|observation| &observation.sample),
    )
}

pub(crate) fn compare_archived_samples(
    earlier: Option<&SampleEvidence>,
    later: Option<&SampleEvidence>,
) -> FormatComparison {
    match (earlier, later) {
        (None, _) => FormatComparison::Unavailable(FormatUnavailable::OriginUnobserved),
        (_, None) => FormatComparison::Unavailable(FormatUnavailable::TargetUnobserved),
        (Some(earlier), Some(later)) => compare_samples(earlier, later, true),
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedFormats {
    #[serde(deserialize_with = "optional_record")]
    pub original_location: Option<VerifiedFormatObservation>,
    #[serde(deserialize_with = "optional_record")]
    pub moved_object: Option<VerifiedFormatObservation>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedFormatHistory {
    pub through: i64,
    #[serde(deserialize_with = "optional_record")]
    pub origin: Option<VerifiedFormatObservation>,
    #[serde(deserialize_with = "records")]
    pub items: Vec<VerifiedFormats>,
}

pub(super) fn read_history<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<VerifiedFormatHistory>, D::Error> {
    record(d).map(Some)
}

impl VerifiedFormatHistory {
    pub(super) fn valid(&self, page: &Page) -> bool {
        let mut sequences = BTreeSet::new();
        let mut valid = |observation: Option<&VerifiedFormatObservation>,
                         capture: &Capture,
                         position: Option<Position>| {
            observation.is_none_or(|observation| {
                position
                    .is_some_and(|position| observation.valid_at(capture, position, self.through))
                    && sequences.insert(observation.sequence)
            })
        };
        self.through >= 0
            && self.items.len() == page.items.len()
            && valid(self.origin.as_ref(), &page.origin, Some(page.occurrence))
            && self.items.iter().zip(&page.items).all(|(stored, entry)| {
                valid(
                    stored.original_location.as_ref(),
                    &entry.capture,
                    entry.location.as_ref().map(|location| location.position),
                ) && valid(
                    stored.moved_object.as_ref(),
                    &entry.capture,
                    entry.moved_position(),
                )
            })
    }

    pub fn compare(&self, target: Option<&VerifiedFormatObservation>) -> FormatComparison {
        compare_verified_formats(self.origin.as_ref(), target)
    }

    pub(super) fn comparisons(&self, page: &Page) -> Vec<FormatRow> {
        self.items
            .iter()
            .zip(&page.items)
            .map(|(stored, entry)| FormatRow {
                capture: entry.capture.sequence,
                original_location: entry
                    .location
                    .as_ref()
                    .map(|_| self.compare(stored.original_location.as_ref())),
                moved_object: entry
                    .moved_position()
                    .map(|_| self.compare(stored.moved_object.as_ref())),
            })
            .collect()
    }
}
