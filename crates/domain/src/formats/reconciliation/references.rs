//! Declared workload references attached to the exact occurrences on a page.
use super::{Capture, Entry};
pub use crate::scan_lineage::reference_page::{EffectiveReferences, ReferenceSummary};
use crate::{
    graph::timestamp,
    scan_lineage::{reference_date, reference_page::Batch, Declaration, ReferenceReceipt},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReferencePage {
    through: i64,
    #[serde(deserialize_with = "wire::record")]
    first: Batch,
    #[serde(deserialize_with = "wire::record")]
    second: Batch,
}

#[derive(Serialize)]
pub struct ReferenceCoverage {
    pub through: i64,
    pub first: ReferenceSummary,
    pub second: ReferenceSummary,
}

#[derive(Serialize)]
pub struct RowReferences<'a> {
    pub first: &'a [Declaration],
    pub second: &'a [Declaration],
}

/// Effective dates for the two captures and one observation cutoff for their references.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ReferenceTimes {
    first_at_ns: i64,
    second_at_ns: i64,
    known_at_ns: i64,
}

impl ReferenceTimes {
    pub fn for_captures(
        [earlier, later]: [&Capture; 2],
        [first, second]: [&str; 2],
        known_at: Option<&str>,
    ) -> Option<Self> {
        let parse = |value| timestamp(value).ok()?.timestamp_nanos_opt();
        let times = Self {
            first_at_ns: parse(first)?,
            second_at_ns: parse(second)?,
            known_at_ns: parse(known_at.unwrap_or(second))?,
        };
        (times.first_at_ns >= 0
            && times.first_at_ns <= times.second_at_ns
            && times.known_at_ns >= 0
            && times.valid_for(earlier, later))
        .then_some(times)
    }

    pub(crate) fn valid_for(self, first: &Capture, second: &Capture) -> bool {
        [(self.first_at_ns, first), (self.second_at_ns, second)]
            .into_iter()
            .all(|(at, capture)| {
                timestamp(&capture.completed_at)
                    .ok()
                    .and_then(|date| date.timestamp_nanos_opt())
                    .is_some_and(|completed| completed <= at)
            })
    }

    pub fn dates(self) -> [String; 3] {
        [self.first_at_ns, self.second_at_ns, self.known_at_ns].map(reference_date)
    }
}

#[derive(Serialize)]
pub struct ReferenceImpact<'a> {
    pub first: EffectiveReferences<'a>,
    pub second: EffectiveReferences<'a>,
}

impl<'a> RowReferences<'a> {
    pub fn impact_at(&self, times: ReferenceTimes) -> ReferenceImpact<'a> {
        ReferenceImpact {
            first: EffectiveReferences::at(self.first, times.first_at_ns, times.known_at_ns),
            second: EffectiveReferences::at(self.second, times.second_at_ns, times.known_at_ns),
        }
    }
}

impl ReferencePage {
    pub fn from_receipts(
        through: i64,
        entries: &[Entry],
        receipts: [Option<ReferenceReceipt>; 2],
    ) -> Self {
        Self::for_positions(through, &positions(entries), receipts)
    }

    pub(crate) fn for_positions(
        through: i64,
        [first_positions, second_positions]: &[BTreeSet<u32>; 2],
        [first, second]: [Option<ReferenceReceipt>; 2],
    ) -> Self {
        Self {
            through,
            first: Batch::for_positions(first, first_positions),
            second: Batch::for_positions(second, second_positions),
        }
    }

    pub fn coverage(&self) -> ReferenceCoverage {
        ReferenceCoverage {
            through: self.through,
            first: self.first.summary,
            second: self.second.summary,
        }
    }

    pub fn for_entry(&self, entry: &Entry) -> RowReferences<'_> {
        self.for_ordinals([
            entry.first.as_ref().map(|end| end.position.ordinal),
            entry.second.as_ref().map(|end| end.position.ordinal),
        ])
    }

    pub(crate) fn for_ordinals(&self, [first, second]: [Option<u32>; 2]) -> RowReferences<'_> {
        RowReferences {
            first: first.map_or(&[], |ordinal| self.first.for_ordinal(ordinal)),
            second: second.map_or(&[], |ordinal| self.second.for_ordinal(ordinal)),
        }
    }

    pub fn impact_for_entry(&self, entry: &Entry, times: ReferenceTimes) -> ReferenceImpact<'_> {
        self.for_entry(entry).impact_at(times)
    }

    pub(crate) fn valid(
        &self,
        first: &Capture,
        second: &Capture,
        ordinals: &[BTreeSet<u32>; 2],
    ) -> bool {
        self.through >= 0
            && self
                .first
                .summary
                .receipt
                .is_none_or(|receipt| Some(receipt) != self.second.summary.receipt)
            && self.first.valid(first, &ordinals[0], self.through)
            && self.second.valid(second, &ordinals[1], self.through)
    }
}

fn positions(entries: &[Entry]) -> [BTreeSet<u32>; 2] {
    let mut first = BTreeSet::new();
    let mut second = BTreeSet::new();
    for entry in entries {
        if let Some(endpoint) = &entry.first {
            first.insert(endpoint.position.ordinal);
        }
        if let Some(endpoint) = &entry.second {
            second.insert(endpoint.position.ordinal);
        }
    }
    [first, second]
}
