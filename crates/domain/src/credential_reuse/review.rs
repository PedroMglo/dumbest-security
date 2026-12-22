//! Explicitly reviewed links from synthetic specimens to catalog decisions.
pub mod storage;
mod workloads;

pub use super::CredentialKind;
use super::{RecordedOrigins, ReuseSnapshot, MAX_RECORDS};
pub use crate::scan_lineage::reference_page::ReferenceSummary;
use crate::{
    graph::timestamp,
    identity_lineage::journal::Decision,
    scan_lineage::MAX_REFERENCE_BYTES,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub use workloads::{CaptureWorkloads, OccurrenceWorkloads, WorkloadReport};

const MAX_IDENTITY_BYTES: usize = 48 * 1024;
pub const MAX_BYTES: usize = MAX_IDENTITY_BYTES + 2 * MAX_REFERENCE_BYTES + 512;
pub const MAX_REQUEST_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub slot: u8,
    pub event: u32,
}

pub struct Request {
    selections: Vec<Selection>,
    through: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    schema_version: u8,
    through: Option<i64>,
    #[serde(deserialize_with = "wire::records")]
    selections: Vec<Selection>,
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<WireRequest> = serde_json::from_slice(bytes).ok()?;
        if request.schema_version != 1 {
            return None;
        }
        Self::new(request.selections, request.through)
    }

    pub fn new(mut selections: Vec<Selection>, through: Option<i64>) -> Option<Self> {
        if !(2..=MAX_RECORDS).contains(&selections.len()) || through.is_some_and(|n| n < 0) {
            return None;
        }
        selections.sort_unstable_by_key(|selection| selection.slot);
        let mut events = BTreeSet::new();
        (selections
            .windows(2)
            .all(|pair| pair[0].slot != pair[1].slot)
            && selections.iter().all(|selection| {
                usize::from(selection.slot) < MAX_RECORDS
                    && selection.event > 0
                    && events.insert(selection.event)
            }))
        .then_some(Self {
            selections,
            through,
        })
    }

    pub fn selections(&self) -> &[Selection] {
        &self.selections
    }

    pub fn through(&self) -> Option<i64> {
        self.through
    }

    pub fn project(
        &self,
        report: ReuseSnapshot,
        through: i64,
        bindings: Vec<Binding>,
    ) -> Option<Review> {
        if self.through.is_some_and(|asked| asked != through)
            || self.selections.len() != bindings.len()
            || self
                .selections
                .iter()
                .zip(&bindings)
                .any(|(selection, binding)| {
                    selection.slot != binding.slot
                        || binding
                            .decision
                            .declaration
                            .is_none_or(|record| record.declaration.event != selection.event)
                })
        {
            return None;
        }
        Review::new(report, through, bindings)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub slot: u8,
    pub capture_completed_ns: i64,
    #[serde(deserialize_with = "wire::record")]
    pub decision: Decision,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Review {
    data: ReviewData,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReviewData {
    schema_version: u8,
    through: i64,
    #[serde(deserialize_with = "wire::record")]
    report: ReuseSnapshot,
    #[serde(deserialize_with = "wire::records")]
    bindings: Vec<Binding>,
    #[serde(
        default,
        deserialize_with = "workloads::required_object",
        skip_serializing_if = "Option::is_none"
    )]
    workload_references: Option<workloads::References>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relationship {
    SameDeclaredVersion,
    DifferentVersionsOfOneAsset,
    DifferentDeclaredAssets,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Match {
    pub first_slot: u8,
    pub second_slot: u8,
    pub kind: CredentialKind,
    pub relationship: Relationship,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Pair {
    pub first_slot: u8,
    pub second_slot: u8,
    pub kind: CredentialKind,
    pub relationship: Option<Relationship>,
}

impl ReuseSnapshot {
    pub fn specimen_observed_ns(&self, slot: u8) -> Option<i64> {
        let slot = usize::from(slot);
        self.slots.get(slot)?;
        let at = match &self.captures {
            Some(pair) if slot < usize::from(pair.first_later_slot) => &pair.earlier_observed_at,
            Some(pair) => &pair.later_observed_at,
            None => &self.observed_at,
        };
        timestamp(at)
            .ok()?
            .timestamp_nanos_opt()
            .filter(|ns| *ns >= 0)
    }
}

impl Review {
    pub fn new(report: ReuseSnapshot, through: i64, bindings: Vec<Binding>) -> Option<Self> {
        let review = Self {
            data: ReviewData {
                schema_version: 1,
                through,
                report,
                bindings,
                workload_references: None,
            },
        };
        review.valid().then_some(review)
    }

    pub fn for_recorded_occurrences(
        report: ReuseSnapshot,
        through: i64,
        bindings: Vec<Binding>,
    ) -> Option<Self> {
        let review = Self {
            data: ReviewData {
                schema_version: 2,
                through,
                report,
                bindings,
                workload_references: None,
            },
        };
        review.valid().then_some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(data) = serde_json::from_slice(bytes).ok()?;
        let review = Self { data };
        (bytes.len() <= review.byte_limit() && review.valid()).then_some(review)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let review = Self::decode(bytes)?;
        (review.encode()?.as_slice() == bytes).then_some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < self.byte_limit()).then_some(bytes)
    }

    fn byte_limit(&self) -> usize {
        if self.data.workload_references.is_some() {
            MAX_BYTES
        } else {
            MAX_IDENTITY_BYTES
        }
    }

    pub fn through(&self) -> i64 {
        self.data.through
    }

    pub fn compared_at(&self) -> &str {
        &self.data.report.observed_at
    }

    pub fn covers_recorded_occurrences(&self) -> bool {
        matches!(self.data.schema_version, 2 | 3)
    }

    pub fn recorded_origins(&self) -> Option<&RecordedOrigins> {
        self.data
            .report
            .recorded_origins()
            .filter(|_| self.covers_recorded_occurrences())
    }

    pub fn credential_kind(&self, slot: u8) -> Option<CredentialKind> {
        self.binding(slot)?;
        Some(self.data.report.slots[usize::from(slot)].kind)
    }

    pub fn declared_relationship(&self, first: u8, second: u8) -> Option<Relationship> {
        relationship(
            &self.binding(first)?.decision,
            &self.binding(second)?.decision,
        )
    }

    pub fn bindings(&self) -> &[Binding] {
        &self.data.bindings
    }

    pub fn binding(&self, slot: u8) -> Option<&Binding> {
        let index = self
            .bindings()
            .binary_search_by_key(&slot, |binding| binding.slot)
            .ok()?;
        Some(&self.bindings()[index])
    }

    pub fn matches(&self) -> impl Iterator<Item = Match> + '_ {
        self.pairs().filter_map(|pair| {
            Some(Match {
                first_slot: pair.first_slot,
                second_slot: pair.second_slot,
                kind: pair.kind,
                relationship: pair.relationship?,
            })
        })
    }

    pub fn pairs(&self) -> impl Iterator<Item = Pair> + '_ {
        self.bindings()
            .iter()
            .enumerate()
            .flat_map(move |(index, second)| {
                self.bindings()[..index].iter().filter_map(move |first| {
                    let earlier = usize::from(first.slot);
                    let later = usize::from(second.slot);
                    if !self.data.report.pair_matches(earlier, later) {
                        return None;
                    }
                    Some(Pair {
                        first_slot: first.slot,
                        second_slot: second.slot,
                        kind: self.data.report.slots[later].kind,
                        relationship: relationship(&first.decision, &second.decision),
                    })
                })
            })
    }

    fn valid(&self) -> bool {
        let recorded = match (&self.data.workload_references, self.data.schema_version) {
            (None, 1) => false,
            (None, 2) | (Some(_), 3)
                if self.data.report.recorded_origins().is_some()
                    && self.bindings().len() == self.data.report.slots.len()
                    && self
                        .bindings()
                        .iter()
                        .enumerate()
                        .all(|(index, binding)| usize::from(binding.slot) == index) =>
            {
                true
            }
            _ => return false,
        };
        let mut events = BTreeSet::new();
        let mut sequences = BTreeSet::new();
        let mut coverage = BTreeMap::new();
        self.through() >= 0
            && self.data.report.encode().is_some()
            && self
                .data
                .workload_references
                .as_ref()
                .is_none_or(|references| references.valid(&self.data.report))
            && (2..=MAX_RECORDS).contains(&self.bindings().len())
            && self
                .bindings()
                .windows(2)
                .all(|pair| pair[0].slot < pair[1].slot)
            && self.bindings().iter().all(|binding| {
                let decision = &binding.decision;
                let anchored = self
                    .data
                    .report
                    .recorded_occurrence(usize::from(binding.slot))
                    .is_none_or(|(capture, ordinal)| {
                        i64::from(decision.run) == capture
                            && decision.ordinal == ordinal
                            && binding.capture_completed_ns == decision.effective_ns
                    });
                decision.valid()
                    && anchored
                    && decision.through == self.through()
                    && Some(decision.effective_ns)
                        == self.data.report.specimen_observed_ns(binding.slot)
                    && (0..=decision.effective_ns).contains(&binding.capture_completed_ns)
                    && (!recorded
                        || *coverage
                            .entry(decision.run)
                            .or_insert(decision.incomplete_source_coverage)
                            == decision.incomplete_source_coverage)
                    && match decision.declaration {
                        Some(record) => {
                            (recorded || record.declaration.asset != 0)
                                && events.insert(record.declaration.event)
                                && sequences.insert(record.sequence)
                        }
                        None => recorded,
                    }
            })
    }
}

fn relationship(first: &Decision, second: &Decision) -> Option<Relationship> {
    let a = first.declaration?.declaration;
    let b = second.declaration?.declaration;
    if a.asset == 0 || b.asset == 0 {
        return None;
    }
    Some(if a.asset != b.asset {
        Relationship::DifferentDeclaredAssets
    } else if a.version != b.version {
        Relationship::DifferentVersionsOfOneAsset
    } else {
        Relationship::SameDeclaredVersion
    })
}
