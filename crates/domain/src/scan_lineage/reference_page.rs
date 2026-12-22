//! A bounded projection of one immutable declaration batch.
use super::{Declaration, ReferenceReceipt, MAX_REFERENCES};
use crate::{file_objects::history::Capture, graph::timestamp, wire};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_REVIEW_REQUEST_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    schema_version: u8,
    pub effective_at: Option<String>,
    pub known_at: Option<String>,
    pub references_through: Option<i64>,
}

impl ReviewRequest {
    pub fn new(
        effective_at: Option<String>,
        known_at: Option<String>,
        references_through: Option<i64>,
    ) -> Option<Self> {
        let request = Self {
            schema_version: 1,
            effective_at,
            known_at,
            references_through,
        };
        request.valid().then_some(request)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REVIEW_REQUEST_BYTES {
            return None;
        }
        let wire::Object(request): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        request.valid().then_some(request)
    }

    pub(crate) fn valid(&self) -> bool {
        self.schema_version == 1
            && self.references_through.is_none_or(|through| through >= 0)
            && [&self.effective_at, &self.known_at]
                .into_iter()
                .all(|time| time.as_deref().is_none_or(|at| timestamp_ns(at).is_some()))
    }
}

pub(crate) fn timestamp_ns(at: &str) -> Option<i64> {
    let ns = timestamp(at).ok()?.timestamp_nanos_opt()?;
    (ns >= 0).then_some(ns)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceSummary {
    pub receipt: Option<i64>,
    pub declared: usize,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Batch {
    #[serde(deserialize_with = "wire::record")]
    pub summary: ReferenceSummary,
    #[serde(deserialize_with = "wire::records")]
    items: Vec<Declaration>,
}

impl Batch {
    pub fn for_positions(receipt: Option<ReferenceReceipt>, positions: &BTreeSet<u32>) -> Self {
        match receipt {
            Some(receipt) => Self {
                summary: ReferenceSummary {
                    receipt: Some(receipt.sequence),
                    declared: receipt.declarations.len(),
                },
                items: receipt
                    .declarations
                    .into_iter()
                    .filter(|item| positions.contains(&u32::from(item.occurrence())))
                    .collect(),
            },
            None => Self {
                summary: ReferenceSummary::default(),
                items: Vec::new(),
            },
        }
    }

    pub fn valid(&self, capture: &Capture, positions: &BTreeSet<u32>, through: i64) -> bool {
        let Some(completed) = timestamp(&capture.completed_at)
            .ok()
            .and_then(|date| date.timestamp_nanos_opt())
        else {
            return false;
        };
        self.valid_at(completed, capture.candidates, positions, through)
    }

    pub(crate) fn valid_at(
        &self,
        completed: i64,
        candidates: u32,
        positions: &BTreeSet<u32>,
        through: i64,
    ) -> bool {
        let Some(receipt) = self.summary.receipt else {
            return self.summary.declared == 0 && self.items.is_empty();
        };
        (1..=through).contains(&receipt)
            && (1..=MAX_REFERENCES).contains(&self.summary.declared)
            && self.items.len() <= self.summary.declared
            && (positions.len() < candidates as usize || self.items.len() == self.summary.declared)
            && self.items.iter().all(|item| {
                positions.contains(&u32::from(item.occurrence()))
                    && item.valid_interval()
                    && item.observed_ns() >= completed
            })
            && self.items.windows(2).all(|pair| {
                (pair[0].occurrence(), pair[0].workload())
                    < (pair[1].occurrence(), pair[1].workload())
            })
    }

    pub fn for_ordinal(&self, ordinal: u32) -> &[Declaration] {
        let start = self
            .items
            .partition_point(|record| u32::from(record.occurrence()) < ordinal);
        let end = self
            .items
            .partition_point(|record| u32::from(record.occurrence()) <= ordinal);
        &self.items[start..end]
    }

    pub(crate) fn declarations(&self) -> &[Declaration] {
        &self.items
    }

    pub(crate) fn omitted(&self) -> usize {
        self.summary.declared - self.items.len()
    }

    pub fn covers_batch(&self, positions: &BTreeSet<u32>) -> bool {
        self.items.len() == self.summary.declared
            && positions
                .iter()
                .all(|&ordinal| !self.for_ordinal(ordinal).is_empty())
    }
}

#[derive(Default, Serialize)]
pub struct EffectiveReferences<'a> {
    pub active: Vec<&'a Declaration>,
    pub not_yet_effective: usize,
    pub ended: usize,
}

impl<'a> EffectiveReferences<'a> {
    pub(crate) fn at(declarations: &'a [Declaration], effective: i64, known: i64) -> Self {
        let mut result = Self::default();
        for declaration in declarations
            .iter()
            .filter(|item| item.observed_ns() <= known)
        {
            if declaration.active_at(effective) {
                result.active.push(declaration);
            } else if declaration.starts_after(effective) {
                result.not_yet_effective += 1;
            } else {
                result.ended += 1;
            }
        }
        result
    }
}
