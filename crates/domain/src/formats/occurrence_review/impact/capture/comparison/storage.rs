//! Immutable copies of the redacted evidence behind a capture comparison.
use super::Comparison;
use crate::{formats::FormatEvidence, snapshot::Profile, RunId};
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 16;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSummary {
    pub sequence: i64,
    pub completed_at: String,
    pub through: i64,
    pub references_through: i64,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    pub earlier: CaptureSummary,
    pub later: CaptureSummary,
    pub aligned_workloads: usize,
}

impl Comparison {
    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let comparison = Self::decode(bytes)?;
        (serde_json::to_vec(&comparison).ok()? == bytes).then_some(comparison)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let comparison = Self::decode_stored(bytes)?;
        let capture_summary = |snapshot: super::Snapshot| CaptureSummary {
            sequence: snapshot.capture.sequence,
            completed_at: snapshot.capture.completed_at,
            through: snapshot.through,
            references_through: snapshot.references.through,
        };
        Some(Summary {
            run: run.as_str().into(),
            label: comparison.earlier.query.label.label().into(),
            second_label: comparison
                .earlier
                .query
                .second_label
                .map(FormatEvidence::label)
                .map(String::from),
            profile: comparison.earlier.query.profile,
            earlier: capture_summary(comparison.earlier),
            later: capture_summary(comparison.later),
            aligned_workloads: comparison.alignment.workloads.len(),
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
            Some(runs.last()?.run.clone())
        } else {
            None
        };
        let schema_version = if runs.iter().any(|summary| summary.profile.is_some()) {
            3
        } else if runs.iter().any(|summary| summary.second_label.is_some()) {
            2
        } else {
            1
        };
        Some(Self {
            schema_version,
            runs,
            next_after,
        })
    }
}

pub trait Store {
    type Error;

    fn put_capture_impact_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_capture_impact_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_capture_impact_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
