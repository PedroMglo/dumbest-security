//! Archive a comparison together with the capture bindings needed to replay it.
use super::{reference_date, Comparison, Request};
use crate::RunId;
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 4;

pub struct Stored {
    runs: [RunId; 2],
    pub comparison: Comparison,
}

impl Stored {
    pub fn decode(runs: [RunId; 2], bytes: &[u8]) -> Option<Self> {
        if runs[0] == runs[1] {
            return None;
        }
        let comparison = Comparison::decode(bytes)?;
        (comparison.encode()? == bytes).then_some(Self { runs, comparison })
    }

    pub fn matches_request(&self, request: &Request) -> bool {
        let comparison = &self.comparison;
        request.runs == self.runs
            && request.times == [comparison.earlier.times, comparison.later.times]
            && request.files == comparison.files
            && request.alignment == comparison.alignment
            && request
                .references_through
                .is_none_or(|through| through == comparison.references_through)
    }

    pub fn replay_request(&self) -> Request {
        let comparison = &self.comparison;
        Request {
            runs: self.runs.clone(),
            times: [comparison.earlier.times, comparison.later.times],
            references_through: Some(comparison.references_through),
            files: comparison.files.clone(),
            alignment: comparison.alignment.clone(),
        }
    }

    pub fn summary(&self, run: &RunId) -> Summary {
        let comparison = &self.comparison;
        Summary {
            run: run.as_str().into(),
            earlier_completed_at: reference_date(comparison.earlier.completed_ns),
            later_completed_at: reference_date(comparison.later.completed_ns),
            references_through: comparison.references_through,
            paired_files: comparison.files.len(),
            paired_workloads: comparison.alignment.workloads.len(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub earlier_completed_at: String,
    pub later_completed_at: String,
    pub references_through: i64,
    pub paired_files: usize,
    pub paired_workloads: usize,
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
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

pub trait Store {
    type Error;
    fn save_capture_lineage_comparison(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<i64, Self::Error>;
    fn read_capture_lineage_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_capture_lineage_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
