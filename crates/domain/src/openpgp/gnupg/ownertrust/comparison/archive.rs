//! Bounded summaries of stored comparisons, shared by both catalog adapters.
use super::{Comparison, Outcome};
use crate::RunId;
use serde::Serialize;

pub const PAGE_SIZE: usize = 4;

#[derive(Serialize)]
pub struct Summary {
    run: String,
    earlier_capture: i64,
    later_capture: i64,
    earlier_at: String,
    later_at: String,
    compared_at: String,
    changed: usize,
    unchanged: usize,
    one_sided: usize,
}

impl Summary {
    pub fn new(run: &RunId, comparison: &Comparison) -> Option<Self> {
        let [earlier, later] = comparison.recorded_sources()?;
        let report = comparison.report()?;
        let mut summary = Self {
            run: run.as_str().into(),
            earlier_capture: earlier.capture.sequence,
            later_capture: later.capture.sequence,
            earlier_at: report.earlier.observed_at.into(),
            later_at: report.later.observed_at.into(),
            compared_at: report.compared_at.into(),
            changed: 0,
            unchanged: 0,
            one_sided: 0,
        };
        for change in report.changes {
            match change.outcome {
                Outcome::Changed => summary.changed += 1,
                Outcome::Unchanged => summary.unchanged += 1,
                Outcome::EarlierDeclarationOnly
                | Outcome::LaterDeclarationOnly
                | Outcome::EarlierPrimaryOnly
                | Outcome::LaterPrimaryOnly => summary.one_sided += 1,
            }
        }
        Some(summary)
    }
}

#[derive(Serialize)]
pub struct Page {
    schema_version: u8,
    runs: Vec<Summary>,
    next_after: Option<String>,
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
