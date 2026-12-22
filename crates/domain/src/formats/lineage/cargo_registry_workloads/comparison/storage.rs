//! A Cargo workload comparison bound to the exact catalog reports used to create it.
use super::{Comparison, MAX_BYTES};
use crate::formats::lineage::{
    cargo_registry_workloads::{Review, ReviewRequest},
    file_workloads::comparison::storage::{Summary, MAX_SOURCE_REQUEST_BYTES},
};
use crate::RunId;
use serde::{Deserialize, Serialize};

pub use crate::formats::lineage::file_workloads::comparison::storage::{
    SourceReports, MAX_STORED_BYTES, PAGE_SIZE,
};

pub const MAX_INPUT_BYTES: usize = MAX_SOURCE_REQUEST_BYTES + 1 + MAX_BYTES;

#[derive(Debug, PartialEq, Eq)]
pub struct Archive {
    pub sources: SourceReports,
    pub comparison: Comparison,
}

impl Archive {
    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_INPUT_BYTES {
            return None;
        }
        let mut lines = bytes.splitn(2, |&byte| byte == b'\n');
        Some(Self {
            sources: SourceReports::decode(lines.next()?)?,
            comparison: Comparison::decode(lines.next()?)?,
        })
    }

    pub fn decode_stored(reports: [RunId; 2], bytes: &[u8]) -> Option<Self> {
        Some(Self {
            sources: SourceReports::new(reports)?,
            comparison: Comparison::decode_stored(bytes)?,
        })
    }

    pub fn verify_sources<E>(
        &self,
        mut load: impl FnMut(&RunId, &ReviewRequest) -> Result<Review, E>,
    ) -> Result<bool, E> {
        let Some([earlier_request, later_request]) = self.comparison.replay_requests() else {
            return Ok(false);
        };
        let [earlier_report, later_report] = self.sources.reports();
        let earlier = load(earlier_report, &earlier_request)?;
        let later = load(later_report, &later_request)?;
        Ok(self.comparison.matches_reviews(&earlier, &later))
    }

    pub fn summary(&self, run: &RunId) -> Option<ArchiveSummary> {
        let [earlier, later] = self.sources.reports();
        Some(ArchiveSummary {
            earlier_report: earlier.as_str().into(),
            later_report: later.as_str().into(),
            review: self.comparison.summary(run)?,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveSummary {
    pub earlier_report: String,
    pub later_report: String,
    pub review: Summary,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub runs: Vec<ArchiveSummary>,
    pub next_after: Option<String>,
}

impl Page {
    pub fn from_window(mut runs: Vec<ArchiveSummary>) -> Option<Self> {
        if runs.len() > PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
            runs.last().map(|run| run.review.run.clone())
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

    fn put_cargo_registry_workload_comparison(
        &mut self,
        run: &RunId,
        archive: &Archive,
    ) -> Result<(), Self::Error>;
    fn read_cargo_registry_workload_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_cargo_registry_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<Page, Self::Error>;
}
