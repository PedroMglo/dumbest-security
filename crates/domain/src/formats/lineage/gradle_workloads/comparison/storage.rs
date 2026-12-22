//! Catalog storage for portable Gradle workload comparisons.
use super::Comparison;
pub use crate::formats::lineage::file_workloads::comparison::storage::{
    CaptureSummary, Page, SourceReports as ReplayRequest, Summary,
    MAX_SOURCE_REQUEST_BYTES as MAX_REPLAY_REQUEST_BYTES, MAX_STORED_BYTES, PAGE_SIZE,
};
use crate::RunId;

pub trait Store {
    type Error;

    fn put_gradle_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_gradle_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_gradle_workload_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
