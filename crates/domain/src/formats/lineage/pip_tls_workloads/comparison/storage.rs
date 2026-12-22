//! Catalog storage and pagination for portable pip TLS workload comparisons.
use super::Comparison;
pub use crate::formats::lineage::file_workloads::comparison::storage::{
    CaptureSummary, Page, Summary, MAX_STORED_BYTES, PAGE_SIZE,
};
use crate::RunId;

pub trait Store {
    type Error;

    fn put_pip_tls_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_pip_tls_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_pip_tls_workload_comparisons(&self, after: Option<&RunId>)
        -> Result<Page, Self::Error>;
}
