use super::{IdentityViewReader, RunId, SqliteGraphCatalog};
use crate::{
    graph::moves::pair_at_same_location,
    StorageError::{self, Corrupt, InvalidRecord},
};
use ds_domain::{
    identity_lineage::snapshot::comparison::{
        workload_source::{Endpoint, Source},
        ReviewedObjectLocation, WorkloadReferenceOrigin, WorkloadReview,
    },
    snapshot::DOMAIN,
};
use rusqlite::OptionalExtension;

impl IdentityViewReader<'_> {
    /// Check the object pair under the same read transaction as the pages.
    /// Comparison validation checks the chosen workload references on those pages.
    pub fn review_workload_pair(
        &self,
        before: WorkloadReferenceOrigin,
        after: WorkloadReferenceOrigin,
        observed_ns: i64,
    ) -> Result<WorkloadReview, StorageError> {
        if self.catalog.domain != DOMAIN || self.references_through.is_none() {
            return Err(InvalidRecord);
        }
        let object_location = self.catalog.workload_object_location(before, after)?;
        Ok(WorkloadReview {
            before,
            after,
            observed_ns,
            object_location,
        })
    }
}

impl SqliteGraphCatalog {
    // Both captures are read under the caller's catalog transaction.
    pub(super) fn workload_object_location(
        &self,
        before: WorkloadReferenceOrigin,
        after: WorkloadReferenceOrigin,
    ) -> Result<ReviewedObjectLocation, StorageError> {
        self.workload_object_pair(before, after)
            .map(|(_, location)| location)
    }

    pub fn export_workload_object_source(
        &self,
        before: WorkloadReferenceOrigin,
        after: WorkloadReferenceOrigin,
        runs: [u32; 2],
    ) -> Result<Source, StorageError> {
        if self.domain != DOMAIN || !self.persistent {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let ([earlier, later], location) = self.workload_object_pair(before, after)?;
        let endpoint = |id: &RunId,
                        position: WorkloadReferenceOrigin,
                        run|
         -> Result<Endpoint, StorageError> {
            Ok(Endpoint {
                run,
                source_capture: position.capture,
                ordinal: position.ordinal,
                scan: self.snapshot_record(id)?.ok_or(Corrupt)?,
            })
        };
        let source = Source::new(
            endpoint(&earlier, before, runs[0])?,
            endpoint(&later, after, runs[1])?,
            location,
        )
        .ok_or(InvalidRecord)?;
        tx.commit().map_err(|_| Corrupt)?;
        Ok(source)
    }

    fn workload_object_pair(
        &self,
        before: WorkloadReferenceOrigin,
        after: WorkloadReferenceOrigin,
    ) -> Result<([RunId; 2], ReviewedObjectLocation), StorageError> {
        if before.capture >= after.capture {
            return Err(InvalidRecord);
        }
        let mut captures = self
            .connection
            .prepare("SELECT snapshot_id FROM history WHERE sequence=?1 AND domain_id=?2")
            .map_err(|_| Corrupt)?;
        let mut run = |origin: WorkloadReferenceOrigin| {
            let id: String = captures
                .query_row((origin.capture, DOMAIN), |row| row.get(0))
                .optional()
                .map_err(|_| Corrupt)?
                .ok_or(InvalidRecord)?;
            RunId::parse(&id).ok_or(Corrupt)
        };
        let earlier = run(before)?;
        let later = run(after)?;
        let same = pair_at_same_location(
            &self.connection,
            &earlier,
            before.ordinal,
            &later,
            after.ordinal,
        )?
        .ok_or(InvalidRecord)?;
        let location = if same {
            ReviewedObjectLocation::SameLocation
        } else {
            ReviewedObjectLocation::DifferentLocation
        };
        Ok(([earlier, later], location))
    }
}
