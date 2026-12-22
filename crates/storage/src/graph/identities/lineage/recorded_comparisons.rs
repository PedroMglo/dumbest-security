//! Revalidate local comparison evidence against its originating catalog.
use super::{IdentityViewReader, SqliteGraphCatalog};
use crate::graph::identities::EffectiveDecisions;
use crate::StorageError::{self, InvalidRecord};
use ds_domain::identity_lineage::snapshot::comparison::{
    storage::StoredComparison, ComparisonSnapshot, MembershipDecisionQuery, MembershipReceipt,
};
use ds_domain::RunId;
use rusqlite::params;
use std::collections::{btree_map::Entry, BTreeMap};

impl IdentityViewReader<'_> {
    pub fn bind_comparison_decisions(
        &self,
        snapshot: ComparisonSnapshot,
    ) -> Result<ComparisonSnapshot, StorageError> {
        let evidence = snapshot
            .project_membership_decisions(|queries| self.catalog.read_comparison_receipts(queries))?
            .ok_or(InvalidRecord)?;
        snapshot
            .with_membership_decisions(evidence)
            .ok_or(InvalidRecord)
    }
}

impl SqliteGraphCatalog {
    /// Replay the bounded pages and object reviews within the caller's transaction.
    pub(in crate::graph) fn check_comparison_origins(
        &self,
        report: &StoredComparison,
    ) -> Result<(), StorageError> {
        if !report.requires_catalog_replay() {
            return Ok(());
        }
        let snapshot = report.snapshot();
        let endpoints = snapshot.endpoints();
        let first = endpoints[0].first().ok_or(InvalidRecord)?;
        let references_through = first.context().references_through;
        if let Some(through) = references_through {
            self.workload_watermark(Some(through))?;
        }
        let formats_through = first.formats_through();
        if let Some(through) = formats_through {
            self.format_evidence_watermark(Some(through))?;
        }
        let verified_formats_through = snapshot.verified_formats_through();
        if let Some(through) = verified_formats_through {
            self.occurrence_format_watermark(Some(through))?;
        }
        for expected in endpoints.into_iter().flatten() {
            let page = expected.context();
            let projection = self.read_identity_projection(
                page.asset,
                &page.effective_at(),
                Some(page.through),
                page.after,
                references_through,
                verified_formats_through,
            )?;
            if self.snapshot_from_projection(projection, formats_through)? != *expected {
                return Err(InvalidRecord);
            }
        }
        for review in snapshot.workload_reviews() {
            if self.workload_object_location(review.before, review.after)? != review.object_location
            {
                return Err(InvalidRecord);
            }
        }
        if let Some(expected) = snapshot.membership_decisions() {
            let actual = snapshot
                .project_membership_decisions(|queries| self.read_comparison_receipts(queries))?;
            if actual.as_ref() != Some(expected) {
                return Err(InvalidRecord);
            }
        }
        Ok(())
    }

    fn read_comparison_receipts(
        &self,
        queries: &[MembershipDecisionQuery],
    ) -> Result<Vec<Option<MembershipReceipt>>, StorageError> {
        let mut position = self
            .connection
            .prepare(
                "SELECT h.snapshot_id FROM history h JOIN locations l USING(snapshot_id)
             WHERE h.domain_id=?1 AND h.sequence=?2 AND l.ordinal=?3",
            )
            .map_err(|_| InvalidRecord)?;
        let mut readers = BTreeMap::new();
        queries
            .iter()
            .map(|query| {
                let run = position
                    .query_row(params![self.domain, query.capture, query.ordinal], |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(|_| InvalidRecord)?;
                let run = RunId::parse(&run).ok_or(InvalidRecord)?;
                let reader = match readers.entry((query.through, query.effective_ns)) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => entry.insert(EffectiveDecisions::prepare(
                        &self.connection,
                        &self.domain,
                        query.through,
                        query.effective_ns,
                    )?),
                };
                Ok(reader
                    .read(&run, query.ordinal)?
                    .map(|entry| MembershipReceipt {
                        sequence: entry.sequence,
                        event: entry.event,
                        asset: entry.asset.unwrap_or(0),
                        version: entry.version.unwrap_or(0),
                        effective_ns: entry.effective_ns,
                        recorded_ns: entry.recorded_ns,
                    }))
            })
            .collect()
    }
}
