use super::{nanos, EffectiveDecisions, GraphStoragePort, SqliteGraphCatalog, WorkloadReferences};
use crate::StorageError::{self, Corrupt, InvalidRecord};
use ds_domain::{
    coverage::Summary,
    credential_reuse::review::{Binding, Request, Review},
    snapshot::DOMAIN,
    RunId,
};
use rusqlite::{params, OptionalExtension};
use std::collections::BTreeMap;

impl SqliteGraphCatalog {
    pub fn review_recorded_reuse(
        &self,
        run: &RunId,
        through: Option<i64>,
    ) -> Result<Review, StorageError> {
        self.review_recorded_reuse_with_references(run, through, WorkloadReferences::Omit)
    }

    pub fn review_recorded_reuse_with_references(
        &self,
        run: &RunId,
        through: Option<i64>,
        references: WorkloadReferences,
    ) -> Result<Review, StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let report = self.reuse_record(run)?.ok_or(InvalidRecord)?;
        let origins = report.recorded_origins().ok_or(InvalidRecord)?;
        let through = self.identity_watermark(through)?;
        let references_through = match references {
            WorkloadReferences::Omit => None,
            WorkloadReferences::Through(cutoff) => Some(self.workload_watermark(cutoff)?),
        };
        let mut captures = tx
            .prepare("SELECT snapshot_id,completed_at,summary FROM history WHERE sequence=?1 AND domain_id=?2")
            .map_err(|_| Corrupt)?;
        let mut bindings =
            Vec::with_capacity(origins.earlier.ordinals.len() + origins.later.ordinals.len());
        let mut receipts = [None, None];
        for (origin, receipt) in [&origins.earlier, &origins.later]
            .into_iter()
            .zip(&mut receipts)
        {
            let (source, completed, summary): (String, String, Vec<u8>) = captures
                .query_row(params![origin.sequence, self.domain], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .optional()
                .map_err(|_| Corrupt)?
                .ok_or(InvalidRecord)?;
            let source = RunId::parse(&source).ok_or(Corrupt)?;
            let completed = nanos(&completed).map_err(|_| Corrupt)?;
            let summary = Summary::decode(&summary).ok_or(Corrupt)?;
            if summary.unique_candidates != u64::from(origin.candidates)
                || report.specimen_observed_ns(bindings.len() as u8) != Some(completed)
            {
                return Err(InvalidRecord);
            }
            if let Some(cutoff) = references_through {
                let saved = self.load_graph(&source)?.ok_or(Corrupt)?;
                *receipt = self.reference_receipt_at(&source, cutoff, &saved)?;
            }
            let mut reader = EffectiveDecisions::prepare(&tx, DOMAIN, through, completed)?;
            for &ordinal in &origin.ordinals {
                bindings.push(Binding {
                    slot: bindings.len() as u8,
                    capture_completed_ns: completed,
                    decision: reader.portable(
                        &source,
                        origin.sequence,
                        ordinal,
                        !summary.complete_within_requested_scope,
                    )?,
                });
            }
        }
        let review = Review::for_recorded_occurrences(report, through, bindings).ok_or(Corrupt)?;
        match references_through {
            Some(cutoff) => review
                .with_workload_references(cutoff, receipts)
                .ok_or(Corrupt),
            None => Ok(review),
        }
    }

    pub fn review_reuse(&self, run: &RunId, request: &Request) -> Result<Review, StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let report = self.reuse_record(run)?.ok_or(InvalidRecord)?;
        let through = self.identity_watermark(request.through())?;
        let mut anchors = tx
            .prepare(
                "SELECT e.snapshot_id,e.ordinal,h.sequence,h.completed_at
             FROM identity_events e JOIN history h USING(snapshot_id)
             WHERE e.event_id=?1 AND h.domain_id=?2 AND e.sequence<=?3",
            )
            .map_err(|_| Corrupt)?;
        let mut verified = BTreeMap::new();
        let mut readers = BTreeMap::new();
        let mut bindings = Vec::with_capacity(request.selections().len());
        for selected in request.selections() {
            let observed = report
                .specimen_observed_ns(selected.slot)
                .ok_or(InvalidRecord)?;
            let (source, ordinal, capture, completed) = anchors
                .query_row(params![selected.event, self.domain, through], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, u32>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .optional()
                .map_err(|_| Corrupt)?
                .ok_or(InvalidRecord)?;
            let completed = nanos(&completed).map_err(|_| Corrupt)?;
            if completed > observed
                || report
                    .recorded_occurrence(usize::from(selected.slot))
                    .is_some_and(|origin| origin != (capture, ordinal) || completed != observed)
            {
                return Err(InvalidRecord);
            }
            let source = RunId::parse(&source).ok_or(Corrupt)?;
            let incomplete = match verified.entry(capture) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let scan = self.load_graph(&source)?.ok_or(Corrupt)?;
                    *entry.insert(scan.has_incomplete_coverage())
                }
            };
            let reader = match readers.entry(observed) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(EffectiveDecisions::prepare(&tx, DOMAIN, through, observed)?)
                }
            };
            let decision = reader.portable(&source, capture, ordinal, incomplete)?;
            if !decision.declaration.is_some_and(|receipt| {
                receipt.declaration.event == selected.event && receipt.declaration.asset != 0
            }) {
                return Err(InvalidRecord);
            }
            bindings.push(Binding {
                slot: selected.slot,
                capture_completed_ns: completed,
                decision,
            });
        }
        request.project(report, through, bindings).ok_or(Corrupt)
    }
}
