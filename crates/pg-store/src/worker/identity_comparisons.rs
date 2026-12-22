//! Archive portable comparisons and replay archived observations at their receipts.
use super::{database_policy, Broker, IdentityAttachments, IDENTITY_COMPARISON_SQL};
use ds_domain::{
    identity_lineage::{
        journal::{Journal, Query},
        snapshot::comparison::{
            storage::{Page, Store, StoredComparison, PAGE_SIZE},
            MembershipDecisionQuery, MembershipReceipt,
        },
    },
    RunId,
};

impl Broker<'_> {
    pub(super) fn read_comparison_receipts(
        &self,
        queries: &[MembershipDecisionQuery],
    ) -> Result<Vec<Option<MembershipReceipt>>, ()> {
        let captures: Vec<_> = queries.iter().map(|query| query.capture).collect();
        let ordinals: Vec<_> = queries
            .iter()
            .map(|query| i64::from(query.ordinal))
            .collect();
        let cutoffs: Vec<_> = queries.iter().map(|query| query.through).collect();
        let dates: Vec<_> = queries.iter().map(|query| query.effective_ns).collect();
        let rows = self
            .rt
            .block_on(self.tx.query(
                "SELECT q.slot,e.event_id,e.sequence,e.asset,e.version,e.effective_ns,e.recorded_ns
             FROM unnest($1::bigint[], $2::bigint[], $3::bigint[], $4::bigint[])
                   WITH ORDINALITY AS q(run_id,ordinal,through,effective_ns,slot)
             LEFT JOIN LATERAL (
                 SELECT event_id,sequence,asset,version,effective_ns,recorded_ns
                 FROM ds_private.identity_event_v1
                 WHERE run_id=q.run_id AND ordinal=q.ordinal AND sequence<=q.through
                   AND effective_ns<=q.effective_ns
                 ORDER BY sequence DESC LIMIT 1
             ) e ON true ORDER BY q.slot",
                &[&captures, &ordinals, &cutoffs, &dates],
            ))
            .map_err(|_| ())?;
        if rows.len() != queries.len() {
            return Err(());
        }
        rows.iter()
            .enumerate()
            .map(|(index, row)| {
                if row.try_get::<_, i64>(0).map_err(|_| ())? != (index + 1) as i64 {
                    return Err(());
                }
                let Some(event) = row.try_get::<_, Option<i64>>(1).map_err(|_| ())? else {
                    return Ok(None);
                };
                let number = |column| {
                    u32::try_from(row.try_get::<_, i64>(column).map_err(|_| ())?).map_err(|_| ())
                };
                Ok(Some(MembershipReceipt {
                    event: u32::try_from(event).map_err(|_| ())?,
                    sequence: row.try_get(2).map_err(|_| ())?,
                    asset: number(3)?,
                    version: number(4)?,
                    effective_ns: row.try_get(5).map_err(|_| ())?,
                    recorded_ns: row.try_get(6).map_err(|_| ())?,
                }))
            })
            .collect()
    }

    fn check_identity_comparison_sources<'a>(
        &self,
        reports: impl IntoIterator<Item = &'a StoredComparison>,
    ) -> Result<(), ()> {
        let mut attachments = IdentityAttachments::default();
        let mut replayed = Vec::new();
        for report in reports {
            if report.requires_catalog_replay() {
                let first = report.snapshot().endpoints()[0].first().ok_or(())?;
                attachments.verified_formats |= report.includes_verified_formats();
                attachments.references |= first.context().references_through.is_some();
                attachments.formats |= first.formats_through().is_some();
                attachments.workload_objects |= !report.snapshot().workload_reviews().is_empty();
                replayed.push(report);
            }
        }
        if replayed.is_empty() {
            return Ok(());
        }

        // The archive relation is already locked. Add only the source relations
        // used by this bounded window, including the listing's lookahead.
        let (lock, tables) = attachments.lock_and_tables();
        self.rt
            .block_on(database_policy::lock_and_check(&self.tx, &lock, &tables))
            .ok_or(())?;
        for report in replayed {
            let reviews = report.snapshot().workload_reviews();
            let locations = self
                .workload_object_locations(
                    reviews.iter().map(|review| (review.before, review.after)),
                )
                .ok_or(())?;
            if !locations
                .into_iter()
                .eq(reviews.iter().map(|review| review.object_location))
            {
                return Err(());
            }
            for expected in report.snapshot().endpoints().into_iter().flatten() {
                let context = expected.context();
                let query = Query {
                    schema_version: 1,
                    asset: context.asset,
                    effective_ns: context.effective_ns,
                    through: Some(context.through),
                    after: context.after,
                    with_references: false,
                    references_through: context.references_through,
                    with_format_evidence: false,
                    formats_through: expected.formats_through(),
                    with_verified_formats: false,
                    verified_formats_through: expected
                        .verified_formats()
                        .map(|formats| formats.through()),
                };
                if self.membership(query)? != *expected {
                    return Err(());
                }
            }
            if let Some(expected) = report.snapshot().membership_decisions() {
                let actual = report.snapshot().project_membership_decisions(|queries| {
                    self.read_comparison_receipts(queries)
                })?;
                if actual.as_ref() != Some(expected) {
                    return Err(());
                }
            }
        }
        Ok(())
    }
}

impl Store for Broker<'_> {
    type Error = ();

    fn put_identity_comparison(&mut self, run: &RunId, pair: &StoredComparison) -> Result<(), ()> {
        self.check_identity_comparison_sources([pair])?;
        self.put_report(&IDENTITY_COMPARISON_SQL, run, pair.encode().ok_or(())?)
    }

    fn read_identity_comparison(&self, run: &RunId) -> Result<Option<StoredComparison>, ()> {
        let pair = self.read_report(
            &IDENTITY_COMPARISON_SQL,
            run,
            StoredComparison::decode_stored,
        )?;
        self.check_identity_comparison_sources(pair.iter())?;
        Ok(pair)
    }

    fn list_identity_comparisons(&self, after: Option<&RunId>) -> Result<Page, ()> {
        let window =
            self.report_window(&IDENTITY_COMPARISON_SQL, after, PAGE_SIZE, |run, bytes| {
                Some((run.clone(), StoredComparison::decode_stored(bytes)?))
            })?;
        self.check_identity_comparison_sources(window.iter().map(|(_, pair)| pair))?;
        let summaries = window
            .into_iter()
            .map(|(run, pair)| pair.summary(&run).ok_or(()))
            .collect::<Result<Vec<_>, _>>()?;
        Page::from_window(summaries).ok_or(())
    }
}
