//! Reopen recorded reuse through its exact, explicitly bound redacted scan pair.
use super::{number, Broker, REUSE_SQL};
use ds_domain::{
    credential_reuse::{
        review::Review,
        transfer::{ReviewRequest, Source},
        ReuseSnapshot, ReuseStore,
    },
    snapshot::{Snapshot, SnapshotReader},
    RunId,
};

const INSERT: &str = "INSERT INTO ds_private.credential_reuse_source_v1
    (run_id,earlier_scan_run_id,later_scan_run_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING";
const READ: &str = "SELECT earlier_scan_run_id,later_scan_run_id
    FROM ds_private.credential_reuse_source_v1 WHERE run_id=$1";

impl Broker<'_> {
    pub(super) fn put_reuse_source(&mut self, run: &RunId, source: &Source) -> Option<()> {
        let scans = source.scans();
        for (scan_run, expected) in scans {
            if &self.reuse_source_scan(scan_run)? != expected {
                return None;
            }
        }
        self.put_reuse(run, source.report()).ok()?;
        let run = number(run)?;
        let [earlier, later] = scans.map(|(scan_run, _)| i64::from(scan_run));
        self.rt
            .block_on(self.tx.execute(INSERT, &[&run, &earlier, &later]))
            .ok()?;
        (self.reuse_source_runs(run)?.map(i64::from) == [earlier, later]).then_some(())
    }

    pub(super) fn read_reuse_source(&mut self, run: &RunId) -> Option<Source> {
        let [earlier, later] = self.reuse_source_runs(number(run)?)?;
        let report = self
            .read_report(&REUSE_SQL, run, ReuseSnapshot::decode_stored)
            .ok()??;
        let scans = [
            self.reuse_source_scan(earlier)?,
            self.reuse_source_scan(later)?,
        ];
        Source::new([earlier, later], scans, report)
    }

    pub(super) fn review_recorded_reuse(
        &mut self,
        run: &RunId,
        request: ReviewRequest,
    ) -> Option<Review> {
        let head = self.journal_watermark()?;
        let through = request.through.unwrap_or(head);
        if !(0..=head).contains(&through) {
            return None;
        }
        let reference_cutoff = if request.with_references {
            Some(self.reference_cutoff(request.references_through)?)
        } else {
            None
        };
        let ([earlier, later], [first, second], report) =
            self.read_reuse_source(run)?.into_records();
        let origins = report.recorded_origins()?;
        let mut bindings = self.recorded_reuse_bindings(
            [earlier, u32::try_from(origins.earlier.sequence).ok()?],
            &first,
            &origins.earlier.ordinals,
            0,
            through,
        )?;
        bindings.extend(self.recorded_reuse_bindings(
            [later, u32::try_from(origins.later.sequence).ok()?],
            &second,
            &origins.later.ordinals,
            bindings.len(),
            through,
        )?);
        let review = Review::for_recorded_occurrences(report, through, bindings)?;
        match reference_cutoff {
            Some(cutoff) => review.with_workload_references(
                cutoff,
                [
                    self.visible_reference_receipt(earlier, cutoff, first)?,
                    self.visible_reference_receipt(later, cutoff, second)?,
                ],
            ),
            None => Some(review),
        }
    }

    fn reuse_source_scan(&mut self, run: u32) -> Option<Snapshot> {
        self.read_snapshot(&RunId::parse(&run.to_string())?).ok()?
    }

    fn reuse_source_runs(&self, run: i64) -> Option<[u32; 2]> {
        let row = self.rt.block_on(self.tx.query_opt(READ, &[&run])).ok()??;
        Some([
            u32::try_from(row.try_get::<_, i64>(0).ok()?).ok()?,
            u32::try_from(row.try_get::<_, i64>(1).ok()?).ok()?,
        ])
    }
}
