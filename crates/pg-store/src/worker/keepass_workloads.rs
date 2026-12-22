//! Bind a recorded vault inventory to an exact scan and replay its reference receipt.
use super::{number, Broker, ReportSql};
use ds_domain::{
    keepass::{
        workloads::{
            comparison::{storage, Comparison},
            transfer::{matches_capture, Source},
            Review, ReviewRequest,
        },
        KeepassComparisonStore, KeepassStore,
    },
    snapshot::SnapshotReader,
    RunId,
};

const INSERT_SOURCE: &str = "INSERT INTO ds_private.keepass_source_v1(run_id,scan_run_id)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const SOURCE: &str = "SELECT scan_run_id FROM ds_private.keepass_source_v1 WHERE run_id=$1";
const COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.keepass_workload_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 338047 THEN snapshot END
        FROM ds_private.keepass_workload_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 338047 THEN snapshot END
        FROM ds_private.keepass_workload_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};

impl Broker<'_> {
    pub(super) fn put_keepass_source(&mut self, run: &RunId, source: &Source) -> Option<()> {
        let scan_run = i64::from(source.scan_run());
        let scan_id = RunId::parse(&scan_run.to_string())?;
        if &self.read_snapshot(&scan_id).ok()?? != source.scan() {
            return None;
        }
        self.put_keepass(run, source.inventory()).ok()?;
        let run = number(run)?;
        self.rt
            .block_on(self.tx.execute(INSERT_SOURCE, &[&run, &scan_run]))
            .ok()?;
        (self.keepass_source_scan(run)? == scan_run).then_some(())
    }

    pub(super) fn review_keepass_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<Review> {
        let scan_run = u32::try_from(self.keepass_source_scan(number(run)?)?).ok()?;
        let scan = self
            .read_snapshot(&RunId::parse(&scan_run.to_string())?)
            .ok()??;
        let inventory = self.read_keepass(run).ok()??;
        if !matches_capture(&scan, &inventory) {
            return None;
        }
        let through = self.reference_cutoff(request.references_through)?;
        let receipt = self.visible_reference_receipt(scan_run, through, scan)?;
        Review::new(inventory, request, through, receipt)
    }

    pub(super) fn replay_keepass_workload_comparison(
        &mut self,
        archive: &RunId,
        sources: &storage::ReplayRequest,
    ) -> Option<Comparison> {
        use storage::Store;

        let comparison = self.read_keepass_workload_comparison(archive).ok()??;
        let entries = self
            .read_keepass_comparison(&sources.inventory_comparison)
            .ok()??;
        let [earlier_request, later_request] = comparison.replay_requests()?;
        let [earlier, later] = sources.inventories();
        let earlier = self.review_keepass_workloads(earlier, &earlier_request)?;
        let later = self.review_keepass_workloads(later, &later_request)?;
        comparison
            .matches_sources(&entries, &earlier, &later)
            .then_some(comparison)
    }

    fn keepass_source_scan(&self, run: i64) -> Option<i64> {
        self.rt
            .block_on(self.tx.query_opt(SOURCE, &[&run]))
            .ok()??
            .try_get(0)
            .ok()
    }
}

impl storage::Store for Broker<'_> {
    type Error = ();

    fn put_keepass_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), ()> {
        self.put_report(&COMPARISON_SQL, run, comparison.encode().ok_or(())?)
    }

    fn read_keepass_workload_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        self.read_report(&COMPARISON_SQL, run, Comparison::decode_stored)
    }

    fn list_keepass_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<storage::Page, ()> {
        storage::Page::from_window(self.report_window(
            &COMPARISON_SQL,
            after,
            storage::PAGE_SIZE,
            Comparison::stored_summary,
        )?)
        .ok_or(())
    }
}
