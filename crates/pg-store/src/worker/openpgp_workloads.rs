//! Bind a redacted inventory to a stored scan and replay its reference receipt.
use super::{number, Broker, ReportSql};
use ds_domain::{
    openpgp::{
        gnupg,
        workloads::{
            comparison::{storage, Comparison},
            transfer::{matches_capture, matches_captures, PairSource, ReviewRequest, Source},
            Review,
        },
        OpenPgpStore,
    },
    snapshot::SnapshotReader,
    RunId,
};

const INSERT_SOURCE: &str = "INSERT INTO ds_private.openpgp_source_v1(run_id,scan_run_id)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const SOURCE: &str = "SELECT scan_run_id FROM ds_private.openpgp_source_v1 WHERE run_id=$1";
const INSERT_PAIR_SOURCE: &str =
    "INSERT INTO ds_private.openpgp_pair_source_v1(run_id,earlier_scan_run_id,later_scan_run_id)
    VALUES ($1,$2,$3) ON CONFLICT DO NOTHING";
const PAIR_SOURCE: &str = "SELECT earlier_scan_run_id,later_scan_run_id FROM ds_private.openpgp_pair_source_v1 WHERE run_id=$1";
const COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.openpgp_workload_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 125055 THEN snapshot END
        FROM ds_private.openpgp_workload_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 125055 THEN snapshot END
        FROM ds_private.openpgp_workload_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};

impl Broker<'_> {
    pub(super) fn put_openpgp_pair_source(
        &mut self,
        run: &RunId,
        source: &PairSource,
    ) -> Option<()> {
        let scans = source.scans();
        for (scan_run, expected) in scans {
            let id = RunId::parse(&scan_run.to_string())?;
            if &self.read_snapshot(&id).ok()?? != expected {
                return None;
            }
        }
        self.put_openpgp(run, source.pair()).ok()?;
        let run = number(run)?;
        let [earlier, later] = scans.map(|(scan_run, _)| i64::from(scan_run));
        self.rt
            .block_on(
                self.tx
                    .execute(INSERT_PAIR_SOURCE, &[&run, &earlier, &later]),
            )
            .ok()?;
        (self.openpgp_pair_scan_runs(run)? == [earlier, later]).then_some(())
    }

    fn openpgp_pair_scan_runs(&self, run: i64) -> Option<[i64; 2]> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(PAIR_SOURCE, &[&run]))
            .ok()??;
        Some([row.try_get(0).ok()?, row.try_get(1).ok()?])
    }

    pub(super) fn put_openpgp_source(&mut self, run: &RunId, source: &Source) -> Option<()> {
        let scan_run = source.scan_run();
        let scan_id = RunId::parse(&scan_run.to_string())?;
        let scan = self.read_snapshot(&scan_id).ok()??;
        if &scan != source.scan() {
            return None;
        }
        self.put_openpgp(run, source.inventory()).ok()?;
        let run = number(run)?;
        let scan_run = i64::from(scan_run);
        self.rt
            .block_on(self.tx.execute(INSERT_SOURCE, &[&run, &scan_run]))
            .ok()?;
        (self.openpgp_source_scan(run)? == scan_run).then_some(())
    }

    pub(super) fn review_openpgp_workloads(
        &mut self,
        run: &RunId,
        request: ReviewRequest,
    ) -> Option<Review> {
        let through = self.reference_cutoff(request.references_through)?;
        let scan_run = u32::try_from(self.openpgp_source_scan(number(run)?)?).ok()?;
        let scan = self
            .read_snapshot(&RunId::parse(&scan_run.to_string())?)
            .ok()??;
        let inventory = self.read_openpgp(run).ok()??;
        if !matches_capture(&scan, &inventory) {
            return None;
        }
        let receipt = self.visible_reference_receipt(scan_run, through, scan)?;
        Review::new(
            inventory,
            request.effective_at.as_deref(),
            request.known_at.as_deref(),
            through,
            receipt,
        )
    }

    pub(super) fn review_gnupg_keyrings(
        &mut self,
        configuration: &RunId,
        inventory: &RunId,
    ) -> Option<gnupg::Review> {
        let configuration = self.read_format_lineage_source(configuration)?;
        let scan_run = self.openpgp_source_scan(number(inventory)?)?;
        if i64::from(configuration.scan_run()) != scan_run {
            return None;
        }
        let inventory = self.read_openpgp(inventory).ok()??;
        if !matches_capture(configuration.scan(), &inventory) {
            return None;
        }
        gnupg::Review::new(configuration.into_lineage(), inventory)
    }

    pub(super) fn compare_gnupg_keyrings(
        &mut self,
        earlier: &RunId,
        request: &gnupg::comparison::CompareRequest,
    ) -> Option<gnupg::comparison::Comparison> {
        let later = RunId::parse(&request.later_configuration_run.to_string())?;
        let pair_run = RunId::parse(&request.key_pair_run.to_string())?;
        self.gnupg_comparison_in([earlier, &later, &pair_run])
            .map(|(comparison, _)| comparison)
    }

    pub(super) fn gnupg_comparison_in(
        &mut self,
        [earlier, later, pair_run]: [&RunId; 3],
    ) -> Option<(gnupg::comparison::Comparison, [RunId; 2])> {
        let earlier = self.read_format_lineage_source(earlier)?;
        let later = self.read_format_lineage_source(later)?;
        if self.openpgp_pair_scan_runs(number(pair_run)?)?
            != [i64::from(earlier.scan_run()), i64::from(later.scan_run())]
        {
            return None;
        }
        let pair = self.read_openpgp(pair_run).ok()??;
        if !matches_captures([earlier.scan(), later.scan()], &pair) {
            return None;
        }
        let scans = [
            RunId::parse(&earlier.scan_run().to_string())?,
            RunId::parse(&later.scan_run().to_string())?,
        ];
        let comparison =
            gnupg::comparison::Comparison::new(earlier.into_lineage(), later.into_lineage(), pair)?;
        Some((comparison, scans))
    }

    fn openpgp_source_scan(&self, run: i64) -> Option<i64> {
        self.rt
            .block_on(self.tx.query_opt(SOURCE, &[&run]))
            .ok()??
            .try_get(0)
            .ok()
    }
}

impl storage::Store for Broker<'_> {
    type Error = ();

    fn put_openpgp_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), ()> {
        self.put_report(&COMPARISON_SQL, run, comparison.encode().ok_or(())?)
    }

    fn read_openpgp_workload_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        self.read_report(&COMPARISON_SQL, run, Comparison::decode_stored)
    }

    fn list_openpgp_workload_comparisons(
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
