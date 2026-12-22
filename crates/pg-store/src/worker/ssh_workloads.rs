//! Bind a recorded SSH inventory to a scan and replay its reference receipt.
use super::{number, Broker};
use ds_domain::{
    snapshot::SnapshotReader,
    ssh::{
        configuration::{
            self,
            comparison::{CompareRequest, Comparison, ComparisonKind},
        },
        workloads::{
            transfer::{matches_capture, matches_captures, PairSource, Source},
            Review, ReviewRequest,
        },
        SshStore,
    },
    RunId,
};

const INSERT_SOURCE: &str = "INSERT INTO ds_private.ssh_source_v1(run_id,scan_run_id)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const SOURCE: &str = "SELECT scan_run_id FROM ds_private.ssh_source_v1 WHERE run_id=$1";
const INSERT_PAIR_SOURCE: &str =
    "INSERT INTO ds_private.ssh_pair_source_v1(run_id,earlier_scan_run_id,later_scan_run_id)
    VALUES ($1,$2,$3) ON CONFLICT DO NOTHING";
const PAIR_SOURCE: &str = "SELECT earlier_scan_run_id,later_scan_run_id FROM ds_private.ssh_pair_source_v1 WHERE run_id=$1";

impl Broker<'_> {
    pub(super) fn put_ssh_pair_source(&mut self, run: &RunId, source: &PairSource) -> Option<()> {
        let scans = source.scans();
        for (scan_run, expected) in scans {
            let id = RunId::parse(&scan_run.to_string())?;
            if &self.read_snapshot(&id).ok()?? != expected {
                return None;
            }
        }
        self.put_ssh(run, source.pair()).ok()?;
        let run = number(run)?;
        let [earlier, later] = scans.map(|(scan_run, _)| i64::from(scan_run));
        self.rt
            .block_on(
                self.tx
                    .execute(INSERT_PAIR_SOURCE, &[&run, &earlier, &later]),
            )
            .ok()?;
        (self.ssh_pair_scan_runs(run)? == [earlier, later]).then_some(())
    }

    pub(super) fn compare_ssh_configuration(
        &mut self,
        earlier: &RunId,
        request: &CompareRequest,
        kind: ComparisonKind,
    ) -> Option<Comparison> {
        let later = RunId::parse(&request.later_configuration_run.to_string())?;
        let pair_run = RunId::parse(&request.key_pair_run.to_string())?;
        let earlier = self.read_format_lineage_source(earlier)?;
        let later = self.read_format_lineage_source(&later)?;
        if self.ssh_pair_scan_runs(number(&pair_run)?)?
            != [i64::from(earlier.scan_run()), i64::from(later.scan_run())]
        {
            return None;
        }
        let pair = self.read_ssh(&pair_run).ok()??;
        if !matches_captures([earlier.scan(), later.scan()], &pair) {
            return None;
        }
        Comparison::new_for(kind, earlier.into_lineage(), later.into_lineage(), pair)
    }

    fn ssh_pair_scan_runs(&self, run: i64) -> Option<[i64; 2]> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(PAIR_SOURCE, &[&run]))
            .ok()??;
        Some([row.try_get(0).ok()?, row.try_get(1).ok()?])
    }

    pub(super) fn review_ssh_configuration(
        &mut self,
        configuration: &RunId,
        inventory: &RunId,
        kind: configuration::Kind,
    ) -> Option<configuration::Review> {
        let configuration = self.read_format_lineage_source(configuration)?;
        let scan_run = self.ssh_source_scan(number(inventory)?)?;
        if i64::from(configuration.scan_run()) != scan_run {
            return None;
        }
        let inventory = self.read_ssh(inventory).ok()??;
        if !matches_capture(configuration.scan(), &inventory) {
            return None;
        }
        let (_, lineage) = configuration.into_records();
        configuration::Review::new_for(kind, lineage, inventory)
    }

    pub(super) fn put_ssh_source(&mut self, run: &RunId, source: &Source) -> Option<()> {
        let scan_run = i64::from(source.scan_run());
        let scan_id = RunId::parse(&scan_run.to_string())?;
        if &self.read_snapshot(&scan_id).ok()?? != source.scan() {
            return None;
        }
        self.put_ssh(run, source.inventory()).ok()?;
        let run = number(run)?;
        self.rt
            .block_on(self.tx.execute(INSERT_SOURCE, &[&run, &scan_run]))
            .ok()?;
        (self.ssh_source_scan(run)? == scan_run).then_some(())
    }

    pub(super) fn review_ssh_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<Review> {
        let scan_run = u32::try_from(self.ssh_source_scan(number(run)?)?).ok()?;
        let scan = self
            .read_snapshot(&RunId::parse(&scan_run.to_string())?)
            .ok()??;
        let inventory = self.read_ssh(run).ok()??;
        if !matches_capture(&scan, &inventory) {
            return None;
        }
        let through = self.reference_cutoff(request.references_through)?;
        let receipt = self.visible_reference_receipt(scan_run, through, scan)?;
        Review::new(inventory, request, through, receipt)
    }

    fn ssh_source_scan(&self, run: i64) -> Option<i64> {
        self.rt
            .block_on(self.tx.query_opt(SOURCE, &[&run]))
            .ok()??
            .try_get(0)
            .ok()
    }
}
