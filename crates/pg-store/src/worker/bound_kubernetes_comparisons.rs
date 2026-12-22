//! Reopen recorded Kubernetes evidence against both explicitly bound scan rows.
use super::{number, scan_from_columns, Broker};
use ds_domain::{
    kubernetes::comparison::transfer::{Source, MAX_BYTES},
    snapshot::SnapshotReader,
    RunId,
};

const _: () = assert!(MAX_BYTES == 1_246_208);
const INSERT: &str = "INSERT INTO ds_private.bound_kubernetes_comparison_v1
    (run_id,earlier_scan_run_id,later_scan_run_id,snapshot)
    VALUES ($1,$2,$3,$4) ON CONFLICT (run_id) DO NOTHING";
const READ: &str = "SELECT
    CASE WHEN octet_length(a.snapshot) BETWEEN 1 AND $2 THEN a.snapshot END,
    a.earlier_scan_run_id,a.later_scan_run_id,
    CASE WHEN octet_length(s1.projection) BETWEEN 1 AND 524288 THEN s1.projection END,
    CASE WHEN octet_length(c1.summary) BETWEEN 1 AND 4096 THEN c1.summary END,
    CASE WHEN octet_length(s2.projection) BETWEEN 1 AND 524288 THEN s2.projection END,
    CASE WHEN octet_length(c2.summary) BETWEEN 1 AND 4096 THEN c2.summary END
    FROM ds_private.bound_kubernetes_comparison_v1 a
    JOIN ds_private.scan_v1 s1 ON s1.run_id=a.earlier_scan_run_id
    JOIN ds_private.coverage_v1 c1 ON c1.run_id=s1.run_id
    JOIN ds_private.scan_v1 s2 ON s2.run_id=a.later_scan_run_id
    JOIN ds_private.coverage_v1 c2 ON c2.run_id=s2.run_id
    WHERE a.run_id=$1";

impl Broker<'_> {
    pub(super) fn put_bound_kubernetes_comparison(
        &mut self,
        run: &RunId,
        source: &Source,
    ) -> Option<()> {
        let run = number(run)?;
        let runs = source.runs();
        for (id, expected) in runs.into_iter().zip(source.scans()) {
            let id = RunId::parse(&id.to_string())?;
            if &self.read_snapshot(&id).ok()?? != expected {
                return None;
            }
        }
        let [earlier, later] = runs.map(i64::from);
        let bytes = source.encode()?;
        self.rt
            .block_on(self.tx.execute(INSERT, &[&run, &earlier, &later, &bytes]))
            .ok()?;
        let saved = self.bound_kubernetes_comparison(run)?;
        (&saved == source).then_some(())
    }

    pub(super) fn bound_kubernetes_comparison(&self, run: i64) -> Option<Source> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(READ, &[&run, &(MAX_BYTES as i32)]))
            .ok()??;
        let bytes: &[u8] = row.try_get(0).ok()?;
        let runs: [i64; 2] = [row.try_get(1).ok()?, row.try_get(2).ok()?];
        let scans = [
            scan_from_columns(&row, 3).ok()?,
            scan_from_columns(&row, 5).ok()?,
        ];
        let source = Source::decode(bytes)?;
        (source.runs().map(i64::from) == runs
            && source.scans() == [&scans[0], &scans[1]]
            && source.encode()? == bytes)
            .then_some(source)
    }
}
