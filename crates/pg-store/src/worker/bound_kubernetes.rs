use super::{number, scan_from_columns, Broker};
use ds_domain::{
    kubernetes::transfer::{Source, MAX_BYTES},
    snapshot::SnapshotReader,
    RunId,
};

const _: () = assert!(MAX_BYTES == 590_848);
const INSERT: &str = "INSERT INTO ds_private.bound_kubernetes_v1 (run_id,scan_run_id,snapshot)
    VALUES ($1,$2,$3) ON CONFLICT (run_id) DO NOTHING";
const READ: &str = "SELECT
    CASE WHEN octet_length(a.snapshot) BETWEEN 1 AND $2 THEN a.snapshot END,
    a.scan_run_id,
    CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END,
    CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END
    FROM ds_private.bound_kubernetes_v1 a
    JOIN ds_private.scan_v1 s ON s.run_id=a.scan_run_id
    JOIN ds_private.coverage_v1 c ON c.run_id=s.run_id
    WHERE a.run_id=$1";

impl Broker<'_> {
    pub(super) fn put_bound_kubernetes(&mut self, run: &RunId, source: &Source) -> Option<()> {
        let run = number(run)?;
        let scan = RunId::parse(&source.run().to_string())?;
        if &self.read_snapshot(&scan).ok()?? != source.scan() {
            return None;
        }
        let scan_run = i64::from(source.run());
        let bytes = source.encode()?;
        self.rt
            .block_on(self.tx.execute(INSERT, &[&run, &scan_run, &bytes]))
            .ok()?;
        let saved = self.bound_kubernetes(run)?;
        (&saved == source).then_some(())
    }

    pub(super) fn bound_kubernetes(&self, run: i64) -> Option<Source> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(READ, &[&run, &(MAX_BYTES as i32)]))
            .ok()??;
        let bytes: &[u8] = row.try_get(0).ok()?;
        let scan_run: i64 = row.try_get(1).ok()?;
        let scan = scan_from_columns(&row, 2).ok()?;
        let source = Source::decode(bytes)?;
        (i64::from(source.run()) == scan_run && source.scan() == &scan && source.encode()? == bytes)
            .then_some(source)
    }
}
