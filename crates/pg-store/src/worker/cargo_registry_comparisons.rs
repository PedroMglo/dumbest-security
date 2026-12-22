use super::{number, Broker};
use ds_domain::{
    formats::lineage::cargo_registry_workloads::comparison::{
        storage::{Archive, Page, Store, MAX_STORED_BYTES, PAGE_SIZE},
        Comparison,
    },
    RunId,
};
use tokio_postgres::Row;

const INSERT: &str = "INSERT INTO ds_private.cargo_registry_workload_comparison_v1
    (run_id,earlier_report_id,later_report_id,snapshot) VALUES($1,$2,$3,$4)
    ON CONFLICT(run_id) DO NOTHING";

const SELECT: &str = "SELECT run_id,earlier_report_id,later_report_id,
    CASE WHEN octet_length(snapshot) BETWEEN 1 AND $1 THEN snapshot END
    FROM ds_private.cargo_registry_workload_comparison_v1";

fn run_id(row: &Row, column: usize) -> Result<RunId, ()> {
    let id = u32::try_from(row.try_get::<_, i64>(column).map_err(|_| ())?).map_err(|_| ())?;
    if id == 0 {
        return Err(());
    }
    RunId::parse(&id.to_string()).ok_or(())
}

fn decode_archive(row: &Row) -> Result<Archive, ()> {
    let reports = [run_id(row, 1)?, run_id(row, 2)?];
    Archive::decode_stored(reports, row.try_get(3).map_err(|_| ())?).ok_or(())
}

impl Broker<'_> {
    fn cargo_registry_archive(&self, id: i64) -> Result<Option<Archive>, ()> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(
                &format!("{SELECT} WHERE run_id=$2"),
                &[&(MAX_STORED_BYTES as i32), &id],
            ))
            .map_err(|_| ())?;
        row.as_ref().map(decode_archive).transpose()
    }

    fn check_cargo_registry_archive(&mut self, archive: &Archive) -> Result<(), ()> {
        archive
            .verify_sources(|run, request| {
                self.review_cargo_registry_workloads(run, request).ok_or(())
            })?
            .then_some(())
            .ok_or(())
    }
}

impl Store for Broker<'_> {
    type Error = ();

    fn put_cargo_registry_workload_comparison(
        &mut self,
        run: &RunId,
        archive: &Archive,
    ) -> Result<(), ()> {
        let id = number(run).ok_or(())?;
        if let Some(saved) = self.cargo_registry_archive(id)? {
            self.check_cargo_registry_archive(&saved)?;
            return (&saved == archive).then_some(()).ok_or(());
        }
        self.check_cargo_registry_archive(archive)?;
        let [earlier, later] = archive.sources.reports().each_ref().map(number);
        let snapshot = archive.comparison.encode().ok_or(())?;
        self.rt
            .block_on(self.tx.execute(
                INSERT,
                &[&id, &earlier.ok_or(())?, &later.ok_or(())?, &snapshot],
            ))
            .map_err(|_| ())?;
        (self.cargo_registry_archive(id)?.as_ref() == Some(archive))
            .then_some(())
            .ok_or(())
    }

    fn read_cargo_registry_workload_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<Comparison>, ()> {
        let Some(archive) = self.cargo_registry_archive(number(run).ok_or(())?)? else {
            return Ok(None);
        };
        self.check_cargo_registry_archive(&archive)?;
        Ok(Some(archive.comparison))
    }

    fn list_cargo_registry_workload_comparisons(&self, after: Option<&RunId>) -> Result<Page, ()> {
        let after = match after {
            Some(run) => number(run).ok_or(())?,
            None => 0,
        };
        let limit = (PAGE_SIZE + 1) as i64;
        let rows = self
            .rt
            .block_on(self.tx.query(
                &format!("{SELECT} WHERE run_id>$2 ORDER BY run_id LIMIT $3"),
                &[&(MAX_STORED_BYTES as i32), &after, &limit],
            ))
            .map_err(|_| ())?;
        let window = rows
            .iter()
            .map(|row| decode_archive(row)?.summary(&run_id(row, 0)?).ok_or(()))
            .collect::<Result<Vec<_>, _>>()?;
        Page::from_window(window).ok_or(())
    }
}
