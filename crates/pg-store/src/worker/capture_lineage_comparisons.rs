//! Store comparisons with the exact source run bindings and check them on replay.
use super::{number, Broker};
use ds_domain::{
    scan_lineage::capture::comparison::{
        storage::{Page, Store, Stored, PAGE_SIZE},
        Comparison, Request,
    },
    RunId,
};
use tokio_postgres::Row;

const INSERT: &str = "INSERT INTO ds_private.capture_lineage_comparison_v1
    (run_id,earlier_scan_run_id,later_scan_run_id,snapshot) VALUES($1,$2,$3,$4)
    ON CONFLICT (run_id) DO NOTHING";
const COLUMNS: &str = "run_id,earlier_scan_run_id,later_scan_run_id,
    CASE WHEN octet_length(snapshot) BETWEEN 1 AND 131072 THEN snapshot END";

fn run_id(row: &Row, column: usize) -> Option<RunId> {
    let id = u32::try_from(row.try_get::<_, i64>(column).ok()?).ok()?;
    (id != 0).then_some(())?;
    RunId::parse(&id.to_string())
}

impl Broker<'_> {
    fn checked_capture_lineage_archive(&self, row: &Row) -> Option<Stored> {
        let runs = [run_id(row, 1)?, run_id(row, 2)?];
        let saved = Stored::decode(runs, row.try_get(3).ok()?)?;
        let replay = self
            .capture_lineage_comparison_in(saved.replay_request())
            .ok()??;
        (replay == saved.comparison).then_some(saved)
    }

    fn capture_lineage_archive(&self, id: i64) -> Result<Option<Stored>, ()> {
        let sql = format!(
            "SELECT {COLUMNS} FROM ds_private.capture_lineage_comparison_v1 WHERE run_id=$1"
        );
        let row = self
            .rt
            .block_on(self.tx.query_opt(&sql, &[&id]))
            .map_err(|_| ())?;
        row.as_ref()
            .map(|row| self.checked_capture_lineage_archive(row).ok_or(()))
            .transpose()
    }
}

impl Store for Broker<'_> {
    type Error = ();

    fn save_capture_lineage_comparison(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<i64, ()> {
        let id = number(run).ok_or(())?;
        if let Some(saved) = self.capture_lineage_archive(id)? {
            return saved
                .matches_request(&request)
                .then(|| saved.comparison.references_through())
                .ok_or(());
        }
        let [earlier, later] = request.runs();
        let earlier = number(earlier).ok_or(())?;
        let later = number(later).ok_or(())?;
        let comparison = self
            .capture_lineage_comparison_in(request.clone())?
            .ok_or(())?;
        let bytes = comparison.encode().ok_or(())?;
        let inserted = self
            .rt
            .block_on(self.tx.execute(INSERT, &[&id, &earlier, &later, &bytes]))
            .map_err(|_| ())?;
        if inserted == 1 {
            return Ok(comparison.references_through());
        }
        // A concurrent winner may have selected an earlier head for an unpinned request.
        let saved = self.capture_lineage_archive(id)?.ok_or(())?;
        saved
            .matches_request(&request)
            .then(|| saved.comparison.references_through())
            .ok_or(())
    }

    fn read_capture_lineage_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        Ok(self
            .capture_lineage_archive(number(run).ok_or(())?)?
            .map(|saved| saved.comparison))
    }

    fn list_capture_lineage_comparisons(&self, after: Option<&RunId>) -> Result<Page, ()> {
        let cursor = match after {
            Some(run) => number(run).ok_or(())?,
            None => 0,
        };
        let sql = format!(
            "SELECT {COLUMNS} FROM ds_private.capture_lineage_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2"
        );
        let limit = (PAGE_SIZE + 1) as i64;
        let rows = self
            .rt
            .block_on(self.tx.query(&sql, &[&cursor, &limit]))
            .map_err(|_| ())?;
        let window = rows
            .iter()
            .map(|row| {
                let id = run_id(row, 0).ok_or(())?;
                Ok(self
                    .checked_capture_lineage_archive(row)
                    .ok_or(())?
                    .summary(&id))
            })
            .collect::<Result<Vec<_>, ()>>()?;
        Page::from_window(window).ok_or(())
    }
}
