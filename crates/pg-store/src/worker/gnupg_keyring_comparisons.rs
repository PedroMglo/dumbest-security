use super::{number, Broker};
use ds_domain::{
    openpgp::gnupg::comparison::{
        storage::{Page, Request, Store, Stored, MAX_BYTES, PAGE_SIZE},
        Comparison,
    },
    RunId,
};
use tokio_postgres::Row;

const INSERT: &str = "INSERT INTO ds_private.gnupg_keyring_comparison_v1
    (run_id,earlier_report_id,later_report_id,key_pair_id,snapshot) VALUES($1,$2,$3,$4,$5)
    ON CONFLICT (run_id) DO NOTHING";
const READ: &str = "SELECT run_id,earlier_report_id,later_report_id,key_pair_id,
    CASE WHEN octet_length(snapshot) BETWEEN 1 AND $1 THEN snapshot END
    FROM ds_private.gnupg_keyring_comparison_v1";

fn run_id(row: &Row, column: usize) -> Option<RunId> {
    let id = u32::try_from(row.try_get::<_, i64>(column).ok()?).ok()?;
    (id != 0).then_some(())?;
    RunId::parse(&id.to_string())
}

impl Broker<'_> {
    fn checked_gnupg_archive(&mut self, row: &Row) -> Option<Stored> {
        let request = Request::new([run_id(row, 1)?, run_id(row, 2)?, run_id(row, 3)?])?;
        let (comparison, scans) = self.gnupg_comparison_in(request.runs())?;
        let saved = Stored::new(request, scans, comparison)?;
        let bytes = row.try_get::<_, &[u8]>(4).ok()?;
        (saved.encode()? == bytes).then_some(saved)
    }

    fn gnupg_keyring_comparison(&mut self, id: i64) -> Result<Option<Stored>, ()> {
        let sql = format!("{READ} WHERE run_id=$2");
        let row = self
            .rt
            .block_on(self.tx.query_opt(&sql, &[&(MAX_BYTES as i32), &id]))
            .map_err(|_| ())?;
        row.as_ref()
            .map(|row| self.checked_gnupg_archive(row).ok_or(()))
            .transpose()
    }
}

impl Store for Broker<'_> {
    type Error = ();

    fn save_gnupg_keyring_comparison(&mut self, run: &RunId, request: Request) -> Result<(), ()> {
        let id = number(run).ok_or(())?;
        if let Some(saved) = self.gnupg_keyring_comparison(id)? {
            return (saved.request == request).then_some(()).ok_or(());
        }
        let [earlier, later, pair] = request.runs();
        let [earlier, later, pair] = [
            number(earlier).ok_or(())?,
            number(later).ok_or(())?,
            number(pair).ok_or(())?,
        ];
        let (comparison, scans) = self.gnupg_comparison_in(request.runs()).ok_or(())?;
        let candidate = Stored::new(request, scans, comparison).ok_or(())?;
        let bytes = candidate.encode().ok_or(())?;
        self.rt
            .block_on(
                self.tx
                    .execute(INSERT, &[&id, &earlier, &later, &pair, &bytes]),
            )
            .map_err(|_| ())?;
        // A concurrent winner is only equivalent when it recorded the same binding and evidence.
        let archived = self.gnupg_keyring_comparison(id)?.ok_or(())?;
        (archived.encode().ok_or(())? == bytes)
            .then_some(())
            .ok_or(())
    }

    fn read_gnupg_keyring_comparison(&mut self, run: &RunId) -> Result<Option<Comparison>, ()> {
        Ok(self
            .gnupg_keyring_comparison(number(run).ok_or(())?)?
            .map(|saved| saved.comparison))
    }

    fn list_gnupg_keyring_comparisons(&mut self, after: Option<&RunId>) -> Result<Page, ()> {
        let cursor = match after {
            Some(run) => number(run).ok_or(())?,
            None => 0,
        };
        let sql = format!("{READ} WHERE run_id>$2 ORDER BY run_id LIMIT $3");
        let rows = self
            .rt
            .block_on(self.tx.query(
                &sql,
                &[&(MAX_BYTES as i32), &cursor, &((PAGE_SIZE + 1) as i64)],
            ))
            .map_err(|_| ())?;
        let window = rows
            .iter()
            .map(|row| {
                let id = run_id(row, 0).ok_or(())?;
                Ok(self.checked_gnupg_archive(row).ok_or(())?.summary(&id))
            })
            .collect::<Result<Vec<_>, ()>>()?;
        Page::from_window(window).ok_or(())
    }
}
