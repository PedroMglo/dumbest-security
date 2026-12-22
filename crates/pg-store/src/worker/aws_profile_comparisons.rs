use super::{checked_format_lineage, number, Broker};
use ds_domain::{
    formats::lineage::{
        aws_profiles::comparison::{
            storage::{Page, Request, Store, Stored, MAX_BYTES, PAGE_SIZE},
            Comparison,
        },
        Store as _,
    },
    RunId,
};
use tokio_postgres::Row;

const INSERT: &str = "INSERT INTO ds_private.aws_profile_comparison_v1
    (run_id,earlier_report_id,later_report_id,snapshot) VALUES($1,$2,$3,$4)
    ON CONFLICT (run_id) DO NOTHING";

const READ: &str = "SELECT a.run_id,a.earlier_report_id,a.later_report_id,
    CASE WHEN octet_length(a.snapshot) BETWEEN 1 AND $1 THEN a.snapshot END,
    CASE WHEN octet_length(e.snapshot) BETWEEN 1 AND 36991 THEN e.snapshot END,
    CASE WHEN octet_length(ef.snapshot) BETWEEN 1 AND 4096 THEN ef.snapshot END,
    CASE WHEN octet_length(l.snapshot) BETWEEN 1 AND 36991 THEN l.snapshot END,
    CASE WHEN octet_length(lf.snapshot) BETWEEN 1 AND 4096 THEN lf.snapshot END
    FROM ds_private.aws_profile_comparison_v1 a
    LEFT JOIN ds_private.format_lineage_v1 e ON e.run_id=a.earlier_report_id
    LEFT JOIN ds_private.format_v1 ef ON ef.run_id=e.run_id
    LEFT JOIN ds_private.format_lineage_v1 l ON l.run_id=a.later_report_id
    LEFT JOIN ds_private.format_v1 lf ON lf.run_id=l.run_id";

fn run_id(row: &Row, column: usize) -> Option<RunId> {
    let id = u32::try_from(row.try_get::<_, i64>(column).ok()?).ok()?;
    (id != 0).then_some(())?;
    RunId::parse(&id.to_string())
}

fn checked_archive(row: &Row) -> Result<Stored, ()> {
    let runs = [run_id(row, 1).ok_or(())?, run_id(row, 2).ok_or(())?];
    let earlier = checked_format_lineage(row, 4).ok_or(())?;
    let later = checked_format_lineage(row, 6).ok_or(())?;
    Stored::decode(runs, row.try_get(3).map_err(|_| ())?, [&earlier, &later]).ok_or(())
}

impl Broker<'_> {
    fn aws_profile_comparison(&self, id: i64) -> Result<Option<Stored>, ()> {
        let sql = format!("{READ} WHERE a.run_id=$2");
        let row = self
            .rt
            .block_on(self.tx.query_opt(&sql, &[&(MAX_BYTES as i32), &id]))
            .map_err(|_| ())?;
        row.as_ref().map(checked_archive).transpose()
    }
}

impl Store for Broker<'_> {
    type Error = ();

    fn save_aws_profile_comparison(&mut self, run: &RunId, request: Request) -> Result<(), ()> {
        let id = number(run).ok_or(())?;
        if let Some(saved) = self.aws_profile_comparison(id)? {
            return saved.matches_request(&request).then_some(()).ok_or(());
        }
        let [earlier, later] = request.runs();
        let sources = [
            self.read_format_lineage(earlier)?.ok_or(())?,
            self.read_format_lineage(later)?.ok_or(())?,
        ];
        let earlier = number(earlier).ok_or(())?;
        let later = number(later).ok_or(())?;
        let candidate = Stored::new(&request, sources)
            .ok_or(())?
            .encode()
            .ok_or(())?;
        self.rt
            .block_on(
                self.tx
                    .execute(INSERT, &[&id, &earlier, &later, &candidate]),
            )
            .map_err(|_| ())?;
        // Check the archived sources in one snapshot, including after a concurrent insert.
        self.aws_profile_comparison(id)?
            .ok_or(())?
            .matches_request(&request)
            .then_some(())
            .ok_or(())
    }

    fn read_aws_profile_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        Ok(self
            .aws_profile_comparison(number(run).ok_or(())?)?
            .map(|saved| saved.comparison))
    }

    fn list_aws_profile_comparisons(&self, after: Option<&RunId>) -> Result<Page, ()> {
        let cursor = match after {
            Some(run) => number(run).ok_or(())?,
            None => 0,
        };
        let sql = format!("{READ} WHERE a.run_id>$2 ORDER BY a.run_id LIMIT $3");
        let limit = (PAGE_SIZE + 1) as i64;
        let rows = self
            .rt
            .block_on(self.tx.query(&sql, &[&(MAX_BYTES as i32), &cursor, &limit]))
            .map_err(|_| ())?;
        let window = rows
            .iter()
            .map(|row| Ok(checked_archive(row)?.summary(&run_id(row, 0).ok_or(())?)))
            .collect::<Result<Vec<_>, ()>>()?;
        Page::from_window(window).ok_or(())
    }
}
