//! Sequenced visibility of the existing immutable workload declarations.
use super::{lineage_from_row, number, scan_from_row, Broker, READ_LINEAGE};
use ds_domain::{
    scan_lineage::{
        capture::{comparison, CaptureLineage, Reader, Request, Writer},
        receipt_page, Declaration, LineageStore, ReferenceReceipt, ScanLineage,
    },
    snapshot::Snapshot,
    RunId,
};

pub(super) const WATERMARK: &str =
    "SELECT coalesce(max(sequence),0) FROM ds_private.workload_receipt_v1";
const RECEIPT: &str = "SELECT sequence FROM ds_private.workload_receipt_v1 WHERE run_id=$1";
const INSERT: &str = "INSERT INTO ds_private.workload_receipt_v1(run_id,sequence) VALUES ($1,$2)";
const VISIBLE: &str = "SELECT r.sequence,
    CASE WHEN octet_length(l.declarations) BETWEEN 1 AND 32768 THEN l.declarations END
    FROM ds_private.workload_receipt_v1 r LEFT JOIN ds_private.lineage_v1 l USING(run_id)
    WHERE r.run_id=$1 AND r.sequence<=$2";

impl Reader for Broker<'_> {
    type Error = ();

    fn read_capture_lineage(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<Option<CaptureLineage>, ()> {
        let run = number(run).ok_or(())?;
        Ok(self
            .read_capture_rows(&[run], request.references_through())?
            .pop())
    }
}

impl comparison::Reader for Broker<'_> {
    type Error = ();

    fn compare_capture_lineage(
        &mut self,
        request: comparison::Request,
    ) -> Result<Option<comparison::Comparison>, ()> {
        self.capture_lineage_comparison_in(request)
    }
}

impl Broker<'_> {
    pub(super) fn workload_receipt_page(
        &self,
        query: receipt_page::Query,
    ) -> Option<receipt_page::Page> {
        let through = self.reference_cutoff(query.through)?;
        let rows = self.rt.block_on(self.tx.query(
            "SELECT CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END,
                 CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END,
                 CASE WHEN octet_length(l.declarations) BETWEEN 1 AND 32768 THEN l.declarations END,
                 r.sequence,r.run_id
             FROM ds_private.workload_receipt_v1 r
             LEFT JOIN ds_private.lineage_v1 l USING(run_id)
             LEFT JOIN ds_private.scan_v1 s USING(run_id)
             LEFT JOIN ds_private.coverage_v1 c USING(run_id)
             WHERE r.sequence>$1 AND r.sequence<=$2 ORDER BY r.sequence LIMIT $3",
            &[&query.after, &through, &((receipt_page::PAGE_SIZE + 1) as i64)],
        )).ok()?;
        let items = rows
            .iter()
            .map(|row| {
                let lineage = lineage_from_row(row).ok()?;
                let capture = u32::try_from(row.try_get::<_, i64>(4).ok()?).ok()?;
                Some(receipt_page::Item::from_lineage(
                    row.try_get(3).ok()?,
                    i64::from(capture),
                    &lineage,
                ))
            })
            .collect::<Option<Vec<_>>>()?;
        receipt_page::Page::from_window(query, through, items)
    }

    pub(super) fn capture_lineage_comparison_in(
        &self,
        request: comparison::Request,
    ) -> Result<Option<comparison::Comparison>, ()> {
        let [earlier, later] = request.runs();
        let runs = [number(earlier).ok_or(())?, number(later).ok_or(())?];
        let Ok(pair) = self
            .read_capture_rows(&runs, request.references_through())?
            .try_into()
        else {
            return Ok(None);
        };
        request.compare(pair).map(Some).ok_or(())
    }
    fn read_capture_rows(
        &self,
        runs: &[i64],
        requested: Option<i64>,
    ) -> Result<Vec<CaptureLineage>, ()> {
        // Read every anchor and the common receipt head in one statement snapshot.
        let sql = format!(
            "WITH base AS (
               SELECT s.run_id,
                 CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END AS projection,
                 CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END AS summary
               FROM ds_private.scan_v1 s JOIN ds_private.coverage_v1 c USING(run_id)
               WHERE s.run_id=ANY($1::bigint[])
             ), head(last) AS ({WATERMARK})
             SELECT base.projection,base.summary,head.last,r.sequence,
             CASE WHEN octet_length(l.declarations) BETWEEN 1 AND 32768 THEN l.declarations END
             FROM base CROSS JOIN head
             LEFT JOIN ds_private.workload_receipt_v1 r
               ON r.run_id=base.run_id AND r.sequence<=coalesce($2::bigint,head.last)
             LEFT JOIN ds_private.lineage_v1 l ON l.run_id=r.run_id
             ORDER BY array_position($1::bigint[],base.run_id)"
        );
        let rows = self
            .rt
            .block_on(self.tx.query(&sql, &[&runs, &requested]))
            .map_err(|_| ())?;
        if rows.len() > runs.len() {
            return Err(());
        }
        rows.iter()
            .map(|row| {
                let last = row.try_get::<_, i64>(2).map_err(|_| ())?;
                let through = requested.unwrap_or(last);
                if !(0..=last).contains(&through) {
                    return Err(());
                }
                let receipt = match (
                    row.try_get(3).map_err(|_| ())?,
                    row.try_get(4).map_err(|_| ())?,
                ) {
                    (None, None) => None,
                    (Some(sequence), Some(bytes)) => Some((sequence, bytes)),
                    _ => return Err(()),
                };
                CaptureLineage::from_stored_receipt(scan_from_row(row)?, through, receipt).ok_or(())
            })
            .collect()
    }
}

impl Writer for Broker<'_> {
    fn put_lineage_with_receipt(&mut self, run: &RunId, lineage: &ScanLineage) -> Result<i64, ()> {
        self.put_lineage(run, lineage)?;
        self.attach_workload_references(number(run).ok_or(())?)
            .ok_or(())
    }
}

impl Broker<'_> {
    pub(super) fn reference_cutoff(&self, requested: Option<i64>) -> Option<i64> {
        let last: i64 = self
            .rt
            .block_on(self.tx.query_one(WATERMARK, &[]))
            .ok()?
            .try_get(0)
            .ok()?;
        let through = requested.unwrap_or(last);
        (0..=last).contains(&through).then_some(through)
    }

    pub(super) fn attach_workload_references(&self, run: i64) -> Option<i64> {
        let row = self
            .rt
            .block_on(self.tx.query_one(READ_LINEAGE, &[&run]))
            .ok()?;
        lineage_from_row(&row).ok()?;
        // Assign sequences under a transaction lock distinct from the identity journal.
        self.rt
            .block_on(
                self.tx
                    .query_one("SELECT pg_advisory_xact_lock(1146308401, 2)", &[]),
            )
            .ok()?;
        if let Some(row) = self.rt.block_on(self.tx.query_opt(RECEIPT, &[&run])).ok()? {
            let sequence = row.try_get(0).ok()?;
            return (sequence > 0).then_some(sequence);
        }
        let last: i64 = self
            .rt
            .block_on(self.tx.query_one(WATERMARK, &[]))
            .ok()?
            .try_get(0)
            .ok()?;
        if last < 0 {
            return None;
        }
        let sequence = last.checked_add(1)?;
        let inserted = self
            .rt
            .block_on(self.tx.execute(INSERT, &[&run, &sequence]))
            .ok()?;
        (inserted == 1).then_some(sequence)
    }

    pub(super) fn visible_references(
        &self,
        run: u32,
        through: i64,
        scan: Snapshot,
    ) -> Option<Vec<Declaration>> {
        Some(
            self.visible_reference_receipt(run, through, scan)?
                .map_or_else(Vec::new, |receipt| receipt.declarations),
        )
    }

    pub(super) fn visible_reference_receipt(
        &self,
        run: u32,
        through: i64,
        scan: Snapshot,
    ) -> Option<Option<ReferenceReceipt>> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(VISIBLE, &[&i64::from(run), &through]))
            .ok()?;
        let Some(row) = row else {
            return Some(None);
        };
        let sequence: i64 = row.try_get(0).ok()?;
        if !(1..=through).contains(&sequence) {
            return None;
        }
        Some(Some(ReferenceReceipt {
            sequence,
            declarations: ScanLineage::from_stored_reference_bytes(scan, row.try_get(1).ok()?)?
                .into_references(),
        }))
    }
}
