//! Immutable portable declarations anchored to the catalog's own scan.
mod archive;

use super::{
    local::{version, LINEAGE_FORMAT},
    SqliteGraphCatalog,
};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{
    graph::ValidatedGraph,
    scan_lineage::{
        capture::{comparison, CaptureLineage, Reader, Request, Writer},
        receipt_page, Declaration, LineageStore, ReferenceReceipt, ScanLineage,
        MAX_REFERENCE_BYTES,
    },
    snapshot::{Snapshot, DOMAIN},
    RunId,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

#[cfg(test)]
mod tests;

pub(super) const RECEIPT_FORMAT: i64 = 15;
const INSERT: &str = "INSERT INTO workload_lineage(snapshot_id,declarations) VALUES(?1,?2)";
const READ: &str = "SELECT CASE WHEN length(declarations) BETWEEN 1 AND ?2 THEN declarations END
    FROM workload_lineage WHERE snapshot_id=?1";

fn declarations(db: &Connection, run: &RunId) -> Result<Option<Vec<u8>>, StorageError> {
    let bytes: Option<Option<Vec<u8>>> = db
        .query_row(READ, params![run.as_str(), MAX_REFERENCE_BYTES], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|_| Corrupt)?;
    bytes.map(|value| value.ok_or(Corrupt)).transpose()
}

fn restore(scan: Snapshot, bytes: &[u8]) -> Result<ScanLineage, StorageError> {
    ScanLineage::from_stored_reference_bytes(scan, bytes).ok_or(Corrupt)
}

fn receipt(db: &Connection, run: &RunId) -> Result<Option<i64>, StorageError> {
    db.query_row(
        "SELECT sequence FROM workload_lineage_receipts WHERE snapshot_id=?1",
        [run.as_str()],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| Corrupt)
}

fn visible_receipt(
    db: &Connection,
    run: &RunId,
    through: i64,
) -> Result<Option<(i64, Vec<u8>)>, StorageError> {
    match (receipt(db, run)?, declarations(db, run)?) {
        (None, None) => Ok(None),
        (Some(sequence), Some(bytes)) if sequence > 0 => {
            Ok((sequence <= through).then_some((sequence, bytes)))
        }
        _ => Err(Corrupt),
    }
}

fn capture_at(
    db: &Connection,
    run: &RunId,
    scan: Snapshot,
    through: i64,
) -> Result<CaptureLineage, StorageError> {
    let receipt = visible_receipt(db, run, through)?;
    CaptureLineage::from_stored_receipt(
        scan,
        through,
        receipt
            .as_ref()
            .map(|(sequence, bytes)| (*sequence, bytes.as_slice())),
    )
    .ok_or(Corrupt)
}

impl Reader for SqliteGraphCatalog {
    type Error = StorageError;

    fn read_capture_lineage(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<Option<CaptureLineage>, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.workload_watermark(request.references_through())?;
        let Some(scan) = self.snapshot_record(run)? else {
            return Ok(None);
        };
        capture_at(&tx, run, scan, through).map(Some)
    }
}

impl comparison::Reader for SqliteGraphCatalog {
    type Error = StorageError;

    fn compare_capture_lineage(
        &mut self,
        request: comparison::Request,
    ) -> Result<Option<comparison::Comparison>, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.capture_lineage_comparison_in(&tx, request)
    }
}

impl SqliteGraphCatalog {
    pub fn workload_receipt_page(
        &self,
        query: receipt_page::Query,
    ) -> Result<receipt_page::Page, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.workload_watermark(query.through)?;
        let mut stmt = tx
            .prepare(
                "SELECT r.sequence,r.snapshot_id,h.sequence
             FROM workload_lineage_receipts r LEFT JOIN history h
               ON h.snapshot_id=r.snapshot_id AND h.domain_id=?1
             WHERE r.sequence>?2 AND r.sequence<=?3 ORDER BY r.sequence LIMIT ?4",
            )
            .map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![
                self.domain,
                query.after,
                through,
                receipt_page::PAGE_SIZE + 1
            ])
            .map_err(|_| Corrupt)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let sequence = row.get(0).map_err(|_| Corrupt)?;
            let run =
                RunId::parse(&row.get::<_, String>(1).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            let capture = row.get(2).map_err(|_| Corrupt)?;
            let scan = self.snapshot_record(&run)?.ok_or(Corrupt)?;
            let bytes = declarations(&tx, &run)?.ok_or(Corrupt)?;
            let lineage = restore(scan, &bytes)?;
            items.push(receipt_page::Item::from_lineage(
                sequence, capture, &lineage,
            ));
        }
        receipt_page::Page::from_window(query, through, items).ok_or(Corrupt)
    }

    fn capture_lineage_comparison_in(
        &self,
        tx: &Connection,
        request: comparison::Request,
    ) -> Result<Option<comparison::Comparison>, StorageError> {
        let through = self.workload_watermark(request.references_through())?;
        let [before, after] = request.runs();
        let Some(earlier) = self.snapshot_record(before)? else {
            return Ok(None);
        };
        let Some(later) = self.snapshot_record(after)? else {
            return Ok(None);
        };
        let pair = [
            capture_at(tx, before, earlier, through)?,
            capture_at(tx, after, later, through)?,
        ];
        request.compare(pair).map(Some).ok_or(InvalidRecord)
    }
}

impl SqliteGraphCatalog {
    fn store_lineage(
        &self,
        run: &RunId,
        lineage: &ScanLineage,
        minimum_format: i64,
    ) -> Result<Option<i64>, StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        // Begin with write intent, then use the same connection to verify the
        // immutable anchor. Identical concurrent retries see the winning row.
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let format = version(&tx)?;
        if format < minimum_format {
            return Err(InvalidRecord);
        }
        let scan = self.snapshot_record(run)?.ok_or(InvalidRecord)?;
        if &scan != lineage.scan() {
            return Err(Conflict);
        }
        let bytes = serde_json::to_vec(lineage.references()).map_err(|_| InvalidRecord)?;
        if let Some(saved) = declarations(&tx, run)? {
            if bytes != saved {
                restore(scan, &saved)?;
                return Err(Conflict);
            }
        } else {
            tx.execute(INSERT, params![run.as_str(), bytes])
                .map_err(|_| Unavailable)?;
        }
        let sequence = if format >= RECEIPT_FORMAT {
            Some(
                receipt(&tx, run)?
                    .filter(|sequence| *sequence > 0)
                    .ok_or(Corrupt)?,
            )
        } else {
            None
        };
        tx.commit().map_err(|_| Unavailable)?;
        Ok(sequence)
    }
}

impl Writer for SqliteGraphCatalog {
    fn put_lineage_with_receipt(
        &mut self,
        run: &RunId,
        lineage: &ScanLineage,
    ) -> Result<i64, StorageError> {
        self.store_lineage(run, lineage, RECEIPT_FORMAT)?
            .ok_or(Corrupt)
    }
}

impl LineageStore for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_lineage(&mut self, run: &RunId, lineage: &ScanLineage) -> Result<(), StorageError> {
        self.store_lineage(run, lineage, LINEAGE_FORMAT).map(|_| ())
    }

    fn read_lineage(&mut self, run: &RunId) -> Result<Option<ScanLineage>, StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let format = version(&self.connection)?;
        if format < LINEAGE_FORMAT {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let Some(bytes) = declarations(&tx, run)? else {
            return Ok(None);
        };
        if format >= RECEIPT_FORMAT && receipt(&tx, run)?.is_none_or(|sequence| sequence <= 0) {
            return Err(Corrupt);
        }
        let scan = self.snapshot_record(run)?.ok_or(Corrupt)?;
        Ok(Some(restore(scan, &bytes)?))
    }
}

impl SqliteGraphCatalog {
    pub(super) fn workload_watermark(&self, through: Option<i64>) -> Result<i64, StorageError> {
        if !self.persistent || self.domain != DOMAIN || version(&self.connection)? < RECEIPT_FORMAT
        {
            return Err(InvalidRecord);
        }
        let last: i64 = self
            .connection
            .query_row(
                "SELECT coalesce(max(sequence),0) FROM workload_lineage_receipts",
                [],
                |row| row.get(0),
            )
            .map_err(|_| Corrupt)?;
        let through = through.unwrap_or(last);
        if !(0..=last).contains(&through) {
            return Err(InvalidRecord);
        }
        Ok(through)
    }

    /// Read one immutable reference set visible at an already verified watermark.
    pub(super) fn references_at(
        &self,
        run: &RunId,
        through: i64,
        saved: &ValidatedGraph,
    ) -> Result<Vec<Declaration>, StorageError> {
        Ok(self
            .reference_receipt_at(run, through, saved)?
            .map_or_else(Vec::new, |receipt| receipt.declarations))
    }

    pub(super) fn reference_receipt_at(
        &self,
        run: &RunId,
        through: i64,
        saved: &ValidatedGraph,
    ) -> Result<Option<ReferenceReceipt>, StorageError> {
        Ok(self
            .lineage_receipt_at(run, through, saved)?
            .map(|(sequence, lineage)| ReferenceReceipt {
                sequence,
                declarations: lineage.into_references(),
            }))
    }

    pub(super) fn lineage_receipt_at(
        &self,
        run: &RunId,
        through: i64,
        saved: &ValidatedGraph,
    ) -> Result<Option<(i64, ScanLineage)>, StorageError> {
        let Some((sequence, bytes)) = visible_receipt(&self.connection, run, through)? else {
            return Ok(None);
        };
        let scan = self.snapshot_from_saved_graph(run, saved)?;
        Ok(Some((sequence, restore(scan, &bytes)?)))
    }

    pub(super) fn verify_lineage(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        if version(tx)? >= RECEIPT_FORMAT {
            let invalid: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM workload_lineage l LEFT JOIN workload_lineage_receipts r
                 USING(snapshot_id) WHERE r.sequence IS NULL OR r.sequence<=0)
                 OR EXISTS(SELECT 1 FROM workload_lineage_receipts r LEFT JOIN workload_lineage l
                 USING(snapshot_id) WHERE l.snapshot_id IS NULL)",
                [], |row| row.get(0),
            ).map_err(|_| Corrupt)?;
            if invalid {
                return Err(Corrupt);
            }
        }
        let mut stmt = tx
            .prepare("SELECT snapshot_id FROM workload_lineage")
            .map_err(|_| Corrupt)?;
        let mut rows = stmt.query([]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let run =
                RunId::parse(&row.get::<_, String>(0).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            let bytes = declarations(tx, &run)?.ok_or(Corrupt)?;
            let scan = self
                .snapshot_record(&run)
                .map_err(|_| Corrupt)?
                .ok_or(Corrupt)?;
            restore(scan, &bytes)?;
        }
        Ok(())
    }
}
