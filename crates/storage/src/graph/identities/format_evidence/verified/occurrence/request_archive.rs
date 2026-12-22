//! Archive sealed request comparisons with their original tracked scan bindings.
use super::{review::recorded_source_run, version, SqliteGraphCatalog};
use crate::{
    graph::local::X509_REQUEST_COMPARISON_VERSION,
    StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    snapshot::DOMAIN,
    x509::request::{transfer::Source, Comparison, MAX_BYTES},
    RunId,
};
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};

const _: () = assert!(MAX_BYTES == 512);
const COLUMNS: &str = "CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
    CASE WHEN length(scan_id) BETWEEN 1 AND 64 THEN scan_id END,
    request_ordinal,certificate_ordinal,
    CASE WHEN length(snapshot) BETWEEN 1 AND ?1 THEN snapshot END";

impl SqliteGraphCatalog {
    pub fn supports_x509_request_archive(&self) -> Result<bool, StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        Ok(version(&self.connection)? >= X509_REQUEST_COMPARISON_VERSION)
    }

    pub fn put_x509_request_comparison(
        &mut self,
        run: &RunId,
        scan: &RunId,
        comparison: &Comparison,
    ) -> Result<(), StorageError> {
        if !self.supports_x509_request_archive()? {
            return Err(InvalidRecord);
        }
        let sources = comparison.recorded_sources().ok_or(InvalidRecord)?;
        let snapshot = comparison.encode().ok_or(InvalidRecord)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let ordinals = [sources.request_ordinal, sources.certificate_ordinal];
        if &recorded_source_run(&tx, &sources.capture, ordinals.into_iter())? != scan {
            return Err(InvalidRecord);
        }
        if let Some((saved, _)) = read(&tx, run)? {
            return if &saved == comparison {
                Ok(())
            } else {
                Err(Conflict)
            };
        }
        tx.execute(
            "INSERT INTO x509_request_comparisons(run_id,scan_id,request_ordinal,certificate_ordinal,snapshot)
             VALUES(?1,?2,?3,?4,?5)",
            params![run.as_str(), scan.as_str(), ordinals[0], ordinals[1], snapshot],
        ).map_err(|_| Unavailable)?;
        if !read(&tx, run)?.is_some_and(|(saved, source)| &saved == comparison && &source == scan) {
            return Err(Corrupt);
        }
        tx.commit().map_err(|_| Unavailable)
    }

    pub fn read_x509_request_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, StorageError> {
        if !self.supports_x509_request_archive()? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        Ok(read(&tx, run)?.map(|(comparison, _)| comparison))
    }

    pub fn export_x509_request_comparison_source(
        &self,
        run: &RunId,
        scan_number: u32,
    ) -> Result<Source, StorageError> {
        if scan_number == 0 || !self.supports_x509_request_archive()? {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (comparison, scan) = read(&tx, run)?.ok_or(InvalidRecord)?;
        let projection = self.snapshot_record(&scan)?.ok_or(Corrupt)?;
        Source::new(scan_number, projection, comparison).ok_or(Corrupt)
    }

    pub(in crate::graph) fn verify_x509_request_comparisons(
        &self,
        db: &Connection,
    ) -> Result<(), StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM x509_request_comparisons ORDER BY run_id");
        let mut stmt = db.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt.query([MAX_BYTES]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            if self.domain != DOMAIN {
                return Err(Corrupt);
            }
            row_run(row, 0)?;
            checked_row(db, row)?;
        }
        Ok(())
    }
}

fn read(db: &Connection, run: &RunId) -> Result<Option<(Comparison, RunId)>, StorageError> {
    let sql = format!("SELECT {COLUMNS} FROM x509_request_comparisons WHERE run_id=?2");
    db.query_row(&sql, params![MAX_BYTES, run.as_str()], |row| {
        Ok(checked_row(db, row))
    })
    .optional()
    .map_err(|_| Corrupt)?
    .transpose()
}

fn row_run(row: &Row<'_>, column: usize) -> Result<RunId, StorageError> {
    let value = row
        .get_ref(column)
        .map_err(|_| Corrupt)?
        .as_str()
        .map_err(|_| Corrupt)?;
    RunId::parse(value).ok_or(Corrupt)
}

fn checked_row(db: &Connection, row: &Row<'_>) -> Result<(Comparison, RunId), StorageError> {
    let scan = row_run(row, 1)?;
    let request: u32 = row.get(2).map_err(|_| Corrupt)?;
    let certificate: u32 = row.get(3).map_err(|_| Corrupt)?;
    let snapshot = row
        .get_ref(4)
        .map_err(|_| Corrupt)?
        .as_blob()
        .map_err(|_| Corrupt)?;
    let comparison = Comparison::decode(snapshot).ok_or(Corrupt)?;
    let sources = comparison.recorded_sources().ok_or(Corrupt)?;
    if [request, certificate] != [sources.request_ordinal, sources.certificate_ordinal]
        || comparison.encode().as_deref() != Some(snapshot)
        || recorded_source_run(db, &sources.capture, [request, certificate].into_iter())
            .map_err(|_| Corrupt)?
            != scan
    {
        return Err(Corrupt);
    }
    Ok((comparison, scan))
}
