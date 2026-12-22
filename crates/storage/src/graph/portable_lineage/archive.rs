//! Revalidate saved comparisons against the encrypted catalog's original captures.
use super::{version, SqliteGraphCatalog};
use crate::{
    graph::local::CAPTURE_LINEAGE_COMPARISON_VERSION,
    StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    scan_lineage::capture::comparison::{
        storage::{Page, Store, Stored, PAGE_SIZE},
        Comparison, Request, MAX_BYTES,
    },
    snapshot::DOMAIN,
    RunId,
};
use rusqlite::{params, Connection, Row, Transaction, TransactionBehavior};

const COLUMNS: &str = "CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
    CASE WHEN length(earlier_run_id) BETWEEN 1 AND 64 THEN earlier_run_id END,
    CASE WHEN length(later_run_id) BETWEEN 1 AND 64 THEN later_run_id END,
    CASE WHEN length(snapshot) BETWEEN 1 AND ?2 THEN snapshot END";

fn run_id(row: &Row<'_>, column: usize) -> Result<RunId, StorageError> {
    let value = row
        .get_ref(column)
        .map_err(|_| Corrupt)?
        .as_str()
        .map_err(|_| Corrupt)?;
    RunId::parse(value).ok_or(Corrupt)
}

fn decode_row(row: &Row<'_>) -> Result<Stored, StorageError> {
    let runs = [run_id(row, 1)?, run_id(row, 2)?];
    let bytes = row
        .get_ref(3)
        .map_err(|_| Corrupt)?
        .as_blob()
        .map_err(|_| Corrupt)?;
    Stored::decode(runs, bytes).ok_or(Corrupt)
}

impl SqliteGraphCatalog {
    fn supports_capture_lineage_archive(&self) -> Result<bool, StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        Ok(version(&self.connection)? >= CAPTURE_LINEAGE_COMPARISON_VERSION)
    }

    fn checked_capture_lineage_archive(
        &self,
        db: &Connection,
        saved: Stored,
    ) -> Result<Stored, StorageError> {
        let replay = self
            .capture_lineage_comparison_in(db, saved.replay_request())
            .map_err(|_| Corrupt)?
            .ok_or(Corrupt)?;
        if replay != saved.comparison {
            return Err(Corrupt);
        }
        Ok(saved)
    }

    fn capture_lineage_archive(
        &self,
        db: &Connection,
        run: &RunId,
    ) -> Result<Option<Stored>, StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM capture_lineage_comparisons WHERE run_id=?1");
        let mut stmt = db.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![run.as_str(), MAX_BYTES])
            .map_err(|_| Corrupt)?;
        rows.next()
            .map_err(|_| Corrupt)?
            .map(|row| self.checked_capture_lineage_archive(db, decode_row(row)?))
            .transpose()
    }

    pub(in crate::graph) fn verify_capture_lineage_archives(
        &self,
        db: &Connection,
    ) -> Result<(), StorageError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM capture_lineage_comparisons WHERE run_id>=?1 ORDER BY run_id"
        );
        let mut stmt = db.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt.query(params!["", MAX_BYTES]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            run_id(row, 0)?;
            self.checked_capture_lineage_archive(db, decode_row(row)?)?;
        }
        Ok(())
    }
}

impl Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn save_capture_lineage_comparison(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<i64, StorageError> {
        if !self.supports_capture_lineage_archive()? {
            return Err(InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        if let Some(saved) = self.capture_lineage_archive(&tx, run)? {
            if !saved.matches_request(&request) {
                return Err(Conflict);
            }
            return Ok(saved.comparison.references_through());
        }
        let [earlier, later] = request.runs().clone();
        let comparison = self
            .capture_lineage_comparison_in(&tx, request)?
            .ok_or(InvalidRecord)?;
        tx.execute(
            "INSERT INTO capture_lineage_comparisons(run_id,earlier_run_id,later_run_id,snapshot)
             VALUES(?1,?2,?3,?4)",
            params![
                run.as_str(),
                earlier.as_str(),
                later.as_str(),
                comparison.encode().ok_or(InvalidRecord)?
            ],
        )
        .map_err(|_| Unavailable)?;
        tx.commit().map_err(|_| Unavailable)?;
        Ok(comparison.references_through())
    }

    fn read_capture_lineage_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, StorageError> {
        if !self.supports_capture_lineage_archive()? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        Ok(self
            .capture_lineage_archive(&tx, run)?
            .map(|saved| saved.comparison))
    }

    fn list_capture_lineage_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<Page, StorageError> {
        let mut window = Vec::new();
        if self.supports_capture_lineage_archive()? {
            let tx = self
                .connection
                .unchecked_transaction()
                .map_err(|_| Corrupt)?;
            let sql = format!(
                "SELECT {COLUMNS} FROM capture_lineage_comparisons
                 WHERE run_id>?1 ORDER BY run_id LIMIT ?3"
            );
            let mut stmt = tx.prepare(&sql).map_err(|_| Corrupt)?;
            let mut rows = stmt
                .query(params![
                    after.map_or("", RunId::as_str),
                    MAX_BYTES,
                    PAGE_SIZE + 1
                ])
                .map_err(|_| Corrupt)?;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                let id = run_id(row, 0)?;
                let saved = self.checked_capture_lineage_archive(&tx, decode_row(row)?)?;
                window.push(saved.summary(&id));
            }
        }
        Page::from_window(window).ok_or(Corrupt)
    }
}
