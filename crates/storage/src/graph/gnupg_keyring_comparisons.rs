use super::{
    local::{version, GNUPG_KEYRING_COMPARISON_VERSION},
    SqliteGraphCatalog,
};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{
    openpgp::gnupg::comparison::{
        storage::{Page, Request, Store, Stored, MAX_BYTES, PAGE_SIZE},
        Comparison,
    },
    RunId,
};
use rusqlite::{params, Connection, Row, TransactionBehavior};

const COLUMNS: &str = "CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
    CASE WHEN length(earlier_report_id) BETWEEN 1 AND 64 THEN earlier_report_id END,
    CASE WHEN length(later_report_id) BETWEEN 1 AND 64 THEN later_report_id END,
    CASE WHEN length(key_pair_id) BETWEEN 1 AND 64 THEN key_pair_id END,
    CASE WHEN length(snapshot) BETWEEN 1 AND ?1 THEN snapshot END";

fn run_id(row: &Row<'_>, column: usize) -> Result<RunId, StorageError> {
    let value = row.get_ref(column).map_err(|_| Corrupt)?;
    RunId::parse(value.as_str().map_err(|_| Corrupt)?).ok_or(Corrupt)
}

impl SqliteGraphCatalog {
    fn supports_gnupg_keyring_comparisons(&self) -> Result<bool, StorageError> {
        Ok(version(&self.connection)? >= GNUPG_KEYRING_COMPARISON_VERSION)
    }

    fn decode_gnupg_keyring_comparison(
        &self,
        tx: &Connection,
        row: &Row<'_>,
    ) -> Result<Stored, StorageError> {
        let request =
            Request::new([run_id(row, 1)?, run_id(row, 2)?, run_id(row, 3)?]).ok_or(Corrupt)?;
        let (comparison, scans) = self
            .gnupg_comparison_in(tx, request.runs())
            .map_err(|_| Corrupt)?;
        let saved = Stored::new(request, scans, comparison).ok_or(Corrupt)?;
        let bytes = row
            .get_ref(4)
            .map_err(|_| Corrupt)?
            .as_blob()
            .map_err(|_| Corrupt)?;
        (saved.encode().ok_or(Corrupt)? == bytes)
            .then_some(saved)
            .ok_or(Corrupt)
    }

    fn gnupg_keyring_comparison(
        &self,
        tx: &Connection,
        run: &RunId,
    ) -> Result<Option<Stored>, StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM gnupg_keyring_comparisons WHERE run_id=?2");
        let mut stmt = tx.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![MAX_BYTES, run.as_str()])
            .map_err(|_| Corrupt)?;
        rows.next()
            .map_err(|_| Corrupt)?
            .map(|row| self.decode_gnupg_keyring_comparison(tx, row))
            .transpose()
    }

    pub(super) fn verify_gnupg_keyring_comparisons(
        &self,
        tx: &Connection,
    ) -> Result<(), StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM gnupg_keyring_comparisons ORDER BY run_id");
        let mut stmt = tx.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt.query([MAX_BYTES]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            run_id(row, 0)?;
            self.decode_gnupg_keyring_comparison(tx, row)?;
        }
        Ok(())
    }
}

impl Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn save_gnupg_keyring_comparison(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<(), StorageError> {
        if !self.supports_gnupg_keyring_comparisons()? {
            return Err(InvalidRecord);
        }
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
                .map_err(|_| Unavailable)?;
        if let Some(saved) = self.gnupg_keyring_comparison(&tx, run)? {
            return (saved.request == request).then_some(()).ok_or(Conflict);
        }
        let (comparison, scans) = self.gnupg_comparison_in(&tx, request.runs())?;
        let saved = Stored::new(request, scans, comparison).ok_or(InvalidRecord)?;
        let [earlier, later, pair] = saved.request.runs();
        tx.execute(
            "INSERT INTO gnupg_keyring_comparisons(run_id,earlier_report_id,later_report_id,key_pair_id,snapshot)
             VALUES(?1,?2,?3,?4,?5)",
            params![run.as_str(), earlier.as_str(), later.as_str(), pair.as_str(), saved.encode().ok_or(InvalidRecord)?],
        ).map_err(|_| Unavailable)?;
        tx.commit().map_err(|_| Unavailable)
    }

    fn read_gnupg_keyring_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<Comparison>, StorageError> {
        if !self.supports_gnupg_keyring_comparisons()? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        Ok(self
            .gnupg_keyring_comparison(&tx, run)?
            .map(|saved| saved.comparison))
    }

    fn list_gnupg_keyring_comparisons(
        &mut self,
        after: Option<&RunId>,
    ) -> Result<Page, StorageError> {
        let mut window = Vec::new();
        if self.supports_gnupg_keyring_comparisons()? {
            let tx = self
                .connection
                .unchecked_transaction()
                .map_err(|_| Corrupt)?;
            let sql = format!(
                "SELECT {COLUMNS} FROM gnupg_keyring_comparisons WHERE run_id>?2 ORDER BY run_id LIMIT ?3"
            );
            let mut stmt = tx.prepare(&sql).map_err(|_| Corrupt)?;
            let mut rows = stmt
                .query(params![
                    MAX_BYTES,
                    after.map_or("", RunId::as_str),
                    PAGE_SIZE + 1
                ])
                .map_err(|_| Corrupt)?;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                let id = run_id(row, 0)?;
                window.push(self.decode_gnupg_keyring_comparison(&tx, row)?.summary(&id));
            }
        }
        Page::from_window(window).ok_or(Corrupt)
    }
}
