use super::{
    local::{version, CARGO_REGISTRY_COMPARISON_VERSION},
    SqliteGraphCatalog,
};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{
    formats::lineage::cargo_registry_workloads::comparison::{
        storage::{Archive, Page, Store, MAX_STORED_BYTES, PAGE_SIZE},
        Comparison,
    },
    snapshot::DOMAIN,
    RunId,
};
use rusqlite::{params, Connection, Row, Transaction, TransactionBehavior};

const COLUMNS: &str = "CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
    CASE WHEN length(earlier_report_id) BETWEEN 1 AND 64 THEN earlier_report_id END,
    CASE WHEN length(later_report_id) BETWEEN 1 AND 64 THEN later_report_id END,
    CASE WHEN length(snapshot) BETWEEN 1 AND ?1 THEN snapshot END";

fn run_id(row: &Row<'_>, column: usize) -> Result<RunId, StorageError> {
    let value = row.get_ref(column).map_err(|_| Corrupt)?;
    RunId::parse(value.as_str().map_err(|_| Corrupt)?).ok_or(Corrupt)
}

fn decode_archive(row: &Row<'_>) -> Result<Archive, StorageError> {
    let bytes = row.get_ref(3).map_err(|_| Corrupt)?;
    Archive::decode_stored(
        [run_id(row, 1)?, run_id(row, 2)?],
        bytes.as_blob().map_err(|_| Corrupt)?,
    )
    .ok_or(Corrupt)
}

fn archive_at(db: &Connection, run: &RunId) -> Result<Option<Archive>, StorageError> {
    let mut statement = db
        .prepare(&format!(
            "SELECT {COLUMNS} FROM cargo_registry_workload_comparisons WHERE run_id=?2"
        ))
        .map_err(|_| Corrupt)?;
    let mut rows = statement
        .query(params![MAX_STORED_BYTES, run.as_str()])
        .map_err(|_| Corrupt)?;
    rows.next()
        .map_err(|_| Corrupt)?
        .map(decode_archive)
        .transpose()
}

impl SqliteGraphCatalog {
    fn supports_cargo_registry_comparison(&self) -> Result<bool, StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        Ok(version(&self.connection)? >= CARGO_REGISTRY_COMPARISON_VERSION)
    }

    fn archive_sources_match(
        &self,
        db: &Connection,
        archive: &Archive,
    ) -> Result<bool, StorageError> {
        archive.verify_sources(|run, request| {
            self.review_cargo_registry_workloads_in(db, run, request)
        })
    }

    fn check_cargo_registry_archive(
        &self,
        db: &Connection,
        archive: &Archive,
    ) -> Result<(), StorageError> {
        self.archive_sources_match(db, archive)
            .map_err(|_| Corrupt)?
            .then_some(())
            .ok_or(Corrupt)
    }

    pub(super) fn verify_cargo_registry_comparisons(
        &self,
        db: &Connection,
    ) -> Result<(), StorageError> {
        let mut statement = db
            .prepare(&format!(
                "SELECT {COLUMNS} FROM cargo_registry_workload_comparisons ORDER BY run_id"
            ))
            .map_err(|_| Corrupt)?;
        let mut rows = statement.query([MAX_STORED_BYTES]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            run_id(row, 0)?;
            self.check_cargo_registry_archive(db, &decode_archive(row)?)?;
        }
        Ok(())
    }
}

impl Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_cargo_registry_workload_comparison(
        &mut self,
        run: &RunId,
        archive: &Archive,
    ) -> Result<(), StorageError> {
        if !self.supports_cargo_registry_comparison()? {
            return Err(InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        if let Some(saved) = archive_at(&tx, run)? {
            self.check_cargo_registry_archive(&tx, &saved)?;
            return (&saved == archive).then_some(()).ok_or(Conflict);
        }
        if !self.archive_sources_match(&tx, archive)? {
            return Err(InvalidRecord);
        }
        let [earlier, later] = archive.sources.reports();
        tx.execute(
            "INSERT INTO cargo_registry_workload_comparisons(run_id,earlier_report_id,later_report_id,snapshot)
             VALUES(?1,?2,?3,?4)",
            params![
                run.as_str(),
                earlier.as_str(),
                later.as_str(),
                archive.comparison.encode().ok_or(InvalidRecord)?,
            ],
        )
        .map_err(|_| Unavailable)?;
        tx.commit().map_err(|_| Unavailable)
    }

    fn read_cargo_registry_workload_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<Comparison>, StorageError> {
        if !self.supports_cargo_registry_comparison()? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let Some(archive) = archive_at(&tx, run)? else {
            return Ok(None);
        };
        self.check_cargo_registry_archive(&tx, &archive)?;
        Ok(Some(archive.comparison))
    }

    fn list_cargo_registry_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<Page, StorageError> {
        let mut window = Vec::new();
        if self.supports_cargo_registry_comparison()? {
            let mut statement = self.connection.prepare(&format!(
                "SELECT {COLUMNS} FROM cargo_registry_workload_comparisons WHERE run_id>?2 ORDER BY run_id LIMIT ?3"
            )).map_err(|_| Corrupt)?;
            let mut rows = statement
                .query(params![
                    MAX_STORED_BYTES,
                    after.map_or("", RunId::as_str),
                    PAGE_SIZE + 1
                ])
                .map_err(|_| Corrupt)?;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                window.push(
                    decode_archive(row)?
                        .summary(&run_id(row, 0)?)
                        .ok_or(Corrupt)?,
                );
            }
        }
        Page::from_window(window).ok_or(Corrupt)
    }
}
