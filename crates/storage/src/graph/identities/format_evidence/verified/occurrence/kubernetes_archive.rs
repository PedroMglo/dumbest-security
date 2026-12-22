//! Bind portable Kubernetes reports to verified positions in this catalog.
use super::{review::recorded_source_run, version, SqliteGraphCatalog};
use crate::{
    graph::{local::KUBERNETES_SOURCE_BINDING_VERSION, reports::ReportTable},
    StorageError::{self, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    kubernetes::{comparison::Comparison, Snapshot},
    snapshot::DOMAIN,
    RunId,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

fn source_run(db: &Connection, snapshot: &Snapshot) -> Result<RunId, StorageError> {
    let sources = snapshot.recorded_sources().ok_or(InvalidRecord)?;
    snapshot.object_sources().ok_or(InvalidRecord)?;
    recorded_source_run(db, &sources.capture, sources.ordinals.iter().copied())
}

fn check_source(db: &Connection, snapshot: &Snapshot, expected: &str) -> Result<(), StorageError> {
    if source_run(db, snapshot)?.as_str() != expected {
        return Err(InvalidRecord);
    }
    Ok(())
}

fn binding(db: &Connection, run: &RunId) -> Result<Option<String>, StorageError> {
    db.query_row(
        "SELECT scan_id FROM kubernetes_source_bindings WHERE run_id=?1",
        [run.as_str()],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| Corrupt)
}

fn comparison_binding(db: &Connection, run: &RunId) -> Result<Option<[String; 2]>, StorageError> {
    db.query_row(
        "SELECT earlier_scan_id,later_scan_id FROM kubernetes_comparison_source_bindings
         WHERE run_id=?1",
        [run.as_str()],
        |row| Ok([row.get(0)?, row.get(1)?]),
    )
    .optional()
    .map_err(|_| Corrupt)
}

impl SqliteGraphCatalog {
    fn supports_kubernetes_source_bindings(&self) -> Result<bool, StorageError> {
        Ok(version(&self.connection)? >= KUBERNETES_SOURCE_BINDING_VERSION)
    }

    pub fn bind_kubernetes_source(
        &mut self,
        run: &RunId,
        scan: &RunId,
    ) -> Result<(), StorageError> {
        if !self.persistent
            || self.domain != DOMAIN
            || !self.supports_kubernetes_source_bindings()?
        {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let bytes = ReportTable::Kubernetes
            .stored(&tx, run)?
            .ok_or(InvalidRecord)?;
        let report = Snapshot::decode_stored(&bytes).ok_or(Corrupt)?;
        if let Some(previous) = binding(&tx, run)? {
            check_source(&tx, &report, &previous).map_err(|_| Corrupt)?;
            return (previous == scan.as_str())
                .then_some(())
                .ok_or(InvalidRecord);
        }
        check_source(&tx, &report, scan.as_str())?;
        tx.execute(
            "INSERT INTO kubernetes_source_bindings(run_id,scan_id) VALUES (?1,?2)",
            params![run.as_str(), scan.as_str()],
        )
        .map_err(|_| Unavailable)?;
        tx.commit().map_err(|_| Unavailable)
    }

    pub fn bind_kubernetes_comparison_source(
        &mut self,
        run: &RunId,
        scans: [&RunId; 2],
    ) -> Result<(), StorageError> {
        if !self.persistent
            || self.domain != DOMAIN
            || !self.supports_kubernetes_source_bindings()?
        {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let bytes = ReportTable::KubernetesComparison
            .stored(&tx, run)?
            .ok_or(InvalidRecord)?;
        let comparison = Comparison::decode_stored(&bytes).ok_or(Corrupt)?;
        let [earlier, later] = comparison.endpoints();
        let requested = scans.map(RunId::as_str);
        if let Some([first, second]) = comparison_binding(&tx, run)? {
            check_source(&tx, earlier, &first).map_err(|_| Corrupt)?;
            check_source(&tx, later, &second).map_err(|_| Corrupt)?;
            return ([first.as_str(), second.as_str()] == requested)
                .then_some(())
                .ok_or(InvalidRecord);
        }
        check_source(&tx, earlier, requested[0])?;
        check_source(&tx, later, requested[1])?;
        tx.execute(
            "INSERT INTO kubernetes_comparison_source_bindings(run_id,earlier_scan_id,later_scan_id)
             VALUES (?1,?2,?3)",
            params![run.as_str(), requested[0], requested[1]],
        )
        .map_err(|_| Unavailable)?;
        tx.commit().map_err(|_| Unavailable)
    }

    pub(in crate::graph) fn check_kubernetes_binding(
        &self,
        run: &RunId,
        snapshot: &Snapshot,
    ) -> Result<(), StorageError> {
        if self.supports_kubernetes_source_bindings()? {
            if let Some(scan) = binding(&self.connection, run)? {
                check_source(&self.connection, snapshot, &scan).map_err(|_| Corrupt)?;
            }
        }
        Ok(())
    }

    pub(in crate::graph) fn check_kubernetes_comparison_binding(
        &self,
        run: &RunId,
        endpoints: [&Snapshot; 2],
    ) -> Result<(), StorageError> {
        if self.supports_kubernetes_source_bindings()? {
            if let Some(scans) = comparison_binding(&self.connection, run)? {
                for (report, scan) in endpoints.into_iter().zip(&scans) {
                    check_source(&self.connection, report, scan).map_err(|_| Corrupt)?;
                }
            }
        }
        Ok(())
    }
}
