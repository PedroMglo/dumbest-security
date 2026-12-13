#![forbid(unsafe_code)]
//! Backend-neutral inventory persistence. Only in-memory SQLite is enabled
//! in this unvalidated foundation. Real on-disk catalogs and private PostgreSQL
//! are blocked until confinement and protected storage are validated.
pub mod graph;

use ds_domain::{Candidate, CandidateKind, Evidence, RunId, ScanReport, SkipReason};
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    InvalidRecord,
    Conflict,
    Unavailable,
    Corrupt,
}

pub trait StoragePort {
    fn ingest(&mut self, run: &RunId, report: &ScanReport) -> Result<(), StorageError>;
    fn load(&self, run: &RunId) -> Result<Option<ScanReport>, StorageError>;
}

const MIGRATION: &str = include_str!("../../../migrations/sqlite/0001_inventory.sql");
pub struct SqliteCatalog {
    connection: Connection,
}
impl SqliteCatalog {
    pub fn in_memory() -> Result<Self, StorageError> {
        let connection = Connection::open_in_memory().map_err(|_| StorageError::Unavailable)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;",
            )
            .map_err(|_| StorageError::Unavailable)?;
        connection
            .execute_batch(MIGRATION)
            .map_err(|_| StorageError::Unavailable)?;
        Ok(Self { connection })
    }
}
fn load_on(connection: &Connection, run: &RunId) -> Result<Option<ScanReport>, StorageError> {
    let header = connection.query_row(
        "SELECT visited, complete, regular_file_visits, unmatched_regular_file_visits, profile_registry_version FROM scan_runs WHERE run_id=?1", [run.as_str()],
        |r| Ok((r.get::<_,u64>(0)?, r.get::<_,bool>(1)?, r.get::<_,u64>(2)?, r.get::<_,u64>(3)?, r.get::<_,u32>(4)?)))
        .optional().map_err(|_| StorageError::Corrupt)?;
    let Some((
        visited,
        complete,
        regular_file_visits,
        unmatched_regular_file_visits,
        profile_registry_version,
    )) = header
    else {
        return Ok(None);
    };
    let mut report = ScanReport {
        visited,
        regular_file_visits,
        unmatched_regular_file_visits,
        profile_registry_version,
        complete_within_requested_scope: complete,
        ..ScanReport::default()
    };
    let mut s = connection
        .prepare("SELECT reason, count FROM scan_skips WHERE run_id=?1")
        .map_err(|_| StorageError::Corrupt)?;
    let rows = s
        .query_map([run.as_str()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?))
        })
        .map_err(|_| StorageError::Corrupt)?;
    for row in rows {
        let (reason, count) = row.map_err(|_| StorageError::Corrupt)?;
        report.skipped.insert(
            SkipReason::from_label(&reason).ok_or(StorageError::Corrupt)?,
            count,
        );
    }
    let mut s = connection.prepare(
        "SELECT path_hex, kind, size_bytes, profile_id FROM occurrences WHERE run_id=?1 ORDER BY path_hex")
        .map_err(|_| StorageError::Corrupt)?;
    let rows = s
        .query_map([run.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(|_| StorageError::Corrupt)?;
    for row in rows {
        let (path_hex, kind, size_bytes, profile_id) = row.map_err(|_| StorageError::Corrupt)?;
        report.candidates.push(Candidate {
            path_hex,
            kind: CandidateKind::from_label(&kind).ok_or(StorageError::Corrupt)?,
            profile_id,
            size_bytes,
            evidence: Evidence::FilenameOnly,
        });
    }
    if !report.structurally_valid() {
        return Err(StorageError::Corrupt);
    }
    Ok(Some(report))
}
impl StoragePort for SqliteCatalog {
    fn ingest(&mut self, run: &RunId, report: &ScanReport) -> Result<(), StorageError> {
        if !report.structurally_valid() {
            return Err(StorageError::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction()
            .map_err(|_| StorageError::Unavailable)?;
        if let Some(previous) = load_on(&tx, run)? {
            return if &previous == report {
                Ok(())
            } else {
                Err(StorageError::Conflict)
            };
        }
        tx.execute("INSERT INTO scan_runs(run_id,visited,complete,regular_file_visits,unmatched_regular_file_visits,profile_registry_version) VALUES(?1,?2,?3,?4,?5,?6)",
                   params![run.as_str(),report.visited,report.complete_within_requested_scope,
                       report.regular_file_visits,report.unmatched_regular_file_visits,report.profile_registry_version])
            .map_err(|_| StorageError::Unavailable)?;
        for (reason, count) in &report.skipped {
            tx.execute(
                "INSERT INTO scan_skips(run_id,reason,count) VALUES(?1,?2,?3)",
                params![run.as_str(), reason.as_str(), count],
            )
            .map_err(|_| StorageError::Unavailable)?;
        }
        for item in &report.candidates {
            tx.execute("INSERT INTO occurrences(run_id,path_hex,kind,size_bytes,profile_id,evidence) VALUES(?1,?2,?3,?4,?5,'filename_only')",
                       params![run.as_str(),item.path_hex,item.kind.as_str(),item.size_bytes,item.profile_id])
                .map_err(|_| StorageError::Unavailable)?;
        }
        tx.commit().map_err(|_| StorageError::Unavailable)
    }
    fn load(&self, run: &RunId) -> Result<Option<ScanReport>, StorageError> {
        load_on(&self.connection, run)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> ScanReport {
        ScanReport {
            visited: 1,
            regular_file_visits: 1,
            candidates: vec![Candidate {
                path_hex: ds_domain::path_hex(b"/synthetic/sample.env"),
                kind: CandidateKind::ConfigurationCandidate,
                profile_id: "dotenv".into(),
                size_bytes: 22,
                evidence: Evidence::FilenameOnly,
            }],
            ..ScanReport::default()
        }
    }
    #[test]
    fn roundtrip_idempotent_and_conflict() {
        let mut db = SqliteCatalog::in_memory().unwrap();
        let id = RunId::parse("synthetic-1").unwrap();
        let report = sample();
        db.ingest(&id, &report).unwrap();
        db.ingest(&id, &report).unwrap();
        assert_eq!(db.load(&id).unwrap(), Some(report.clone()));
        let mut different = report.clone();
        different.candidates[0].size_bytes = 99;
        assert_eq!(db.ingest(&id, &different), Err(StorageError::Conflict));
        assert_eq!(db.load(&id).unwrap(), Some(report));
    }
    #[test]
    fn invalid_report_is_not_persisted() {
        let mut db = SqliteCatalog::in_memory().unwrap();
        let id = RunId::parse("synthetic-2").unwrap();
        let mut report = sample();
        report.visited = 0;
        assert_eq!(db.ingest(&id, &report), Err(StorageError::InvalidRecord));
        assert_eq!(db.load(&id).unwrap(), None);
    }
}
