//! Domain-scoped snapshots, revalidated on every read.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod aws_profile_comparisons;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod cargo_registry_comparisons;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod gnupg_keyring_comparisons;
pub mod history;
pub mod identities;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod keys;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod local;
pub mod moves;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod partition_capture;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod portable_lineage;
pub mod reconcile;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod reports;
pub mod reviews;
pub mod triage;
use crate::StorageError;
use ds_domain::{
    graph::{self, Graph, ValidatedGraph, ValidationMode, MAX_GRAPH_BYTES},
    RunId,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use keys::init_key;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use reports::{TlsConfigurationKind, TlsKeyFileHistory};
use rusqlite::{params, Connection, OptionalExtension};

const MIGRATION: &str = include_str!("../../../migrations/sqlite/0002_graph_snapshots.sql");

pub trait GraphStoragePort {
    /// Immutable snapshot; retries of the same canonical graph are idempotent.
    fn ingest_graph(
        &mut self,
        snapshot: &RunId,
        graph: &ValidatedGraph,
    ) -> Result<(), StorageError>;
    /// Load from the catalog's fixed security domain and validation mode only.
    fn load_graph(&self, snapshot: &RunId) -> Result<Option<ValidatedGraph>, StorageError>;
}

/// Each instance is bound to exactly one security domain and one evidence
/// mode. Do not mix real catalog data with synthetic fixtures.
pub struct SqliteGraphCatalog {
    connection: Connection,
    domain: String,
    mode: ValidationMode,
    // On disk every snapshot must be committed with its scoped index.
    persistent: bool,
}

impl SqliteGraphCatalog {
    /// Persistent test fixtures must include the same domain binding as disk catalogs.
    #[cfg(test)]
    fn bind_test_domain(&self) {
        self.connection
            .execute_batch(include_str!("../../../migrations/sqlite/0003_domain.sql"))
            .unwrap();
        self.connection
            .execute("INSERT INTO catalog_domain VALUES(1,?1)", [&self.domain])
            .unwrap();
    }

    pub fn in_memory(domain: &str, mode: ValidationMode) -> Result<Self, StorageError> {
        // Reuse the same domain-ID validator as graph ingestion.
        graph::validate(
            Graph {
                schema_version: 1,
                nodes: vec![],
                scan_runs: vec![],
                observations: vec![],
                relationships: vec![],
            },
            domain,
            mode,
        )
        .map_err(|_| StorageError::InvalidRecord)?;
        let connection = Connection::open_in_memory().map_err(|_| StorageError::Unavailable)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;",
            )
            .map_err(|_| StorageError::Unavailable)?;
        connection
            .execute_batch(MIGRATION)
            .map_err(|_| StorageError::Unavailable)?;
        Ok(Self {
            connection,
            domain: domain.to_owned(),
            mode,
            persistent: false,
        })
    }
}

fn mode_name(mode: ValidationMode) -> &'static str {
    match mode {
        ValidationMode::Catalog => "catalog",
        ValidationMode::Synthetic => "synthetic",
    }
}

fn insert_on(tx: &Connection, id: &RunId, graph: &ValidatedGraph) -> Result<bool, StorageError> {
    let bytes = serde_json::to_vec(graph.graph()).map_err(|_| StorageError::InvalidRecord)?;
    if bytes.len() > MAX_GRAPH_BYTES {
        return Err(StorageError::InvalidRecord);
    }
    graph::decode(&bytes, graph.domain(), graph.mode()).map_err(|_| StorageError::InvalidRecord)?;
    let mode = mode_name(graph.mode());
    let old:Option<Vec<u8>>=tx.query_row(
        "SELECT graph_blob FROM graph_snapshots WHERE snapshot_id=?1 AND domain_id=?2 AND evidence_mode=?3",
        params![id.as_str(),graph.domain(),mode],|r|r.get(0)
    ).optional().map_err(|_|StorageError::Corrupt)?;
    if let Some(old) = old {
        return if old == bytes {
            Ok(false)
        } else {
            Err(StorageError::Conflict)
        };
    }
    tx.execute(
        "INSERT INTO graph_snapshots(snapshot_id,domain_id,evidence_mode,schema_version,graph_blob)
        VALUES(?1,?2,?3,1,?4)",
        params![id.as_str(), graph.domain(), mode, bytes],
    )
    .map_err(|_| StorageError::Unavailable)?;
    Ok(true)
}

impl GraphStoragePort for SqliteGraphCatalog {
    fn ingest_graph(
        &mut self,
        snapshot: &RunId,
        graph: &ValidatedGraph,
    ) -> Result<(), StorageError> {
        if self.persistent || graph.domain() != self.domain || graph.mode() != self.mode {
            return Err(StorageError::InvalidRecord);
        }
        let tx = self
            .connection
            .transaction()
            .map_err(|_| StorageError::Unavailable)?;
        insert_on(&tx, snapshot, graph)?;
        tx.commit().map_err(|_| StorageError::Unavailable)
    }

    fn load_graph(&self, snapshot: &RunId) -> Result<Option<ValidatedGraph>, StorageError> {
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT graph_blob FROM graph_snapshots
             WHERE snapshot_id=?1 AND domain_id=?2 AND evidence_mode=?3 AND schema_version=1",
                params![snapshot.as_str(), &self.domain, mode_name(self.mode)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| StorageError::Corrupt)?;
        let Some(bytes) = bytes else { return Ok(None) };
        let graph =
            graph::decode(&bytes, &self.domain, self.mode).map_err(|_| StorageError::Corrupt)?;
        if self.persistent {
            self.check_history(snapshot, &graph)?;
        }
        Ok(Some(graph))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, validate};
    const FIXTURE: &[u8] = include_bytes!("../../../fixtures/graph-v1.json");

    fn fixture() -> ValidatedGraph {
        decode(FIXTURE, "domain.synthetic", ValidationMode::Synthetic).unwrap()
    }

    #[test]
    fn canonical_snapshot_retry_and_conflict() {
        let g = fixture();
        let id = RunId::parse("snapshot-1").unwrap();
        let mut db =
            SqliteGraphCatalog::in_memory("domain.synthetic", ValidationMode::Synthetic).unwrap();
        db.ingest_graph(&id, &g).unwrap();
        let mut reordered = g.graph().clone();
        reordered.nodes.reverse();
        reordered.observations.reverse();
        let reordered = validate(reordered, g.domain(), g.mode()).unwrap();
        db.ingest_graph(&id, &reordered).unwrap();
        assert_eq!(db.load_graph(&id).unwrap().unwrap().graph(), g.graph());
        let mut changed = g.graph().clone();
        changed.relationships.pop();
        let changed = validate(changed, g.domain(), g.mode()).unwrap();
        assert_eq!(db.ingest_graph(&id, &changed), Err(StorageError::Conflict));
        assert_eq!(db.load_graph(&id).unwrap().unwrap().graph(), g.graph());
    }

    #[test]
    fn rejects_other_domains_and_evidence_modes() {
        let g = fixture();
        let id = RunId::parse("snapshot-2").unwrap();
        for (domain, mode) in [
            ("domain.other", ValidationMode::Synthetic),
            ("domain.synthetic", ValidationMode::Catalog),
        ] {
            let mut db = SqliteGraphCatalog::in_memory(domain, mode).unwrap();
            assert_eq!(db.ingest_graph(&id, &g), Err(StorageError::InvalidRecord));
            assert!(db.load_graph(&id).unwrap().is_none());
        }
    }

    #[test]
    fn revalidation_rejects_corrupted_snapshot() {
        let mut db =
            SqliteGraphCatalog::in_memory("domain.synthetic", ValidationMode::Synthetic).unwrap();
        let id = RunId::parse("snapshot-3").unwrap();
        db.ingest_graph(&id, &fixture()).unwrap();
        db.connection
            .execute(
                "UPDATE graph_snapshots SET graph_blob=?1 WHERE snapshot_id=?2",
                params![b"{}".as_slice(), id.as_str()],
            )
            .unwrap();
        assert_eq!(db.load_graph(&id).err(), Some(StorageError::Corrupt));
    }
}
