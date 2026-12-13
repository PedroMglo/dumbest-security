//! Experimental path-free catalog for a dedicated local directory.
//! Relies on a trusted host, trusted same-UID processes and encrypted volume.
use super::{SqliteGraphCatalog, MIGRATION};
use crate::StorageError::{self, Corrupt, InvalidRecord, Unavailable};
use ds_domain::graph::ValidationMode;
use ds_isolation::OfflineGuard;
use rusqlite::{Connection, OpenFlags};
use std::{fs, os::unix::fs::OpenOptionsExt, path::Path};

const NAME: &str = "catalog.sqlite";
const APP_ID: i64 = 0x44534731;

impl SqliteGraphCatalog {
    /// The caller must supply an existing private directory. Read-only queries
    /// cannot create a database. Refuse sidecars or ambiguous recovery state.
    pub fn local(
        guard: &OfflineGuard,
        dir: &Path,
        domain: &str,
        writable: bool,
    ) -> Result<Self, StorageError> {
        if rusqlite::version_number() < 3037000 {
            return Err(Unavailable);
        }
        let mut db = Self::in_memory(domain, ValidationMode::Catalog)?;
        guard.private_directory(dir).map_err(|_| Unavailable)?;
        let path = dir.join(NAME);
        let mut exists = false;
        for entry in fs::read_dir(dir).map_err(|_| Unavailable)? {
            if entry.map_err(|_| Unavailable)?.file_name() != NAME {
                return Err(Unavailable);
            }
            exists = true;
        }
        if !exists {
            if !writable {
                return Err(Unavailable);
            }
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .map_err(|_| Unavailable)?;
        }
        guard.private_file(&path).map_err(|_| Unavailable)?;
        // A single-file bind mount would escape the authorized directory.
        let parent = guard.target(dir).map_err(|_| Unavailable)?;
        guard.child(&parent, &path).map_err(|_| Unavailable)?;
        let flags = OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
            | if writable {
                OpenFlags::SQLITE_OPEN_READ_WRITE
            } else {
                OpenFlags::SQLITE_OPEN_READ_ONLY
            };
        let mut connection = Connection::open_with_flags(&path, flags).map_err(|_| Unavailable)?;
        connection
            .execute_batch(
                "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
            PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA mmap_size=0;",
            )
            .map_err(|_| Unavailable)?;
        if !exists {
            let tx = connection.transaction().map_err(|_| Unavailable)?;
            tx.execute_batch(MIGRATION).map_err(|_| Unavailable)?;
            tx.execute_batch(include_str!(
                "../../../../migrations/sqlite/0003_domain.sql"
            ))
            .map_err(|_| Unavailable)?;
            tx.execute("INSERT INTO catalog_domain VALUES (1,?1)", [domain])
                .map_err(|_| Unavailable)?;
            tx.pragma_update(None, "application_id", APP_ID)
                .map_err(|_| Unavailable)?;
            tx.pragma_update(None, "user_version", 1)
                .map_err(|_| Unavailable)?;
            tx.commit().map_err(|_| Unavailable)?;
        }
        for (key, value) in [
            ("application_id", APP_ID),
            ("user_version", 1),
            ("trusted_schema", 0),
            ("foreign_keys", 1),
        ] {
            if connection
                .pragma_query_value(None, key, |r| r.get::<_, i64>(0))
                .map_err(|_| Corrupt)?
                != value
            {
                return Err(Corrupt);
            }
        }
        if connection
            .pragma_query_value(None, "journal_mode", |r| r.get::<_, String>(0))
            .map_err(|_| Corrupt)?
            != "delete"
        {
            return Err(Corrupt);
        }
        let bound = connection
            .query_row(
                "SELECT domain_id FROM catalog_domain WHERE singleton=1",
                [],
                |r| r.get::<_, String>(0),
            )
            .map_err(|_| Corrupt)?;
        if bound != domain {
            return Err(InvalidRecord);
        }
        db.connection = connection;
        Ok(db)
    }
}
