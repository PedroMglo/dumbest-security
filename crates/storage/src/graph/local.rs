//! Experimental path-free catalog for a dedicated local directory.
//! Relies on a trusted host, trusted same-UID processes and encrypted volume.
use super::{SqliteGraphCatalog, MIGRATION};
use crate::StorageError::{self, Corrupt, InvalidRecord, Unavailable};
use ds_domain::graph::ValidationMode;
use ds_isolation::OfflineGuard;
use rusqlite::{Connection, OpenFlags};
use std::{fs, os::unix::fs::OpenOptionsExt, path::Path};

const REVIEWS: &str = include_str!("../../../../migrations/sqlite/0005_reviews.sql");
fn version(db: &Connection) -> Result<i64, StorageError> {
    db.pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|_| Corrupt)
}
fn upgrade(tx: &rusqlite::Transaction<'_>) -> Result<(), StorageError> {
    match version(tx)? {
        2 => tx.execute_batch(REVIEWS).map_err(|_| Unavailable)?,
        3 => {}
        _ => return Err(Corrupt),
    }
    tx.execute_batch(include_str!(
        "../../../../migrations/sqlite/0006_identities.sql"
    ))
    .map_err(|_| Unavailable)?;
    tx.pragma_update(None, "user_version", 4)
        .map_err(|_| Unavailable)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Save,
    CreateCopy,
    Append,
}

const NAME: &str = "catalog.sqlite";
const APP_ID: i64 = 0x44534731;

impl SqliteGraphCatalog {
    /// The caller must supply an existing private directory. Read-only queries
    /// cannot create a database. Refuse sidecars or ambiguous recovery state.
    pub fn local(
        guard: &OfflineGuard,
        dir: &Path,
        keys: &Path,
        domain: &str,
        writable: bool,
    ) -> Result<Self, StorageError> {
        Self::open(
            guard,
            dir,
            keys,
            domain,
            if writable { Access::Save } else { Access::Read },
        )
    }

    /// Never initialize a catalog as a side effect of a review request.
    pub fn edit_existing(
        guard: &OfflineGuard,
        dir: &Path,
        keys: &Path,
        domain: &str,
    ) -> Result<Self, StorageError> {
        Self::open(guard, dir, keys, domain, Access::Append)
    }

    fn open(
        guard: &OfflineGuard,
        dir: &Path,
        keys: &Path,
        domain: &str,
        access: Access,
    ) -> Result<Self, StorageError> {
        let writable = access != Access::Read;
        if rusqlite::version_number() < 3037000 {
            return Err(Unavailable);
        }
        let mut db = Self::in_memory(domain, ValidationMode::Catalog)?;
        guard.private_directory(dir).map_err(|_| Unavailable)?;
        if dir.starts_with(keys) || keys.starts_with(dir) {
            return Err(Unavailable);
        }
        let key = super::keys::read_key(guard, keys)?;
        let path = dir.join(NAME);
        let mut exists = false;
        for entry in fs::read_dir(dir).map_err(|_| Unavailable)? {
            if entry.map_err(|_| Unavailable)?.file_name() != NAME {
                return Err(Unavailable);
            }
            exists = true;
        }
        if exists && access == Access::CreateCopy {
            return Err(Unavailable);
        }
        if !exists {
            if matches!(access, Access::Read | Access::Append) {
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
        super::keys::unlock(&connection, &key)?;
        drop(key);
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
            tx.execute_batch(include_str!(
                "../../../../migrations/sqlite/0004_history.sql"
            ))
            .map_err(|_| Unavailable)?;
            let mut secret = zeroize::Zeroizing::new([0u8; 32]);
            getrandom::fill(secret.as_mut()).map_err(|_| Unavailable)?;
            tx.execute("INSERT INTO local_identity VALUES(1,?1)", [&secret[..]])
                .map_err(|_| Unavailable)?;
            tx.execute("INSERT INTO catalog_domain VALUES (1,?1)", [domain])
                .map_err(|_| Unavailable)?;
            tx.pragma_update(None, "application_id", APP_ID)
                .map_err(|_| Unavailable)?;
            tx.pragma_update(None, "user_version", 2)
                .map_err(|_| Unavailable)?;
            upgrade(&tx)?;
            tx.commit().map_err(|_| Unavailable)?;
        }
        let format = version(&connection)?;
        if format != 4 && (writable || !matches!(format, 2 | 3)) {
            return Err(Corrupt);
        }
        for (key, value) in [
            ("application_id", APP_ID),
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
        db.persistent = true;
        Ok(db)
    }
}

use super::GraphStoragePort;
impl SqliteGraphCatalog {
    /// Explicit local backup/restore. Always create a new destination. A
    /// failed operation never removes files or replaces an existing catalog.
    pub fn copy_to(
        &self,
        guard: &OfflineGuard,
        dir: &Path,
        keys: &Path,
    ) -> Result<(), StorageError> {
        use rusqlite::backup::{Backup, StepResult};
        if self.mode != ValidationMode::Catalog {
            return Err(InvalidRecord);
        }
        self.verify()?;
        let mut target = Self::open(guard, dir, keys, &self.domain, Access::CreateCopy)?;
        {
            let backup =
                Backup::new(&self.connection, &mut target.connection).map_err(|_| Unavailable)?;
            if !matches!(backup.step(-1).map_err(|_| Unavailable)?, StepResult::Done) {
                return Err(Unavailable);
            }
        }
        // Migrate only the verified backup, never the source.
        if version(&target.connection)? < 4 {
            let tx = target.connection.transaction().map_err(|_| Unavailable)?;
            upgrade(&tx)?;
            tx.commit().map_err(|_| Unavailable)?;
        }
        drop(target);
        Self::local(guard, dir, keys, &self.domain, false)?.verify()
    }

    pub fn verify(&self) -> Result<(), StorageError> {
        let identities:u32 = self.connection.query_row(
            "SELECT count(*) FROM local_identity WHERE singleton=1 AND length(key_bytes)=32 AND key_bytes<>zeroblob(32)",
            [],|r|r.get(0)).map_err(|_|Corrupt)?;
        if identities != 1 {
            return Err(Corrupt);
        }
        let check: String = self
            .connection
            .pragma_query_value(None, "integrity_check", |r| r.get(0))
            .map_err(|_| Corrupt)?;
        if check != "ok" {
            return Err(Corrupt);
        }
        for sql in ["PRAGMA cipher_integrity_check", "PRAGMA foreign_key_check"] {
            let mut statement = self.connection.prepare(sql).map_err(|_| Corrupt)?;
            if statement.exists([]).map_err(|_| Corrupt)? {
                return Err(Corrupt);
            }
        }
        if version(&self.connection)? == 4 {
            self.verify_identities()?;
        }
        if version(&self.connection)? >= 3 {
            self.verify_reviews()?;
        }
        let mut stmt = self
            .connection
            .prepare("SELECT snapshot_id FROM graph_snapshots")
            .map_err(|_| Corrupt)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|_| Corrupt)?;
        for row in rows {
            let id = ds_domain::RunId::parse(&row.map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            self.load_graph(&id)?.ok_or(Corrupt)?;
        }
        Ok(())
    }
}
