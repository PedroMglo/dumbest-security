//! Experimental path-free catalog for a dedicated local directory.
//! Relies on a trusted host, trusted same-UID processes and encrypted volume.
use super::{reports::ReportTable, SqliteGraphCatalog, MIGRATION};
use crate::StorageError::{self, Corrupt, InvalidRecord, Unavailable};
use ds_domain::graph::ValidationMode;
use ds_isolation::{OfflineGuard, CATALOG_COPY_FILE_NAME, CATALOG_FILE_NAME};
use rusqlite::{Connection, OpenFlags};
use std::{fs, os::unix::fs::OpenOptionsExt, path::Path};

mod recovery;

const REVIEWS: &str = include_str!("../../../../migrations/sqlite/0005_reviews.sql");
pub(super) const LINEAGE_FORMAT: i64 = 5;
pub(super) const FORMAT_SNAPSHOT_VERSION: i64 = 6;
pub(super) const REUSE_SNAPSHOT_VERSION: i64 = 7;
pub(super) const OPENPGP_SNAPSHOT_VERSION: i64 = 8;
pub(super) const SSH_SNAPSHOT_VERSION: i64 = 9;
pub(super) const X509_SNAPSHOT_VERSION: i64 = 10;
pub(super) const KEEPASS_SNAPSHOT_VERSION: i64 = 11;
pub(super) const KEEPASS_COMPARISON_VERSION: i64 = 12;
pub(super) const KUBERNETES_FORMAT: i64 = 16;
pub(super) const KUBERNETES_COMPARISON_FORMAT: i64 = 17;
pub(super) const FORMAT_COMPARISON_VERSION: i64 = 18;
pub(super) const IDENTITY_FORMAT_EVIDENCE_VERSION: i64 = 19;
pub(super) const IDENTITY_COMPARISON_VERSION: i64 = 20;
pub(super) const X509_COMPARISON_VERSION: i64 = 21;
pub(super) const FORMAT_LINEAGE_VERSION: i64 = 22;
pub(super) const FILE_OBJECT_MODIFICATIONS_VERSION: i64 = 23;
pub(super) const SYSTEMD_COMPARISON_VERSION: i64 = 24;
pub(super) const COMPOSE_COMPARISON_VERSION: i64 = 25;
pub(super) const VERIFIED_FORMAT_ORIGINS_VERSION: i64 = 26;
pub(super) const OCCURRENCE_FORMAT_VERSION: i64 = 27;
pub(super) const OCCURRENCE_HEADER_VERSION: i64 = 28;
pub(super) const REUSE_REVIEW_VERSION: i64 = 29;
pub(super) const OPENPGP_WORKLOAD_COMPARISON_VERSION: i64 = 30;
pub(super) const MOVE_REVIEW_ARCHIVE_VERSION: i64 = 31;
pub(super) const CAPTURE_IMPACT_COMPARISON_VERSION: i64 = 32;
pub(super) const KEEPASS_WORKLOAD_COMPARISON_VERSION: i64 = 33;
pub(super) const PIP_TLS_WORKLOAD_COMPARISON_VERSION: i64 = 34;
pub(super) const JAVA_TLS_WORKLOAD_COMPARISON_VERSION: i64 = 35;
pub(super) const CAPTURE_LINEAGE_COMPARISON_VERSION: i64 = 36;
pub(super) const AWS_PROFILE_COMPARISON_VERSION: i64 = 37;
pub(super) const GNUPG_KEYRING_COMPARISON_VERSION: i64 = 38;
pub(super) const GNUPG_OWNERTRUST_VERSION: i64 = 39;
pub(super) const GNUPG_OWNERTRUST_COMPARISON_VERSION: i64 = 40;
pub(super) const GRADLE_WORKLOAD_COMPARISON_VERSION: i64 = 41;
pub(super) const CARGO_REGISTRY_COMPARISON_VERSION: i64 = 42;
pub(super) const POSTGRES_CLIENT_COMPARISON_VERSION: i64 = 43;
pub(super) const PARTITION_CAPTURE_VERSION: i64 = 44;
pub(super) const APACHE_TLS_COMPARISON_VERSION: i64 = 45;
pub(super) const X509_REQUEST_COMPARISON_VERSION: i64 = 46;
pub(super) const NGINX_TLS_COMPARISON_VERSION: i64 = 47;
pub(super) const EXTENDED_TERRAFORM_READ_VERSION: i64 = 48;
pub(super) const KUBERNETES_SOURCE_BINDING_VERSION: i64 = 49;
pub(super) const NETWORKMANAGER_COMPARISON_VERSION: i64 = 50;
pub(super) const VERSION_REASON_POSITIONS_FORMAT: i64 = 51;
pub(super) const HARD_LINK_GROUPS_FORMAT: i64 = 52;
pub(super) const PARTITION_PLAN_ARCHIVE_FORMAT: i64 = 53;
const LATEST_FORMAT: i64 = PARTITION_PLAN_ARCHIVE_FORMAT;

pub(super) fn version(db: &Connection) -> Result<i64, StorageError> {
    db.pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|_| Corrupt)
}
pub(super) fn upgrade(tx: &rusqlite::Transaction<'_>) -> Result<(), StorageError> {
    let source = version(tx)?;
    if !(2..LATEST_FORMAT).contains(&source) {
        return Err(Corrupt);
    }
    if source == 2 {
        tx.execute_batch(REVIEWS).map_err(|_| Unavailable)?;
    }
    if source < 4 {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0006_identities.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < LINEAGE_FORMAT {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0007_lineage.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < FORMAT_SNAPSHOT_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0008_formats.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < REUSE_SNAPSHOT_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0009_credential_reuse.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < OPENPGP_SNAPSHOT_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0010_openpgp.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < SSH_SNAPSHOT_VERSION {
        tx.execute_batch(include_str!("../../../../migrations/sqlite/0011_ssh.sql"))
            .map_err(|_| Unavailable)?;
    }
    if source < X509_SNAPSHOT_VERSION {
        tx.execute_batch(include_str!("../../../../migrations/sqlite/0012_x509.sql"))
            .map_err(|_| Unavailable)?;
    }
    if source < KEEPASS_SNAPSHOT_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0013_keepass.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < KEEPASS_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0014_keepass_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < super::moves::FORMAT_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0015_file_objects.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < super::identities::MOVE_REVIEW_FORMAT {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0016_identity_move_review.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < super::portable_lineage::RECEIPT_FORMAT {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0017_workload_lineage_receipts.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < KUBERNETES_FORMAT {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0018_kubernetes.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < KUBERNETES_COMPARISON_FORMAT {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0019_kubernetes_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < FORMAT_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0020_format_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < IDENTITY_FORMAT_EVIDENCE_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0021_identity_format_evidence.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < IDENTITY_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0022_identity_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < X509_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0023_x509_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < FORMAT_LINEAGE_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0024_format_lineage.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < FILE_OBJECT_MODIFICATIONS_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0025_file_object_modifications.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < SYSTEMD_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0026_systemd_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < COMPOSE_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0027_compose_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < VERIFIED_FORMAT_ORIGINS_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0028_verified_format_origins.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < OCCURRENCE_FORMAT_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0029_verified_occurrence_formats.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < REUSE_REVIEW_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0030_credential_reuse_review.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < OPENPGP_WORKLOAD_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0031_openpgp_workload_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < MOVE_REVIEW_ARCHIVE_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0032_move_review_archive.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < CAPTURE_IMPACT_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0033_capture_impact_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < KEEPASS_WORKLOAD_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0034_keepass_workload_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < PIP_TLS_WORKLOAD_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0035_pip_tls_workload_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < JAVA_TLS_WORKLOAD_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0036_java_tls_workload_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < CAPTURE_LINEAGE_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0037_capture_lineage_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < AWS_PROFILE_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0038_aws_profile_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < GNUPG_KEYRING_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0039_gnupg_keyring_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < GNUPG_OWNERTRUST_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0040_gnupg_ownertrust.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < GNUPG_OWNERTRUST_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0041_gnupg_ownertrust_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < GRADLE_WORKLOAD_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0042_gradle_workload_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < CARGO_REGISTRY_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0043_cargo_registry_workload_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < POSTGRES_CLIENT_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0044_postgres_client_certificate_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < PARTITION_CAPTURE_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0045_partition_capture_plans.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < APACHE_TLS_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0046_apache_tls_certificate_comparisons.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < X509_REQUEST_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0047_x509_request_comparisons.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < NGINX_TLS_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0048_nginx_tls_certificate_comparisons.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < EXTENDED_TERRAFORM_READ_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0049_extended_terraform_reads.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < KUBERNETES_SOURCE_BINDING_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0050_kubernetes_source_bindings.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < NETWORKMANAGER_COMPARISON_VERSION {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0051_networkmanager_comparison.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < VERSION_REASON_POSITIONS_FORMAT {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0052_version_reason_positions.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < HARD_LINK_GROUPS_FORMAT {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0053_hard_link_groups.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    if source < PARTITION_PLAN_ARCHIVE_FORMAT {
        tx.execute_batch(include_str!(
            "../../../../migrations/sqlite/0054_partition_plan_archives.sql"
        ))
        .map_err(|_| Unavailable)?;
    }
    tx.pragma_update(None, "user_version", LATEST_FORMAT)
        .map_err(|_| Unavailable)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Save,
    CreateCopy,
    ReadCopy,
    RecoverCopy,
    Append,
}

const APP_ID: i64 = 0x44534731;
const COPY_JOURNAL_FILE_NAME: &str = "catalog.copy.sqlite-journal";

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
        let writable = !matches!(access, Access::Read | Access::ReadCopy);
        if rusqlite::version_number() < 3054001 {
            return Err(Unavailable);
        }
        let mut db = Self::in_memory(domain, ValidationMode::Catalog)?;
        let cipher_version: String = db
            .connection
            .pragma_query_value(None, "cipher_version", |row| row.get(0))
            .map_err(|_| Unavailable)?;
        if cipher_version.split_ascii_whitespace().next() != Some("4.21.0") {
            return Err(Unavailable);
        }
        // Check the native build before opening a catalog or reading its key.
        // WAL is outside the supported storage contract and must be compiled out.
        if db
            .connection
            .query_row("SELECT sqlite_compileoption_used('OMIT_WAL')", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(|_| Unavailable)?
            != 1
        {
            return Err(Unavailable);
        }
        guard.private_directory(dir).map_err(|_| Unavailable)?;
        if dir.starts_with(keys) || keys.starts_with(dir) {
            return Err(Unavailable);
        }
        let key = super::keys::read_key(guard, keys)?;
        let name = if matches!(
            access,
            Access::CreateCopy | Access::ReadCopy | Access::RecoverCopy
        ) {
            CATALOG_COPY_FILE_NAME
        } else {
            CATALOG_FILE_NAME
        };
        let path = dir.join(name);
        let mut exists = false;
        let mut rollback_journal = None;
        for entry in fs::read_dir(dir).map_err(|_| Unavailable)? {
            let entry = entry.map_err(|_| Unavailable)?;
            let filename = entry.file_name();
            if filename == name {
                exists = true;
            } else if access == Access::RecoverCopy && filename == COPY_JOURNAL_FILE_NAME {
                rollback_journal = Some(entry.path());
            } else {
                return Err(Unavailable);
            }
        }
        if access == Access::RecoverCopy && rollback_journal.is_none() {
            return Err(Unavailable);
        }
        if exists && access == Access::CreateCopy {
            return Err(Unavailable);
        }
        if !exists {
            if !matches!(access, Access::Save | Access::CreateCopy) {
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
        if let Some(journal) = rollback_journal {
            guard.private_file(&journal).map_err(|_| Unavailable)?;
            guard.child(&parent, &journal).map_err(|_| Unavailable)?;
        }
        let flags = OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
            | if writable {
                OpenFlags::SQLITE_OPEN_READ_WRITE
            } else {
                OpenFlags::SQLITE_OPEN_READ_ONLY
            };
        // Recovery uses a read lock compatible with the "unix" VFS's POSIX locks.
        let mut connection =
            Connection::open_with_flags_and_vfs(&path, flags, "unix").map_err(|_| Unavailable)?;
        super::keys::unlock(&connection, &key)?;
        drop(key);
        // With DELETE journaling, commit includes syncing the directory after
        // removing the rollback journal.
        connection
            .execute_batch(
                "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
            PRAGMA foreign_keys=ON; PRAGMA synchronous=EXTRA; PRAGMA mmap_size=0;",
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
        let earliest_format = if writable { 4 } else { 2 };
        if !(earliest_format..=LATEST_FORMAT).contains(&format) {
            return Err(Corrupt);
        }
        for (key, value) in [
            ("application_id", APP_ID),
            ("trusted_schema", 0),
            ("foreign_keys", 1),
            ("synchronous", 3), // EXTRA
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
    /// Explicit local backup/restore. Stage and verify the encrypted copy
    /// before publishing it under the catalog name. Preserve failed staging
    /// files for review and refuse to replace any existing catalog.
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
        if version(&target.connection)? < LATEST_FORMAT {
            let tx = target.connection.transaction().map_err(|_| Unavailable)?;
            upgrade(&tx)?;
            tx.commit().map_err(|_| Unavailable)?;
        }
        drop(target);
        Self::open(guard, dir, keys, &self.domain, Access::ReadCopy)?.verify()?;
        guard.publish_catalog_copy(dir).map_err(|_| Unavailable)
    }

    /// Let SQLCipher roll back the journal of a separately staged copy.
    /// The ordinary catalog name is only published after read-only verification.
    pub fn recover_staged_copy(
        guard: &OfflineGuard,
        dir: &Path,
        keys: &Path,
        domain: &str,
    ) -> Result<(), StorageError> {
        drop(Self::open(guard, dir, keys, domain, Access::RecoverCopy)?);
        Self::open(guard, dir, keys, domain, Access::ReadCopy)?.verify()?;
        guard.publish_catalog_copy(dir).map_err(|_| Unavailable)
    }

    pub fn verify(&self) -> Result<(), StorageError> {
        self.verify_with_phase(|_| {})
    }

    /// Report fixed verification phases without emitting record data or SQL errors.
    pub fn verify_with_phase(
        &self,
        mut phase: impl FnMut(&'static str),
    ) -> Result<(), StorageError> {
        phase("catalog_identity");
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let identities:u32 = self.connection.query_row(
            "SELECT count(*) FROM local_identity WHERE singleton=1 AND length(key_bytes)=32 AND key_bytes<>zeroblob(32)",
            [],|r|r.get(0)).map_err(|_|Corrupt)?;
        if identities != 1 {
            return Err(Corrupt);
        }
        phase("sqlite_integrity");
        let check: String = self
            .connection
            .pragma_query_value(None, "integrity_check", |r| r.get(0))
            .map_err(|_| Corrupt)?;
        if check != "ok" {
            return Err(Corrupt);
        }
        for (name, sql) in [
            ("cipher_integrity", "PRAGMA cipher_integrity_check"),
            ("foreign_keys", "PRAGMA foreign_key_check"),
        ] {
            phase(name);
            let mut statement = self.connection.prepare(sql).map_err(|_| Corrupt)?;
            if statement.exists([]).map_err(|_| Corrupt)? {
                return Err(Corrupt);
            }
        }
        phase("catalog_schema");
        let format = version(&self.connection)?;
        if format >= PARTITION_CAPTURE_VERSION {
            tx.prepare("SELECT prefix,binding FROM partition_capture_plans LIMIT 0")
                .map_err(|_| Corrupt)?;
        }
        if format >= KUBERNETES_SOURCE_BINDING_VERSION {
            tx.prepare("SELECT run_id,scan_id FROM kubernetes_source_bindings LIMIT 0")
                .map_err(|_| Corrupt)?;
            tx.prepare(
                "SELECT run_id,earlier_scan_id,later_scan_id
                 FROM kubernetes_comparison_source_bindings LIMIT 0",
            )
            .map_err(|_| Corrupt)?;
        }
        if format >= VERSION_REASON_POSITIONS_FORMAT {
            tx.prepare("SELECT snapshot_id,reasons FROM file_version_reason_positions LIMIT 0")
                .map_err(|_| Corrupt)?;
        }
        if format >= HARD_LINK_GROUPS_FORMAT {
            tx.prepare("SELECT hard_link_groups FROM file_version_reason_positions LIMIT 0")
                .map_err(|_| Corrupt)?;
        }
        if format >= super::moves::FORMAT_VERSION {
            phase("file_objects");
            self.verify_file_objects()?;
        }
        phase("archives");
        if format >= PARTITION_PLAN_ARCHIVE_FORMAT {
            self.verify_partition_plan_archives(&tx)?;
        }
        for table in ReportTable::ALL {
            if format >= table.minimum_version() {
                self.verify_report_snapshots(table)?;
            }
        }
        if format >= X509_REQUEST_COMPARISON_VERSION {
            self.verify_x509_request_comparisons(&tx)?;
        }
        if format >= LINEAGE_FORMAT {
            self.verify_lineage(&tx)?;
        }
        if format >= CAPTURE_LINEAGE_COMPARISON_VERSION {
            self.verify_capture_lineage_archives(&tx)?;
        }
        if format >= AWS_PROFILE_COMPARISON_VERSION {
            self.verify_aws_profile_comparisons(&tx)?;
        }
        if format >= GNUPG_KEYRING_COMPARISON_VERSION {
            self.verify_gnupg_keyring_comparisons(&tx)?;
        }
        if format >= GNUPG_OWNERTRUST_VERSION {
            self.verify_gnupg_ownertrust(&tx)?;
        }
        if format >= GNUPG_OWNERTRUST_COMPARISON_VERSION {
            self.verify_gnupg_ownertrust_comparisons(&tx)?;
        }
        if format >= CARGO_REGISTRY_COMPARISON_VERSION {
            self.verify_cargo_registry_comparisons(&tx)?;
        }
        if format >= 4 {
            phase("identities");
            self.verify_identities()?;
        }
        if format >= IDENTITY_FORMAT_EVIDENCE_VERSION {
            self.verify_identity_format_evidence()?;
        }
        if format >= 3 {
            phase("reviews");
            self.verify_reviews()?;
        }
        phase("snapshots");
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
