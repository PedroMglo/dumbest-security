//! Immutable typed reports. Nonfixture formats require a verified local origin.
mod tls_key_history;
pub use tls_key_history::{TlsConfigurationKind, TlsKeyFileHistory};

use super::{
    local::{
        version, APACHE_TLS_COMPARISON_VERSION, CAPTURE_IMPACT_COMPARISON_VERSION,
        COMPOSE_COMPARISON_VERSION, FORMAT_COMPARISON_VERSION, FORMAT_LINEAGE_VERSION,
        FORMAT_SNAPSHOT_VERSION, GRADLE_WORKLOAD_COMPARISON_VERSION, IDENTITY_COMPARISON_VERSION,
        JAVA_TLS_WORKLOAD_COMPARISON_VERSION, KEEPASS_COMPARISON_VERSION, KEEPASS_SNAPSHOT_VERSION,
        KEEPASS_WORKLOAD_COMPARISON_VERSION, KUBERNETES_COMPARISON_FORMAT, KUBERNETES_FORMAT,
        MOVE_REVIEW_ARCHIVE_VERSION, NETWORKMANAGER_COMPARISON_VERSION,
        NGINX_TLS_COMPARISON_VERSION, OPENPGP_SNAPSHOT_VERSION,
        OPENPGP_WORKLOAD_COMPARISON_VERSION, PIP_TLS_WORKLOAD_COMPARISON_VERSION,
        POSTGRES_CLIENT_COMPARISON_VERSION, REUSE_REVIEW_VERSION, REUSE_SNAPSHOT_VERSION,
        SSH_SNAPSHOT_VERSION, SYSTEMD_COMPARISON_VERSION, X509_COMPARISON_VERSION,
        X509_SNAPSHOT_VERSION,
    },
    SqliteGraphCatalog,
};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{
    credential_reuse::{
        review::{self as reuse_review, storage as reuse_review_store},
        ReusePage, ReuseSnapshot, ReuseStore, MAX_SNAPSHOT_BYTES as MAX_REUSE_BYTES,
        REUSE_PAGE_SIZE,
    },
    file_objects::move_review::{self, storage as move_review_store},
    formats::{
        comparison as format_comparison,
        lineage::gradle_workloads::comparison::{
            self as gradle_workloads, storage as gradle_workload_store,
        },
        lineage::pip_tls_workloads::comparison::{
            self as pip_tls_workloads, storage as pip_tls_workload_store,
        },
        lineage::{
            self as format_lineage, compose_comparison, networkmanager_comparison,
            systemd_comparison,
        },
        occurrence_review::capture_impact::comparison::{
            self as capture_impact_comparison, storage as capture_impact_store,
        },
        FormatPage, FormatSnapshot, FormatStore, FORMAT_PAGE_SIZE, MAX_SNAPSHOT_BYTES,
    },
    identity_lineage::snapshot::comparison::{
        self as identity_comparison, storage as identity_store,
    },
    keepass::{
        workloads::comparison::{self as keepass_workloads, storage as keepass_workload_store},
        KeepassComparison, KeepassComparisonPage, KeepassComparisonStore, KeepassPage,
        KeepassSnapshot, KeepassStore, KEEPASS_PAGE_SIZE, MAX_COMPARISON_BYTES,
        MAX_SNAPSHOT_BYTES as MAX_KEEPASS_BYTES,
    },
    kubernetes::{self, comparison as kube_comparison, Snapshot as KubernetesSnapshot},
    openpgp::{
        workloads::comparison::{
            self as openpgp_workload_comparison, storage as openpgp_workload_store,
        },
        OpenPgpPage, OpenPgpSnapshot, OpenPgpStore, MAX_SNAPSHOT_BYTES as MAX_OPENPGP_BYTES,
        OPENPGP_PAGE_SIZE,
    },
    snapshot::DOMAIN,
    ssh::{SshPage, SshSnapshot, SshStore, MAX_SNAPSHOT_BYTES as MAX_SSH_BYTES, SSH_PAGE_SIZE},
    x509::{
        apache_tls::comparison::{self as apache_tls_comparison, storage as apache_tls_store},
        comparison as x509_comparison,
        java_tls::workloads::comparison::{
            self as java_tls_workloads, storage as java_tls_workload_store,
        },
        nginx_tls::comparison::{self as nginx_tls_comparison, storage as nginx_tls_store},
        postgres_tls::{
            comparison::{
                storage as postgres_client_store, Comparison as PostgresClientComparison,
            },
            Review as PostgresTlsReview,
        },
        X509Page, X509Snapshot, X509Store, MAX_SNAPSHOT_BYTES as MAX_X509_BYTES, X509_PAGE_SIZE,
    },
    RunId,
};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};

const _: () = assert!(postgres_client_store::MAX_STORED_BYTES == 125_312);
const _: () = assert!(apache_tls_store::MAX_STORED_BYTES == 108_928);
const _: () = assert!(nginx_tls_store::MAX_STORED_BYTES == 197_376);
const _: () = assert!(networkmanager_comparison::MAX_BYTES == 78_336);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReportTable {
    Formats,
    FormatLineage,
    FormatComparison,
    SystemdComparison,
    ComposeComparison,
    NetworkManagerComparison,
    IdentityComparison,
    MoveReview,
    CaptureImpactComparison,
    Reuse,
    ReuseReview,
    OpenPgp,
    OpenPgpWorkloadComparison,
    Ssh,
    X509,
    X509Comparison,
    Keepass,
    KeepassComparison,
    KeepassWorkloadComparison,
    PipTlsWorkloadComparison,
    GradleWorkloadComparison,
    JavaTlsWorkloadComparison,
    PostgresClientComparison,
    ApacheTlsComparison,
    NginxTlsComparison,
    Kubernetes,
    KubernetesComparison,
}

// SQL identifiers come only from this closed table selection. All input is bound.
impl ReportTable {
    pub(super) const ALL: [Self; 27] = [
        Self::NetworkManagerComparison,
        Self::GradleWorkloadComparison,
        Self::JavaTlsWorkloadComparison,
        Self::PostgresClientComparison,
        Self::ApacheTlsComparison,
        Self::NginxTlsComparison,
        Self::PipTlsWorkloadComparison,
        Self::KeepassWorkloadComparison,
        Self::CaptureImpactComparison,
        Self::MoveReview,
        Self::OpenPgpWorkloadComparison,
        Self::ReuseReview,
        Self::ComposeComparison,
        Self::SystemdComparison,
        Self::FormatLineage,
        Self::X509Comparison,
        Self::IdentityComparison,
        Self::FormatComparison,
        Self::KubernetesComparison,
        Self::Kubernetes,
        Self::KeepassComparison,
        Self::Keepass,
        Self::X509,
        Self::Ssh,
        Self::OpenPgp,
        Self::Reuse,
        Self::Formats,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Formats => "format_snapshots",
            Self::FormatLineage => "format_lineage",
            Self::FormatComparison => "format_comparisons",
            Self::SystemdComparison => "systemd_comparisons",
            Self::ComposeComparison => "compose_comparisons",
            Self::NetworkManagerComparison => "networkmanager_comparisons",
            Self::IdentityComparison => "identity_comparisons",
            Self::MoveReview => "move_reviews",
            Self::CaptureImpactComparison => "capture_impact_comparisons",
            Self::Reuse => "credential_reuse_snapshots",
            Self::ReuseReview => "credential_reuse_reviews",
            Self::OpenPgp => "openpgp_snapshots",
            Self::OpenPgpWorkloadComparison => "openpgp_workload_comparisons",
            Self::Ssh => "ssh_snapshots",
            Self::X509 => "x509_snapshots",
            Self::X509Comparison => "x509_comparisons",
            Self::Keepass => "keepass_snapshots",
            Self::KeepassComparison => "keepass_comparisons",
            Self::KeepassWorkloadComparison => "keepass_workload_comparisons",
            Self::PipTlsWorkloadComparison => "pip_tls_workload_comparisons",
            Self::GradleWorkloadComparison => "gradle_workload_comparisons",
            Self::JavaTlsWorkloadComparison => "java_tls_workload_comparisons",
            Self::PostgresClientComparison => "postgres_client_certificate_comparisons",
            Self::ApacheTlsComparison => "apache_tls_certificate_comparisons",
            Self::NginxTlsComparison => "nginx_tls_certificate_comparisons",
            Self::Kubernetes => "kubernetes_snapshots",
            Self::KubernetesComparison => "kubernetes_comparisons",
        }
    }

    pub(super) fn minimum_version(self) -> i64 {
        match self {
            Self::Formats => FORMAT_SNAPSHOT_VERSION,
            Self::FormatLineage => FORMAT_LINEAGE_VERSION,
            Self::FormatComparison => FORMAT_COMPARISON_VERSION,
            Self::SystemdComparison => SYSTEMD_COMPARISON_VERSION,
            Self::ComposeComparison => COMPOSE_COMPARISON_VERSION,
            Self::NetworkManagerComparison => NETWORKMANAGER_COMPARISON_VERSION,
            Self::IdentityComparison => IDENTITY_COMPARISON_VERSION,
            Self::MoveReview => MOVE_REVIEW_ARCHIVE_VERSION,
            Self::CaptureImpactComparison => CAPTURE_IMPACT_COMPARISON_VERSION,
            Self::Reuse => REUSE_SNAPSHOT_VERSION,
            Self::ReuseReview => REUSE_REVIEW_VERSION,
            Self::OpenPgp => OPENPGP_SNAPSHOT_VERSION,
            Self::OpenPgpWorkloadComparison => OPENPGP_WORKLOAD_COMPARISON_VERSION,
            Self::Ssh => SSH_SNAPSHOT_VERSION,
            Self::X509 => X509_SNAPSHOT_VERSION,
            Self::X509Comparison => X509_COMPARISON_VERSION,
            Self::Keepass => KEEPASS_SNAPSHOT_VERSION,
            Self::KeepassComparison => KEEPASS_COMPARISON_VERSION,
            Self::KeepassWorkloadComparison => KEEPASS_WORKLOAD_COMPARISON_VERSION,
            Self::PipTlsWorkloadComparison => PIP_TLS_WORKLOAD_COMPARISON_VERSION,
            Self::GradleWorkloadComparison => GRADLE_WORKLOAD_COMPARISON_VERSION,
            Self::JavaTlsWorkloadComparison => JAVA_TLS_WORKLOAD_COMPARISON_VERSION,
            Self::PostgresClientComparison => POSTGRES_CLIENT_COMPARISON_VERSION,
            Self::ApacheTlsComparison => APACHE_TLS_COMPARISON_VERSION,
            Self::NginxTlsComparison => NGINX_TLS_COMPARISON_VERSION,
            Self::Kubernetes => KUBERNETES_FORMAT,
            Self::KubernetesComparison => KUBERNETES_COMPARISON_FORMAT,
        }
    }

    fn byte_limit(self) -> usize {
        match self {
            Self::Formats => MAX_SNAPSHOT_BYTES,
            Self::FormatLineage => format_lineage::MAX_BYTES - 1,
            Self::FormatComparison => format_comparison::MAX_BYTES,
            Self::SystemdComparison => systemd_comparison::MAX_BYTES - 1,
            Self::ComposeComparison => compose_comparison::MAX_BYTES - 1,
            Self::NetworkManagerComparison => networkmanager_comparison::MAX_BYTES - 1,
            Self::IdentityComparison => identity_comparison::MAX_BYTES - 1,
            Self::MoveReview => move_review_store::MAX_STORED_BYTES,
            Self::CaptureImpactComparison => capture_impact_comparison::MAX_BYTES,
            Self::Reuse => MAX_REUSE_BYTES,
            Self::ReuseReview => reuse_review::MAX_BYTES - 1,
            Self::OpenPgp => MAX_OPENPGP_BYTES,
            Self::OpenPgpWorkloadComparison => openpgp_workload_store::MAX_STORED_BYTES,
            Self::Ssh => MAX_SSH_BYTES,
            Self::X509 => MAX_X509_BYTES,
            Self::X509Comparison => x509_comparison::MAX_BYTES - 1,
            Self::Keepass => MAX_KEEPASS_BYTES,
            Self::KeepassComparison => MAX_COMPARISON_BYTES,
            Self::KeepassWorkloadComparison => keepass_workload_store::MAX_STORED_BYTES,
            Self::PipTlsWorkloadComparison => pip_tls_workload_store::MAX_STORED_BYTES,
            Self::GradleWorkloadComparison => gradle_workload_store::MAX_STORED_BYTES,
            Self::JavaTlsWorkloadComparison => java_tls_workload_store::MAX_STORED_BYTES,
            Self::PostgresClientComparison => postgres_client_store::MAX_STORED_BYTES,
            Self::ApacheTlsComparison => apache_tls_store::MAX_STORED_BYTES,
            Self::NginxTlsComparison => nginx_tls_store::MAX_STORED_BYTES,
            Self::Kubernetes => kubernetes::MAX_BYTES,
            Self::KubernetesComparison => kube_comparison::MAX_BYTES,
        }
    }

    fn canonical(self, bytes: &[u8]) -> bool {
        match self {
            Self::Formats => FormatSnapshot::decode_stored(bytes).is_some(),
            Self::FormatLineage => format_lineage::FormatLineage::decode_stored(bytes).is_some(),
            Self::FormatComparison => {
                format_comparison::ComparisonSnapshot::decode_stored(bytes).is_some()
            }
            Self::SystemdComparison => {
                systemd_comparison::Comparison::decode_stored(bytes).is_some()
            }
            Self::ComposeComparison => {
                compose_comparison::Comparison::decode_stored(bytes).is_some()
            }
            Self::NetworkManagerComparison => {
                networkmanager_comparison::Comparison::decode_stored(bytes).is_some()
            }
            Self::IdentityComparison => {
                identity_store::StoredComparison::decode_stored(bytes).is_some()
            }
            Self::MoveReview => move_review::Review::decode_stored(bytes).is_some(),
            Self::CaptureImpactComparison => {
                capture_impact_comparison::Comparison::decode_stored(bytes).is_some()
            }
            Self::Reuse => ReuseSnapshot::decode_stored(bytes).is_some(),
            Self::ReuseReview => reuse_review::Review::decode_stored(bytes).is_some(),
            Self::OpenPgp => OpenPgpSnapshot::decode_stored(bytes).is_some(),
            Self::OpenPgpWorkloadComparison => {
                openpgp_workload_comparison::Comparison::decode_stored(bytes).is_some()
            }
            Self::Ssh => SshSnapshot::decode_stored(bytes).is_some(),
            Self::X509 => X509Snapshot::decode_stored(bytes).is_some(),
            Self::X509Comparison => x509_comparison::Comparison::decode_stored(bytes).is_some(),
            Self::Keepass => KeepassSnapshot::decode_stored(bytes).is_some(),
            Self::KeepassComparison => KeepassComparison::decode_stored(bytes).is_some(),
            Self::KeepassWorkloadComparison => {
                keepass_workloads::Comparison::decode_stored(bytes).is_some()
            }
            Self::PipTlsWorkloadComparison => {
                pip_tls_workloads::Comparison::decode_stored(bytes).is_some()
            }
            Self::GradleWorkloadComparison => {
                gradle_workloads::Comparison::decode_stored(bytes).is_some()
            }
            Self::JavaTlsWorkloadComparison => {
                java_tls_workloads::Comparison::decode_stored(bytes).is_some()
            }
            Self::PostgresClientComparison => {
                postgres_client_store::Stored::decode_stored(bytes).is_some()
            }
            Self::ApacheTlsComparison => apache_tls_store::Stored::decode_stored(bytes).is_some(),
            Self::NginxTlsComparison => nginx_tls_store::Stored::decode_stored(bytes).is_some(),
            Self::Kubernetes => KubernetesSnapshot::decode_stored(bytes).is_some(),
            Self::KubernetesComparison => {
                kube_comparison::Comparison::decode_stored(bytes).is_some()
            }
        }
    }

    pub(super) fn stored(
        self,
        db: &Connection,
        run: &RunId,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let sql = format!(
            "SELECT CASE WHEN length(snapshot) BETWEEN 1 AND ?2 THEN snapshot END
             FROM {} WHERE run_id=?1",
            self.name()
        );
        let bytes: Option<Option<Vec<u8>>> = db
            .query_row(&sql, params![run.as_str(), self.byte_limit()], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|_| Corrupt)?;
        bytes.map(|value| value.ok_or(Corrupt)).transpose()
    }

    pub(super) fn write(
        self,
        tx: &rusqlite::Transaction<'_>,
        run: &RunId,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        if let Some(saved) = self.stored(tx, run)? {
            return if bytes == saved {
                Ok(())
            } else if self.canonical(&saved) {
                Err(Conflict)
            } else {
                Err(Corrupt)
            };
        }
        let sql = format!("INSERT INTO {}(run_id,snapshot) VALUES(?1,?2)", self.name());
        tx.execute(&sql, params![run.as_str(), bytes])
            .map_err(|_| Unavailable)?;
        if self.stored(tx, run)?.as_deref() != Some(bytes) {
            return Err(Corrupt);
        }
        Ok(())
    }
}

fn stored_row<'a>(row: &'a Row<'_>) -> Result<(RunId, &'a [u8]), StorageError> {
    let id = row
        .get_ref(0)
        .map_err(|_| Corrupt)?
        .as_str()
        .map_err(|_| Corrupt)?;
    let bytes = row
        .get_ref(1)
        .map_err(|_| Corrupt)?
        .as_blob()
        .map_err(|_| Corrupt)?;
    Ok((RunId::parse(id).ok_or(Corrupt)?, bytes))
}

impl SqliteGraphCatalog {
    fn supports_report(&self, table: ReportTable) -> Result<bool, StorageError> {
        if !self.persistent || (self.domain != DOMAIN && table != ReportTable::Formats) {
            return Err(InvalidRecord);
        }
        Ok(version(&self.connection)? >= table.minimum_version())
    }

    fn put_report(
        &mut self,
        table: ReportTable,
        run: &RunId,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        // Local content enters through the version-checked occurrence writer.
        // Unbound report import remains restricted to synthetic fixtures.
        if self.domain != DOMAIN || !self.supports_report(table)? {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        table.write(&tx, run, bytes)?;
        tx.commit().map_err(|_| Unavailable)
    }

    fn read_report<T>(
        &self,
        table: ReportTable,
        run: &RunId,
        decode: fn(&[u8]) -> Option<T>,
    ) -> Result<Option<T>, StorageError> {
        if !self.supports_report(table)? {
            return Ok(None);
        }
        table
            .stored(&self.connection, run)?
            .map(|bytes| decode(&bytes).ok_or(Corrupt))
            .transpose()
    }

    fn report_window<T>(
        &self,
        table: ReportTable,
        after: Option<&RunId>,
        page_size: usize,
        summarize: impl Fn(&RunId, &[u8]) -> Option<T>,
    ) -> Result<Vec<T>, StorageError> {
        if !self.supports_report(table)? {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
                 CASE WHEN length(snapshot) BETWEEN 1 AND ?2 THEN snapshot END
             FROM {} WHERE run_id>?1 ORDER BY run_id LIMIT ?3",
            table.name()
        );
        let limit = page_size + 1;
        let mut stmt = self.connection.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![
                after.map_or("", RunId::as_str),
                table.byte_limit(),
                limit
            ])
            .map_err(|_| Corrupt)?;
        let mut last = after.cloned();
        let mut window = Vec::with_capacity(limit);
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let (run, bytes) = stored_row(row)?;
            if window.len() == limit
                || last
                    .as_ref()
                    .is_some_and(|last| run.as_str() <= last.as_str())
            {
                return Err(Corrupt);
            }
            window.push(summarize(&run, bytes).ok_or(Corrupt)?);
            last = Some(run);
        }
        Ok(window)
    }

    pub(super) fn verify_report_snapshots(&self, table: ReportTable) -> Result<(), StorageError> {
        let sql = format!(
            "SELECT CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
                 CASE WHEN length(snapshot) BETWEEN 1 AND ?1 THEN snapshot END
             FROM {}",
            table.name()
        );
        let mut stmt = self.connection.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt.query([table.byte_limit()]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let (run, bytes) = stored_row(row)?;
            if self.domain != DOMAIN
                && (table != ReportTable::Formats
                    || self.connection.query_row(
                        "SELECT (SELECT count(*) FROM verified_occurrence_formats WHERE format_run_id=?1)
                              + (SELECT count(*) FROM verified_format_origins WHERE run_id=?1)",
                        [run.as_str()], |row| row.get::<_, i64>(0),
                    ).map_err(|_| Corrupt)? != 1)
            {
                return Err(Corrupt);
            }
            match table {
                ReportTable::FormatLineage => {
                    read_format_lineage(&self.connection, &run, bytes)?;
                }
                ReportTable::IdentityComparison => {
                    self.checked_identity_comparison(bytes)?;
                }
                ReportTable::PostgresClientComparison => {
                    self.checked_postgres_client_comparison(&self.connection, bytes)?;
                }
                ReportTable::ApacheTlsComparison => {
                    self.checked_apache_tls_comparison(&self.connection, bytes)?;
                }
                ReportTable::NginxTlsComparison => {
                    self.checked_nginx_tls_comparison(&self.connection, bytes, None)?;
                }
                ReportTable::Kubernetes => {
                    let report = KubernetesSnapshot::decode_stored(bytes).ok_or(Corrupt)?;
                    self.check_kubernetes_binding(&run, &report)?;
                }
                ReportTable::KubernetesComparison => {
                    let report =
                        kube_comparison::Comparison::decode_stored(bytes).ok_or(Corrupt)?;
                    self.check_kubernetes_comparison_binding(&run, report.endpoints())?;
                }
                _ if !table.canonical(bytes) => return Err(Corrupt),
                _ => {}
            }
        }
        Ok(())
    }

    fn checked_identity_comparison(
        &self,
        bytes: &[u8],
    ) -> Result<identity_store::StoredComparison, StorageError> {
        let report = identity_store::StoredComparison::decode_stored(bytes).ok_or(Corrupt)?;
        self.check_comparison_origins(&report)
            .map_err(|_| Corrupt)?;
        Ok(report)
    }
}

fn read_format_lineage(
    db: &Connection,
    run: &RunId,
    bytes: &[u8],
) -> Result<format_lineage::FormatLineage, StorageError> {
    let lineage = format_lineage::FormatLineage::decode_stored(bytes).ok_or(Corrupt)?;
    let base = ReportTable::Formats.stored(db, run)?.ok_or(Corrupt)?;
    if lineage.format().encode().as_deref() != Some(&base) {
        return Err(Corrupt);
    }
    Ok(lineage)
}

impl SqliteGraphCatalog {
    pub(super) fn format_lineage_record(
        &self,
        run: &RunId,
    ) -> Result<Option<format_lineage::FormatLineage>, StorageError> {
        if !self.supports_report(ReportTable::FormatLineage)? {
            return Ok(None);
        }
        ReportTable::FormatLineage
            .stored(&self.connection, run)?
            .map(|bytes| read_format_lineage(&self.connection, run, &bytes))
            .transpose()
    }
}

impl format_lineage::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_format_lineage(
        &mut self,
        run: &RunId,
        lineage: &format_lineage::FormatLineage,
    ) -> Result<(), StorageError> {
        if !self.supports_report(ReportTable::FormatLineage)? {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let base = ReportTable::Formats
            .stored(&tx, run)?
            .ok_or(InvalidRecord)?;
        if lineage.format().encode().as_deref() != Some(&base) {
            return Err(if FormatSnapshot::decode_stored(&base).is_some() {
                Conflict
            } else {
                Corrupt
            });
        }
        let bytes = lineage.encode().ok_or(InvalidRecord)?;
        ReportTable::FormatLineage.write(&tx, run, &bytes)?;
        tx.commit().map_err(|_| Unavailable)
    }

    fn read_format_lineage(
        &mut self,
        run: &RunId,
    ) -> Result<Option<format_lineage::FormatLineage>, StorageError> {
        let _tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.format_lineage_record(run)
    }
}

impl FormatStore for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_format(&mut self, run: &RunId, snapshot: &FormatSnapshot) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::Formats,
            run,
            &snapshot.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_format(&mut self, run: &RunId) -> Result<Option<FormatSnapshot>, StorageError> {
        self.read_report(ReportTable::Formats, run, FormatSnapshot::decode_stored)
    }

    fn list_formats(&mut self, after: Option<&RunId>) -> Result<FormatPage, StorageError> {
        FormatPage::from_window(self.report_window(
            ReportTable::Formats,
            after,
            FORMAT_PAGE_SIZE,
            FormatSnapshot::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl SqliteGraphCatalog {
    pub(super) fn reuse_record(&self, run: &RunId) -> Result<Option<ReuseSnapshot>, StorageError> {
        self.read_report(ReportTable::Reuse, run, ReuseSnapshot::decode_stored)
    }
}

impl ReuseStore for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_reuse(&mut self, run: &RunId, snapshot: &ReuseSnapshot) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::Reuse,
            run,
            &snapshot.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_reuse(&mut self, run: &RunId) -> Result<Option<ReuseSnapshot>, StorageError> {
        self.reuse_record(run)
    }

    fn list_reuse(&mut self, after: Option<&RunId>) -> Result<ReusePage, StorageError> {
        ReusePage::from_window(self.report_window(
            ReportTable::Reuse,
            after,
            REUSE_PAGE_SIZE,
            ReuseSnapshot::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl reuse_review_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_reuse_review(
        &mut self,
        run: &RunId,
        review: &reuse_review::Review,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::ReuseReview,
            run,
            &review.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_reuse_review(&self, run: &RunId) -> Result<Option<reuse_review::Review>, StorageError> {
        self.read_report(
            ReportTable::ReuseReview,
            run,
            reuse_review::Review::decode_stored,
        )
    }

    fn list_reuse_reviews(
        &self,
        after: Option<&RunId>,
    ) -> Result<reuse_review_store::Page, StorageError> {
        reuse_review_store::Page::from_window(self.report_window(
            ReportTable::ReuseReview,
            after,
            reuse_review_store::PAGE_SIZE,
            reuse_review::Review::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl SqliteGraphCatalog {
    pub(super) fn openpgp_record(
        &self,
        run: &RunId,
    ) -> Result<Option<OpenPgpSnapshot>, StorageError> {
        self.read_report(ReportTable::OpenPgp, run, OpenPgpSnapshot::decode_stored)
    }
}

impl OpenPgpStore for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_openpgp(&mut self, run: &RunId, snapshot: &OpenPgpSnapshot) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::OpenPgp,
            run,
            &snapshot.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_openpgp(&mut self, run: &RunId) -> Result<Option<OpenPgpSnapshot>, StorageError> {
        self.openpgp_record(run)
    }

    fn list_openpgp(&mut self, after: Option<&RunId>) -> Result<OpenPgpPage, StorageError> {
        OpenPgpPage::from_window(self.report_window(
            ReportTable::OpenPgp,
            after,
            OPENPGP_PAGE_SIZE,
            OpenPgpSnapshot::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl move_review_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_move_review(
        &mut self,
        run: &RunId,
        review: &move_review::Review,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::MoveReview,
            run,
            &review.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_move_review(&self, run: &RunId) -> Result<Option<move_review::Review>, StorageError> {
        self.read_report(
            ReportTable::MoveReview,
            run,
            move_review::Review::decode_stored,
        )
    }

    fn list_move_reviews(
        &self,
        after: Option<&RunId>,
    ) -> Result<move_review_store::Page, StorageError> {
        move_review_store::Page::from_window(self.report_window(
            ReportTable::MoveReview,
            after,
            move_review_store::PAGE_SIZE,
            move_review::Review::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl capture_impact_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_capture_impact_comparison(
        &mut self,
        run: &RunId,
        comparison: &capture_impact_comparison::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::CaptureImpactComparison,
            run,
            &comparison.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_capture_impact_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<capture_impact_comparison::Comparison>, StorageError> {
        self.read_report(
            ReportTable::CaptureImpactComparison,
            run,
            capture_impact_comparison::Comparison::decode_stored,
        )
    }

    fn list_capture_impact_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<capture_impact_store::Page, StorageError> {
        capture_impact_store::Page::from_window(self.report_window(
            ReportTable::CaptureImpactComparison,
            after,
            capture_impact_store::PAGE_SIZE,
            capture_impact_comparison::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl openpgp_workload_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_openpgp_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &openpgp_workload_comparison::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::OpenPgpWorkloadComparison,
            run,
            &comparison.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_openpgp_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<openpgp_workload_comparison::Comparison>, StorageError> {
        self.read_report(
            ReportTable::OpenPgpWorkloadComparison,
            run,
            openpgp_workload_comparison::Comparison::decode_stored,
        )
    }

    fn list_openpgp_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<openpgp_workload_store::Page, StorageError> {
        openpgp_workload_store::Page::from_window(self.report_window(
            ReportTable::OpenPgpWorkloadComparison,
            after,
            openpgp_workload_store::PAGE_SIZE,
            openpgp_workload_comparison::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl keepass_workload_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_keepass_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &keepass_workloads::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::KeepassWorkloadComparison,
            run,
            &comparison.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_keepass_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<keepass_workloads::Comparison>, StorageError> {
        self.read_report(
            ReportTable::KeepassWorkloadComparison,
            run,
            keepass_workloads::Comparison::decode_stored,
        )
    }

    fn list_keepass_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<keepass_workload_store::Page, StorageError> {
        keepass_workload_store::Page::from_window(self.report_window(
            ReportTable::KeepassWorkloadComparison,
            after,
            keepass_workload_store::PAGE_SIZE,
            keepass_workloads::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl pip_tls_workload_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_pip_tls_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &pip_tls_workloads::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::PipTlsWorkloadComparison,
            run,
            &comparison.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_pip_tls_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<pip_tls_workloads::Comparison>, StorageError> {
        self.read_report(
            ReportTable::PipTlsWorkloadComparison,
            run,
            pip_tls_workloads::Comparison::decode_stored,
        )
    }

    fn list_pip_tls_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<pip_tls_workload_store::Page, StorageError> {
        pip_tls_workload_store::Page::from_window(self.report_window(
            ReportTable::PipTlsWorkloadComparison,
            after,
            pip_tls_workload_store::PAGE_SIZE,
            pip_tls_workloads::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl gradle_workload_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_gradle_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &gradle_workloads::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::GradleWorkloadComparison,
            run,
            &comparison.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_gradle_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<gradle_workloads::Comparison>, StorageError> {
        self.read_report(
            ReportTable::GradleWorkloadComparison,
            run,
            gradle_workloads::Comparison::decode_stored,
        )
    }

    fn list_gradle_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<gradle_workload_store::Page, StorageError> {
        gradle_workload_store::Page::from_window(self.report_window(
            ReportTable::GradleWorkloadComparison,
            after,
            gradle_workload_store::PAGE_SIZE,
            gradle_workloads::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl java_tls_workload_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_java_tls_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &java_tls_workloads::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::JavaTlsWorkloadComparison,
            run,
            &comparison.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_java_tls_workload_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<java_tls_workloads::Comparison>, StorageError> {
        self.read_report(
            ReportTable::JavaTlsWorkloadComparison,
            run,
            java_tls_workloads::Comparison::decode_stored,
        )
    }

    fn list_java_tls_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<java_tls_workload_store::Page, StorageError> {
        java_tls_workload_store::Page::from_window(self.report_window(
            ReportTable::JavaTlsWorkloadComparison,
            after,
            java_tls_workload_store::PAGE_SIZE,
            java_tls_workloads::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl SqliteGraphCatalog {
    pub(super) fn ssh_record(&self, run: &RunId) -> Result<Option<SshSnapshot>, StorageError> {
        self.read_report(ReportTable::Ssh, run, SshSnapshot::decode_stored)
    }
}

impl SshStore for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_ssh(&mut self, run: &RunId, snapshot: &SshSnapshot) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::Ssh,
            run,
            &snapshot.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_ssh(&mut self, run: &RunId) -> Result<Option<SshSnapshot>, StorageError> {
        self.ssh_record(run)
    }

    fn list_ssh(&mut self, after: Option<&RunId>) -> Result<SshPage, StorageError> {
        SshPage::from_window(self.report_window(
            ReportTable::Ssh,
            after,
            SSH_PAGE_SIZE,
            SshSnapshot::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl x509_comparison::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_x509_comparison(
        &mut self,
        run: &RunId,
        snapshot: &x509_comparison::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::X509Comparison,
            run,
            &snapshot.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_x509_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<x509_comparison::Comparison>, StorageError> {
        self.x509_comparison_record(run)
    }

    fn list_x509_comparisons(
        &mut self,
        after: Option<&RunId>,
    ) -> Result<x509_comparison::Page, StorageError> {
        x509_comparison::Page::from_window(self.report_window(
            ReportTable::X509Comparison,
            after,
            x509_comparison::PAGE_SIZE,
            x509_comparison::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl SqliteGraphCatalog {
    pub fn put_apache_tls_certificate_comparison(
        &mut self,
        run: &RunId,
        request: apache_tls_comparison::Request,
    ) -> Result<(), StorageError> {
        let table = ReportTable::ApacheTlsComparison;
        if !self.supports_report(table)? {
            return Err(InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let (comparison, scans) = self.apache_tls_comparison_in(&tx, &request)?;
        let archive =
            apache_tls_store::Stored::new(request, scans, comparison).ok_or(InvalidRecord)?;
        table.write(&tx, run, &archive.encode().ok_or(InvalidRecord)?)?;
        tx.commit().map_err(|_| Unavailable)
    }

    pub fn read_apache_tls_certificate_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<apache_tls_comparison::Comparison>, StorageError> {
        let table = ReportTable::ApacheTlsComparison;
        if !self.supports_report(table)? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        table
            .stored(&tx, run)?
            .map(|bytes| {
                self.checked_apache_tls_comparison(&tx, &bytes)
                    .map(|(comparison, _)| comparison)
            })
            .transpose()
    }

    fn checked_apache_tls_comparison(
        &self,
        db: &Connection,
        bytes: &[u8],
    ) -> Result<(apache_tls_comparison::Comparison, [RunId; 2]), StorageError> {
        let stored = apache_tls_store::Stored::decode_stored(bytes).ok_or(Corrupt)?;
        let (comparison, scans) = self
            .apache_tls_comparison_in(db, stored.request())
            .map_err(|_| Corrupt)?;
        let replayed = stored.replay(scans.clone(), comparison).ok_or(Corrupt)?;
        Ok((replayed, scans))
    }

    pub fn put_nginx_tls_certificate_comparison(
        &mut self,
        run: &RunId,
        request: nginx_tls_comparison::Request,
    ) -> Result<(), StorageError> {
        let table = ReportTable::NginxTlsComparison;
        if !self.supports_report(table)? {
            return Err(InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        if let Some(bytes) = table.stored(&tx, run)? {
            self.checked_nginx_tls_comparison(&tx, &bytes, Some(&request))?;
        } else {
            let (comparison, scans) = self.nginx_tls_comparison_in(&tx, &request)?;
            let archive =
                nginx_tls_store::Stored::new(request, scans, comparison).ok_or(InvalidRecord)?;
            table.write(&tx, run, &archive.encode().ok_or(InvalidRecord)?)?;
        }
        tx.commit().map_err(|_| Unavailable)
    }

    pub fn read_nginx_tls_certificate_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<nginx_tls_comparison::Comparison>, StorageError> {
        let table = ReportTable::NginxTlsComparison;
        if !self.supports_report(table)? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        table
            .stored(&tx, run)?
            .map(|bytes| {
                self.checked_nginx_tls_comparison(&tx, &bytes, None)
                    .map(|(comparison, _)| comparison)
            })
            .transpose()
    }

    fn checked_nginx_tls_comparison(
        &self,
        connection: &Connection,
        bytes: &[u8],
        retry: Option<&nginx_tls_comparison::Request>,
    ) -> Result<(nginx_tls_comparison::Comparison, [RunId; 2]), StorageError> {
        let archive = nginx_tls_store::Stored::decode_stored(bytes).ok_or(Corrupt)?;
        let accepts = retry.is_none_or(|request| archive.accepts(request));
        let (comparison, scans) = self
            .nginx_tls_comparison_in(connection, archive.request())
            .map_err(|_| Corrupt)?;
        let replayed = archive.replay(scans.clone(), comparison).ok_or(Corrupt)?;
        if !accepts {
            return Err(Conflict);
        }
        Ok((replayed, scans))
    }

    pub fn put_postgres_client_certificate_comparison(
        &mut self,
        run: &RunId,
        request: postgres_client_store::Request,
    ) -> Result<(), StorageError> {
        let table = ReportTable::PostgresClientComparison;
        if !self.supports_report(table)? {
            return Err(InvalidRecord);
        }
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let (certificates, reviews) = self.postgres_client_comparison_sources(&tx, &request)?;
        let archive = postgres_client_store::Stored::new(request, certificates, reviews)
            .ok_or(InvalidRecord)?;
        table.write(&tx, run, &archive.encode().ok_or(InvalidRecord)?)?;
        tx.commit().map_err(|_| Unavailable)
    }

    pub fn read_postgres_client_certificate_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<PostgresClientComparison>, StorageError> {
        let table = ReportTable::PostgresClientComparison;
        if !self.supports_report(table)? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        table
            .stored(&tx, run)?
            .map(|bytes| self.checked_postgres_client_comparison(&tx, &bytes))
            .transpose()
    }

    fn postgres_client_comparison_sources(
        &self,
        db: &Connection,
        request: &postgres_client_store::Request,
    ) -> Result<(x509_comparison::Comparison, [(PostgresTlsReview, RunId); 2]), StorageError> {
        let certificates = self
            .x509_comparison_record(request.certificates())?
            .ok_or(InvalidRecord)?;
        let [[earlier_configuration, earlier_proof], [later_configuration, later_proof]] =
            request.reviews();
        Ok((
            certificates,
            [
                self.postgres_tls_review_in(db, earlier_configuration, earlier_proof)?,
                self.postgres_tls_review_in(db, later_configuration, later_proof)?,
            ],
        ))
    }

    fn checked_postgres_client_comparison(
        &self,
        db: &Connection,
        bytes: &[u8],
    ) -> Result<PostgresClientComparison, StorageError> {
        let stored = postgres_client_store::Stored::decode_stored(bytes).ok_or(Corrupt)?;
        let (certificates, reviews) = self
            .postgres_client_comparison_sources(db, stored.request())
            .map_err(|_| Corrupt)?;
        stored.replay(certificates, reviews).ok_or(Corrupt)
    }

    pub(super) fn x509_comparison_record(
        &self,
        run: &RunId,
    ) -> Result<Option<x509_comparison::Comparison>, StorageError> {
        self.read_report(
            ReportTable::X509Comparison,
            run,
            x509_comparison::Comparison::decode_stored,
        )
    }

    pub(super) fn x509_record(&self, run: &RunId) -> Result<Option<X509Snapshot>, StorageError> {
        self.read_report(ReportTable::X509, run, X509Snapshot::decode_stored)
    }
}

impl X509Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_x509(&mut self, run: &RunId, snapshot: &X509Snapshot) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::X509,
            run,
            &snapshot.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_x509(&mut self, run: &RunId) -> Result<Option<X509Snapshot>, StorageError> {
        self.x509_record(run)
    }

    fn list_x509(&mut self, after: Option<&RunId>) -> Result<X509Page, StorageError> {
        X509Page::from_window(self.report_window(
            ReportTable::X509,
            after,
            X509_PAGE_SIZE,
            X509Snapshot::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl KeepassStore for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_keepass(&mut self, run: &RunId, snapshot: &KeepassSnapshot) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::Keepass,
            run,
            &snapshot.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_keepass(&mut self, run: &RunId) -> Result<Option<KeepassSnapshot>, StorageError> {
        self.keepass_record(run)
    }

    fn list_keepass(&mut self, after: Option<&RunId>) -> Result<KeepassPage, StorageError> {
        KeepassPage::from_window(self.report_window(
            ReportTable::Keepass,
            after,
            KEEPASS_PAGE_SIZE,
            KeepassSnapshot::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl SqliteGraphCatalog {
    pub(super) fn keepass_record(
        &self,
        run: &RunId,
    ) -> Result<Option<KeepassSnapshot>, StorageError> {
        self.read_report(ReportTable::Keepass, run, KeepassSnapshot::decode_stored)
    }

    pub(super) fn keepass_comparison_record(
        &self,
        run: &RunId,
    ) -> Result<Option<KeepassComparison>, StorageError> {
        self.read_report(
            ReportTable::KeepassComparison,
            run,
            KeepassComparison::decode_stored,
        )
    }
}

impl SqliteGraphCatalog {
    pub(super) fn kubernetes_record(
        &self,
        run: &RunId,
    ) -> Result<Option<KubernetesSnapshot>, StorageError> {
        let report = self.read_report(
            ReportTable::Kubernetes,
            run,
            KubernetesSnapshot::decode_stored,
        )?;
        if let Some(report) = &report {
            self.check_kubernetes_binding(run, report)?;
        }
        Ok(report)
    }

    pub(super) fn kubernetes_comparison_record(
        &self,
        run: &RunId,
    ) -> Result<Option<kube_comparison::Comparison>, StorageError> {
        let report = self.read_report(
            ReportTable::KubernetesComparison,
            run,
            kube_comparison::Comparison::decode_stored,
        )?;
        if let Some(report) = &report {
            self.check_kubernetes_comparison_binding(run, report.endpoints())?;
        }
        Ok(report)
    }
}

impl kubernetes::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_kubernetes(
        &mut self,
        run: &RunId,
        snapshot: &KubernetesSnapshot,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::Kubernetes,
            run,
            &snapshot.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_kubernetes(&self, run: &RunId) -> Result<Option<KubernetesSnapshot>, StorageError> {
        let _tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.kubernetes_record(run)
    }

    fn list_kubernetes(&self, after: Option<&RunId>) -> Result<kubernetes::Page, StorageError> {
        let _tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        kubernetes::Page::from_window(self.report_window(
            ReportTable::Kubernetes,
            after,
            kubernetes::PAGE_SIZE,
            |run, bytes| {
                let report = KubernetesSnapshot::decode_stored(bytes)?;
                self.check_kubernetes_binding(run, &report).ok()?;
                Some(report.summary(run))
            },
        )?)
        .ok_or(Corrupt)
    }
}

impl format_comparison::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_format_comparison(
        &mut self,
        run: &RunId,
        pair: &format_comparison::ComparisonSnapshot,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::FormatComparison,
            run,
            &pair.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_format_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<format_comparison::ComparisonSnapshot>, StorageError> {
        self.read_report(
            ReportTable::FormatComparison,
            run,
            format_comparison::ComparisonSnapshot::decode_stored,
        )
    }

    fn list_format_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<format_comparison::Page, StorageError> {
        format_comparison::Page::from_window(self.report_window(
            ReportTable::FormatComparison,
            after,
            FORMAT_PAGE_SIZE,
            format_comparison::ComparisonSnapshot::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl systemd_comparison::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_systemd_comparison(
        &mut self,
        run: &RunId,
        pair: &systemd_comparison::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::SystemdComparison,
            run,
            &pair.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_systemd_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<systemd_comparison::Comparison>, StorageError> {
        self.read_report(
            ReportTable::SystemdComparison,
            run,
            systemd_comparison::Comparison::decode_stored,
        )
    }

    fn list_systemd_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<systemd_comparison::Page, StorageError> {
        systemd_comparison::Page::from_window(self.report_window(
            ReportTable::SystemdComparison,
            after,
            systemd_comparison::PAGE_SIZE,
            systemd_comparison::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl compose_comparison::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_compose_comparison(
        &mut self,
        run: &RunId,
        pair: &compose_comparison::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::ComposeComparison,
            run,
            &pair.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_compose_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<compose_comparison::Comparison>, StorageError> {
        self.read_report(
            ReportTable::ComposeComparison,
            run,
            compose_comparison::Comparison::decode_stored,
        )
    }

    fn list_compose_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<compose_comparison::Page, StorageError> {
        compose_comparison::Page::from_window(self.report_window(
            ReportTable::ComposeComparison,
            after,
            compose_comparison::PAGE_SIZE,
            compose_comparison::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl networkmanager_comparison::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_networkmanager_comparison(
        &mut self,
        run: &RunId,
        pair: &networkmanager_comparison::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::NetworkManagerComparison,
            run,
            &pair.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_networkmanager_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<networkmanager_comparison::Comparison>, StorageError> {
        self.read_report(
            ReportTable::NetworkManagerComparison,
            run,
            networkmanager_comparison::Comparison::decode_stored,
        )
    }

    fn list_networkmanager_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<networkmanager_comparison::Page, StorageError> {
        networkmanager_comparison::Page::from_window(self.report_window(
            ReportTable::NetworkManagerComparison,
            after,
            networkmanager_comparison::PAGE_SIZE,
            networkmanager_comparison::Comparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

impl identity_store::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_identity_comparison(
        &mut self,
        run: &RunId,
        pair: &identity_store::StoredComparison,
    ) -> Result<(), StorageError> {
        let table = ReportTable::IdentityComparison;
        if !self.supports_report(table)? {
            return Err(InvalidRecord);
        }
        let bytes = pair.encode().ok_or(InvalidRecord)?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        self.check_comparison_origins(pair)?;
        table.write(&tx, run, &bytes)?;
        tx.commit().map_err(|_| Unavailable)
    }

    fn read_identity_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<identity_store::StoredComparison>, StorageError> {
        let table = ReportTable::IdentityComparison;
        if !self.supports_report(table)? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        table
            .stored(&tx, run)?
            .map(|bytes| self.checked_identity_comparison(&bytes))
            .transpose()
    }

    fn list_identity_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<identity_store::Page, StorageError> {
        let _tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        identity_store::Page::from_window(self.report_window(
            ReportTable::IdentityComparison,
            after,
            identity_store::PAGE_SIZE,
            |run, bytes| self.checked_identity_comparison(bytes).ok()?.summary(run),
        )?)
        .ok_or(Corrupt)
    }
}

impl kube_comparison::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_kubernetes_comparison(
        &mut self,
        run: &RunId,
        value: &kube_comparison::Comparison,
    ) -> Result<(), StorageError> {
        self.put_report(
            ReportTable::KubernetesComparison,
            run,
            &value.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_kubernetes_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<kube_comparison::Comparison>, StorageError> {
        let _tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.kubernetes_comparison_record(run)
    }

    fn list_kubernetes_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<kube_comparison::Page, StorageError> {
        let _tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        kube_comparison::Page::from_window(self.report_window(
            ReportTable::KubernetesComparison,
            after,
            kubernetes::PAGE_SIZE,
            |run, bytes| {
                let report = kube_comparison::Comparison::decode_stored(bytes)?;
                self.check_kubernetes_comparison_binding(run, report.endpoints())
                    .ok()?;
                Some(report.summary(run))
            },
        )?)
        .ok_or(Corrupt)
    }
}

impl KeepassComparisonStore for SqliteGraphCatalog {
    type Error = StorageError;

    fn put_keepass_comparison(
        &mut self,
        run: &RunId,
        comparison: &KeepassComparison,
    ) -> Result<(), Self::Error> {
        self.put_report(
            ReportTable::KeepassComparison,
            run,
            &comparison.encode().ok_or(InvalidRecord)?,
        )
    }

    fn read_keepass_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<KeepassComparison>, Self::Error> {
        self.keepass_comparison_record(run)
    }

    fn list_keepass_comparisons(
        &mut self,
        after: Option<&RunId>,
    ) -> Result<KeepassComparisonPage, Self::Error> {
        KeepassComparisonPage::from_window(self.report_window(
            ReportTable::KeepassComparison,
            after,
            KEEPASS_PAGE_SIZE,
            KeepassComparison::stored_summary,
        )?)
        .ok_or(Corrupt)
    }
}

#[cfg(test)]
#[path = "../../tests/common/gradle_workload_archive.rs"]
mod gradle_archive_contract;

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        formats::{
            lineage::{
                aws_profiles::{AwsProfiles, ProfileSection, SourceProfile},
                gnupg_files::{Declaration, FileRole, GnuPgFiles},
                FileReference, Store,
            },
            CredentialValueKind, Format,
        },
        graph::ValidationMode,
    };

    fn catalog() -> SqliteGraphCatalog {
        let mut catalog = SqliteGraphCatalog::in_memory(DOMAIN, ValidationMode::Catalog).unwrap();
        catalog.bind_test_domain();
        catalog
            .connection
            .execute_batch(include_str!(
                "../../../../migrations/sqlite/0004_history.sql"
            ))
            .unwrap();
        catalog
            .connection
            .pragma_update(None, "user_version", 2)
            .unwrap();
        let migration = catalog.connection.transaction().unwrap();
        crate::graph::local::upgrade(&migration).unwrap();
        migration.commit().unwrap();
        catalog.persistent = true;
        catalog
    }

    #[test]
    fn catalog_reopens_partial_pkcs12_inventory_at_the_original_file_position() {
        let report = serde_json::json!({
            "schema_version": 9,
            "observed_at": 1_772_323_200,
            "certificates": [],
            "recorded_sources": {
                "capture": {
                    "sequence": 1,
                    "completed_at": "2026-03-01T00:00:00Z",
                    "complete": true,
                    "profile_registry_version": 1,
                    "candidates": 4
                },
                "files": [{"ordinal":3,"certificates":[]}]
            },
            "pkcs12_coverage": {
                "source": "recorded",
                "files": [{"ordinal":3,"unread_encrypted_safes":1}]
            }
        });
        let decode =
            |value: &serde_json::Value| X509Snapshot::decode(&serde_json::to_vec(value).unwrap());
        let snapshot = decode(&report).unwrap();
        let run = RunId::parse("partial-pkcs12").unwrap();
        let mut catalog = catalog();
        catalog.put_x509(&run, &snapshot).unwrap();
        assert_eq!(catalog.read_x509(&run).unwrap().as_ref(), Some(&snapshot));
        assert!(snapshot.graph().is_some());

        for invalid in [
            serde_json::json!([]),
            serde_json::json!([{"ordinal":2,"unread_encrypted_safes":1}]),
            serde_json::json!([{"ordinal":3,"unread_encrypted_safes":0}]),
        ] {
            let mut altered = report.clone();
            altered["pkcs12_coverage"]["files"] = invalid;
            assert!(decode(&altered).is_none());
        }
    }

    #[test]
    fn catalog_reopens_http_credential_lists_by_value_kind() {
        let run = RunId::parse("http-credential-file").unwrap();
        let report = FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::HttpCredentialUrlList,
                    CredentialValueKind::Literal.into(),
                ),
                (
                    Format::HttpCredentialUrlList,
                    CredentialValueKind::Empty.into(),
                ),
            ],
            None,
        )
        .unwrap();
        let mut catalog = catalog();
        catalog.put_format(&run, &report).unwrap();
        let saved = catalog.read_format(&run).unwrap().unwrap();
        assert_eq!(saved, report);
        assert_eq!(
            saved.sample_evidence(0).unwrap().observations,
            [
                "http-credential-url-list",
                "potential-credential-field",
                "credential-value-literal"
            ]
        );
        assert_eq!(
            saved.sample_evidence(1).unwrap().observations,
            [
                "http-credential-url-list",
                "potential-credential-field",
                "credential-value-empty"
            ]
        );
        assert_eq!(
            catalog.verify_report_snapshots(ReportTable::Formats),
            Ok(())
        );
    }

    #[test]
    fn htpasswd_format_round_trips_alongside_earlier_detector_evidence() {
        let mut catalog = catalog();
        let current = RunId::parse("htpasswd-current").unwrap();
        let earlier = RunId::parse("htpasswd-earlier").unwrap();
        let before = FormatSnapshot::decode_stored(
            br#"{"schema_version":1,"rule_version":36,"observed_at":"2026-03-01T00:00:00Z","samples":[["other_text",false]],"credential_value_kinds":[0]}"#,
        )
        .unwrap();
        let after = FormatSnapshot::with_credential_values(
            "2026-03-02T00:00:00Z",
            vec![(Format::Htpasswd, CredentialValueKind::Unclassified.into())],
            None,
        )
        .unwrap();
        catalog.put_format(&earlier, &before).unwrap();
        catalog.put_format(&current, &after).unwrap();
        assert_eq!(catalog.read_format(&earlier).unwrap(), Some(before));
        let saved = catalog.read_format(&current).unwrap().unwrap();
        assert_eq!(saved, after);
        assert_eq!(
            saved.sample_evidence(0).unwrap().observations,
            [
                "htpasswd",
                "potential-credential-field",
                "credential-value-unclassified",
            ]
        );
    }

    #[test]
    fn envelope_format_round_trip_preserves_the_prefix_marker() {
        use ds_domain::formats::FormatTreeCoverage;

        let mut catalog = catalog();
        let run = RunId::parse("envelopes-synthetic").unwrap();
        let snapshot = FormatSnapshot::with_prefix_samples(
            "2026-03-01T00:00:00Z",
            vec![
                (Format::AgeHeader, Default::default()),
                (Format::AgeArmor, Default::default()),
                (Format::AnsibleVaultEnvelope, Default::default()),
                (Format::AnsibleVaultEnvelope, Default::default()),
            ],
            Some(FormatTreeCoverage {
                entries_visited: 4,
                files_classified: 4,
                skipped_sample_limit: 0,
                skipped_oversized: 0,
            }),
            vec![1, 3],
        )
        .unwrap();
        catalog.put_format(&run, &snapshot).unwrap();
        let saved = catalog.read_format(&run).unwrap().unwrap();
        assert_eq!(saved, snapshot);
        assert_eq!(
            saved.sample_evidence(0).unwrap().observations,
            ["age-header"]
        );
        assert_eq!(
            saved.sample_evidence(1).unwrap().observations,
            ["age-armor", "prefix-sample"]
        );
        assert_eq!(
            saved.sample_evidence(2).unwrap().observations,
            ["ansible-vault-envelope"]
        );
        assert_eq!(
            saved.sample_evidence(3).unwrap().observations,
            ["ansible-vault-envelope", "prefix-sample"]
        );
    }

    #[test]
    fn catalog_reopens_ansible_vault_sources_and_matched_envelopes() {
        use ds_domain::formats::{
            lineage::{
                ansible_vault_files::{AnsibleVaultFiles, Declaration, Origin},
                FileReference,
            },
            CredentialValueKind,
        };

        let mut catalog = catalog();
        let run = RunId::parse("ansible-vault-relationship").unwrap();
        let snapshot = FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::AnsibleVaultConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::OtherText, Default::default()),
                (Format::AnsibleVaultEnvelope, Default::default()),
            ],
            None,
        )
        .unwrap();
        let lineage = format_lineage::FormatLineage::from_ansible_vault_files(
            snapshot,
            AnsibleVaultFiles {
                declarations: vec![Declaration {
                    origin: Origin::VaultIdentity,
                    source: FileReference::Selected { occurrence: 1 },
                    vaults: vec![2],
                }],
            },
        )
        .unwrap();
        catalog.put_format(&run, lineage.format()).unwrap();
        catalog.put_format_lineage(&run, &lineage).unwrap();
        let saved = catalog.read_format_lineage(&run).unwrap().unwrap();
        assert_eq!(saved, lineage);
        assert_eq!(
            saved.ansible_vault_files().unwrap().declarations[0].vaults,
            [2]
        );
        catalog
            .verify_report_snapshots(ReportTable::FormatLineage)
            .unwrap();
    }

    #[test]
    fn gradle_archive_upgrades_and_validates_the_pagination_lookahead() {
        use gradle_workload_store::Store;

        let mut catalog = catalog();
        catalog
            .connection
            .execute_batch("DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings; DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; DROP TABLE apache_tls_certificate_comparisons; DROP TABLE partition_capture_plans; DROP TABLE postgres_client_certificate_comparisons; DROP TABLE cargo_registry_workload_comparisons; DROP TABLE gradle_workload_comparisons; PRAGMA user_version=40")
            .unwrap();
        let first = RunId::parse(&gradle_archive_contract::FIRST_RUN.to_string()).unwrap();
        let comparison = gradle_archive_contract::aligned();
        assert!(catalog
            .list_gradle_workload_comparisons(None)
            .unwrap()
            .runs
            .is_empty());
        assert_eq!(
            catalog.put_gradle_workload_comparison(&first, &comparison),
            Err(InvalidRecord)
        );
        let migration = catalog.connection.transaction().unwrap();
        crate::graph::local::upgrade(&migration).unwrap();
        migration.commit().unwrap();
        gradle_archive_contract::exercise(&mut catalog);
        assert_eq!(
            catalog.verify_report_snapshots(ReportTable::GradleWorkloadComparison),
            Ok(())
        );

        let last =
            (gradle_archive_contract::FIRST_RUN + gradle_workload_store::PAGE_SIZE).to_string();
        let update = "UPDATE gradle_workload_comparisons SET snapshot=?1 WHERE run_id=?2";
        let mut noncanonical = comparison.encode().unwrap();
        noncanonical.push(b' ');
        assert!(catalog
            .connection
            .execute(update, params![&noncanonical, &last])
            .is_err());
        catalog
            .connection
            .execute_batch("DROP TRIGGER gradle_workload_comparison_no_update")
            .unwrap();
        assert_eq!(
            catalog
                .connection
                .execute(update, params![&noncanonical, &last])
                .unwrap(),
            1
        );
        let corrupt = RunId::parse(&last).unwrap();
        assert_eq!(
            catalog.read_gradle_workload_comparison(&corrupt),
            Err(Corrupt)
        );
        assert_eq!(catalog.list_gradle_workload_comparisons(None), Err(Corrupt));
        assert_eq!(
            catalog.verify_report_snapshots(ReportTable::GradleWorkloadComparison),
            Err(Corrupt)
        );
    }

    #[test]
    fn catalog_reopens_complete_pem_observations_and_their_header_only_counterpart() {
        let report = FormatSnapshot::with_prefix_samples(
            "2026-03-01T00:00:00Z",
            [
                Format::CertificatePem,
                Format::Pkcs8PrivateKeyPem,
                Format::EncryptedPkcs8Pem,
                Format::PrivateKeyArmor,
            ]
            .into_iter()
            .map(|format| (format, Default::default()))
            .collect(),
            Some(ds_domain::formats::FormatTreeCoverage {
                entries_visited: 4,
                files_classified: 4,
                skipped_oversized: 0,
                skipped_sample_limit: 0,
            }),
            vec![3],
        )
        .unwrap();
        let mut catalog = catalog();
        let run = RunId::parse("pem-evidence").unwrap();
        catalog.put_format(&run, &report).unwrap();
        let saved = catalog.read_format(&run).unwrap().unwrap();
        assert_eq!(saved, report);
        assert_eq!(
            saved.sample_evidence(2).unwrap().observations,
            ["encrypted-pkcs8-pem"]
        );
        assert_eq!(
            saved.sample_evidence(3).unwrap().observations,
            ["private-key-armor", "prefix-sample"]
        );
        assert_eq!(
            catalog.verify_report_snapshots(ReportTable::Formats),
            Ok(())
        );
    }

    #[test]
    fn catalog_reopens_the_profile_lineage_with_its_exact_format_snapshot() {
        let mut catalog = catalog();
        let report = format_lineage::FormatLineage::from_aws_profiles(
            FormatSnapshot::with_credential_values(
                "2026-03-01T00:00:00Z",
                vec![(
                    Format::AwsSharedProfile,
                    CredentialValueKind::Reference.into(),
                )],
                None,
            )
            .unwrap(),
            AwsProfiles {
                sections: vec![
                    ProfileSection {
                        file: 0,
                        source: Some(SourceProfile::Selected { profile: 1 }),
                    },
                    ProfileSection {
                        file: 0,
                        source: None,
                    },
                ],
            },
        )
        .unwrap();
        let run = RunId::parse("aws-lineage").unwrap();
        assert!(matches!(
            catalog.put_format_lineage(&run, &report),
            Err(InvalidRecord)
        ));
        catalog.put_format(&run, report.format()).unwrap();
        catalog.put_format_lineage(&run, &report).unwrap();
        catalog.put_format_lineage(&run, &report).unwrap();
        assert_eq!(catalog.read_format_lineage(&run).unwrap(), Some(report));
    }

    #[test]
    fn catalog_reopens_git_credential_file_declarations_with_the_exact_format_snapshot() {
        use format_lineage::git_credential_files::{
            Declaration, GitCredentialFiles, Helper, Scope,
        };

        let mut catalog = catalog();
        let run = RunId::parse("git-credential-lineage").unwrap();
        let format = FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::GitCredentialConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (
                    Format::HttpCredentialUrlList,
                    CredentialValueKind::Literal.into(),
                ),
            ],
            None,
        )
        .unwrap();
        let report = format_lineage::FormatLineage::from_git_credential_files(
            format,
            GitCredentialFiles {
                includes_declared: true,
                declarations: vec![
                    Declaration {
                        scope: Scope::Unscoped,
                        helper: Helper::Reset {},
                    },
                    Declaration {
                        scope: Scope::UrlScoped,
                        helper: Helper::Store {
                            file: FileReference::Selected { occurrence: 1 },
                        },
                    },
                ],
            },
        )
        .unwrap();

        assert!(matches!(
            catalog.put_format_lineage(&run, &report),
            Err(InvalidRecord)
        ));
        catalog.put_format(&run, report.format()).unwrap();
        catalog.put_format_lineage(&run, &report).unwrap();
        catalog.put_format_lineage(&run, &report).unwrap();
        assert_eq!(
            catalog.read_format_lineage(&run).unwrap().as_ref(),
            Some(&report)
        );
        catalog
            .verify_report_snapshots(ReportTable::FormatLineage)
            .unwrap();
    }

    #[test]
    fn catalog_reopens_the_gradle_roles_with_the_exact_format_snapshot() {
        use format_lineage::{gradle_files::GradleFiles, FileReference};

        let mut catalog = catalog();
        let run = RunId::parse("gradle-lineage").unwrap();
        let format = FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::GradleProperties,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::JksKeystore, Default::default()),
            ],
            None,
        )
        .unwrap();
        let report = format_lineage::FormatLineage::from_gradle_files(
            format,
            GradleFiles {
                system_key_store: Some(FileReference::Selected { occurrence: 1 }),
                jvm_trust_store: Some(FileReference::Deferred {}),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            catalog.put_format_lineage(&run, &report),
            Err(InvalidRecord)
        ));
        catalog.put_format(&run, report.format()).unwrap();
        catalog.put_format_lineage(&run, &report).unwrap();
        catalog.put_format_lineage(&run, &report).unwrap();
        assert_eq!(
            catalog.read_format_lineage(&run).unwrap().as_ref(),
            Some(&report)
        );
        catalog
            .verify_report_snapshots(ReportTable::FormatLineage)
            .unwrap();
    }

    #[test]
    fn catalog_reopens_gnupg_file_roles_only_with_the_matching_format_snapshot() {
        let mut catalog = catalog();
        let format = FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (Format::GnuPgConfig, CredentialValueKind::Reference.into()),
                (Format::GnuPgKeyboxHeader, Default::default()),
            ],
            None,
        )
        .unwrap();
        let report = format_lineage::FormatLineage::from_gnupg_files(
            format,
            GnuPgFiles {
                no_keyring: false,
                no_default_keyring: true,
                declarations: vec![Declaration {
                    role: FileRole::PrimaryKeyring,
                    file: FileReference::Selected { occurrence: 1 },
                }],
            },
        )
        .unwrap();
        let run = RunId::parse("gnupg-files").unwrap();
        catalog.put_format(&run, report.format()).unwrap();
        catalog.put_format_lineage(&run, &report).unwrap();
        catalog.put_format_lineage(&run, &report).unwrap();
        assert_eq!(
            catalog.read_format_lineage(&run).unwrap().as_ref(),
            Some(&report)
        );
        catalog
            .verify_report_snapshots(ReportTable::FormatLineage)
            .unwrap();

        let other = RunId::parse("other-format").unwrap();
        catalog
            .put_format(
                &other,
                &FormatSnapshot::with_credential_values(
                    "2026-03-01T00:00:00Z",
                    vec![(Format::GnuPgConfig, Default::default())],
                    None,
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(catalog.put_format_lineage(&other, &report), Err(Conflict));
        assert!(catalog.read_format_lineage(&other).unwrap().is_none());
    }
}
