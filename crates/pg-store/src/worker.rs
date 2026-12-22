use crate::{coverage_rows, database_policy};
use ds_domain::{
    coverage::{CoverageReader, Summary},
    credential_reuse::{
        review::{
            self as reuse_review,
            storage::{self as reuse_review_store, Store as _},
        },
        transfer as reuse_transfer, ReusePage, ReuseSnapshot, ReuseStore,
        MAX_SNAPSHOT_BYTES as MAX_REUSE_SNAPSHOT_BYTES, REUSE_PAGE_SIZE,
    },
    file_objects::move_review::{self, storage::Store as _},
    formats::{
        comparison::{self as format_comparison, Store as _},
        lineage::{
            self as format_lineage,
            aws_profiles::comparison::storage::{self as aws_profile_archive, Store as _},
            cargo_registry_workloads::comparison::storage::{
                self as cargo_registry_archive, Store as _,
            },
            compose_comparison::{self, Store as _},
            file_workloads,
            google_external_account_workloads::comparison as google_workload_comparison,
            gradle_workloads::comparison::{
                self as gradle_workload_comparison, storage::Store as _,
            },
            networkmanager_comparison::{self, Store as _},
            pip_tls_workloads::comparison::{
                self as pip_tls_workload_comparison, storage::Store as _,
            },
            systemd_comparison::{self, Store as _},
            transfer as format_lineage_transfer, FormatLineage, Store as _,
        },
        occurrence_review::{
            capture_coverage,
            capture_impact::comparison::{self as capture_impact_comparison, storage::Store as _},
            capture_impact::set as capture_impact_set,
            transfer,
        },
        FormatPage, FormatSnapshot, FormatStore, FORMAT_PAGE_SIZE,
        MAX_SNAPSHOT_BYTES as MAX_FORMAT_SNAPSHOT_BYTES,
    },
    identity_lineage::journal::{
        self, asset_history, asset_timeline,
        audit::{self, AuditJournal},
        formats::{self as identity_formats_wire, FormatJournal as _},
        occurrence_comparison, occurrence_snapshot, Journal as _,
    },
    identity_lineage::snapshot::comparison::{
        self as identity_comparison,
        storage::{self as identity_store, Store as _},
        workload_source, WorkloadReview,
    },
    keepass::{
        workloads as keepass_workload_wire,
        workloads::comparison::{self as keepass_workload_comparison, storage::Store as _},
        KeepassComparison, KeepassComparisonPage, KeepassComparisonStore, KeepassPage,
        KeepassSnapshot, KeepassStore, KEEPASS_PAGE_SIZE, MAX_COMPARISON_BYTES,
        MAX_SNAPSHOT_BYTES as MAX_KEEPASS_SNAPSHOT_BYTES,
    },
    kubernetes::comparison::{self as kube_comparison, transfer as kube_transfer, Store as _},
    kubernetes::{
        self, transfer as kube_snapshot_transfer, Snapshot as KubernetesSnapshot, Store as _,
    },
    openpgp::{
        gnupg::{
            self, comparison::storage as gnupg_archive,
            ownertrust::comparison::transfer as ownertrust_comparison_transfer,
            ownertrust::transfer as ownertrust_transfer,
        },
        workloads::{
            comparison::{self as openpgp_workload_comparison, storage::Store as _},
            transfer as openpgp_transfer,
        },
        OpenPgpPage, OpenPgpSnapshot, OpenPgpStore,
        MAX_SNAPSHOT_BYTES as MAX_OPENPGP_SNAPSHOT_BYTES, OPENPGP_PAGE_SIZE,
    },
    scan_lineage::{
        self,
        capture::{
            self as capture_lineage, comparison as capture_lineage_comparison, Reader as _,
            Writer as _,
        },
        LineageStore, ScanLineage,
    },
    snapshot::{Snapshot, SnapshotReader, MAX_BYTES},
    ssh::{
        configuration::{self as ssh_configuration, comparison as ssh_configuration_comparison},
        workloads as ssh_workload_wire, SshPage, SshSnapshot, SshStore,
        MAX_SNAPSHOT_BYTES as MAX_SSH_SNAPSHOT_BYTES, SSH_PAGE_SIZE,
    },
    x509::{
        comparison::{self as x509_comparison, Store as _},
        java_tls::workloads::comparison::{
            self as java_tls_workload_comparison, storage::Store as _,
        },
        postgres_tls::comparison::storage as postgres_client_store,
        request::transfer as x509_request_transfer,
        workloads::transfer as x509_transfer,
        X509Page, X509Snapshot, X509Store, MAX_SNAPSHOT_BYTES as MAX_X509_SNAPSHOT_BYTES,
        X509_PAGE_SIZE,
    },
    RunId,
};
use std::{
    ffi::OsStr,
    io,
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
};
use tokio::runtime::Runtime;
use tokio_postgres::{config::SslMode, Client, NoTls, Row, Transaction};

mod aws_profile_comparisons;
mod bound_kubernetes;
mod bound_kubernetes_comparisons;
mod capture_impact_comparisons;
mod capture_lineage_comparisons;
mod cargo_registry_comparisons;
mod format_lineage_sources;
mod gnupg_keyring_comparisons;
mod gnupg_ownertrust;
mod gnupg_ownertrust_comparisons;
mod identity;
mod identity_comparisons;
mod identity_formats;
mod keepass_workloads;
mod move_reviews;
mod occurrence_formats;
mod openpgp_workloads;
mod references;
mod reuse_sources;
mod ssh_workloads;
mod workload_object_sources;
mod x509_request_comparisons;
mod x509_workloads;

#[cfg(feature = "private-tcp-preview")]
pub(crate) mod private;

const INSERT_SCAN: &str = "INSERT INTO ds_private.scan_v1(run_id,projection)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const READ_SCAN: &str = "SELECT
    CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END,
    CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END FROM ds_private.scan_v1 s
    JOIN ds_private.coverage_v1 c USING(run_id) WHERE s.run_id=$1";
const LIST_SCANS: &str = "SELECT run_id FROM ds_private.scan_v1
    WHERE run_id>$1 ORDER BY run_id LIMIT $2";
const LIST_SCAN_SUMMARIES: &str = "SELECT s.run_id,
    CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END,
    CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END
    FROM ds_private.scan_v1 s LEFT JOIN ds_private.coverage_v1 c USING(run_id)
    WHERE s.run_id>$1 ORDER BY s.run_id LIMIT $2";
const SCAN_SUMMARY_PAGE_SIZE: usize = 8;
const INSERT_LINEAGE: &str = "INSERT INTO ds_private.lineage_v1(run_id,declarations)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const READ_LINEAGE: &str = "SELECT
    CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END,
    CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END,
    CASE WHEN octet_length(l.declarations) BETWEEN 1 AND 32768 THEN l.declarations END
    FROM ds_private.lineage_v1 l JOIN ds_private.scan_v1 s USING(run_id)
    JOIN ds_private.coverage_v1 c USING(run_id) WHERE l.run_id=$1";
const PAGE_SIZE: usize = 100;
const SCAN_TABLE: database_policy::Table = (
    "scan_v1",
    "projection",
    Some(("ds_private.scan_v1", "ds_private.coverage_v1")),
);
const LINEAGE_TABLE: database_policy::Table = (
    "lineage_v1",
    "declarations",
    Some(("ds_private.lineage_v1", "ds_private.scan_v1")),
);
const FORMAT_TABLE: database_policy::Table = ("format_v1", "snapshot", None);

struct ReportSql {
    insert: &'static str,
    read: &'static str,
    list: &'static str,
}

const FORMAT_SQL: ReportSql = ReportSql {
    insert:
        "INSERT INTO ds_private.format_v1(run_id,snapshot) VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 4096 THEN snapshot END
        FROM ds_private.format_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 4096 THEN snapshot END
        FROM ds_private.format_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const INSERT_FORMAT_LINEAGE: &str = "INSERT INTO ds_private.format_lineage_v1(run_id,snapshot)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const READ_FORMAT_LINEAGE: &str = "SELECT
    CASE WHEN octet_length(l.snapshot) BETWEEN 1 AND 36991 THEN l.snapshot END,
    CASE WHEN octet_length(f.snapshot) BETWEEN 1 AND 4096 THEN f.snapshot END
    FROM ds_private.format_lineage_v1 l LEFT JOIN ds_private.format_v1 f USING(run_id)
    WHERE l.run_id=$1";
const FORMAT_COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.format_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 1024 THEN snapshot END
        FROM ds_private.format_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 1024 THEN snapshot END
        FROM ds_private.format_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const SYSTEMD_COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.systemd_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 78335 THEN snapshot END
        FROM ds_private.systemd_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 78335 THEN snapshot END
        FROM ds_private.systemd_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const COMPOSE_COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.compose_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 78335 THEN snapshot END
        FROM ds_private.compose_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 78335 THEN snapshot END
        FROM ds_private.compose_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const _: () = assert!(networkmanager_comparison::MAX_BYTES == 78_336);
const NETWORKMANAGER_COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.networkmanager_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 78335 THEN snapshot END
        FROM ds_private.networkmanager_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 78335 THEN snapshot END
        FROM ds_private.networkmanager_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const IDENTITY_COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.identity_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 6291455 THEN snapshot END
        FROM ds_private.identity_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 6291455 THEN snapshot END
        FROM ds_private.identity_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const REUSE_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.credential_reuse_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 8192 THEN snapshot END
        FROM ds_private.credential_reuse_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 8192 THEN snapshot END
        FROM ds_private.credential_reuse_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const REUSE_REVIEW_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.credential_reuse_review_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 115199 THEN snapshot END
        FROM ds_private.credential_reuse_review_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 115199 THEN snapshot END
        FROM ds_private.credential_reuse_review_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const OPENPGP_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.openpgp_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 16384 THEN snapshot END
        FROM ds_private.openpgp_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 16384 THEN snapshot END
        FROM ds_private.openpgp_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const SSH_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.ssh_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 8192 THEN snapshot END
        FROM ds_private.ssh_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 8192 THEN snapshot END
        FROM ds_private.ssh_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const X509_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.x509_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 8192 THEN snapshot END
        FROM ds_private.x509_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 8192 THEN snapshot END
        FROM ds_private.x509_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const X509_COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.x509_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 17407 THEN snapshot END
        FROM ds_private.x509_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 17407 THEN snapshot END
        FROM ds_private.x509_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const KEEPASS_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.keepass_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 65536 THEN snapshot END
        FROM ds_private.keepass_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 65536 THEN snapshot END
        FROM ds_private.keepass_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const KEEPASS_COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.keepass_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 131072 THEN snapshot END
        FROM ds_private.keepass_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 131072 THEN snapshot END
        FROM ds_private.keepass_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const KUBERNETES_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.kubernetes_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 65536 THEN snapshot END
        FROM ds_private.kubernetes_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 65536 THEN snapshot END
        FROM ds_private.kubernetes_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const KUBERNETES_COMPARISON_SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.kubernetes_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 196608 THEN snapshot END
        FROM ds_private.kubernetes_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 196608 THEN snapshot END
        FROM ds_private.kubernetes_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};

struct Broker<'a> {
    rt: &'a Runtime,
    tx: Transaction<'a>,
}

fn number(id: &RunId) -> Option<i64> {
    let n = id.as_str().parse::<u32>().ok()?;
    (n > 0 && n.to_string() == id.as_str()).then_some(i64::from(n))
}

enum Request {
    PutCoverage(RunId),
    GetCoverage(RunId),
    PutScan(RunId),
    GetScan(RunId),
    PutLineage(RunId),
    PutLineageWithReceipt(RunId),
    GetLineage(RunId),
    PutFormat(RunId),
    GetFormat(RunId),
    ListFormats(Option<RunId>),
    PutFormatLineage(RunId),
    GetFormatLineage(RunId),
    PutFormatLineageSource(RunId),
    GetFormatLineageSource(RunId),
    ReviewNpmWorkloads(RunId),
    ReviewKubeconfigWorkloads(RunId),
    ReviewMavenWorkloads(RunId),
    ReviewPipTlsWorkloads(RunId),
    ReviewNginxProxyTlsWorkloads(RunId),
    ReviewAwsProfileWorkloads(RunId),
    ReviewGradleWorkloads(RunId),
    ReviewCargoRegistryWorkloads(RunId),
    ReviewGitCredentialWorkloads(RunId),
    ReviewOpenVpnWorkloads(RunId),
    ReviewNetworkManagerWorkloads(RunId),

    ReviewComposeWorkloads(RunId),
    ReviewAnsibleVaultWorkloads(RunId),
    ReviewSshConfigWorkloads(RunId),
    ReviewApacheAuthWorkloads(RunId),
    ReviewGoogleExternalAccountWorkloads(RunId),
    CompareGoogleExternalAccountWorkloads,
    ReviewSystemdWorkloads(RunId),
    PutFormatComparison(RunId),
    GetFormatComparison(RunId),
    ListFormatComparisons(Option<RunId>),
    PutSystemdComparison(RunId),
    GetSystemdComparison(RunId),
    ListSystemdComparisons(Option<RunId>),
    PutComposeComparison(RunId),
    GetComposeComparison(RunId),
    ListComposeComparisons(Option<RunId>),
    PutNetworkManagerComparison(RunId),
    GetNetworkManagerComparison(RunId),
    ListNetworkManagerComparisons(Option<RunId>),
    PutIdentityComparison(RunId),
    PutWorkloadObjectSource,
    GetIdentityComparison(RunId),
    ListIdentityComparisons(Option<RunId>),
    PutIdentityEvent,
    DeclareIdentityFormat,
    IdentityAt,
    IdentityEvents,
    IdentityAssetHistory,
    IdentityJournal,
    IdentityAssetTimeline,
    IdentityOccurrenceSnapshot,
    IdentityOccurrenceComparison,
    IdentitySnapshot,
    IdentityComparisonSnapshot,
    CompareIdentities,
    AttachWorkloadReferences(RunId),
    CaptureLineageSnapshot(RunId),
    WorkloadReceiptPage,
    CompareCaptureLineage,
    SaveCaptureLineageComparison(RunId),
    GetCaptureLineageComparison(RunId),
    ListCaptureLineageComparisons(Option<RunId>),
    SaveAwsProfileComparison(RunId),
    GetAwsProfileComparison(RunId),
    ListAwsProfileComparisons(Option<RunId>),
    PutOccurrenceFormats(RunId),
    PutOccurrenceFormatPage(RunId),
    ExportOccurrenceFormats(RunId),
    OccurrenceFormatHistory(RunId),
    CompareOccurrenceFormats,
    ReviewFileObjectHistory,
    PutOccurrenceEligibility(RunId),
    ReviewOccurrenceFormats(RunId),
    CaptureFormatCoverage,
    CaptureFormatImpact(RunId),
    CaptureFormatImpactSet,
    CompareCaptureFormatImpact,
    PutCaptureImpactComparison(RunId),
    SaveCaptureImpactComparison(RunId),
    GetCaptureImpactComparison(RunId),
    ReplayCaptureImpactComparison(RunId),
    ListCaptureImpactComparisons(Option<RunId>),
    PutReuse(RunId),
    GetReuse(RunId),
    ListReuse(Option<RunId>),
    ReuseReview(RunId),
    PutReuseSource(RunId),
    GetReuseSource(RunId),
    ReviewRecordedReuse(RunId),
    PutReuseReview(RunId),
    GetReuseReview(RunId),
    ListReuseReviews(Option<RunId>),
    PutMoveReview(RunId),
    GetMoveReview(RunId),
    ListMoveReviews(Option<RunId>),
    PutOpenPgp(RunId),
    GetOpenPgp(RunId),
    ListOpenPgp(Option<RunId>),
    PutOpenPgpSource(RunId),
    PutOpenPgpPairSource(RunId),
    ReviewOpenPgpWorkloads(RunId),
    ReviewGnuPgKeyrings(RunId),
    CompareGnuPgKeyrings(RunId),
    SaveGnuPgKeyringComparison(RunId),
    GetGnuPgKeyringComparison(RunId),
    ListGnuPgKeyringComparisons(Option<RunId>),
    PutGnuPgOwnertrust(RunId),
    GetGnuPgOwnertrust(RunId),
    PutGnuPgOwnertrustComparison(RunId),
    GetGnuPgOwnertrustComparison(RunId),
    ListGnuPgOwnertrustComparisons(Option<RunId>),
    PutOpenPgpWorkloadComparison(RunId),
    GetOpenPgpWorkloadComparison(RunId),
    ListOpenPgpWorkloadComparisons(Option<RunId>),
    PutSsh(RunId),
    GetSsh(RunId),
    ListSsh(Option<RunId>),
    PutSshSource(RunId),
    PutSshPairSource(RunId),
    ReviewSshWorkloads(RunId),
    ReviewSshConfiguration(RunId, ssh_configuration::Kind),
    CompareSshConfiguration(RunId, ssh_configuration_comparison::ComparisonKind),
    PutX509(RunId),
    GetX509(RunId),
    ListX509(Option<RunId>),
    PutX509Source(RunId),
    ReviewX509Workloads(RunId),
    ReviewJavaTlsWorkloads(RunId),
    ReviewPostgresTlsCertificates(RunId),
    ReviewApacheTlsCertificate(RunId),
    CompareApacheTlsCertificates,
    PutApacheTlsComparison(RunId),
    GetApacheTlsComparison(RunId),
    PutX509RequestComparison(RunId),
    GetX509RequestComparison(RunId),
    PutBoundKubernetes(RunId),
    GetBoundKubernetes(RunId),
    PutBoundKubernetesComparison(RunId),
    GetBoundKubernetesComparison(RunId),
    ReviewSystemdCertificates(RunId),
    ReviewNginxTlsCertificates(RunId),
    ReviewNginxTrustBundle(RunId),
    ReviewNginxCrls(RunId),
    ReviewApacheCrls(RunId),
    CompareNginxTlsCertificates,
    PutNginxTlsComparison(RunId),
    GetNginxTlsComparison(RunId),
    PutPostgresClientComparison(RunId),
    GetPostgresClientComparison(RunId),
    PutX509Comparison(RunId),
    GetX509Comparison(RunId),
    ListX509Comparisons(Option<RunId>),
    PutKeepass(RunId),
    GetKeepass(RunId),
    ListKeepass(Option<RunId>),
    PutKeepassSource(RunId),
    ReviewKeepassWorkloads(RunId),
    PutKeepassWorkloadComparison(RunId),
    GetKeepassWorkloadComparison(RunId),
    ReplayKeepassWorkloadComparison(RunId),
    ListKeepassWorkloadComparisons(Option<RunId>),
    PutPipTlsWorkloadComparison(RunId),
    GetPipTlsWorkloadComparison(RunId),
    ListPipTlsWorkloadComparisons(Option<RunId>),
    PutGradleWorkloadComparison(RunId),
    GetGradleWorkloadComparison(RunId),
    ReplayGradleWorkloadComparison(RunId),
    ListGradleWorkloadComparisons(Option<RunId>),
    PutCargoRegistryWorkloadComparison(RunId),
    GetCargoRegistryWorkloadComparison(RunId),
    ListCargoRegistryWorkloadComparisons(Option<RunId>),
    PutJavaTlsWorkloadComparison(RunId),
    GetJavaTlsWorkloadComparison(RunId),
    ReplayJavaTlsWorkloadComparison(RunId),
    ListJavaTlsWorkloadComparisons(Option<RunId>),
    PutKeepassComparison(RunId),
    GetKeepassComparison(RunId),
    ListKeepassComparisons(Option<RunId>),
    PutKubernetes(RunId),
    GetKubernetes(RunId),
    ListKubernetes(Option<RunId>),
    PutKubernetesComparison(RunId),
    GetKubernetesComparison(RunId),
    ListKubernetesComparisons(Option<RunId>),
    ListScans(i64),
    ListScanSummaries(i64),
}

enum Scope {
    Coverage,
    Scan,
    Lineage,
    Formats,
    FormatLineage,
    FormatLineageSource,
    FormatWorkloads,
    FormatComparison,
    SystemdComparison,
    ComposeComparison,
    NetworkManagerComparison,
    IdentityComparison,
    WorkloadObjectSource,
    IdentityJournal(IdentityAttachments),
    IdentityAudit,
    WorkloadReceipts,
    OccurrenceFormats,
    FileObjectHistory,
    FileObjectIdentityHistory { formats: bool },
    ReferencedOccurrenceFormats,
    OccurrenceEligibility,
    OccurrenceReview,
    ReferencedOccurrenceReview,
    CaptureImpactComparison,
    CaptureImpactReplay,
    CaptureLineageComparison,
    AwsProfileComparison,
    CredentialReuse,
    ReuseReview,
    ReuseSource,
    RecordedReuseReview,
    ReuseReviewArchive,
    MoveReviewArchive,
    OpenPgp,
    OpenPgpSource,
    OpenPgpPairSource,
    OpenPgpWorkloadReview,
    GnuPgKeyrings,
    GnuPgKeyringComparison,
    GnuPgKeyringArchive,
    GnuPgOwnertrust,
    GnuPgOwnertrustComparison,
    OpenPgpWorkloadComparison,
    Ssh,
    SshSource,
    SshPairSource,
    SshWorkloads,
    SshConfiguration,
    SshConfigurationComparison,
    X509,
    X509Source,
    X509WorkloadReview,
    TlsConfigurationCertificates,
    TlsConfigurationComparison,
    ApacheTlsComparison,
    X509RequestComparison,
    BoundKubernetes,
    BoundKubernetesComparison,
    TlsFileWorkloads,
    TlsFileWorkloadComparison,
    NginxTlsComparisonArchive,
    PostgresClientComparison,
    X509Comparison,
    Keepass,
    KeepassSource,
    KeepassWorkloads,
    KeepassWorkloadComparison,
    KeepassWorkloadReplay,
    PipTlsWorkloadComparison,
    GradleWorkloadComparison,
    GradleWorkloadReplay,
    CargoRegistryWorkloadComparison,
    JavaTlsWorkloadComparison,
    JavaTlsWorkloadReplay,
    KeepassComparison,
    Kubernetes,
    KubernetesComparison,
}

#[derive(Default)]
struct IdentityAttachments {
    references: bool,
    formats: bool,
    verified_formats: bool,
    workload_objects: bool,
}

impl IdentityAttachments {
    fn lock_and_tables(&self) -> (String, Vec<database_policy::Table>) {
        let mut tables = vec![database_policy::COVERAGE, SCAN_TABLE];
        if self.references {
            tables.extend([LINEAGE_TABLE, database_policy::WORKLOAD_RECEIPT]);
        }
        tables.push(database_policy::IDENTITY);
        if self.formats {
            tables.extend([FORMAT_TABLE, database_policy::IDENTITY_FORMAT]);
        }
        if self.verified_formats {
            tables.push(database_policy::OCCURRENCE_FORMAT);
        }
        if self.workload_objects {
            tables.push(database_policy::WORKLOAD_OBJECT_SOURCE);
        }
        // Both the lock and the permission checks use the same static relation names.
        let relations = tables
            .iter()
            .map(|(name, _, _)| format!("ONLY ds_private.{name}"))
            .collect::<Vec<_>>()
            .join(", ");
        (
            format!("LOCK TABLE {relations} IN ROW EXCLUSIVE MODE"),
            tables,
        )
    }
}

impl Request {
    fn parse(command: &str, id: Option<&OsStr>) -> Option<Self> {
        let run = if let Some(id) = id {
            let run = RunId::parse(id.to_str()?)?;
            number(&run)?;
            Some(run)
        } else {
            None
        };
        Some(match command {
            "put" => Self::PutCoverage(run?),
            "get" => Self::GetCoverage(run?),
            "put-scan" => Self::PutScan(run?),
            "get-scan" => Self::GetScan(run?),
            "put-lineage" => Self::PutLineage(run?),
            "put-lineage-with-receipt" => Self::PutLineageWithReceipt(run?),
            "get-lineage" => Self::GetLineage(run?),
            "put-format" => Self::PutFormat(run?),
            "get-format" => Self::GetFormat(run?),
            "list-formats" => Self::ListFormats(run),
            "put-format-lineage" => Self::PutFormatLineage(run?),
            "get-format-lineage" => Self::GetFormatLineage(run?),
            "put-format-lineage-source" => Self::PutFormatLineageSource(run?),
            "get-format-lineage-source" => Self::GetFormatLineageSource(run?),
            "review-npm-workloads" => Self::ReviewNpmWorkloads(run?),
            "review-kubeconfig-workloads" => Self::ReviewKubeconfigWorkloads(run?),
            "review-maven-workloads" => Self::ReviewMavenWorkloads(run?),
            "review-pip-tls-workloads" => Self::ReviewPipTlsWorkloads(run?),
            "review-nginx-proxy-tls-workloads" => Self::ReviewNginxProxyTlsWorkloads(run?),
            "review-aws-profile-workloads" => Self::ReviewAwsProfileWorkloads(run?),
            "review-gradle-workloads" => Self::ReviewGradleWorkloads(run?),
            "review-cargo-registry-workloads" => Self::ReviewCargoRegistryWorkloads(run?),
            "review-git-credential-workloads" => Self::ReviewGitCredentialWorkloads(run?),
            "review-openvpn-workloads" => Self::ReviewOpenVpnWorkloads(run?),
            "review-networkmanager-workloads" => Self::ReviewNetworkManagerWorkloads(run?),

            "review-compose-workloads" => Self::ReviewComposeWorkloads(run?),
            "review-ansible-vault-workloads" => Self::ReviewAnsibleVaultWorkloads(run?),
            "review-ssh-config-workloads" => Self::ReviewSshConfigWorkloads(run?),
            "review-apache-auth-workloads" => Self::ReviewApacheAuthWorkloads(run?),
            "review-google-external-account-workloads" => {
                Self::ReviewGoogleExternalAccountWorkloads(run?)
            }
            "compare-google-external-account-workloads" if run.is_none() => {
                Self::CompareGoogleExternalAccountWorkloads
            }
            "review-systemd-workloads" => Self::ReviewSystemdWorkloads(run?),
            "put-occurrence-formats" => Self::PutOccurrenceFormats(run?),
            "put-occurrence-format-page" => Self::PutOccurrenceFormatPage(run?),
            "export-occurrence-formats" => Self::ExportOccurrenceFormats(run?),
            "occurrence-format-history" => Self::OccurrenceFormatHistory(run?),
            "compare-occurrence-formats" if run.is_none() => Self::CompareOccurrenceFormats,
            "review-file-object-history" if run.is_none() => Self::ReviewFileObjectHistory,
            "put-occurrence-eligibility" => Self::PutOccurrenceEligibility(run?),
            "review-occurrence-formats" => Self::ReviewOccurrenceFormats(run?),
            "capture-format-coverage" if run.is_none() => Self::CaptureFormatCoverage,
            "capture-format-impact" => Self::CaptureFormatImpact(run?),
            "capture-format-impact-set" if run.is_none() => Self::CaptureFormatImpactSet,
            "compare-capture-format-impact" if run.is_none() => Self::CompareCaptureFormatImpact,
            "put-capture-format-impact-comparison" => Self::PutCaptureImpactComparison(run?),
            "save-capture-format-impact-comparison" => Self::SaveCaptureImpactComparison(run?),
            "get-capture-format-impact-comparison" => Self::GetCaptureImpactComparison(run?),
            "replay-capture-format-impact-comparison" => Self::ReplayCaptureImpactComparison(run?),
            "list-capture-format-impact-comparisons" => Self::ListCaptureImpactComparisons(run),
            "put-format-comparison" => Self::PutFormatComparison(run?),
            "get-format-comparison" => Self::GetFormatComparison(run?),
            "list-format-comparisons" => Self::ListFormatComparisons(run),
            "put-systemd-lineage-comparison" => Self::PutSystemdComparison(run?),
            "get-systemd-lineage-comparison" => Self::GetSystemdComparison(run?),
            "list-systemd-lineage-comparisons" => Self::ListSystemdComparisons(run),
            "put-compose-lineage-comparison" => Self::PutComposeComparison(run?),
            "get-compose-lineage-comparison" => Self::GetComposeComparison(run?),
            "list-compose-lineage-comparisons" => Self::ListComposeComparisons(run),
            "put-networkmanager-lineage-comparison" => Self::PutNetworkManagerComparison(run?),
            "get-networkmanager-lineage-comparison" => Self::GetNetworkManagerComparison(run?),
            "list-networkmanager-lineage-comparisons" => Self::ListNetworkManagerComparisons(run),
            "put-identity-comparison" => Self::PutIdentityComparison(run?),
            "put-workload-object-source" if run.is_none() => Self::PutWorkloadObjectSource,
            "get-identity-comparison" => Self::GetIdentityComparison(run?),
            "list-identity-comparisons" => Self::ListIdentityComparisons(run),
            "put-identity-event" if run.is_none() => Self::PutIdentityEvent,
            "declare-identity-format" if run.is_none() => Self::DeclareIdentityFormat,
            "identity-at" if run.is_none() => Self::IdentityAt,
            "identity-events" if run.is_none() => Self::IdentityEvents,
            "identity-asset-history" if run.is_none() => Self::IdentityAssetHistory,
            "identity-journal" if run.is_none() => Self::IdentityJournal,
            "identity-asset-timeline" if run.is_none() => Self::IdentityAssetTimeline,
            "identity-occurrence-snapshot" if run.is_none() => Self::IdentityOccurrenceSnapshot,
            "identity-occurrence-comparison" if run.is_none() => Self::IdentityOccurrenceComparison,
            "identity-snapshot" if run.is_none() => Self::IdentitySnapshot,
            "identity-comparison-snapshot" if run.is_none() => Self::IdentityComparisonSnapshot,
            "compare-identities" if run.is_none() => Self::CompareIdentities,
            "attach-workload-references" => Self::AttachWorkloadReferences(run?),
            "capture-lineage-snapshot" => Self::CaptureLineageSnapshot(run?),
            "workload-receipt-page" if run.is_none() => Self::WorkloadReceiptPage,
            "compare-capture-lineage" if run.is_none() => Self::CompareCaptureLineage,
            "save-capture-lineage-comparison" => Self::SaveCaptureLineageComparison(run?),
            "get-capture-lineage-comparison" => Self::GetCaptureLineageComparison(run?),
            "list-capture-lineage-comparisons" => Self::ListCaptureLineageComparisons(run),
            "save-aws-profile-comparison" => Self::SaveAwsProfileComparison(run?),
            "get-aws-profile-comparison" => Self::GetAwsProfileComparison(run?),
            "list-aws-profile-comparisons" => Self::ListAwsProfileComparisons(run),
            "put-reuse" => Self::PutReuse(run?),
            "get-reuse" => Self::GetReuse(run?),
            "list-reuse" => Self::ListReuse(run),
            "reuse-review" => Self::ReuseReview(run?),
            "put-reuse-source" => Self::PutReuseSource(run?),
            "get-reuse-source" => Self::GetReuseSource(run?),
            "review-recorded-reuse" => Self::ReviewRecordedReuse(run?),
            "put-reuse-review" => Self::PutReuseReview(run?),
            "get-reuse-review" => Self::GetReuseReview(run?),
            "list-reuse-reviews" => Self::ListReuseReviews(run),
            "put-move-review" => Self::PutMoveReview(run?),
            "get-move-review" => Self::GetMoveReview(run?),
            "list-move-reviews" => Self::ListMoveReviews(run),
            "put-openpgp" => Self::PutOpenPgp(run?),
            "get-openpgp" => Self::GetOpenPgp(run?),
            "list-openpgp" => Self::ListOpenPgp(run),
            "put-openpgp-source" => Self::PutOpenPgpSource(run?),
            "put-openpgp-pair-source" => Self::PutOpenPgpPairSource(run?),
            "review-openpgp-workloads" => Self::ReviewOpenPgpWorkloads(run?),
            "review-gnupg-keyrings" => Self::ReviewGnuPgKeyrings(run?),
            "compare-gnupg-keyrings" => Self::CompareGnuPgKeyrings(run?),
            "save-gnupg-keyring-comparison" => Self::SaveGnuPgKeyringComparison(run?),
            "get-gnupg-keyring-comparison" => Self::GetGnuPgKeyringComparison(run?),
            "list-gnupg-keyring-comparisons" => Self::ListGnuPgKeyringComparisons(run),
            "put-gnupg-ownertrust" => Self::PutGnuPgOwnertrust(run?),
            "get-gnupg-ownertrust" => Self::GetGnuPgOwnertrust(run?),
            "put-gnupg-ownertrust-comparison" => Self::PutGnuPgOwnertrustComparison(run?),
            "get-gnupg-ownertrust-comparison" => Self::GetGnuPgOwnertrustComparison(run?),
            "list-gnupg-ownertrust-comparisons" => Self::ListGnuPgOwnertrustComparisons(run),
            "put-openpgp-workload-comparison" => Self::PutOpenPgpWorkloadComparison(run?),
            "get-openpgp-workload-comparison" => Self::GetOpenPgpWorkloadComparison(run?),
            "list-openpgp-workload-comparisons" => Self::ListOpenPgpWorkloadComparisons(run),
            "put-ssh" => Self::PutSsh(run?),
            "get-ssh" => Self::GetSsh(run?),
            "list-ssh" => Self::ListSsh(run),
            "put-ssh-source" => Self::PutSshSource(run?),
            "put-ssh-pair-source" => Self::PutSshPairSource(run?),
            "review-ssh-workloads" => Self::ReviewSshWorkloads(run?),
            "review-ssh-config-known-hosts" => {
                Self::ReviewSshConfiguration(run?, ssh_configuration::Kind::KnownHosts)
            }
            "review-ssh-config-certificates" => {
                Self::ReviewSshConfiguration(run?, ssh_configuration::Kind::Certificates)
            }
            "review-ssh-config-authorized-keys" => {
                Self::ReviewSshConfiguration(run?, ssh_configuration::Kind::AuthorizedKeys)
            }
            "review-ssh-config-server-key-policy" => {
                Self::ReviewSshConfiguration(run?, ssh_configuration::Kind::ServerKeyPolicy)
            }
            "compare-ssh-config-known-hosts" => Self::CompareSshConfiguration(
                run?,
                ssh_configuration_comparison::ComparisonKind::KnownHosts,
            ),
            "compare-ssh-config-authorized-keys" => Self::CompareSshConfiguration(
                run?,
                ssh_configuration_comparison::ComparisonKind::AuthorizedKeys,
            ),
            "put-x509" => Self::PutX509(run?),
            "get-x509" => Self::GetX509(run?),
            "list-x509" => Self::ListX509(run),
            "put-x509-source" => Self::PutX509Source(run?),
            "review-x509-workloads" => Self::ReviewX509Workloads(run?),
            "review-java-tls-workloads" => Self::ReviewJavaTlsWorkloads(run?),
            "review-postgres-tls-certificates" => Self::ReviewPostgresTlsCertificates(run?),
            "review-apache-tls-certificate" => Self::ReviewApacheTlsCertificate(run?),
            "compare-apache-tls-certificates" if run.is_none() => {
                Self::CompareApacheTlsCertificates
            }
            "put-apache-tls-certificate-comparison" => Self::PutApacheTlsComparison(run?),
            "get-apache-tls-certificate-comparison" => Self::GetApacheTlsComparison(run?),
            "put-x509-request-comparison" => Self::PutX509RequestComparison(run?),
            "get-x509-request-comparison" => Self::GetX509RequestComparison(run?),
            "put-bound-kubernetes" => Self::PutBoundKubernetes(run?),
            "get-bound-kubernetes" => Self::GetBoundKubernetes(run?),
            "put-bound-kubernetes-comparison" => Self::PutBoundKubernetesComparison(run?),
            "get-bound-kubernetes-comparison" => Self::GetBoundKubernetesComparison(run?),
            "review-systemd-certificates" => Self::ReviewSystemdCertificates(run?),
            "review-nginx-tls-certificates" => Self::ReviewNginxTlsCertificates(run?),
            "review-nginx-trust-bundle" => Self::ReviewNginxTrustBundle(run?),
            "review-nginx-crls" => Self::ReviewNginxCrls(run?),
            "review-apache-crls" => Self::ReviewApacheCrls(run?),
            "compare-nginx-tls-certificates" if run.is_none() => Self::CompareNginxTlsCertificates,
            "put-nginx-tls-certificate-comparison" => Self::PutNginxTlsComparison(run?),
            "get-nginx-tls-certificate-comparison" => Self::GetNginxTlsComparison(run?),
            "put-postgres-client-certificate-comparison" => Self::PutPostgresClientComparison(run?),
            "get-postgres-client-certificate-comparison" => Self::GetPostgresClientComparison(run?),
            "put-x509-comparison" => Self::PutX509Comparison(run?),
            "get-x509-comparison" => Self::GetX509Comparison(run?),
            "list-x509-comparisons" => Self::ListX509Comparisons(run),
            "put-keepass" => Self::PutKeepass(run?),
            "get-keepass" => Self::GetKeepass(run?),
            "list-keepass" => Self::ListKeepass(run),
            "put-keepass-source" => Self::PutKeepassSource(run?),
            "review-keepass-workloads" => Self::ReviewKeepassWorkloads(run?),
            "put-keepass-workload-comparison" => Self::PutKeepassWorkloadComparison(run?),
            "get-keepass-workload-comparison" => Self::GetKeepassWorkloadComparison(run?),
            "replay-keepass-workload-comparison" => Self::ReplayKeepassWorkloadComparison(run?),
            "list-keepass-workload-comparisons" => Self::ListKeepassWorkloadComparisons(run),
            "put-pip-tls-workload-comparison" => Self::PutPipTlsWorkloadComparison(run?),
            "get-pip-tls-workload-comparison" => Self::GetPipTlsWorkloadComparison(run?),
            "list-pip-tls-workload-comparisons" => Self::ListPipTlsWorkloadComparisons(run),
            "put-gradle-workload-comparison" => Self::PutGradleWorkloadComparison(run?),
            "get-gradle-workload-comparison" => Self::GetGradleWorkloadComparison(run?),
            "replay-gradle-workload-comparison" => Self::ReplayGradleWorkloadComparison(run?),
            "list-gradle-workload-comparisons" => Self::ListGradleWorkloadComparisons(run),
            "put-cargo-registry-workload-comparison" => {
                Self::PutCargoRegistryWorkloadComparison(run?)
            }
            "get-cargo-registry-workload-comparison" => {
                Self::GetCargoRegistryWorkloadComparison(run?)
            }
            "list-cargo-registry-workload-comparisons" => {
                Self::ListCargoRegistryWorkloadComparisons(run)
            }
            "put-java-tls-workload-comparison" => Self::PutJavaTlsWorkloadComparison(run?),
            "get-java-tls-workload-comparison" => Self::GetJavaTlsWorkloadComparison(run?),
            "replay-java-tls-workload-comparison" => Self::ReplayJavaTlsWorkloadComparison(run?),
            "list-java-tls-workload-comparisons" => Self::ListJavaTlsWorkloadComparisons(run),
            "put-keepass-comparison" => Self::PutKeepassComparison(run?),
            "get-keepass-comparison" => Self::GetKeepassComparison(run?),
            "list-keepass-comparisons" => Self::ListKeepassComparisons(run),
            "put-kubernetes" => Self::PutKubernetes(run?),
            "get-kubernetes" => Self::GetKubernetes(run?),
            "list-kubernetes" => Self::ListKubernetes(run),
            "put-kubernetes-comparison" => Self::PutKubernetesComparison(run?),
            "get-kubernetes-comparison" => Self::GetKubernetesComparison(run?),
            "list-kubernetes-comparisons" => Self::ListKubernetesComparisons(run),
            "list-scans" => Self::ListScans(run.as_ref().and_then(number).unwrap_or(0)),
            "list-scan-summaries" => {
                Self::ListScanSummaries(run.as_ref().and_then(number).unwrap_or(0))
            }
            _ => return None,
        })
    }

    fn input_limit(&self) -> usize {
        match self {
            Self::PutCoverage(_) => 4096,
            Self::PutScan(_) => MAX_BYTES,
            Self::PutLineage(_) | Self::PutLineageWithReceipt(_) => scan_lineage::MAX_BYTES,
            Self::CaptureLineageSnapshot(_) => capture_lineage::MAX_REQUEST_BYTES,
            Self::WorkloadReceiptPage => scan_lineage::receipt_page::MAX_REQUEST_BYTES,
            Self::CompareCaptureLineage | Self::SaveCaptureLineageComparison(_) => {
                capture_lineage_comparison::MAX_REQUEST_BYTES
            }
            Self::SaveAwsProfileComparison(_) => aws_profile_archive::MAX_REQUEST_BYTES,
            Self::PutFormat(_) => MAX_FORMAT_SNAPSHOT_BYTES,
            Self::PutFormatLineage(_) => format_lineage::MAX_BYTES,
            Self::PutFormatLineageSource(_) => format_lineage_transfer::MAX_SOURCE_BYTES,
            Self::ReviewNpmWorkloads(_)
            | Self::ReviewKubeconfigWorkloads(_)
            | Self::ReviewMavenWorkloads(_)
            | Self::ReviewPipTlsWorkloads(_)
            | Self::ReviewNginxProxyTlsWorkloads(_)
            | Self::ReviewAwsProfileWorkloads(_)
            | Self::ReviewGradleWorkloads(_)
            | Self::ReviewCargoRegistryWorkloads(_)
            | Self::ReviewGitCredentialWorkloads(_)
            | Self::ReviewOpenVpnWorkloads(_)
            | Self::ReviewNetworkManagerWorkloads(_)
            | Self::ReviewComposeWorkloads(_)
            | Self::ReviewAnsibleVaultWorkloads(_)
            | Self::ReviewSshConfigWorkloads(_)
            | Self::ReviewApacheAuthWorkloads(_)
            | Self::ReviewGoogleExternalAccountWorkloads(_)
            | Self::ReviewSystemdWorkloads(_) => file_workloads::MAX_REVIEW_REQUEST_BYTES,
            Self::CompareGoogleExternalAccountWorkloads => {
                google_workload_comparison::MAX_REQUEST_BYTES
            }
            Self::PutOccurrenceFormats(_) => transfer::MAX_BYTES,
            Self::PutOccurrenceFormatPage(_) => transfer::archive::MAX_BYTES,
            Self::ExportOccurrenceFormats(_) => transfer::history::MAX_EXPORT_REQUEST_BYTES,
            Self::OccurrenceFormatHistory(_) => transfer::history::MAX_REQUEST_BYTES,
            Self::CompareOccurrenceFormats => transfer::paired::MAX_REQUEST_BYTES,
            Self::ReviewFileObjectHistory => {
                ds_domain::file_objects::history::transfer::MAX_REQUEST_BYTES
            }
            Self::PutOccurrenceEligibility(_) => transfer::MAX_ELIGIBILITY_BYTES,
            Self::ReviewOccurrenceFormats(_) => transfer::MAX_REVIEW_REQUEST_BYTES,
            Self::CaptureFormatImpact(_) => transfer::MAX_IMPACT_REQUEST_BYTES,
            Self::CaptureFormatImpactSet => capture_impact_set::MAX_REQUEST_BYTES,
            Self::CaptureFormatCoverage => capture_coverage::MAX_REQUEST_BYTES,
            Self::CompareCaptureFormatImpact | Self::SaveCaptureImpactComparison(_) => {
                capture_impact_comparison::MAX_REQUEST_BYTES
            }
            Self::PutCaptureImpactComparison(_) => capture_impact_comparison::MAX_BYTES,
            Self::PutFormatComparison(_) => format_comparison::MAX_BYTES,
            Self::PutSystemdComparison(_) => systemd_comparison::MAX_BYTES,
            Self::PutComposeComparison(_) => compose_comparison::MAX_BYTES,
            Self::PutNetworkManagerComparison(_) => networkmanager_comparison::MAX_BYTES,
            Self::PutIdentityComparison(_) => identity_comparison::MAX_BYTES,
            Self::PutWorkloadObjectSource => workload_source::MAX_SOURCE_BYTES,
            Self::IdentityComparisonSnapshot => workload_source::MAX_REVIEW_BYTES,
            Self::PutIdentityEvent
            | Self::DeclareIdentityFormat
            | Self::IdentityAt
            | Self::IdentityEvents
            | Self::IdentityAssetHistory
            | Self::IdentityJournal
            | Self::IdentityAssetTimeline
            | Self::IdentityOccurrenceSnapshot
            | Self::IdentityOccurrenceComparison
            | Self::IdentitySnapshot
            | Self::CompareIdentities => journal::MAX_COMMAND_BYTES,
            Self::PutReuse(_) => MAX_REUSE_SNAPSHOT_BYTES,
            Self::ReuseReview(_) => reuse_review::MAX_REQUEST_BYTES,
            Self::PutReuseSource(_) => reuse_transfer::MAX_SOURCE_BYTES,
            Self::ReviewRecordedReuse(_) => reuse_transfer::MAX_REVIEW_REQUEST_BYTES,
            Self::PutReuseReview(_) => reuse_review::MAX_BYTES,
            Self::PutMoveReview(_) => move_review::MAX_BYTES,
            Self::PutOpenPgp(_) => MAX_OPENPGP_SNAPSHOT_BYTES,
            Self::PutOpenPgpSource(_) => openpgp_transfer::MAX_SOURCE_BYTES,
            Self::PutOpenPgpPairSource(_) => openpgp_transfer::MAX_PAIR_SOURCE_BYTES,
            Self::ReviewOpenPgpWorkloads(_) => openpgp_transfer::MAX_REQUEST_BYTES,
            Self::ReviewGnuPgKeyrings(_) => gnupg::MAX_REQUEST_BYTES,
            Self::CompareGnuPgKeyrings(_) => gnupg::comparison::MAX_REQUEST_BYTES,
            Self::SaveGnuPgKeyringComparison(_) => gnupg_archive::MAX_REQUEST_BYTES,
            Self::PutGnuPgOwnertrust(_) => ownertrust_transfer::MAX_BYTES,
            Self::PutGnuPgOwnertrustComparison(_) => ownertrust_comparison_transfer::MAX_BYTES,
            Self::PutOpenPgpWorkloadComparison(_) => openpgp_workload_comparison::MAX_BYTES,
            Self::PutSsh(_) => MAX_SSH_SNAPSHOT_BYTES,
            Self::PutSshSource(_) => ssh_workload_wire::transfer::MAX_SOURCE_BYTES,
            Self::PutSshPairSource(_) => ssh_workload_wire::transfer::MAX_PAIR_SOURCE_BYTES,
            Self::ReviewSshWorkloads(_) => ssh_workload_wire::MAX_REVIEW_REQUEST_BYTES,
            Self::ReviewSshConfiguration(..) => ssh_configuration::MAX_REQUEST_BYTES,
            Self::CompareSshConfiguration(..) => ssh_configuration_comparison::MAX_REQUEST_BYTES,
            Self::PutX509(_) => MAX_X509_SNAPSHOT_BYTES,
            Self::PutX509Source(_) => x509_transfer::MAX_SOURCE_BYTES,
            Self::ReviewX509Workloads(_) => x509_transfer::MAX_REQUEST_BYTES,
            Self::ReviewPostgresTlsCertificates(_) => {
                ds_domain::x509::postgres_tls::MAX_REQUEST_BYTES
            }
            Self::ReviewApacheTlsCertificate(_) => ds_domain::x509::apache_tls::MAX_REQUEST_BYTES,
            Self::PutX509RequestComparison(_) => x509_request_transfer::MAX_BYTES,
            Self::PutBoundKubernetes(_) => kube_snapshot_transfer::MAX_BYTES,
            Self::PutBoundKubernetesComparison(_) => kube_transfer::MAX_BYTES,
            Self::CompareApacheTlsCertificates | Self::PutApacheTlsComparison(_) => {
                ds_domain::x509::apache_tls::comparison::MAX_REQUEST_BYTES
            }
            Self::ReviewSystemdCertificates(_)
            | Self::ReviewNginxTlsCertificates(_)
            | Self::ReviewNginxTrustBundle(_)
            | Self::ReviewNginxCrls(_)
            | Self::ReviewApacheCrls(_) => ds_domain::x509::WORKLOAD_REQUEST_BYTES,
            Self::CompareNginxTlsCertificates | Self::PutNginxTlsComparison(_) => {
                ds_domain::x509::nginx_tls::comparison::MAX_REQUEST_BYTES
            }
            Self::PutPostgresClientComparison(_) => postgres_client_store::MAX_REQUEST_BYTES,
            Self::ReviewJavaTlsWorkloads(_) => {
                ds_domain::x509::java_tls::workloads::MAX_REVIEW_REQUEST_BYTES
            }
            Self::PutX509Comparison(_) => x509_comparison::MAX_BYTES,
            Self::PutKeepass(_) => MAX_KEEPASS_SNAPSHOT_BYTES,
            Self::PutKeepassSource(_) => keepass_workload_wire::transfer::MAX_SOURCE_BYTES,
            Self::ReviewKeepassWorkloads(_) => keepass_workload_wire::MAX_REVIEW_REQUEST_BYTES,
            Self::PutKeepassWorkloadComparison(_) => keepass_workload_comparison::MAX_BYTES,
            Self::ReplayKeepassWorkloadComparison(_) => {
                keepass_workload_comparison::storage::MAX_REPLAY_REQUEST_BYTES
            }
            Self::PutPipTlsWorkloadComparison(_) => pip_tls_workload_comparison::MAX_BYTES,
            Self::PutGradleWorkloadComparison(_) => gradle_workload_comparison::MAX_BYTES,
            Self::ReplayGradleWorkloadComparison(_) => {
                gradle_workload_comparison::storage::MAX_REPLAY_REQUEST_BYTES
            }
            Self::PutCargoRegistryWorkloadComparison(_) => cargo_registry_archive::MAX_INPUT_BYTES,
            Self::PutJavaTlsWorkloadComparison(_) => java_tls_workload_comparison::MAX_BYTES,
            Self::ReplayJavaTlsWorkloadComparison(_) => {
                java_tls_workload_comparison::storage::MAX_REPLAY_REQUEST_BYTES
            }
            Self::PutKeepassComparison(_) => MAX_COMPARISON_BYTES,
            Self::PutKubernetes(_) => kubernetes::MAX_BYTES,
            Self::PutKubernetesComparison(_) => kube_comparison::MAX_BYTES,
            _ => 0,
        }
    }

    fn scope(&self, identity: IdentityAttachments, occurrence_references: bool) -> Scope {
        match self {
            Self::PutCoverage(_) | Self::GetCoverage(_) => Scope::Coverage,
            Self::PutScan(_)
            | Self::GetScan(_)
            | Self::ListScans(_)
            | Self::ListScanSummaries(_) => Scope::Scan,
            Self::PutLineage(_) | Self::GetLineage(_) => Scope::Lineage,
            Self::PutFormat(_) | Self::GetFormat(_) | Self::ListFormats(_) => Scope::Formats,
            Self::PutFormatLineage(_) | Self::GetFormatLineage(_) => Scope::FormatLineage,
            Self::PutFormatLineageSource(_) | Self::GetFormatLineageSource(_) => {
                Scope::FormatLineageSource
            }
            Self::ReviewNpmWorkloads(_)
            | Self::ReviewKubeconfigWorkloads(_)
            | Self::ReviewMavenWorkloads(_)
            | Self::ReviewPipTlsWorkloads(_)
            | Self::ReviewNginxProxyTlsWorkloads(_)
            | Self::ReviewAwsProfileWorkloads(_)
            | Self::ReviewGradleWorkloads(_)
            | Self::ReviewCargoRegistryWorkloads(_)
            | Self::ReviewGitCredentialWorkloads(_)
            | Self::ReviewOpenVpnWorkloads(_)
            | Self::ReviewNetworkManagerWorkloads(_)
            | Self::ReviewComposeWorkloads(_)
            | Self::ReviewAnsibleVaultWorkloads(_)
            | Self::ReviewSshConfigWorkloads(_)
            | Self::ReviewApacheAuthWorkloads(_)
            | Self::ReviewGoogleExternalAccountWorkloads(_)
            | Self::CompareGoogleExternalAccountWorkloads
            | Self::ReviewSystemdWorkloads(_) => Scope::FormatWorkloads,
            Self::PutFormatComparison(_)
            | Self::GetFormatComparison(_)
            | Self::ListFormatComparisons(_) => Scope::FormatComparison,
            Self::PutSystemdComparison(_)
            | Self::GetSystemdComparison(_)
            | Self::ListSystemdComparisons(_) => Scope::SystemdComparison,
            Self::PutComposeComparison(_)
            | Self::GetComposeComparison(_)
            | Self::ListComposeComparisons(_) => Scope::ComposeComparison,
            Self::PutNetworkManagerComparison(_)
            | Self::GetNetworkManagerComparison(_)
            | Self::ListNetworkManagerComparisons(_) => Scope::NetworkManagerComparison,
            Self::PutIdentityComparison(_)
            | Self::GetIdentityComparison(_)
            | Self::ListIdentityComparisons(_) => Scope::IdentityComparison,
            Self::PutWorkloadObjectSource => Scope::WorkloadObjectSource,
            Self::DeclareIdentityFormat => Scope::IdentityJournal(IdentityAttachments {
                formats: true,
                ..IdentityAttachments::default()
            }),
            Self::IdentityJournal => Scope::IdentityAudit,
            Self::IdentitySnapshot
            | Self::IdentityComparisonSnapshot
            | Self::PutIdentityEvent
            | Self::IdentityAt
            | Self::IdentityEvents
            | Self::IdentityAssetHistory
            | Self::IdentityAssetTimeline
            | Self::IdentityOccurrenceSnapshot
            | Self::IdentityOccurrenceComparison
            | Self::CompareIdentities => Scope::IdentityJournal(identity),
            Self::AttachWorkloadReferences(_)
            | Self::PutLineageWithReceipt(_)
            | Self::CaptureLineageSnapshot(_)
            | Self::WorkloadReceiptPage
            | Self::CompareCaptureLineage => Scope::WorkloadReceipts,
            Self::SaveCaptureLineageComparison(_)
            | Self::GetCaptureLineageComparison(_)
            | Self::ListCaptureLineageComparisons(_) => Scope::CaptureLineageComparison,
            Self::SaveAwsProfileComparison(_)
            | Self::GetAwsProfileComparison(_)
            | Self::ListAwsProfileComparisons(_) => Scope::AwsProfileComparison,
            Self::CompareOccurrenceFormats if occurrence_references => {
                Scope::ReferencedOccurrenceFormats
            }
            Self::PutOccurrenceFormats(_)
            | Self::PutOccurrenceFormatPage(_)
            | Self::ExportOccurrenceFormats(_)
            | Self::OccurrenceFormatHistory(_)
            | Self::CompareOccurrenceFormats => Scope::OccurrenceFormats,
            Self::ReviewFileObjectHistory => Scope::FileObjectHistory,
            Self::PutOccurrenceEligibility(_) => Scope::OccurrenceEligibility,
            Self::ReviewOccurrenceFormats(_) if occurrence_references => {
                Scope::ReferencedOccurrenceReview
            }
            Self::ReviewOccurrenceFormats(_) | Self::CaptureFormatCoverage => {
                Scope::OccurrenceReview
            }
            Self::CaptureFormatImpact(_)
            | Self::CaptureFormatImpactSet
            | Self::CompareCaptureFormatImpact => Scope::ReferencedOccurrenceFormats,
            Self::PutCaptureImpactComparison(_)
            | Self::GetCaptureImpactComparison(_)
            | Self::ListCaptureImpactComparisons(_) => Scope::CaptureImpactComparison,
            Self::SaveCaptureImpactComparison(_) | Self::ReplayCaptureImpactComparison(_) => {
                Scope::CaptureImpactReplay
            }
            Self::PutReuse(_) | Self::GetReuse(_) | Self::ListReuse(_) => Scope::CredentialReuse,
            Self::ReuseReview(_) => Scope::ReuseReview,
            Self::PutReuseSource(_) | Self::GetReuseSource(_) => Scope::ReuseSource,
            Self::ReviewRecordedReuse(_) => Scope::RecordedReuseReview,
            Self::PutReuseReview(_) | Self::GetReuseReview(_) | Self::ListReuseReviews(_) => {
                Scope::ReuseReviewArchive
            }
            Self::PutMoveReview(_) | Self::GetMoveReview(_) | Self::ListMoveReviews(_) => {
                Scope::MoveReviewArchive
            }
            Self::PutOpenPgp(_) | Self::GetOpenPgp(_) | Self::ListOpenPgp(_) => Scope::OpenPgp,
            Self::PutOpenPgpSource(_) => Scope::OpenPgpSource,
            Self::PutOpenPgpPairSource(_) => Scope::OpenPgpPairSource,
            Self::ReviewOpenPgpWorkloads(_) => Scope::OpenPgpWorkloadReview,
            Self::ReviewGnuPgKeyrings(_) => Scope::GnuPgKeyrings,
            Self::CompareGnuPgKeyrings(_) => Scope::GnuPgKeyringComparison,
            Self::SaveGnuPgKeyringComparison(_)
            | Self::GetGnuPgKeyringComparison(_)
            | Self::ListGnuPgKeyringComparisons(_) => Scope::GnuPgKeyringArchive,
            Self::PutGnuPgOwnertrust(_) | Self::GetGnuPgOwnertrust(_) => Scope::GnuPgOwnertrust,
            Self::PutGnuPgOwnertrustComparison(_)
            | Self::GetGnuPgOwnertrustComparison(_)
            | Self::ListGnuPgOwnertrustComparisons(_) => Scope::GnuPgOwnertrustComparison,
            Self::PutKeepassWorkloadComparison(_)
            | Self::GetKeepassWorkloadComparison(_)
            | Self::ListKeepassWorkloadComparisons(_) => Scope::KeepassWorkloadComparison,
            Self::ReplayKeepassWorkloadComparison(_) => Scope::KeepassWorkloadReplay,
            Self::PutPipTlsWorkloadComparison(_)
            | Self::GetPipTlsWorkloadComparison(_)
            | Self::ListPipTlsWorkloadComparisons(_) => Scope::PipTlsWorkloadComparison,
            Self::PutGradleWorkloadComparison(_)
            | Self::GetGradleWorkloadComparison(_)
            | Self::ListGradleWorkloadComparisons(_) => Scope::GradleWorkloadComparison,
            Self::ReplayGradleWorkloadComparison(_) => Scope::GradleWorkloadReplay,
            Self::PutCargoRegistryWorkloadComparison(_)
            | Self::GetCargoRegistryWorkloadComparison(_)
            | Self::ListCargoRegistryWorkloadComparisons(_) => {
                Scope::CargoRegistryWorkloadComparison
            }
            Self::PutJavaTlsWorkloadComparison(_)
            | Self::GetJavaTlsWorkloadComparison(_)
            | Self::ListJavaTlsWorkloadComparisons(_) => Scope::JavaTlsWorkloadComparison,
            Self::ReplayJavaTlsWorkloadComparison(_) => Scope::JavaTlsWorkloadReplay,
            Self::PutOpenPgpWorkloadComparison(_)
            | Self::GetOpenPgpWorkloadComparison(_)
            | Self::ListOpenPgpWorkloadComparisons(_) => Scope::OpenPgpWorkloadComparison,
            Self::PutSsh(_) | Self::GetSsh(_) | Self::ListSsh(_) => Scope::Ssh,
            Self::PutSshSource(_) => Scope::SshSource,
            Self::PutSshPairSource(_) => Scope::SshPairSource,
            Self::ReviewSshWorkloads(_) => Scope::SshWorkloads,
            Self::ReviewSshConfiguration(..) => Scope::SshConfiguration,
            Self::CompareSshConfiguration(..) => Scope::SshConfigurationComparison,
            Self::PutX509(_) | Self::GetX509(_) | Self::ListX509(_) => Scope::X509,
            Self::PutX509Source(_) => Scope::X509Source,
            Self::ReviewX509Workloads(_) | Self::ReviewJavaTlsWorkloads(_) => {
                Scope::X509WorkloadReview
            }
            Self::ReviewPostgresTlsCertificates(_) | Self::ReviewApacheTlsCertificate(_) => {
                Scope::TlsConfigurationCertificates
            }
            Self::CompareApacheTlsCertificates => Scope::TlsConfigurationComparison,
            Self::PutApacheTlsComparison(_) | Self::GetApacheTlsComparison(_) => {
                Scope::ApacheTlsComparison
            }
            Self::PutX509RequestComparison(_) | Self::GetX509RequestComparison(_) => {
                Scope::X509RequestComparison
            }
            Self::PutBoundKubernetes(_) | Self::GetBoundKubernetes(_) => Scope::BoundKubernetes,
            Self::PutBoundKubernetesComparison(_) | Self::GetBoundKubernetesComparison(_) => {
                Scope::BoundKubernetesComparison
            }
            Self::ReviewSystemdCertificates(_)
            | Self::ReviewNginxTlsCertificates(_)
            | Self::ReviewNginxTrustBundle(_)
            | Self::ReviewNginxCrls(_)
            | Self::ReviewApacheCrls(_) => Scope::TlsFileWorkloads,
            Self::CompareNginxTlsCertificates => Scope::TlsFileWorkloadComparison,
            Self::PutNginxTlsComparison(_) | Self::GetNginxTlsComparison(_) => {
                Scope::NginxTlsComparisonArchive
            }
            Self::PutPostgresClientComparison(_) | Self::GetPostgresClientComparison(_) => {
                Scope::PostgresClientComparison
            }
            Self::PutX509Comparison(_)
            | Self::GetX509Comparison(_)
            | Self::ListX509Comparisons(_) => Scope::X509Comparison,
            Self::PutKeepass(_) | Self::GetKeepass(_) | Self::ListKeepass(_) => Scope::Keepass,
            Self::PutKeepassSource(_) => Scope::KeepassSource,
            Self::ReviewKeepassWorkloads(_) => Scope::KeepassWorkloads,
            Self::PutKeepassComparison(_)
            | Self::GetKeepassComparison(_)
            | Self::ListKeepassComparisons(_) => Scope::KeepassComparison,
            Self::PutKubernetes(_) | Self::GetKubernetes(_) | Self::ListKubernetes(_) => {
                Scope::Kubernetes
            }
            Self::PutKubernetesComparison(_)
            | Self::GetKubernetesComparison(_)
            | Self::ListKubernetesComparisons(_) => Scope::KubernetesComparison,
        }
    }
}

impl CoverageReader for Broker<'_> {
    type Error = ();
    fn coverage(&mut self, run: &RunId) -> Result<Option<Summary>, ()> {
        let id = number(run).ok_or(())?;
        self.rt.block_on(coverage_rows::read(&self.tx, id))
    }
}

impl SnapshotReader for Broker<'_> {
    type Error = ();
    fn read_snapshot(&mut self, run: &RunId) -> Result<Option<Snapshot>, ()> {
        let id = number(run).ok_or(())?;
        let row = self
            .rt
            .block_on(self.tx.query_opt(READ_SCAN, &[&id]))
            .map_err(|_| ())?;
        row.as_ref().map(scan_from_row).transpose()
    }
}

fn scan_from_row(row: &Row) -> Result<Snapshot, ()> {
    scan_from_columns(row, 0)
}

fn scan_from_columns(row: &Row, column: usize) -> Result<Snapshot, ()> {
    let scan = Snapshot::decode(row.try_get::<_, &[u8]>(column).map_err(|_| ())?).ok_or(())?;
    let summary = Summary::decode(row.try_get::<_, &[u8]>(column + 1).map_err(|_| ())?).ok_or(())?;
    (scan.summary() == &summary).then_some(scan).ok_or(())
}
fn connect(
    rt: &Runtime,
    stream: tokio::net::UnixStream,
    database: &str,
    config: tokio_postgres::Config,
) -> Option<Client> {
    rt.block_on(async {
        let (client, connection) = config.connect_raw(stream, NoTls).await.ok()?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        database_policy::preflight(&client, database, None).await?;
        Some(client)
    })
}

impl<'a> Broker<'a> {
    fn begin(rt: &'a Runtime, client: &'a mut Client, scope: Scope) -> Option<Self> {
        // Verify the sources against one snapshot. A concurrent Cargo archive
        // insert that fails serialization can be retried in a fresh transaction.
        let isolation = if matches!(
            scope,
            Scope::FormatWorkloads
                | Scope::GradleWorkloadReplay
                | Scope::CargoRegistryWorkloadComparison
                | Scope::JavaTlsWorkloadReplay
                | Scope::KeepassWorkloadReplay
                | Scope::TlsConfigurationCertificates
                | Scope::TlsConfigurationComparison
                | Scope::ApacheTlsComparison
                | Scope::TlsFileWorkloads
                | Scope::TlsFileWorkloadComparison
                | Scope::NginxTlsComparisonArchive
                | Scope::PostgresClientComparison
                | Scope::FileObjectHistory
                | Scope::FileObjectIdentityHistory { .. }
                | Scope::IdentityAudit
                | Scope::ReferencedOccurrenceFormats
                | Scope::OccurrenceReview
        ) || matches!(&scope, Scope::IdentityJournal(identity) if identity.workload_objects)
        {
            tokio_postgres::IsolationLevel::RepeatableRead
        } else {
            tokio_postgres::IsolationLevel::ReadCommitted
        };
        let tx = rt.block_on(async {
            let scans = [database_policy::COVERAGE, SCAN_TABLE, LINEAGE_TABLE];
            let gnupg_ownertrust = [scans[0], scans[1], database_policy::GNUPG_OWNERTRUST];
            let gnupg_ownertrust_comparison = [scans[0], scans[1], database_policy::GNUPG_OWNERTRUST_COMPARISON];
            let formats = [FORMAT_TABLE];
            let format_lineage = [formats[0], ("format_lineage_v1", "snapshot",
                Some(("ds_private.format_lineage_v1", "ds_private.format_v1")))];
            let format_lineage_source = [scans[0], scans[1], formats[0], format_lineage[1], database_policy::FORMAT_LINEAGE_SOURCE];
            let format_workloads = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, formats[0], format_lineage[1], database_policy::FORMAT_LINEAGE_SOURCE];
            let format_comparisons = [("format_comparison_v1", "snapshot", None)];
            let systemd_comparisons = [("systemd_comparison_v1", "snapshot", None)];
            let compose_comparisons = [("compose_comparison_v1", "snapshot", None)];
            let networkmanager_comparisons = [("networkmanager_comparison_v1", "snapshot", None)];
            let identity_comparisons = [("identity_comparison_v1", "snapshot", None)];
            let workload_object_sources = [scans[0], scans[1], database_policy::WORKLOAD_OBJECT_SOURCE];
            let workload_receipts = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT];
            let capture_lineage_comparisons = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, database_policy::CAPTURE_LINEAGE_COMPARISON];
            let aws_profile_comparisons = [format_lineage[0], format_lineage[1], database_policy::AWS_PROFILE_COMPARISON];
            let occurrence_formats = [scans[0], scans[1], database_policy::OCCURRENCE_FORMAT];
            let file_object_identity_history = [scans[0], scans[1], database_policy::OCCURRENCE_FORMAT, database_policy::IDENTITY];
            let file_object_format_history = [scans[0], scans[1], database_policy::OCCURRENCE_FORMAT, database_policy::IDENTITY, FORMAT_TABLE, database_policy::IDENTITY_FORMAT];
            let referenced_occurrence_formats = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, database_policy::OCCURRENCE_FORMAT];
            let eligibility = occurrence_formats::ELIGIBILITY_TABLE;
            let occurrence_eligibility = [scans[0], scans[1], eligibility];
            let occurrence_review = [scans[0], scans[1], database_policy::OCCURRENCE_FORMAT, eligibility];
            let referenced_occurrence_review = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, database_policy::OCCURRENCE_FORMAT, eligibility];
            let reuse = [("credential_reuse_v1", "snapshot", None)];
            let reuse_review = [scans[0], scans[1], database_policy::IDENTITY, reuse[0]];
            let reuse_source = [scans[0], scans[1], reuse[0], database_policy::REUSE_SOURCE];
            let recorded_reuse_review = [
                reuse_source[0], reuse_source[1], reuse_source[2], reuse_source[3],
                database_policy::IDENTITY, scans[2], database_policy::WORKLOAD_RECEIPT,
            ];
            let reuse_review_archive = [("credential_reuse_review_v1", "snapshot", None)];
            let move_review_archive = [("move_review_v1", "snapshot", None)];
            let capture_impact_comparisons = [capture_impact_comparisons::TABLE];
            let capture_impact_sources = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, database_policy::OCCURRENCE_FORMAT, capture_impact_comparisons[0]];
            let openpgp = [("openpgp_v1", "snapshot", None)];
            let openpgp_source = [scans[0], scans[1], openpgp[0], database_policy::OPENPGP_SOURCE];
            let openpgp_pair_source = [scans[0], scans[1], openpgp[0], database_policy::OPENPGP_PAIR_SOURCE];
            let gnupg_keyrings = [format_lineage_source[0], format_lineage_source[1], format_lineage_source[2], format_lineage_source[3], format_lineage_source[4], openpgp[0], database_policy::OPENPGP_SOURCE];
            let gnupg_keyring_comparison = [format_lineage_source[0], format_lineage_source[1], format_lineage_source[2], format_lineage_source[3], format_lineage_source[4], openpgp[0], database_policy::OPENPGP_PAIR_SOURCE];
            let gnupg_keyring_archive = [gnupg_keyring_comparison[0], gnupg_keyring_comparison[1], gnupg_keyring_comparison[2], gnupg_keyring_comparison[3], gnupg_keyring_comparison[4], gnupg_keyring_comparison[5], gnupg_keyring_comparison[6], database_policy::GNUPG_KEYRING_COMPARISON];
            let openpgp_workloads = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, openpgp[0], database_policy::OPENPGP_SOURCE];
            let openpgp_workload_comparisons = [("openpgp_workload_comparison_v1", "snapshot", None)];
            let keepass_workload_comparisons = [("keepass_workload_comparison_v1", "snapshot", None)];
            let pip_tls_workload_comparisons = [("pip_tls_workload_comparison_v1", "snapshot", None)];
            let gradle_workload_comparisons = [("gradle_workload_comparison_v1", "snapshot", None)];
            let gradle_workload_replay = [format_workloads[0], format_workloads[1], format_workloads[2], format_workloads[3], format_workloads[4], format_workloads[5], format_workloads[6], gradle_workload_comparisons[0]];
            let cargo_registry_workload_comparisons = [format_workloads[0], format_workloads[1], format_workloads[2], format_workloads[3], format_workloads[4], format_workloads[5], format_workloads[6], database_policy::CARGO_REGISTRY_COMPARISON];
            let java_tls_workload_comparisons = [("java_tls_workload_comparison_v1", "snapshot", None)];
            let ssh = [("ssh_v1", "snapshot", None)];
            let ssh_source = [scans[0], scans[1], ssh[0], database_policy::SSH_SOURCE];
            let ssh_pair_source = [scans[0], scans[1], ssh[0], database_policy::SSH_PAIR_SOURCE];
            let ssh_workloads = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, ssh[0], database_policy::SSH_SOURCE];
            let ssh_configuration = [format_lineage_source[0], format_lineage_source[1], format_lineage_source[2], format_lineage_source[3], format_lineage_source[4], ssh[0], database_policy::SSH_SOURCE];
            let ssh_configuration_sources = [format_lineage_source[0], format_lineage_source[1], format_lineage_source[2], format_lineage_source[3], format_lineage_source[4], ssh[0], database_policy::SSH_PAIR_SOURCE];
            let x509 = [("x509_v1", "snapshot", None)];
            let x509_request_comparison = [scans[0], scans[1], database_policy::X509_REQUEST_COMPARISON];
            let bound_kubernetes = [scans[0], scans[1], database_policy::BOUND_KUBERNETES];
            let bound_kubernetes_comparison = [scans[0], scans[1], database_policy::BOUND_KUBERNETES_COMPARISON];
            let x509_source = [scans[0], scans[1], x509[0], database_policy::X509_SOURCE];
            let tls_configuration_certificates = [
                format_lineage_source[0], format_lineage_source[1], format_lineage_source[2],
                format_lineage_source[3], format_lineage_source[4], x509[0], database_policy::X509_SOURCE,
            ];
            let x509_workloads = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, x509[0], database_policy::X509_SOURCE];
            let tls_file_workloads = [
                format_workloads[0], format_workloads[1], format_workloads[2], format_workloads[3],
                format_workloads[4], format_workloads[5], format_workloads[6], x509[0],
                database_policy::X509_SOURCE,
            ];
            let x509_comparisons = [("x509_comparison_v1", "snapshot", None)];
            let tls_file_workload_comparison = [
                tls_file_workloads[0], tls_file_workloads[1], tls_file_workloads[2],
                tls_file_workloads[3], tls_file_workloads[4], tls_file_workloads[5],
                tls_file_workloads[6], tls_file_workloads[7], tls_file_workloads[8], x509_comparisons[0],
            ];
            let tls_configuration_comparisons = [
                tls_configuration_certificates[0], tls_configuration_certificates[1], tls_configuration_certificates[2],
                tls_configuration_certificates[3], tls_configuration_certificates[4], tls_configuration_certificates[5],
                tls_configuration_certificates[6], x509_comparisons[0],
            ];
            let nginx_tls_archive = [
                tls_file_workload_comparison[0], tls_file_workload_comparison[1], tls_file_workload_comparison[2],
                tls_file_workload_comparison[3], tls_file_workload_comparison[4], tls_file_workload_comparison[5],
                tls_file_workload_comparison[6], tls_file_workload_comparison[7], tls_file_workload_comparison[8],
                tls_file_workload_comparison[9], ("nginx_tls_certificate_comparison_v1", "snapshot", None),
            ];
            let apache_tls_comparisons = [
                tls_configuration_comparisons[0], tls_configuration_comparisons[1],
                tls_configuration_comparisons[2], tls_configuration_comparisons[3],
                tls_configuration_comparisons[4], tls_configuration_comparisons[5],
                tls_configuration_comparisons[6], tls_configuration_comparisons[7],
                ("apache_tls_certificate_comparison_v1", "snapshot", None),
            ];
            let postgres_client_comparisons = [
                tls_configuration_certificates[0], tls_configuration_certificates[1], tls_configuration_certificates[2],
                tls_configuration_certificates[3], tls_configuration_certificates[4], tls_configuration_certificates[5],
                tls_configuration_certificates[6], x509_comparisons[0],
                ("postgres_client_certificate_comparison_v1", "snapshot", None),
            ];
            let java_tls_workload_replay = [
                x509_workloads[0], x509_workloads[1], x509_workloads[2], x509_workloads[3],
                x509_workloads[4], x509_workloads[5], x509_comparisons[0], java_tls_workload_comparisons[0],
            ];
            let keepass = [("keepass_v1", "snapshot", None)];
            let keepass_source = [scans[0], scans[1], keepass[0], database_policy::KEEPASS_SOURCE];
            let keepass_workloads = [scans[0], scans[1], scans[2], database_policy::WORKLOAD_RECEIPT, keepass[0], database_policy::KEEPASS_SOURCE];
            let keepass_comparisons = [("keepass_comparison_v1", "snapshot", None)];
            let keepass_workload_replay = [
                keepass_workloads[0], keepass_workloads[1], keepass_workloads[2], keepass_workloads[3],
                keepass_workloads[4], keepass_workloads[5], keepass_comparisons[0], keepass_workload_comparisons[0],
            ];
            let kubernetes = [("kubernetes_v1", "snapshot", None)];
            let kubernetes_comparisons = [("kubernetes_comparison_v1", "snapshot", None)];
            let identity_tables;
            let identity_lock;
            let (lock, tables) = match scope {
                Scope::Coverage => (database_policy::LOCK_COVERAGE, &scans[..1]),
                Scope::Scan => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1 IN ROW EXCLUSIVE MODE", &scans[..2]),
                Scope::Lineage => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1 IN ROW EXCLUSIVE MODE", &scans[..]),
                Scope::Formats => ("LOCK TABLE ONLY ds_private.format_v1 IN ROW EXCLUSIVE MODE", &formats[..]),
                Scope::FormatLineage => ("LOCK TABLE ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1 IN ROW EXCLUSIVE MODE", &format_lineage[..]),
                Scope::FormatLineageSource => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1 IN ROW EXCLUSIVE MODE", &format_lineage_source[..]),
                Scope::FormatWorkloads => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1 IN ROW EXCLUSIVE MODE", &format_workloads[..]),
                Scope::FormatComparison => ("LOCK TABLE ONLY ds_private.format_comparison_v1 IN ROW EXCLUSIVE MODE", &format_comparisons[..]),
                Scope::SystemdComparison => ("LOCK TABLE ONLY ds_private.systemd_comparison_v1 IN ROW EXCLUSIVE MODE", &systemd_comparisons[..]),
                Scope::ComposeComparison => ("LOCK TABLE ONLY ds_private.compose_comparison_v1 IN ROW EXCLUSIVE MODE", &compose_comparisons[..]),
                Scope::NetworkManagerComparison => ("LOCK TABLE ONLY ds_private.networkmanager_comparison_v1 IN ROW EXCLUSIVE MODE", &networkmanager_comparisons[..]),
                Scope::IdentityComparison => ("LOCK TABLE ONLY ds_private.identity_comparison_v1 IN ROW EXCLUSIVE MODE", &identity_comparisons[..]),
                Scope::WorkloadObjectSource => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.workload_object_source_v1 IN ROW EXCLUSIVE MODE", &workload_object_sources[..]),
                Scope::IdentityJournal(attachments) => {
                    (identity_lock, identity_tables) = attachments.lock_and_tables();
                    (identity_lock.as_str(), identity_tables.as_slice())
                }
                Scope::IdentityAudit => {
                    (identity_lock, identity_tables) = IdentityAttachments::default().lock_and_tables();
                    (identity_lock.as_str(), identity_tables.as_slice())
                }
                Scope::WorkloadReceipts => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1 IN ROW EXCLUSIVE MODE", &workload_receipts[..]),
                Scope::CaptureLineageComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.capture_lineage_comparison_v1 IN ROW EXCLUSIVE MODE", &capture_lineage_comparisons[..]),
                Scope::AwsProfileComparison => ("LOCK TABLE ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.aws_profile_comparison_v1 IN ROW EXCLUSIVE MODE", &aws_profile_comparisons[..]),
                Scope::OccurrenceFormats | Scope::FileObjectHistory => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.occurrence_format_v1 IN ROW EXCLUSIVE MODE", &occurrence_formats[..]),
                Scope::FileObjectIdentityHistory { formats: false } => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.occurrence_format_v1, ONLY ds_private.identity_event_v1 IN ROW EXCLUSIVE MODE", &file_object_identity_history[..]),
                Scope::FileObjectIdentityHistory { formats: true } => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.occurrence_format_v1, ONLY ds_private.identity_event_v1, ONLY ds_private.format_v1, ONLY ds_private.identity_format_evidence_v1 IN ROW EXCLUSIVE MODE", &file_object_format_history[..]),
                Scope::ReferencedOccurrenceFormats => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.occurrence_format_v1 IN ROW EXCLUSIVE MODE", &referenced_occurrence_formats[..]),
                Scope::OccurrenceEligibility => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.occurrence_eligibility_v1 IN ROW EXCLUSIVE MODE", &occurrence_eligibility[..]),
                Scope::OccurrenceReview => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.occurrence_format_v1, ONLY ds_private.occurrence_eligibility_v1 IN ROW EXCLUSIVE MODE", &occurrence_review[..]),
                Scope::ReferencedOccurrenceReview => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.occurrence_format_v1, ONLY ds_private.occurrence_eligibility_v1 IN ROW EXCLUSIVE MODE", &referenced_occurrence_review[..]),
                Scope::CredentialReuse => ("LOCK TABLE ONLY ds_private.credential_reuse_v1 IN ROW EXCLUSIVE MODE", &reuse[..]),
                Scope::ReuseReview => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.identity_event_v1, ONLY ds_private.credential_reuse_v1 IN ROW EXCLUSIVE MODE", &reuse_review[..]),
                Scope::ReuseSource => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.credential_reuse_v1, ONLY ds_private.credential_reuse_source_v1 IN ROW EXCLUSIVE MODE", &reuse_source[..]),
                Scope::RecordedReuseReview => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.credential_reuse_v1, ONLY ds_private.credential_reuse_source_v1, ONLY ds_private.identity_event_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1 IN ROW EXCLUSIVE MODE", &recorded_reuse_review[..]),
                Scope::ReuseReviewArchive => ("LOCK TABLE ONLY ds_private.credential_reuse_review_v1 IN ROW EXCLUSIVE MODE", &reuse_review_archive[..]),
                Scope::MoveReviewArchive => ("LOCK TABLE ONLY ds_private.move_review_v1 IN ROW EXCLUSIVE MODE", &move_review_archive[..]),
                Scope::CaptureImpactComparison => ("LOCK TABLE ONLY ds_private.capture_impact_comparison_v1 IN ROW EXCLUSIVE MODE", &capture_impact_comparisons[..]),
                Scope::CaptureImpactReplay => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.occurrence_format_v1, ONLY ds_private.capture_impact_comparison_v1 IN ROW EXCLUSIVE MODE", &capture_impact_sources[..]),
                Scope::OpenPgp => ("LOCK TABLE ONLY ds_private.openpgp_v1 IN ROW EXCLUSIVE MODE", &openpgp[..]),
                Scope::OpenPgpSource => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.openpgp_v1, ONLY ds_private.openpgp_source_v1 IN ROW EXCLUSIVE MODE", &openpgp_source[..]),
                Scope::OpenPgpPairSource => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.openpgp_v1, ONLY ds_private.openpgp_pair_source_v1 IN ROW EXCLUSIVE MODE", &openpgp_pair_source[..]),
                Scope::OpenPgpWorkloadReview => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.openpgp_v1, ONLY ds_private.openpgp_source_v1 IN ROW EXCLUSIVE MODE", &openpgp_workloads[..]),
                Scope::GnuPgKeyrings => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.openpgp_v1, ONLY ds_private.openpgp_source_v1 IN ROW EXCLUSIVE MODE", &gnupg_keyrings[..]),
                Scope::GnuPgKeyringComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.openpgp_v1, ONLY ds_private.openpgp_pair_source_v1 IN ROW EXCLUSIVE MODE", &gnupg_keyring_comparison[..]),
                Scope::GnuPgKeyringArchive => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.openpgp_v1, ONLY ds_private.openpgp_pair_source_v1, ONLY ds_private.gnupg_keyring_comparison_v1 IN ROW EXCLUSIVE MODE", &gnupg_keyring_archive[..]),
                Scope::GnuPgOwnertrust => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.gnupg_ownertrust_v1 IN ROW EXCLUSIVE MODE", &gnupg_ownertrust[..]),
                Scope::GnuPgOwnertrustComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.gnupg_ownertrust_comparison_v1 IN ROW EXCLUSIVE MODE", &gnupg_ownertrust_comparison[..]),
                Scope::OpenPgpWorkloadComparison => ("LOCK TABLE ONLY ds_private.openpgp_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &openpgp_workload_comparisons[..]),
                Scope::KeepassWorkloadComparison => ("LOCK TABLE ONLY ds_private.keepass_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &keepass_workload_comparisons[..]),
                Scope::KeepassWorkloadReplay => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.keepass_v1, ONLY ds_private.keepass_source_v1, ONLY ds_private.keepass_comparison_v1, ONLY ds_private.keepass_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &keepass_workload_replay[..]),
                Scope::PipTlsWorkloadComparison => ("LOCK TABLE ONLY ds_private.pip_tls_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &pip_tls_workload_comparisons[..]),
                Scope::GradleWorkloadComparison => ("LOCK TABLE ONLY ds_private.gradle_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &gradle_workload_comparisons[..]),
                Scope::GradleWorkloadReplay => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.gradle_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &gradle_workload_replay[..]),
                Scope::CargoRegistryWorkloadComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.cargo_registry_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &cargo_registry_workload_comparisons[..]),
                Scope::JavaTlsWorkloadComparison => ("LOCK TABLE ONLY ds_private.java_tls_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &java_tls_workload_comparisons[..]),
                Scope::JavaTlsWorkloadReplay => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1, ONLY ds_private.x509_comparison_v1, ONLY ds_private.java_tls_workload_comparison_v1 IN ROW EXCLUSIVE MODE", &java_tls_workload_replay[..]),
                Scope::Ssh => ("LOCK TABLE ONLY ds_private.ssh_v1 IN ROW EXCLUSIVE MODE", &ssh[..]),
                Scope::SshSource => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.ssh_v1, ONLY ds_private.ssh_source_v1 IN ROW EXCLUSIVE MODE", &ssh_source[..]),
                Scope::SshPairSource => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.ssh_v1, ONLY ds_private.ssh_pair_source_v1 IN ROW EXCLUSIVE MODE", &ssh_pair_source[..]),
                Scope::SshWorkloads => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.ssh_v1, ONLY ds_private.ssh_source_v1 IN ROW EXCLUSIVE MODE", &ssh_workloads[..]),
                Scope::SshConfiguration => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.ssh_v1, ONLY ds_private.ssh_source_v1 IN ROW EXCLUSIVE MODE", &ssh_configuration[..]),
                Scope::SshConfigurationComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.ssh_v1, ONLY ds_private.ssh_pair_source_v1 IN ROW EXCLUSIVE MODE", &ssh_configuration_sources[..]),
                Scope::X509 => ("LOCK TABLE ONLY ds_private.x509_v1 IN ROW EXCLUSIVE MODE", &x509[..]),
                Scope::X509Source => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1 IN ROW EXCLUSIVE MODE", &x509_source[..]),
                Scope::TlsConfigurationCertificates => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1 IN ROW EXCLUSIVE MODE", &tls_configuration_certificates[..]),
                Scope::TlsConfigurationComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1, ONLY ds_private.x509_comparison_v1 IN ROW EXCLUSIVE MODE", &tls_configuration_comparisons[..]),
                Scope::ApacheTlsComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1, ONLY ds_private.x509_comparison_v1, ONLY ds_private.apache_tls_certificate_comparison_v1 IN ROW EXCLUSIVE MODE", &apache_tls_comparisons[..]),
                Scope::X509RequestComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.x509_request_comparison_v1 IN ROW EXCLUSIVE MODE", &x509_request_comparison[..]),
                Scope::BoundKubernetes => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.bound_kubernetes_v1 IN ROW EXCLUSIVE MODE", &bound_kubernetes[..]),
                Scope::BoundKubernetesComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.bound_kubernetes_comparison_v1 IN ROW EXCLUSIVE MODE", &bound_kubernetes_comparison[..]),
                Scope::TlsFileWorkloads => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1 IN ROW EXCLUSIVE MODE", &tls_file_workloads[..]),
                Scope::TlsFileWorkloadComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1, ONLY ds_private.x509_comparison_v1 IN ROW EXCLUSIVE MODE", &tls_file_workload_comparison[..]),
                Scope::NginxTlsComparisonArchive => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1, ONLY ds_private.x509_comparison_v1, ONLY ds_private.nginx_tls_certificate_comparison_v1 IN ROW EXCLUSIVE MODE", &nginx_tls_archive[..]),
                Scope::PostgresClientComparison => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.format_v1, ONLY ds_private.format_lineage_v1, ONLY ds_private.format_lineage_source_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1, ONLY ds_private.x509_comparison_v1, ONLY ds_private.postgres_client_certificate_comparison_v1 IN ROW EXCLUSIVE MODE", &postgres_client_comparisons[..]),
                Scope::X509WorkloadReview => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.x509_v1, ONLY ds_private.x509_source_v1 IN ROW EXCLUSIVE MODE", &x509_workloads[..]),
                Scope::X509Comparison => ("LOCK TABLE ONLY ds_private.x509_comparison_v1 IN ROW EXCLUSIVE MODE", &x509_comparisons[..]),
                Scope::Keepass => ("LOCK TABLE ONLY ds_private.keepass_v1 IN ROW EXCLUSIVE MODE", &keepass[..]),
                Scope::KeepassSource => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.keepass_v1, ONLY ds_private.keepass_source_v1 IN ROW EXCLUSIVE MODE", &keepass_source[..]),
                Scope::KeepassWorkloads => ("LOCK TABLE ONLY ds_private.coverage_v1, ONLY ds_private.scan_v1, ONLY ds_private.lineage_v1, ONLY ds_private.workload_receipt_v1, ONLY ds_private.keepass_v1, ONLY ds_private.keepass_source_v1 IN ROW EXCLUSIVE MODE", &keepass_workloads[..]),
                Scope::KeepassComparison => ("LOCK TABLE ONLY ds_private.keepass_comparison_v1 IN ROW EXCLUSIVE MODE", &keepass_comparisons[..]),
                Scope::Kubernetes => ("LOCK TABLE ONLY ds_private.kubernetes_v1 IN ROW EXCLUSIVE MODE", &kubernetes[..]),
                Scope::KubernetesComparison => ("LOCK TABLE ONLY ds_private.kubernetes_comparison_v1 IN ROW EXCLUSIVE MODE", &kubernetes_comparisons[..]),
            };
            database_policy::begin(client, lock, tables, isolation).await
        })?;
        Some(Self { rt, tx })
    }

    fn commit(self) -> Option<()> {
        self.rt.block_on(self.tx.commit()).ok()
    }

    fn list_scans(&self, after: i64) -> Option<serde_json::Value> {
        let limit = (PAGE_SIZE + 1) as i64;
        let rows = self
            .rt
            .block_on(self.tx.query(LIST_SCANS, &[&after, &limit]))
            .ok()?;
        if rows.len() > PAGE_SIZE + 1 {
            return None;
        }
        let mut last = u32::try_from(after).ok()?;
        let mut runs = Vec::with_capacity(rows.len());
        for row in rows {
            let run = u32::try_from(row.try_get::<_, i64>(0).ok()?).ok()?;
            if run <= last {
                return None;
            }
            runs.push(run);
            last = run;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
            runs.last().copied()
        } else {
            None
        };
        Some(serde_json::json!({"schema_version":1,"runs":runs,"next_after":next_after}))
    }

    fn list_scan_summaries(&self, after: i64) -> Option<serde_json::Value> {
        let limit = (SCAN_SUMMARY_PAGE_SIZE + 1) as i64;
        let rows = self
            .rt
            .block_on(self.tx.query(LIST_SCAN_SUMMARIES, &[&after, &limit]))
            .ok()?;
        if rows.len() > SCAN_SUMMARY_PAGE_SIZE + 1 {
            return None;
        }
        let mut last = u32::try_from(after).ok()?;
        let mut items = Vec::with_capacity(rows.len().min(SCAN_SUMMARY_PAGE_SIZE));
        let mut next_after = None;
        for row in rows {
            let run = u32::try_from(row.try_get::<_, i64>(0).ok()?).ok()?;
            if run <= last {
                return None;
            }
            let scan = scan_from_columns(&row, 1).ok()?;
            if items.len() == SCAN_SUMMARY_PAGE_SIZE {
                next_after = Some(last);
                break;
            }
            let capture = scan.capture_run();
            items.push(serde_json::json!({
                "run": run,
                "started_at": capture.started_at,
                "completed_at": capture.completed_at?,
                "summary": scan.summary(),
            }));
            last = run;
        }
        Some(serde_json::json!({"schema_version":1,"items":items,"next_after":next_after}))
    }

    fn put(&self, run: &RunId, summary: &Summary, scan: Option<&Snapshot>) -> Option<()> {
        let n = number(run)?;
        self.rt.block_on(async {
            let tx = &self.tx;
            let bytes = coverage_rows::put(tx, n, summary).await?;
            if let Some(scan) = scan {
                if scan.summary() != summary {
                    return None;
                }
                let projection = serde_json::to_vec(scan).ok()?;
                tx.execute(INSERT_SCAN, &[&n, &projection]).await.ok()?;
                let row = tx.query_one(READ_SCAN, &[&n]).await.ok()?;
                if row.try_get::<_, &[u8]>(0).ok()? != projection
                    || row.try_get::<_, &[u8]>(1).ok()? != bytes
                {
                    return None;
                }
            }
            Some(())
        })
    }
}

impl LineageStore for Broker<'_> {
    type Error = ();

    fn put_lineage(&mut self, run: &RunId, lineage: &ScanLineage) -> Result<(), ()> {
        let scan = lineage.scan();
        self.put(run, scan.summary(), Some(scan)).ok_or(())?;
        let id = number(run).ok_or(())?;
        let declarations = serde_json::to_vec(lineage.references()).map_err(|_| ())?;
        self.rt
            .block_on(async {
                let tx = &self.tx;
                tx.execute(INSERT_LINEAGE, &[&id, &declarations])
                    .await
                    .ok()?;
                let row = tx.query_one(READ_LINEAGE, &[&id]).await.ok()?;
                (row.try_get::<_, &[u8]>(2).ok()? == declarations
                    && &scan_from_row(&row).ok()? == scan)
                    .then_some(())
            })
            .ok_or(())
    }

    fn read_lineage(&mut self, run: &RunId) -> Result<Option<ScanLineage>, ()> {
        let id = number(run).ok_or(())?;
        let row = self
            .rt
            .block_on(self.tx.query_opt(READ_LINEAGE, &[&id]))
            .map_err(|_| ())?;
        row.as_ref().map(lineage_from_row).transpose()
    }
}

fn lineage_from_row(row: &Row) -> Result<ScanLineage, ()> {
    ScanLineage::from_stored_reference_bytes(scan_from_row(row)?, row.try_get(2).map_err(|_| ())?)
        .ok_or(())
}

impl Broker<'_> {
    fn put_report(&self, sql: &ReportSql, run: &RunId, bytes: Vec<u8>) -> Result<(), ()> {
        let id = number(run).ok_or(())?;
        self.rt.block_on(async {
            self.tx
                .execute(sql.insert, &[&id, &bytes])
                .await
                .map_err(|_| ())?;
            let row = self.tx.query_one(sql.read, &[&id]).await.map_err(|_| ())?;
            (row.try_get::<_, &[u8]>(0).map_err(|_| ())? == bytes)
                .then_some(())
                .ok_or(())
        })
    }

    fn read_report<T>(
        &self,
        sql: &ReportSql,
        run: &RunId,
        decode: fn(&[u8]) -> Option<T>,
    ) -> Result<Option<T>, ()> {
        let id = number(run).ok_or(())?;
        let row = self
            .rt
            .block_on(self.tx.query_opt(sql.read, &[&id]))
            .map_err(|_| ())?;
        row.map(|row| decode(row.try_get(0).map_err(|_| ())?).ok_or(()))
            .transpose()
    }

    fn report_window<T>(
        &self,
        sql: &ReportSql,
        after: Option<&RunId>,
        page_size: usize,
        summarize: fn(&RunId, &[u8]) -> Option<T>,
    ) -> Result<Vec<T>, ()> {
        let mut last = match after {
            Some(run) => number(run).ok_or(())?,
            None => 0,
        };
        let limit = (page_size + 1) as i64;
        let rows = self
            .rt
            .block_on(self.tx.query(sql.list, &[&last, &limit]))
            .map_err(|_| ())?;
        if rows.len() > page_size + 1 {
            return Err(());
        }
        let mut window = Vec::with_capacity(rows.len());
        for row in rows {
            let id = row.try_get::<_, i64>(0).map_err(|_| ())?;
            if id <= last {
                return Err(());
            }
            let run = RunId::parse(&u32::try_from(id).map_err(|_| ())?.to_string()).ok_or(())?;
            let summary = summarize(&run, row.try_get(1).map_err(|_| ())?).ok_or(())?;
            window.push(summary);
            last = id;
        }
        Ok(window)
    }
}

impl format_lineage::Store for Broker<'_> {
    type Error = ();

    fn put_format_lineage(&mut self, run: &RunId, lineage: &FormatLineage) -> Result<(), ()> {
        if self.read_format(run)?.as_ref() != Some(lineage.format()) {
            return Err(());
        }
        let id = number(run).ok_or(())?;
        let bytes = lineage.encode().ok_or(())?;
        self.rt
            .block_on(self.tx.execute(INSERT_FORMAT_LINEAGE, &[&id, &bytes]))
            .map_err(|_| ())?;
        (self.read_format_lineage(run)?.as_ref() == Some(lineage))
            .then_some(())
            .ok_or(())
    }

    fn read_format_lineage(&mut self, run: &RunId) -> Result<Option<FormatLineage>, ()> {
        let id = number(run).ok_or(())?;
        let row = self
            .rt
            .block_on(self.tx.query_opt(READ_FORMAT_LINEAGE, &[&id]))
            .map_err(|_| ())?;
        row.map(|row| checked_format_lineage(&row, 0).ok_or(()))
            .transpose()
    }
}

fn checked_format_lineage(row: &Row, column: usize) -> Option<FormatLineage> {
    let lineage = FormatLineage::decode_stored(row.try_get(column).ok()?)?;
    let base: &[u8] = row.try_get(column + 1).ok()?;
    (lineage.format().encode()?.as_slice() == base).then_some(lineage)
}

impl FormatStore for Broker<'_> {
    type Error = ();

    fn put_format(&mut self, run: &RunId, snapshot: &FormatSnapshot) -> Result<(), ()> {
        self.put_report(&FORMAT_SQL, run, snapshot.encode().ok_or(())?)
    }

    fn read_format(&mut self, run: &RunId) -> Result<Option<FormatSnapshot>, ()> {
        self.read_report(&FORMAT_SQL, run, FormatSnapshot::decode_stored)
    }

    fn list_formats(&mut self, after: Option<&RunId>) -> Result<FormatPage, ()> {
        FormatPage::from_window(self.report_window(
            &FORMAT_SQL,
            after,
            FORMAT_PAGE_SIZE,
            FormatSnapshot::stored_summary,
        )?)
        .ok_or(())
    }
}

impl ReuseStore for Broker<'_> {
    type Error = ();

    fn put_reuse(&mut self, run: &RunId, snapshot: &ReuseSnapshot) -> Result<(), ()> {
        self.put_report(&REUSE_SQL, run, snapshot.encode().ok_or(())?)
    }

    fn read_reuse(&mut self, run: &RunId) -> Result<Option<ReuseSnapshot>, ()> {
        self.read_report(&REUSE_SQL, run, ReuseSnapshot::decode_stored)
    }

    fn list_reuse(&mut self, after: Option<&RunId>) -> Result<ReusePage, ()> {
        ReusePage::from_window(self.report_window(
            &REUSE_SQL,
            after,
            REUSE_PAGE_SIZE,
            ReuseSnapshot::stored_summary,
        )?)
        .ok_or(())
    }
}

impl reuse_review_store::Store for Broker<'_> {
    type Error = ();

    fn put_reuse_review(&mut self, run: &RunId, review: &reuse_review::Review) -> Result<(), ()> {
        self.put_report(&REUSE_REVIEW_SQL, run, review.encode().ok_or(())?)
    }

    fn read_reuse_review(&self, run: &RunId) -> Result<Option<reuse_review::Review>, ()> {
        self.read_report(&REUSE_REVIEW_SQL, run, reuse_review::Review::decode_stored)
    }

    fn list_reuse_reviews(&self, after: Option<&RunId>) -> Result<reuse_review_store::Page, ()> {
        reuse_review_store::Page::from_window(self.report_window(
            &REUSE_REVIEW_SQL,
            after,
            reuse_review_store::PAGE_SIZE,
            reuse_review::Review::stored_summary,
        )?)
        .ok_or(())
    }
}

impl OpenPgpStore for Broker<'_> {
    type Error = ();

    fn put_openpgp(&mut self, run: &RunId, snapshot: &OpenPgpSnapshot) -> Result<(), ()> {
        self.put_report(&OPENPGP_SQL, run, snapshot.encode().ok_or(())?)
    }

    fn read_openpgp(&mut self, run: &RunId) -> Result<Option<OpenPgpSnapshot>, ()> {
        self.read_report(&OPENPGP_SQL, run, OpenPgpSnapshot::decode_stored)
    }

    fn list_openpgp(&mut self, after: Option<&RunId>) -> Result<OpenPgpPage, ()> {
        OpenPgpPage::from_window(self.report_window(
            &OPENPGP_SQL,
            after,
            OPENPGP_PAGE_SIZE,
            OpenPgpSnapshot::stored_summary,
        )?)
        .ok_or(())
    }
}

impl SshStore for Broker<'_> {
    type Error = ();

    fn put_ssh(&mut self, run: &RunId, snapshot: &SshSnapshot) -> Result<(), ()> {
        self.put_report(&SSH_SQL, run, snapshot.encode().ok_or(())?)
    }

    fn read_ssh(&mut self, run: &RunId) -> Result<Option<SshSnapshot>, ()> {
        self.read_report(&SSH_SQL, run, SshSnapshot::decode_stored)
    }

    fn list_ssh(&mut self, after: Option<&RunId>) -> Result<SshPage, ()> {
        SshPage::from_window(self.report_window(
            &SSH_SQL,
            after,
            SSH_PAGE_SIZE,
            SshSnapshot::stored_summary,
        )?)
        .ok_or(())
    }
}

impl x509_comparison::Store for Broker<'_> {
    type Error = ();

    fn put_x509_comparison(
        &mut self,
        run: &RunId,
        snapshot: &x509_comparison::Comparison,
    ) -> Result<(), ()> {
        self.put_report(&X509_COMPARISON_SQL, run, snapshot.encode().ok_or(())?)
    }

    fn read_x509_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<x509_comparison::Comparison>, ()> {
        self.read_report(
            &X509_COMPARISON_SQL,
            run,
            x509_comparison::Comparison::decode_stored,
        )
    }

    fn list_x509_comparisons(
        &mut self,
        after: Option<&RunId>,
    ) -> Result<x509_comparison::Page, ()> {
        x509_comparison::Page::from_window(self.report_window(
            &X509_COMPARISON_SQL,
            after,
            x509_comparison::PAGE_SIZE,
            x509_comparison::Comparison::stored_summary,
        )?)
        .ok_or(())
    }
}

impl X509Store for Broker<'_> {
    type Error = ();

    fn put_x509(&mut self, run: &RunId, snapshot: &X509Snapshot) -> Result<(), ()> {
        self.put_report(&X509_SQL, run, snapshot.encode().ok_or(())?)
    }

    fn read_x509(&mut self, run: &RunId) -> Result<Option<X509Snapshot>, ()> {
        self.read_report(&X509_SQL, run, X509Snapshot::decode_stored)
    }

    fn list_x509(&mut self, after: Option<&RunId>) -> Result<X509Page, ()> {
        X509Page::from_window(self.report_window(
            &X509_SQL,
            after,
            X509_PAGE_SIZE,
            X509Snapshot::stored_summary,
        )?)
        .ok_or(())
    }
}

impl KeepassStore for Broker<'_> {
    type Error = ();

    fn put_keepass(&mut self, run: &RunId, snapshot: &KeepassSnapshot) -> Result<(), ()> {
        self.put_report(&KEEPASS_SQL, run, snapshot.encode().ok_or(())?)
    }

    fn read_keepass(&mut self, run: &RunId) -> Result<Option<KeepassSnapshot>, ()> {
        self.read_report(&KEEPASS_SQL, run, KeepassSnapshot::decode_stored)
    }

    fn list_keepass(&mut self, after: Option<&RunId>) -> Result<KeepassPage, ()> {
        KeepassPage::from_window(self.report_window(
            &KEEPASS_SQL,
            after,
            KEEPASS_PAGE_SIZE,
            KeepassSnapshot::stored_summary,
        )?)
        .ok_or(())
    }
}

impl KeepassComparisonStore for Broker<'_> {
    type Error = ();

    fn put_keepass_comparison(
        &mut self,
        run: &RunId,
        comparison: &KeepassComparison,
    ) -> Result<(), ()> {
        self.put_report(&KEEPASS_COMPARISON_SQL, run, comparison.encode().ok_or(())?)
    }

    fn read_keepass_comparison(&mut self, run: &RunId) -> Result<Option<KeepassComparison>, ()> {
        self.read_report(
            &KEEPASS_COMPARISON_SQL,
            run,
            KeepassComparison::decode_stored,
        )
    }

    fn list_keepass_comparisons(
        &mut self,
        after: Option<&RunId>,
    ) -> Result<KeepassComparisonPage, ()> {
        KeepassComparisonPage::from_window(self.report_window(
            &KEEPASS_COMPARISON_SQL,
            after,
            KEEPASS_PAGE_SIZE,
            KeepassComparison::stored_summary,
        )?)
        .ok_or(())
    }
}

impl kubernetes::Store for Broker<'_> {
    type Error = ();

    fn put_kubernetes(&mut self, run: &RunId, snapshot: &KubernetesSnapshot) -> Result<(), ()> {
        self.put_report(&KUBERNETES_SQL, run, snapshot.encode().ok_or(())?)
    }

    fn read_kubernetes(&self, run: &RunId) -> Result<Option<KubernetesSnapshot>, ()> {
        self.read_report(&KUBERNETES_SQL, run, KubernetesSnapshot::decode_stored)
    }

    fn list_kubernetes(&self, after: Option<&RunId>) -> Result<kubernetes::Page, ()> {
        kubernetes::Page::from_window(self.report_window(
            &KUBERNETES_SQL,
            after,
            kubernetes::PAGE_SIZE,
            KubernetesSnapshot::stored_summary,
        )?)
        .ok_or(())
    }
}

impl format_comparison::Store for Broker<'_> {
    type Error = ();

    fn put_format_comparison(
        &mut self,
        run: &RunId,
        pair: &format_comparison::ComparisonSnapshot,
    ) -> Result<(), ()> {
        self.put_report(&FORMAT_COMPARISON_SQL, run, pair.encode().ok_or(())?)
    }

    fn read_format_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<format_comparison::ComparisonSnapshot>, ()> {
        self.read_report(
            &FORMAT_COMPARISON_SQL,
            run,
            format_comparison::ComparisonSnapshot::decode_stored,
        )
    }

    fn list_format_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<format_comparison::Page, ()> {
        format_comparison::Page::from_window(self.report_window(
            &FORMAT_COMPARISON_SQL,
            after,
            FORMAT_PAGE_SIZE,
            format_comparison::ComparisonSnapshot::stored_summary,
        )?)
        .ok_or(())
    }
}

impl systemd_comparison::Store for Broker<'_> {
    type Error = ();

    fn put_systemd_comparison(
        &mut self,
        run: &RunId,
        pair: &systemd_comparison::Comparison,
    ) -> Result<(), ()> {
        self.put_report(&SYSTEMD_COMPARISON_SQL, run, pair.encode().ok_or(())?)
    }

    fn read_systemd_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<systemd_comparison::Comparison>, ()> {
        self.read_report(
            &SYSTEMD_COMPARISON_SQL,
            run,
            systemd_comparison::Comparison::decode_stored,
        )
    }

    fn list_systemd_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<systemd_comparison::Page, ()> {
        systemd_comparison::Page::from_window(self.report_window(
            &SYSTEMD_COMPARISON_SQL,
            after,
            systemd_comparison::PAGE_SIZE,
            systemd_comparison::Comparison::stored_summary,
        )?)
        .ok_or(())
    }
}

impl compose_comparison::Store for Broker<'_> {
    type Error = ();

    fn put_compose_comparison(
        &mut self,
        run: &RunId,
        pair: &compose_comparison::Comparison,
    ) -> Result<(), ()> {
        self.put_report(&COMPOSE_COMPARISON_SQL, run, pair.encode().ok_or(())?)
    }

    fn read_compose_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<compose_comparison::Comparison>, ()> {
        self.read_report(
            &COMPOSE_COMPARISON_SQL,
            run,
            compose_comparison::Comparison::decode_stored,
        )
    }

    fn list_compose_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<compose_comparison::Page, ()> {
        compose_comparison::Page::from_window(self.report_window(
            &COMPOSE_COMPARISON_SQL,
            after,
            compose_comparison::PAGE_SIZE,
            compose_comparison::Comparison::stored_summary,
        )?)
        .ok_or(())
    }
}

impl networkmanager_comparison::Store for Broker<'_> {
    type Error = ();

    fn put_networkmanager_comparison(
        &mut self,
        run: &RunId,
        pair: &networkmanager_comparison::Comparison,
    ) -> Result<(), ()> {
        self.put_report(
            &NETWORKMANAGER_COMPARISON_SQL,
            run,
            pair.encode().ok_or(())?,
        )
    }

    fn read_networkmanager_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<networkmanager_comparison::Comparison>, ()> {
        self.read_report(
            &NETWORKMANAGER_COMPARISON_SQL,
            run,
            networkmanager_comparison::Comparison::decode_stored,
        )
    }

    fn list_networkmanager_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<networkmanager_comparison::Page, ()> {
        networkmanager_comparison::Page::from_window(self.report_window(
            &NETWORKMANAGER_COMPARISON_SQL,
            after,
            networkmanager_comparison::PAGE_SIZE,
            networkmanager_comparison::Comparison::stored_summary,
        )?)
        .ok_or(())
    }
}

impl kube_comparison::Store for Broker<'_> {
    type Error = ();

    fn put_kubernetes_comparison(
        &mut self,
        run: &RunId,
        value: &kube_comparison::Comparison,
    ) -> Result<(), ()> {
        self.put_report(&KUBERNETES_COMPARISON_SQL, run, value.encode().ok_or(())?)
    }

    fn read_kubernetes_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<kube_comparison::Comparison>, ()> {
        self.read_report(
            &KUBERNETES_COMPARISON_SQL,
            run,
            kube_comparison::Comparison::decode_stored,
        )
    }

    fn list_kubernetes_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<kube_comparison::Page, ()> {
        kube_comparison::Page::from_window(self.report_window(
            &KUBERNETES_COMPARISON_SQL,
            after,
            kubernetes::PAGE_SIZE,
            kube_comparison::Comparison::stored_summary,
        )?)
        .ok_or(())
    }
}

fn sealed() -> bool {
    // Probes never contact a destination. Require the second filter to deny
    // file access and new sockets before reading any application data.
    if std::fs::File::open(".")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::EPERM)
    {
        return false;
    }
    for family in [libc::AF_INET, libc::AF_INET6, libc::AF_UNIX] {
        // SAFETY: socket creation takes three integer arguments.
        let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            return false;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return false;
        }
    }
    true
}

pub fn run() -> Option<serde_json::Value> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next()?;
    #[cfg(feature = "private-tcp-preview")]
    if command == "private-tcp" {
        return private::run(args);
    }
    let dir = PathBuf::from(args.next()?);
    let port = args.next()?.to_str()?.parse::<u16>().ok()?;
    let database = args.next()?.into_string().ok()?;
    let mut config = ds_pg_store::session_config(&database)?;
    config.ssl_mode(SslMode::Disable);
    let request = Request::parse(command.to_str()?, args.next().as_deref())?;
    if args.next().is_some() {
        return None;
    }
    if matches!(
        request,
        Request::GetKubernetes(_)
            | Request::GetKubernetesComparison(_)
            | Request::GetFormatComparison(_)
            | Request::GetSystemdComparison(_)
            | Request::GetComposeComparison(_)
            | Request::GetNetworkManagerComparison(_)
            | Request::GetFormatLineage(_)
            | Request::GetFormatLineageSource(_)
            | Request::CaptureLineageSnapshot(_)
            | Request::WorkloadReceiptPage
            | Request::CompareCaptureLineage
            | Request::GetCaptureLineageComparison(_)
            | Request::GetAwsProfileComparison(_)
            | Request::ReviewNpmWorkloads(_)
            | Request::ReviewKubeconfigWorkloads(_)
            | Request::ReviewMavenWorkloads(_)
            | Request::ReviewPipTlsWorkloads(_)
            | Request::ReviewNginxProxyTlsWorkloads(_)
            | Request::ReviewAwsProfileWorkloads(_)
            | Request::ReviewGradleWorkloads(_)
            | Request::ReviewCargoRegistryWorkloads(_)
            | Request::ReviewGitCredentialWorkloads(_)
            | Request::ReviewOpenVpnWorkloads(_)
            | Request::ReviewNetworkManagerWorkloads(_)
            | Request::ReviewComposeWorkloads(_)
            | Request::ReviewAnsibleVaultWorkloads(_)
            | Request::ReviewSshConfigWorkloads(_)
            | Request::ReviewApacheAuthWorkloads(_)
            | Request::ReviewGoogleExternalAccountWorkloads(_)
            | Request::CompareGoogleExternalAccountWorkloads
            | Request::ReviewSystemdWorkloads(_)
            | Request::CaptureFormatImpact(_)
            | Request::CaptureFormatImpactSet
            | Request::CaptureFormatCoverage
            | Request::CompareCaptureFormatImpact
            | Request::GetCaptureImpactComparison(_)
            | Request::ReplayCaptureImpactComparison(_)
            | Request::ExportOccurrenceFormats(_)
            | Request::OccurrenceFormatHistory(_)
            | Request::CompareOccurrenceFormats
            | Request::ReviewFileObjectHistory
            | Request::ReviewOccurrenceFormats(_)
            | Request::GetIdentityComparison(_)
            | Request::GetX509Comparison(_)
            | Request::ReviewX509Workloads(_)
            | Request::ReviewJavaTlsWorkloads(_)
            | Request::ReviewPostgresTlsCertificates(_)
            | Request::ReviewApacheTlsCertificate(_)
            | Request::CompareApacheTlsCertificates
            | Request::GetApacheTlsComparison(_)
            | Request::GetX509RequestComparison(_)
            | Request::GetBoundKubernetes(_)
            | Request::GetBoundKubernetesComparison(_)
            | Request::ReviewSystemdCertificates(_)
            | Request::ReviewNginxTlsCertificates(_)
            | Request::ReviewNginxTrustBundle(_)
            | Request::ReviewNginxCrls(_)
            | Request::ReviewApacheCrls(_)
            | Request::CompareNginxTlsCertificates
            | Request::GetNginxTlsComparison(_)
            | Request::GetPostgresClientComparison(_)
            | Request::ReviewOpenPgpWorkloads(_)
            | Request::ReviewGnuPgKeyrings(_)
            | Request::CompareGnuPgKeyrings(_)
            | Request::GetGnuPgKeyringComparison(_)
            | Request::GetGnuPgOwnertrust(_)
            | Request::GetGnuPgOwnertrustComparison(_)
            | Request::ReviewSshWorkloads(_)
            | Request::ReviewSshConfiguration(..)
            | Request::CompareSshConfiguration(..)
            | Request::ReviewKeepassWorkloads(_)
            | Request::GetKeepassWorkloadComparison(_)
            | Request::ReplayKeepassWorkloadComparison(_)
            | Request::GetPipTlsWorkloadComparison(_)
            | Request::GetGradleWorkloadComparison(_)
            | Request::ReplayGradleWorkloadComparison(_)
            | Request::GetCargoRegistryWorkloadComparison(_)
            | Request::GetJavaTlsWorkloadComparison(_)
            | Request::ReplayJavaTlsWorkloadComparison(_)
            | Request::GetOpenPgpWorkloadComparison(_)
            | Request::IdentityAt
            | Request::IdentityEvents
            | Request::IdentityAssetHistory
            | Request::IdentityJournal
            | Request::IdentityAssetTimeline
            | Request::IdentityOccurrenceSnapshot
            | Request::IdentityOccurrenceComparison
            | Request::IdentitySnapshot
            | Request::IdentityComparisonSnapshot
            | Request::CompareIdentities
            | Request::ReuseReview(_)
            | Request::GetReuseSource(_)
            | Request::ReviewRecordedReuse(_)
            | Request::GetReuseReview(_)
            | Request::GetMoveReview(_)
    ) {
        ds_isolation::require_snapshot_output().ok()?;
    }
    let input = ds_isolation::PostgresInput::check(request.input_limit()).ok()?;
    let pinned = ds_isolation::pin_postgres_endpoint(&dir, port).ok()?;
    let stream = UnixStream::connect(format!("/proc/self/fd/{}", pinned.as_raw_fd())).ok()?;
    drop(pinned);
    stream.set_nonblocking(true).ok()?;
    let rt = runtime()?;
    let socket = {
        let _entered = rt.enter();
        tokio::net::UnixStream::from_std(stream).ok()?
    };
    // SAFETY: geteuid has no arguments.
    if socket.peer_cred().ok()?.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    let input = input.seal().ok()?;
    if !sealed() {
        return None;
    }
    execute(&rt, request, input.read()?, || {
        connect(&rt, socket, &database, config)
    })
}

fn runtime() -> Option<Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .ok()
}

fn execute(
    rt: &Runtime,
    request: Request,
    input: impl AsRef<[u8]>,
    connect: impl FnOnce() -> Option<Client>,
) -> Option<serde_json::Value> {
    let bytes = input.as_ref();
    let record = if matches!(request, Request::PutScan(_)) {
        Some(Snapshot::decode(bytes)?)
    } else {
        None
    };
    let summary = if matches!(request, Request::PutCoverage(_)) {
        Some(Summary::decode(bytes)?)
    } else {
        None
    };
    let lineage = if matches!(
        request,
        Request::PutLineage(_) | Request::PutLineageWithReceipt(_)
    ) {
        Some(ScanLineage::decode(bytes)?)
    } else {
        None
    };
    let capture_lineage_request = if matches!(request, Request::CaptureLineageSnapshot(_)) {
        Some(capture_lineage::Request::decode(bytes)?)
    } else {
        None
    };
    let receipt_page = if matches!(request, Request::WorkloadReceiptPage) {
        Some(scan_lineage::receipt_page::Query::decode(bytes)?)
    } else {
        None
    };
    let lineage_comparison = if matches!(
        request,
        Request::CompareCaptureLineage | Request::SaveCaptureLineageComparison(_)
    ) {
        let query = capture_lineage_comparison::Request::decode(bytes)?;
        for run in query.runs() {
            number(run)?;
        }
        Some(query)
    } else {
        None
    };
    let aws_comparison = if matches!(request, Request::SaveAwsProfileComparison(_)) {
        let query = aws_profile_archive::Request::decode(bytes)?;
        for run in query.runs() {
            number(run)?;
        }
        Some(query)
    } else {
        None
    };
    let format = if matches!(request, Request::PutFormat(_)) {
        Some(FormatSnapshot::decode(bytes)?)
    } else {
        None
    };
    let format_lineage = if matches!(request, Request::PutFormatLineage(_)) {
        Some(FormatLineage::decode(bytes)?)
    } else {
        None
    };
    let format_lineage_source = if matches!(request, Request::PutFormatLineageSource(_)) {
        Some(format_lineage_transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let format_workload_review = if matches!(
        request,
        Request::ReviewNpmWorkloads(_)
            | Request::ReviewKubeconfigWorkloads(_)
            | Request::ReviewMavenWorkloads(_)
            | Request::ReviewPipTlsWorkloads(_)
            | Request::ReviewNginxProxyTlsWorkloads(_)
            | Request::ReviewAwsProfileWorkloads(_)
            | Request::ReviewGradleWorkloads(_)
            | Request::ReviewCargoRegistryWorkloads(_)
            | Request::ReviewGitCredentialWorkloads(_)
            | Request::ReviewOpenVpnWorkloads(_)
            | Request::ReviewNetworkManagerWorkloads(_)
            | Request::ReviewComposeWorkloads(_)
            | Request::ReviewAnsibleVaultWorkloads(_)
            | Request::ReviewSshConfigWorkloads(_)
            | Request::ReviewApacheAuthWorkloads(_)
            | Request::ReviewGoogleExternalAccountWorkloads(_)
            | Request::ReviewSystemdWorkloads(_)
    ) {
        Some(file_workloads::ReviewRequest::decode(bytes)?)
    } else {
        None
    };
    let occurrence_formats = if matches!(request, Request::PutOccurrenceFormats(_)) {
        Some(transfer::Batch::decode(bytes)?)
    } else {
        None
    };
    let occurrence_page = if matches!(request, Request::PutOccurrenceFormatPage(_)) {
        Some(transfer::archive::Page::decode(bytes)?)
    } else {
        None
    };
    let google_comparison = if matches!(request, Request::CompareGoogleExternalAccountWorkloads) {
        let comparison = google_workload_comparison::CatalogRequest::decode(bytes)?;
        for report in comparison.reports() {
            number(report)?;
        }
        Some(comparison)
    } else {
        None
    };
    let occurrence_export = if matches!(request, Request::ExportOccurrenceFormats(_)) {
        Some(transfer::history::ExportRequest::decode(bytes)?)
    } else {
        None
    };
    let occurrence_history = if matches!(request, Request::OccurrenceFormatHistory(_)) {
        Some(transfer::history::HistoryRequest::decode(bytes)?)
    } else {
        None
    };
    let paired_occurrence_formats = if matches!(request, Request::CompareOccurrenceFormats) {
        let query = transfer::paired::Query::decode(bytes)?;
        for run in query.runs() {
            number(run)?;
        }
        Some(query)
    } else {
        None
    };
    let file_history = if matches!(request, Request::ReviewFileObjectHistory) {
        Some(ds_domain::file_objects::history::transfer::Request::decode(
            bytes,
        )?)
    } else {
        None
    };
    let occurrence_eligibility = if matches!(request, Request::PutOccurrenceEligibility(_)) {
        Some(transfer::Eligibility::decode(bytes)?)
    } else {
        None
    };
    let occurrence_review = if matches!(request, Request::ReviewOccurrenceFormats(_)) {
        Some(transfer::ReviewRequest::decode(bytes)?)
    } else {
        None
    };
    let coverage = if matches!(request, Request::CaptureFormatCoverage) {
        let query = capture_coverage::Request::decode(bytes)?;
        for run in &query.runs {
            number(run)?;
        }
        Some(query)
    } else {
        None
    };
    let capture_impact = if matches!(request, Request::CaptureFormatImpact(_)) {
        Some(transfer::ImpactRequest::decode(bytes)?)
    } else {
        None
    };
    let impact_set = if matches!(request, Request::CaptureFormatImpactSet) {
        let query = capture_impact_set::Request::decode(bytes)?;
        for run in &query.runs {
            number(run)?;
        }
        Some(query)
    } else {
        None
    };
    let impact_comparison = if matches!(
        request,
        Request::CompareCaptureFormatImpact | Request::SaveCaptureImpactComparison(_)
    ) {
        let query = capture_impact_comparison::Request::decode(bytes)?;
        number(&query.earlier.0)?;
        number(&query.later.0)?;
        Some(query)
    } else {
        None
    };
    let impact_archive = if matches!(request, Request::PutCaptureImpactComparison(_)) {
        Some(capture_impact_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let format_comparison = if matches!(request, Request::PutFormatComparison(_)) {
        Some(format_comparison::ComparisonSnapshot::decode(bytes)?)
    } else {
        None
    };
    let systemd_comparison = if matches!(request, Request::PutSystemdComparison(_)) {
        Some(systemd_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let compose_comparison = if matches!(request, Request::PutComposeComparison(_)) {
        Some(compose_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let networkmanager_comparison = if matches!(request, Request::PutNetworkManagerComparison(_)) {
        Some(networkmanager_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let identity_comparison = if matches!(request, Request::PutIdentityComparison(_)) {
        Some(identity_store::StoredComparison::decode(bytes)?)
    } else {
        None
    };
    let workload_object_source = if matches!(request, Request::PutWorkloadObjectSource) {
        Some(workload_source::Source::decode(bytes)?)
    } else {
        None
    };
    let identity_event = if matches!(request, Request::PutIdentityEvent) {
        Some(journal::Event::decode(bytes)?)
    } else {
        None
    };
    let format_event = if matches!(request, Request::DeclareIdentityFormat) {
        Some(identity_formats_wire::Command::decode(bytes)?)
    } else {
        None
    };
    let decision = if matches!(request, Request::IdentityAt) {
        Some(journal::DecisionQuery::decode(bytes)?)
    } else {
        None
    };
    let history = if matches!(request, Request::IdentityEvents) {
        Some(journal::HistoryQuery::decode(bytes)?)
    } else {
        None
    };
    let asset_history = if matches!(request, Request::IdentityAssetHistory) {
        Some(asset_history::Query::decode(bytes)?)
    } else {
        None
    };
    let audit = if matches!(request, Request::IdentityJournal) {
        Some(audit::Query::decode(bytes)?)
    } else {
        None
    };
    let asset_timeline = if matches!(request, Request::IdentityAssetTimeline) {
        Some(asset_timeline::Query::decode(bytes)?)
    } else {
        None
    };
    let occurrence_query = if matches!(request, Request::IdentityOccurrenceSnapshot) {
        Some(occurrence_snapshot::Query::decode(bytes)?)
    } else {
        None
    };
    let occurrence_comparison = if matches!(request, Request::IdentityOccurrenceComparison) {
        Some(occurrence_comparison::Query::decode(bytes)?)
    } else {
        None
    };
    let identity_query = if matches!(request, Request::IdentitySnapshot) {
        Some(journal::Query::decode(bytes)?)
    } else {
        None
    };
    let (comparison_query, workload_reviews) =
        if matches!(request, Request::IdentityComparisonSnapshot) {
            let (query, reviews) = workload_source::decode_comparison(bytes)?;
            (Some(query), reviews)
        } else {
            (None, Vec::new())
        };
    let capture_comparison = if matches!(request, Request::CompareIdentities) {
        Some(journal::capture_comparison::Query::decode(bytes)?)
    } else {
        None
    };
    let reuse = if matches!(request, Request::PutReuse(_)) {
        Some(ReuseSnapshot::decode(bytes)?)
    } else {
        None
    };
    let reuse_review = if matches!(request, Request::ReuseReview(_)) {
        Some(reuse_review::Request::decode(bytes)?)
    } else {
        None
    };
    let reuse_source = if matches!(request, Request::PutReuseSource(_)) {
        Some(reuse_transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let recorded_reuse_review = if matches!(request, Request::ReviewRecordedReuse(_)) {
        Some(reuse_transfer::ReviewRequest::decode(bytes)?)
    } else {
        None
    };
    let archived_reuse_review = if matches!(request, Request::PutReuseReview(_)) {
        Some(reuse_review::Review::decode(bytes)?)
    } else {
        None
    };
    let openpgp = if matches!(request, Request::PutOpenPgp(_)) {
        Some(OpenPgpSnapshot::decode(bytes)?)
    } else {
        None
    };
    let openpgp_source = if matches!(request, Request::PutOpenPgpSource(_)) {
        Some(openpgp_transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let openpgp_pair_source = if matches!(request, Request::PutOpenPgpPairSource(_)) {
        Some(openpgp_transfer::PairSource::decode(bytes)?)
    } else {
        None
    };
    let openpgp_workload_review = if matches!(request, Request::ReviewOpenPgpWorkloads(_)) {
        Some(openpgp_transfer::ReviewRequest::decode(bytes)?)
    } else {
        None
    };
    let gnupg_keyrings = if matches!(request, Request::ReviewGnuPgKeyrings(_)) {
        let request = gnupg::Request::decode(bytes)?;
        Some(RunId::parse(&request.inventory_run.to_string())?)
    } else {
        None
    };
    let gnupg_keyring_comparison = if let Request::CompareGnuPgKeyrings(earlier) = &request {
        let comparison = gnupg::comparison::CompareRequest::decode(bytes)?;
        if number(earlier)? == i64::from(comparison.later_configuration_run) {
            return None;
        }
        Some(comparison)
    } else {
        None
    };
    let gnupg_archive_request = if matches!(request, Request::SaveGnuPgKeyringComparison(_)) {
        let archive = gnupg_archive::Request::decode(bytes)?;
        if archive.runs().into_iter().any(|id| number(id).is_none()) {
            return None;
        }
        Some(archive)
    } else {
        None
    };
    let ownertrust_source = if matches!(request, Request::PutGnuPgOwnertrust(_)) {
        Some(ownertrust_transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let ownertrust_comparison = if matches!(request, Request::PutGnuPgOwnertrustComparison(_)) {
        Some(ownertrust_comparison_transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let move_review = if matches!(request, Request::PutMoveReview(_)) {
        Some(move_review::Review::decode(bytes)?)
    } else {
        None
    };
    let keepass_workload_comparison = if matches!(request, Request::PutKeepassWorkloadComparison(_))
    {
        Some(keepass_workload_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let keepass_replay = if matches!(request, Request::ReplayKeepassWorkloadComparison(_)) {
        let replay = keepass_workload_comparison::storage::ReplayRequest::decode(bytes)?;
        number(&replay.inventory_comparison)?;
        for inventory in replay.inventories() {
            number(inventory)?;
        }
        Some(replay)
    } else {
        None
    };
    let pip_tls_workload_comparison = if matches!(request, Request::PutPipTlsWorkloadComparison(_))
    {
        Some(pip_tls_workload_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let gradle_workload_comparison = if matches!(request, Request::PutGradleWorkloadComparison(_)) {
        Some(gradle_workload_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let gradle_replay = if matches!(request, Request::ReplayGradleWorkloadComparison(_)) {
        let replay = gradle_workload_comparison::storage::ReplayRequest::decode(bytes)?;
        for report in replay.reports() {
            number(report)?;
        }
        Some(replay)
    } else {
        None
    };
    let cargo_registry_comparison =
        if matches!(request, Request::PutCargoRegistryWorkloadComparison(_)) {
            let archive = cargo_registry_archive::Archive::from_records(bytes)?;
            for report in archive.sources.reports() {
                number(report)?;
            }
            Some(archive)
        } else {
            None
        };
    let java_tls_workload_comparison =
        if matches!(request, Request::PutJavaTlsWorkloadComparison(_)) {
            Some(java_tls_workload_comparison::Comparison::decode(bytes)?)
        } else {
            None
        };
    let java_tls_replay = if matches!(request, Request::ReplayJavaTlsWorkloadComparison(_)) {
        let replay = java_tls_workload_comparison::storage::ReplayRequest::decode(bytes)?;
        number(&replay.certificates)?;
        for inventory in replay.inventories() {
            number(inventory)?;
        }
        Some(replay)
    } else {
        None
    };
    let openpgp_workload_comparison = if matches!(request, Request::PutOpenPgpWorkloadComparison(_))
    {
        Some(openpgp_workload_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let ssh = if matches!(request, Request::PutSsh(_)) {
        Some(SshSnapshot::decode(bytes)?)
    } else {
        None
    };
    let ssh_source = if matches!(request, Request::PutSshSource(_)) {
        Some(ssh_workload_wire::transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let ssh_pair_source = if matches!(request, Request::PutSshPairSource(_)) {
        Some(ssh_workload_wire::transfer::PairSource::decode(bytes)?)
    } else {
        None
    };
    let ssh_review = if matches!(request, Request::ReviewSshWorkloads(_)) {
        Some(ssh_workload_wire::ReviewRequest::decode(bytes)?)
    } else {
        None
    };
    let ssh_config_inventory = if matches!(request, Request::ReviewSshConfiguration(..)) {
        let inventory = ssh_configuration::ReviewRequest::decode(bytes)?.inventory_run;
        Some(RunId::parse(&inventory.to_string())?)
    } else {
        None
    };
    let ssh_config_comparison = if matches!(request, Request::CompareSshConfiguration(..)) {
        Some(ssh_configuration_comparison::CompareRequest::decode(bytes)?)
    } else {
        None
    };
    let x509 = if matches!(request, Request::PutX509(_)) {
        Some(X509Snapshot::decode(bytes)?)
    } else {
        None
    };
    let x509_source = if matches!(request, Request::PutX509Source(_)) {
        Some(x509_transfer::ProofSource::decode(bytes)?)
    } else {
        None
    };
    let x509_workload_review = if matches!(request, Request::ReviewX509Workloads(_)) {
        Some(x509_transfer::ReviewRequest::decode(bytes)?)
    } else {
        None
    };
    let java_tls_workload_review = if matches!(request, Request::ReviewJavaTlsWorkloads(_)) {
        Some(ds_domain::x509::java_tls::workloads::ReviewRequest::decode(
            bytes,
        )?)
    } else {
        None
    };
    let postgres_tls_certificate_report =
        if matches!(request, Request::ReviewPostgresTlsCertificates(_)) {
            Some(
                ds_domain::x509::postgres_tls::ReviewRequest::decode(bytes)?
                    .certificate_report()?,
            )
        } else {
            None
        };
    let apache_tls_certificate = if matches!(request, Request::ReviewApacheTlsCertificate(_)) {
        Some(ds_domain::x509::apache_tls::ReviewRequest::decode(bytes)?)
    } else {
        None
    };
    let apache_tls_comparison = if matches!(
        request,
        Request::CompareApacheTlsCertificates | Request::PutApacheTlsComparison(_)
    ) {
        let input = ds_domain::x509::apache_tls::comparison::Request::decode(bytes)?;
        number(&input.certificates)?;
        for endpoint in [&input.earlier, &input.later] {
            number(&endpoint.configuration)?;
            number(&endpoint.proof)?;
        }
        Some(input)
    } else {
        None
    };
    let tls_file_workloads = if matches!(
        request,
        Request::ReviewSystemdCertificates(_)
            | Request::ReviewNginxTlsCertificates(_)
            | Request::ReviewNginxTrustBundle(_)
            | Request::ReviewNginxCrls(_)
            | Request::ReviewApacheCrls(_)
    ) {
        let review = ds_domain::x509::TlsWorkloadRequest::decode(bytes)?;
        number(&review.certificate_report()?)?;
        Some(review)
    } else {
        None
    };
    let x509_request_source = if matches!(request, Request::PutX509RequestComparison(_)) {
        Some(x509_request_transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let kube_snapshot_source = if matches!(request, Request::PutBoundKubernetes(_)) {
        Some(kube_snapshot_transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let kube_source = if matches!(request, Request::PutBoundKubernetesComparison(_)) {
        Some(kube_transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let nginx_comparison = if matches!(
        request,
        Request::CompareNginxTlsCertificates | Request::PutNginxTlsComparison(_)
    ) {
        let comparison = ds_domain::x509::nginx_tls::comparison::Request::decode(bytes)?;
        number(&comparison.certificates)?;
        for endpoint in [&comparison.earlier, &comparison.later] {
            number(&endpoint.configuration)?;
            number(&endpoint.review.certificate_report()?)?;
        }
        Some(comparison)
    } else {
        None
    };
    let postgres_client_comparison = if matches!(request, Request::PutPostgresClientComparison(_)) {
        let input = postgres_client_store::Request::decode(bytes)?;
        number(input.certificates())?;
        for id in input.reviews().into_iter().flatten() {
            number(id)?;
        }
        Some(input)
    } else {
        None
    };
    let x509_comparison = if matches!(request, Request::PutX509Comparison(_)) {
        Some(x509_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    let keepass = if matches!(request, Request::PutKeepass(_)) {
        Some(KeepassSnapshot::decode(bytes)?)
    } else {
        None
    };
    let keepass_source = if matches!(request, Request::PutKeepassSource(_)) {
        Some(keepass_workload_wire::transfer::Source::decode(bytes)?)
    } else {
        None
    };
    let keepass_review = if matches!(request, Request::ReviewKeepassWorkloads(_)) {
        Some(keepass_workload_wire::ReviewRequest::decode(bytes)?)
    } else {
        None
    };
    let keepass_comparison = if matches!(request, Request::PutKeepassComparison(_)) {
        Some(KeepassComparison::decode(bytes)?)
    } else {
        None
    };
    let kubernetes = if matches!(request, Request::PutKubernetes(_)) {
        Some(KubernetesSnapshot::decode(bytes)?)
    } else {
        None
    };
    let kubernetes_comparison = if matches!(request, Request::PutKubernetesComparison(_)) {
        Some(kube_comparison::Comparison::decode(bytes)?)
    } else {
        None
    };
    drop(input);
    let mut client = connect()?;
    let identity = IdentityAttachments {
        references: identity_query.is_some_and(journal::Query::includes_references)
            || comparison_query.is_some_and(journal::ComparisonQuery::includes_references),
        formats: identity_query.is_some_and(journal::Query::includes_formats)
            || comparison_query.is_some_and(journal::ComparisonQuery::includes_formats),
        verified_formats: identity_query.is_some_and(journal::Query::includes_verified_formats)
            || comparison_query.is_some_and(journal::ComparisonQuery::includes_verified_formats),
        workload_objects: !workload_reviews.is_empty(),
    };
    let occurrence_references = occurrence_review
        .as_ref()
        .is_some_and(|review| review.with_references)
        || paired_occurrence_formats
            .as_ref()
            .is_some_and(|query| query.references().is_some());
    let scope = if let Some(history) = file_history
        .as_ref()
        .filter(|history| history.identity().is_some())
    {
        Scope::FileObjectIdentityHistory {
            formats: history.format_evidence().is_some(),
        }
    } else {
        request.scope(identity, occurrence_references)
    };
    let mut db = Broker::begin(rt, &mut client, scope)?;
    let result = match request {
        Request::PutCoverage(run) => {
            db.put(&run, &summary?, None)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::PutScan(run) => {
            let scan = record?;
            db.put(&run, scan.summary(), Some(&scan))?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetCoverage(run) => serde_json::to_value(db.coverage(&run).ok()??).ok(),
        Request::GetScan(run) => serde_json::to_value(db.read_snapshot(&run).ok()??).ok(),
        Request::PutOccurrenceFormats(run) => {
            let sequences = db.put_occurrence_formats(&run, &occurrence_formats?)?;
            Some(serde_json::json!({"sequences": sequences}))
        }
        Request::PutOccurrenceFormatPage(run) => {
            let page = occurrence_page?;
            let sequences =
                db.put_occurrence_observations(&run, page.scan(), page.observations())?;
            Some(serde_json::json!({
                "source_through":page.through(), "after":page.after(),
                "next_after":page.next_after(), "sequences":sequences
            }))
        }
        Request::ExportOccurrenceFormats(run) => {
            let batch = db.export_occurrence_formats(&run, &occurrence_export?)?;
            serde_json::from_slice(&batch.encode()?).ok()
        }
        Request::OccurrenceFormatHistory(run) => {
            let page = db.occurrence_format_history(&run, occurrence_history?)?;
            serde_json::from_slice(&page.encode()?).ok()
        }
        Request::CompareOccurrenceFormats => {
            let comparison = db.compare_occurrence_formats(&paired_occurrence_formats?)?;
            serde_json::from_slice(&comparison.encode()?).ok()
        }
        Request::ReviewFileObjectHistory => {
            serde_json::to_value(db.review_file_object_history(file_history?)?).ok()
        }
        Request::PutOccurrenceEligibility(run) => {
            db.put_occurrence_eligibility(&run, &occurrence_eligibility?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::ReviewOccurrenceFormats(run) => {
            serde_json::to_value(db.review_occurrence_formats(&run, occurrence_review?)?).ok()
        }
        Request::CaptureFormatCoverage => {
            serde_json::to_value(db.capture_format_coverage(coverage?)?).ok()
        }
        Request::CaptureFormatImpact(run) => {
            let snapshot = db.capture_format_impact(&run, capture_impact?)?;
            serde_json::from_slice(&snapshot.encode()?).ok()
        }
        Request::CaptureFormatImpactSet => match db.capture_format_impact_set(impact_set?)? {
            capture_impact_set::Output::Report(report) => serde_json::to_value(report).ok(),
            capture_impact_set::Output::Snapshot(snapshot) => {
                serde_json::from_slice(&snapshot.encode()?).ok()
            }
        },
        Request::CompareCaptureFormatImpact => {
            let comparison = db.compare_capture_format_impact(&impact_comparison?)?;
            serde_json::from_slice(&comparison.encode()?).ok()
        }
        Request::PutCaptureImpactComparison(run) => {
            db.put_capture_impact_comparison(&run, &impact_archive?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::SaveCaptureImpactComparison(run) => {
            let (through, references_through) =
                db.save_capture_impact_comparison(&run, impact_comparison?)?;
            Some(serde_json::json!({
                "stored": true,
                "through": through,
                "references_through": references_through
            }))
        }
        Request::GetCaptureImpactComparison(run) => {
            serde_json::to_value(db.read_capture_impact_comparison(&run).ok()??).ok()
        }
        Request::ReplayCaptureImpactComparison(run) => {
            serde_json::to_value(db.replay_capture_impact_comparison(&run)?).ok()
        }
        Request::ListCaptureImpactComparisons(after) => {
            serde_json::to_value(db.list_capture_impact_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutLineage(run) => {
            db.put_lineage(&run, &lineage?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::PutLineageWithReceipt(run) => Some(serde_json::json!({
            "stored": true,
            "sequence": db.put_lineage_with_receipt(&run, &lineage?).ok()?
        })),
        Request::GetLineage(run) => serde_json::to_value(db.read_lineage(&run).ok()??).ok(),
        Request::PutFormat(run) => {
            db.put_format(&run, &format?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetFormat(run) => serde_json::to_value(db.read_format(&run).ok()??).ok(),
        Request::ListFormats(after) => {
            serde_json::to_value(db.list_formats(after.as_ref()).ok()?).ok()
        }
        Request::PutFormatLineage(run) => {
            db.put_format_lineage(&run, &format_lineage?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetFormatLineage(run) => {
            serde_json::to_value(db.read_format_lineage(&run).ok()??).ok()
        }
        Request::PutFormatLineageSource(run) => {
            db.put_format_lineage_source(&run, &format_lineage_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetFormatLineageSource(run) => {
            serde_json::from_slice(&db.read_format_lineage_source(&run)?.encode()?).ok()
        }
        Request::ReviewNpmWorkloads(run) => serde_json::from_slice(
            &db.review_npm_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewKubeconfigWorkloads(run) => serde_json::from_slice(
            &db.review_kubeconfig_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewMavenWorkloads(run) => serde_json::from_slice(
            &db.review_maven_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewPipTlsWorkloads(run) => serde_json::from_slice(
            &db.review_pip_tls_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewNginxProxyTlsWorkloads(run) => serde_json::from_slice(
            &db.review_nginx_proxy_tls_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewAwsProfileWorkloads(run) => serde_json::from_slice(
            &db.review_aws_profile_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewGradleWorkloads(run) => serde_json::from_slice(
            &db.review_gradle_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewCargoRegistryWorkloads(run) => serde_json::from_slice(
            &db.review_cargo_registry_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewGitCredentialWorkloads(run) => serde_json::from_slice(
            &db.review_git_credential_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewOpenVpnWorkloads(run) => serde_json::from_slice(
            &db.review_openvpn_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewNetworkManagerWorkloads(run) => serde_json::from_slice(
            &db.review_networkmanager_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),

        Request::ReviewComposeWorkloads(run) => serde_json::from_slice(
            &db.review_compose_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewAnsibleVaultWorkloads(run) => serde_json::from_slice(
            &db.review_ansible_vault_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewSshConfigWorkloads(run) => serde_json::from_slice(
            &db.review_ssh_config_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewApacheAuthWorkloads(run) => serde_json::from_slice(
            &db.review_apache_auth_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::ReviewGoogleExternalAccountWorkloads(run) => serde_json::from_slice(
            &db.review_google_external_account_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::CompareGoogleExternalAccountWorkloads => {
            let comparison = google_comparison?
                .compare(|report, request| {
                    db.review_google_external_account_workloads(report, request)
                        .ok_or(())
                })
                .ok()??;
            serde_json::from_slice(&comparison.encode()?).ok()
        }
        Request::ReviewSystemdWorkloads(run) => serde_json::from_slice(
            &db.review_systemd_workloads(&run, &format_workload_review?)?
                .encode()?,
        )
        .ok(),
        Request::PutFormatComparison(run) => {
            db.put_format_comparison(&run, &format_comparison?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetFormatComparison(run) => {
            serde_json::to_value(db.read_format_comparison(&run).ok()??).ok()
        }
        Request::ListFormatComparisons(after) => {
            serde_json::to_value(db.list_format_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutSystemdComparison(run) => {
            db.put_systemd_comparison(&run, &systemd_comparison?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetSystemdComparison(run) => {
            serde_json::to_value(db.read_systemd_comparison(&run).ok()??).ok()
        }
        Request::ListSystemdComparisons(after) => {
            serde_json::to_value(db.list_systemd_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutComposeComparison(run) => {
            db.put_compose_comparison(&run, &compose_comparison?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetComposeComparison(run) => {
            serde_json::to_value(db.read_compose_comparison(&run).ok()??).ok()
        }
        Request::ListComposeComparisons(after) => {
            serde_json::to_value(db.list_compose_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutNetworkManagerComparison(run) => {
            db.put_networkmanager_comparison(&run, &networkmanager_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetNetworkManagerComparison(run) => {
            serde_json::to_value(db.read_networkmanager_comparison(&run).ok()??).ok()
        }
        Request::ListNetworkManagerComparisons(after) => {
            serde_json::to_value(db.list_networkmanager_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutIdentityComparison(run) => {
            db.put_identity_comparison(&run, &identity_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::PutWorkloadObjectSource => {
            db.put_workload_object_source(&workload_object_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetIdentityComparison(run) => {
            serde_json::to_value(db.read_identity_comparison(&run).ok()??).ok()
        }
        Request::ListIdentityComparisons(after) => {
            serde_json::to_value(db.list_identity_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutIdentityEvent => {
            Some(serde_json::json!({"sequence": db.append(identity_event?).ok()?}))
        }
        Request::DeclareIdentityFormat => {
            Some(serde_json::json!({"sequence": db.declare_format(format_event?).ok()?}))
        }
        Request::IdentityAt => serde_json::to_value(db.decision(decision?).ok()?).ok(),
        Request::IdentityEvents => serde_json::to_value(db.occurrence_history(history?).ok()?).ok(),
        Request::IdentityAssetHistory => {
            serde_json::to_value(db.asset_history(asset_history?).ok()?).ok()
        }
        Request::IdentityJournal => serde_json::to_value(db.audit_page(audit?).ok()?).ok(),
        Request::IdentityAssetTimeline => {
            serde_json::to_value(db.asset_timeline(asset_timeline?).ok()?).ok()
        }
        Request::IdentityOccurrenceSnapshot => serde_json::to_value(
            occurrence_query?
                .project(
                    |query| db.decision(query),
                    |query| db.occurrence_history(query),
                )
                .ok()??,
        )
        .ok(),
        Request::IdentityOccurrenceComparison => serde_json::to_value(
            occurrence_comparison?
                .project(
                    |query| db.decision(query),
                    |query| db.occurrence_history(query),
                )
                .ok()??,
        )
        .ok(),
        Request::AttachWorkloadReferences(run) => Some(serde_json::json!({
            "sequence": db.attach_workload_references(number(&run)?)?
        })),
        Request::CaptureLineageSnapshot(run) => serde_json::to_value(
            db.read_capture_lineage(&run, capture_lineage_request?)
                .ok()??,
        )
        .ok(),
        Request::WorkloadReceiptPage => {
            serde_json::to_value(db.workload_receipt_page(receipt_page?)?).ok()
        }
        Request::CompareCaptureLineage => {
            use capture_lineage_comparison::Reader as _;
            serde_json::to_value(db.compare_capture_lineage(lineage_comparison?).ok()??).ok()
        }
        Request::SaveCaptureLineageComparison(run) => {
            use capture_lineage_comparison::storage::Store as _;
            let through = db
                .save_capture_lineage_comparison(&run, lineage_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true,"references_through":through}))
        }
        Request::GetCaptureLineageComparison(run) => {
            use capture_lineage_comparison::storage::Store as _;
            serde_json::to_value(db.read_capture_lineage_comparison(&run).ok()??).ok()
        }
        Request::ListCaptureLineageComparisons(after) => {
            use capture_lineage_comparison::storage::Store as _;
            serde_json::to_value(db.list_capture_lineage_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::SaveAwsProfileComparison(run) => {
            db.save_aws_profile_comparison(&run, aws_comparison?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetAwsProfileComparison(run) => {
            serde_json::to_value(db.read_aws_profile_comparison(&run).ok()??).ok()
        }
        Request::ListAwsProfileComparisons(after) => {
            serde_json::to_value(db.list_aws_profile_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::IdentitySnapshot => {
            serde_json::to_value(db.membership(identity_query?).ok()?).ok()
        }
        Request::IdentityComparisonSnapshot => {
            let locations = db.workload_object_locations(
                workload_reviews
                    .iter()
                    .map(|pair| (pair.before, pair.after)),
            )?;
            let reviews = workload_reviews
                .into_iter()
                .zip(locations)
                .map(|(pair, object_location)| WorkloadReview {
                    before: pair.before,
                    after: pair.after,
                    observed_ns: pair.observed_ns,
                    object_location,
                })
                .collect();
            serde_json::to_value(
                comparison_query?
                    .compare_with_reviews(
                        |query| db.membership(query),
                        |queries| db.read_comparison_receipts(queries),
                        reviews,
                    )
                    .ok()??,
            )
            .ok()
        }
        Request::CompareIdentities => {
            use journal::capture_comparison::Store;
            Some(
                serde_json::json!({"schema_version":1,"page":db.compare_captures(capture_comparison?).ok()?}),
            )
        }
        Request::PutReuse(run) => {
            db.put_reuse(&run, &reuse?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetReuse(run) => serde_json::to_value(db.read_reuse(&run).ok()??).ok(),
        Request::ListReuse(after) => serde_json::to_value(db.list_reuse(after.as_ref()).ok()?).ok(),
        Request::ReuseReview(run) => {
            let review = db.review_reuse(&run, &reuse_review?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::PutReuseSource(run) => {
            db.put_reuse_source(&run, &reuse_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetReuseSource(run) => {
            serde_json::from_slice(&db.read_reuse_source(&run)?.encode()?).ok()
        }
        Request::ReviewRecordedReuse(run) => {
            let review = db.review_recorded_reuse(&run, recorded_reuse_review?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::PutReuseReview(run) => {
            db.put_reuse_review(&run, &archived_reuse_review?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetReuseReview(run) => {
            serde_json::to_value(db.read_reuse_review(&run).ok()??).ok()
        }
        Request::ListReuseReviews(after) => {
            serde_json::to_value(db.list_reuse_reviews(after.as_ref()).ok()?).ok()
        }
        Request::PutOpenPgp(run) => {
            db.put_openpgp(&run, &openpgp?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetOpenPgp(run) => serde_json::to_value(db.read_openpgp(&run).ok()??).ok(),
        Request::ListOpenPgp(after) => {
            serde_json::to_value(db.list_openpgp(after.as_ref()).ok()?).ok()
        }
        Request::PutOpenPgpSource(run) => {
            db.put_openpgp_source(&run, &openpgp_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::PutOpenPgpPairSource(run) => {
            db.put_openpgp_pair_source(&run, &openpgp_pair_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::ReviewOpenPgpWorkloads(run) => {
            let review = db.review_openpgp_workloads(&run, openpgp_workload_review?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewGnuPgKeyrings(run) => {
            let review = db.review_gnupg_keyrings(&run, &gnupg_keyrings?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::CompareGnuPgKeyrings(run) => {
            let comparison = db.compare_gnupg_keyrings(&run, &gnupg_keyring_comparison?)?;
            serde_json::from_slice(&comparison.encode()?).ok()
        }
        Request::SaveGnuPgKeyringComparison(run) => {
            use gnupg_archive::Store as _;
            db.save_gnupg_keyring_comparison(&run, gnupg_archive_request?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetGnuPgKeyringComparison(run) => {
            use gnupg_archive::Store as _;
            serde_json::to_value(db.read_gnupg_keyring_comparison(&run).ok()??).ok()
        }
        Request::ListGnuPgKeyringComparisons(after) => {
            use gnupg_archive::Store as _;
            serde_json::to_value(db.list_gnupg_keyring_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutGnuPgOwnertrust(run) => {
            db.put_gnupg_ownertrust(&run, &ownertrust_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetGnuPgOwnertrust(run) => {
            serde_json::to_value(db.gnupg_ownertrust(number(&run)?)?.review()).ok()
        }
        Request::PutGnuPgOwnertrustComparison(run) => {
            db.put_gnupg_ownertrust_comparison(&run, &ownertrust_comparison?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetGnuPgOwnertrustComparison(run) => {
            serde_json::to_value(db.gnupg_ownertrust_comparison(number(&run)?)?.comparison()).ok()
        }
        Request::ListGnuPgOwnertrustComparisons(after) => {
            serde_json::to_value(db.list_gnupg_ownertrust_comparisons(after.as_ref())?).ok()
        }
        Request::PutOpenPgpWorkloadComparison(run) => {
            db.put_openpgp_workload_comparison(&run, &openpgp_workload_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::PutMoveReview(run) => {
            db.put_move_review(&run, &move_review?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetMoveReview(run) => serde_json::to_value(db.read_move_review(&run).ok()??).ok(),
        Request::ListMoveReviews(after) => {
            serde_json::to_value(db.list_move_reviews(after.as_ref()).ok()?).ok()
        }
        Request::GetOpenPgpWorkloadComparison(run) => {
            serde_json::to_value(db.read_openpgp_workload_comparison(&run).ok()??).ok()
        }
        Request::ListOpenPgpWorkloadComparisons(after) => {
            serde_json::to_value(db.list_openpgp_workload_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutSsh(run) => {
            db.put_ssh(&run, &ssh?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetSsh(run) => serde_json::to_value(db.read_ssh(&run).ok()??).ok(),
        Request::ListSsh(after) => serde_json::to_value(db.list_ssh(after.as_ref()).ok()?).ok(),
        Request::PutSshSource(run) => {
            db.put_ssh_source(&run, &ssh_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::PutSshPairSource(run) => {
            db.put_ssh_pair_source(&run, &ssh_pair_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::ReviewSshWorkloads(run) => {
            let review = db.review_ssh_workloads(&run, &ssh_review?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewSshConfiguration(run, kind) => serde_json::from_slice(
            &db.review_ssh_configuration(&run, &ssh_config_inventory?, kind)?
                .encode()?,
        )
        .ok(),
        Request::CompareSshConfiguration(run, kind) => serde_json::from_slice(
            &db.compare_ssh_configuration(&run, &ssh_config_comparison?, kind)?
                .encode()?,
        )
        .ok(),
        Request::PutX509(run) => {
            db.put_x509(&run, &x509?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetX509(run) => serde_json::to_value(db.read_x509(&run).ok()??).ok(),
        Request::ListX509(after) => serde_json::to_value(db.list_x509(after.as_ref()).ok()?).ok(),
        Request::PutX509Source(run) => {
            db.put_x509_source(&run, &x509_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::ReviewX509Workloads(run) => {
            let review = db.review_x509_workloads(&run, x509_workload_review?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewJavaTlsWorkloads(run) => {
            let review = db.review_java_tls_workloads(&run, &java_tls_workload_review?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewPostgresTlsCertificates(run) => {
            let review =
                db.review_postgres_tls_certificates(&run, &postgres_tls_certificate_report?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewApacheTlsCertificate(run) => {
            let review = db.review_apache_tls_certificate(&run, &apache_tls_certificate?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::CompareApacheTlsCertificates => {
            let comparison = db.compare_apache_tls_certificates(&apache_tls_comparison?)?;
            serde_json::from_slice(&comparison.encode()?).ok()
        }
        Request::PutApacheTlsComparison(run) => {
            db.put_apache_tls_certificate_comparison(&run, apache_tls_comparison?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetApacheTlsComparison(run) => {
            serde_json::to_value(db.read_apache_tls_certificate_comparison(&run)?).ok()
        }
        Request::PutX509RequestComparison(run) => {
            db.put_x509_request_comparison(&run, &x509_request_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetX509RequestComparison(run) => {
            serde_json::to_value(db.x509_request_comparison(number(&run)?)?.comparison()).ok()
        }
        Request::PutBoundKubernetes(run) => {
            db.put_bound_kubernetes(&run, &kube_snapshot_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetBoundKubernetes(run) => {
            serde_json::to_value(db.bound_kubernetes(number(&run)?)?.report()).ok()
        }
        Request::PutBoundKubernetesComparison(run) => {
            db.put_bound_kubernetes_comparison(&run, &kube_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetBoundKubernetesComparison(run) => {
            serde_json::to_value(db.bound_kubernetes_comparison(number(&run)?)?.comparison()).ok()
        }
        Request::ReviewSystemdCertificates(run) => {
            let review = db.review_systemd_certificates(&run, &tls_file_workloads?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewNginxTlsCertificates(run) => {
            let review = db.review_nginx_tls_certificates(&run, &tls_file_workloads?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewNginxTrustBundle(run) => {
            let review = db.review_nginx_trust_bundle(&run, &tls_file_workloads?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewNginxCrls(run) => {
            let review = db.review_nginx_crls(&run, &tls_file_workloads?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::ReviewApacheCrls(run) => {
            let review = db.review_apache_crls(&run, &tls_file_workloads?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::CompareNginxTlsCertificates => {
            let comparison = db.compare_nginx_tls_certificates(nginx_comparison?)?;
            serde_json::from_slice(&comparison.encode()?).ok()
        }
        Request::PutNginxTlsComparison(run) => {
            db.put_nginx_tls_certificate_comparison(&run, nginx_comparison?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetNginxTlsComparison(run) => {
            let comparison = db.read_nginx_tls_certificate_comparison(&run)?;
            serde_json::from_slice(&comparison.encode()?).ok()
        }
        Request::PutPostgresClientComparison(run) => {
            db.put_postgres_client_certificate_comparison(&run, postgres_client_comparison?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetPostgresClientComparison(run) => {
            serde_json::to_value(db.read_postgres_client_certificate_comparison(&run)?).ok()
        }
        Request::PutX509Comparison(run) => {
            db.put_x509_comparison(&run, &x509_comparison?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetX509Comparison(run) => {
            serde_json::to_value(db.read_x509_comparison(&run).ok()??).ok()
        }
        Request::ListX509Comparisons(after) => {
            serde_json::to_value(db.list_x509_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutKeepass(run) => {
            db.put_keepass(&run, &keepass?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetKeepass(run) => serde_json::to_value(db.read_keepass(&run).ok()??).ok(),
        Request::ListKeepass(after) => {
            serde_json::to_value(db.list_keepass(after.as_ref()).ok()?).ok()
        }
        Request::PutKeepassSource(run) => {
            db.put_keepass_source(&run, &keepass_source?)?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::ReviewKeepassWorkloads(run) => {
            let review = db.review_keepass_workloads(&run, &keepass_review?)?;
            serde_json::from_slice(&review.encode()?).ok()
        }
        Request::PutKeepassWorkloadComparison(run) => {
            db.put_keepass_workload_comparison(&run, &keepass_workload_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetKeepassWorkloadComparison(run) => {
            serde_json::to_value(db.read_keepass_workload_comparison(&run).ok()??).ok()
        }
        Request::ReplayKeepassWorkloadComparison(run) => {
            serde_json::to_value(db.replay_keepass_workload_comparison(&run, &keepass_replay?)?)
                .ok()
        }
        Request::ListKeepassWorkloadComparisons(after) => {
            serde_json::to_value(db.list_keepass_workload_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutPipTlsWorkloadComparison(run) => {
            db.put_pip_tls_workload_comparison(&run, &pip_tls_workload_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetPipTlsWorkloadComparison(run) => {
            serde_json::to_value(db.read_pip_tls_workload_comparison(&run).ok()??).ok()
        }
        Request::ListPipTlsWorkloadComparisons(after) => {
            serde_json::to_value(db.list_pip_tls_workload_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutGradleWorkloadComparison(run) => {
            db.put_gradle_workload_comparison(&run, &gradle_workload_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetGradleWorkloadComparison(run) => {
            serde_json::to_value(db.read_gradle_workload_comparison(&run).ok()??).ok()
        }
        Request::ReplayGradleWorkloadComparison(run) => {
            serde_json::to_value(db.replay_gradle_workload_comparison(&run, &gradle_replay?)?).ok()
        }
        Request::ListGradleWorkloadComparisons(after) => {
            serde_json::to_value(db.list_gradle_workload_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutCargoRegistryWorkloadComparison(run) => {
            db.put_cargo_registry_workload_comparison(&run, &cargo_registry_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetCargoRegistryWorkloadComparison(run) => {
            serde_json::to_value(db.read_cargo_registry_workload_comparison(&run).ok()??).ok()
        }
        Request::ListCargoRegistryWorkloadComparisons(after) => serde_json::to_value(
            db.list_cargo_registry_workload_comparisons(after.as_ref())
                .ok()?,
        )
        .ok(),
        Request::PutJavaTlsWorkloadComparison(run) => {
            db.put_java_tls_workload_comparison(&run, &java_tls_workload_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetJavaTlsWorkloadComparison(run) => {
            serde_json::to_value(db.read_java_tls_workload_comparison(&run).ok()??).ok()
        }
        Request::ReplayJavaTlsWorkloadComparison(run) => {
            serde_json::to_value(db.replay_java_tls_workload_comparison(&run, &java_tls_replay?)?)
                .ok()
        }
        Request::ListJavaTlsWorkloadComparisons(after) => {
            serde_json::to_value(db.list_java_tls_workload_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutKeepassComparison(run) => {
            db.put_keepass_comparison(&run, &keepass_comparison?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetKeepassComparison(run) => {
            serde_json::to_value(db.read_keepass_comparison(&run).ok()??).ok()
        }
        Request::ListKeepassComparisons(after) => {
            serde_json::to_value(db.list_keepass_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::PutKubernetes(run) => {
            db.put_kubernetes(&run, &kubernetes?).ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetKubernetes(run) => serde_json::to_value(db.read_kubernetes(&run).ok()??).ok(),
        Request::ListKubernetes(after) => {
            serde_json::to_value(db.list_kubernetes(after.as_ref()).ok()?).ok()
        }
        Request::PutKubernetesComparison(run) => {
            db.put_kubernetes_comparison(&run, &kubernetes_comparison?)
                .ok()?;
            Some(serde_json::json!({"stored":true}))
        }
        Request::GetKubernetesComparison(run) => {
            serde_json::to_value(db.read_kubernetes_comparison(&run).ok()??).ok()
        }
        Request::ListKubernetesComparisons(after) => {
            serde_json::to_value(db.list_kubernetes_comparisons(after.as_ref()).ok()?).ok()
        }
        Request::ListScans(after) => db.list_scans(after),
        Request::ListScanSummaries(after) => db.list_scan_summaries(after),
    }?;
    db.commit()?;
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_invalid_file_certificate_reviews_before_connecting() {
        let runtime = runtime().unwrap();
        for malformed in [
            br#"{"schema_version":1,"certificate_report":"0"}"#.as_slice(),
            br#"{"schema_version":1,"certificate_report":"04"}"#,
            br#"{"schema_version":1,"certificate_report":"local-report"}"#,
            br#"{"schema_version":1,"certificate_report":"4","references_through":-1}"#,
            br#"{"schema_version":1,"certificate_report":"4","path":"synthetic"}"#,
        ] {
            let run = RunId::parse("1").unwrap();
            for request in [
                Request::ReviewSystemdCertificates(run.clone()),
                Request::ReviewNginxTlsCertificates(run),
            ] {
                assert!(execute(&runtime, request, malformed, || panic!(
                    "invalid file certificate review reached the database"
                ))
                .is_none());
            }
        }
    }

    #[test]
    fn refuses_invalid_nginx_certificate_comparisons_before_connecting() {
        let runtime = runtime().unwrap();
        let request = serde_json::json!({
            "schema_version":1,"certificates":"5",
            "earlier":{"configuration":"1","review":{"schema_version":1,"certificate_report":"2"}},
            "later":{"configuration":"3","review":{"schema_version":1,"certificate_report":"4"}},
            "pairing":{"earlier":1,"later":2,"alignment":{"workloads":[]}}
        });
        for (field, invalid) in [
            ("/certificates", serde_json::json!("05")),
            ("/later/review/certificate_report", serde_json::json!("2")),
            ("/later/configuration", serde_json::json!("local-report")),
            ("/pairing/later", serde_json::json!(0)),
            (
                "/pairing/alignment/workloads",
                serde_json::json!([{"earlier":3,"later":8},{"earlier":3,"later":9}]),
            ),
        ] {
            let mut altered = request.clone();
            *altered.pointer_mut(field).unwrap() = invalid;
            for command in [
                Request::CompareNginxTlsCertificates,
                Request::PutNginxTlsComparison(RunId::parse("9").unwrap()),
            ] {
                assert!(execute(
                    &runtime,
                    command,
                    serde_json::to_vec(&altered).unwrap(),
                    || { panic!("invalid NGINX comparison reached the database") }
                )
                .is_none());
            }
        }
    }

    #[test]
    fn refuses_invalid_tls_configuration_certificate_reviews_before_connecting() {
        let runtime = runtime().unwrap();
        for malformed in [
            br#"{"schema_version":1,"certificate_report":0}"#.as_slice(),
            br#"{"schema_version":2,"certificate_report":4}"#,
            br#"{"schema_version":1,"certificate_report":"4"}"#,
            br#"{"schema_version":1,"certificate_report":4,"certificate_report":5}"#,
            br#"{"schema_version":1,"certificate_report":4,"path":"synthetic"}"#,
        ] {
            assert!(execute(
                &runtime,
                Request::ReviewPostgresTlsCertificates(RunId::parse("1").unwrap()),
                malformed,
                || panic!("invalid TLS review request reached the database"),
            )
            .is_none());
        }
        for malformed in [
            br#"{"schema_version":1,"certificate_report":4}"#.as_slice(),
            br#"{"schema_version":1,"certificate_report":0,"declaration":1}"#,
            br#"{"schema_version":1,"certificate_report":4,"declaration":0}"#,
            br#"{"schema_version":1,"certificate_report":4,"declaration":129}"#,
            br#"{"schema_version":1,"certificate_report":4,"declaration":1,"path":"synthetic"}"#,
        ] {
            assert!(execute(
                &runtime,
                Request::ReviewApacheTlsCertificate(RunId::parse("1").unwrap()),
                malformed,
                || panic!("invalid Apache certificate review reached the database"),
            )
            .is_none());
        }
        for malformed in [
            br#"{"schema_version":1,"certificates":"local","earlier":{"configuration":"4","proof":"5","declaration":1},"later":{"configuration":"6","proof":"7","declaration":2}}"#.as_slice(),
            br#"{"schema_version":1,"certificates":"1","earlier":{"configuration":"4","proof":"5","declaration":0},"later":{"configuration":"6","proof":"7","declaration":2}}"#,
            br#"{"schema_version":1,"certificates":"1","earlier":{"configuration":"4","proof":"5","declaration":1},"later":{"configuration":"4","proof":"7","declaration":2}}"#,
        ] {
            for operation in [
                Request::CompareApacheTlsCertificates,
                Request::PutApacheTlsComparison(RunId::parse("1").unwrap()),
            ] {
                assert!(execute(&runtime, operation, malformed, || {
                    panic!("invalid Apache certificate comparison reached the database")
                })
                .is_none());
            }
        }
    }

    #[test]
    fn x509_request_archive_rejects_malformed_input_before_connecting() {
        let runtime = runtime().unwrap();
        let parse = |command, run| Request::parse(command, Some(OsStr::new(run)));
        let put = "put-x509-request-comparison";
        let get = "get-x509-request-comparison";
        assert!(parse(put, "archive").is_none());
        assert!(parse(get, "4294967296").is_none());
        assert_eq!(parse(get, "80").unwrap().input_limit(), 0);
        let request = parse(put, "80").unwrap();
        assert_eq!(request.input_limit(), x509_request_transfer::MAX_BYTES);
        assert!(execute(
            &runtime,
            request,
            br#"{"schema_version":1,"scan_run":71}"#,
            || { panic!("invalid X.509 request comparison reached the database") }
        )
        .is_none());
    }

    #[test]
    fn bound_kubernetes_report_checks_input_before_the_database_protocol() {
        let runtime = runtime().unwrap();
        let id = Some(OsStr::new("42"));
        let put = Request::parse("put-bound-kubernetes", id).unwrap();
        let get = Request::parse("get-bound-kubernetes", id).unwrap();
        assert_eq!(put.input_limit(), kube_snapshot_transfer::MAX_BYTES);
        assert_eq!(get.input_limit(), 0);
        assert!(execute(
            &runtime,
            put,
            br#"{"schema_version":1,"scan_run":72}"#,
            || { panic!("malformed Kubernetes report source reached the database") }
        )
        .is_none());
    }

    #[test]
    fn bound_kubernetes_archive_checks_input_before_the_database_protocol() {
        let runtime = runtime().unwrap();
        let put =
            Request::parse("put-bound-kubernetes-comparison", Some(OsStr::new("42"))).unwrap();
        let read =
            Request::parse("get-bound-kubernetes-comparison", Some(OsStr::new("42"))).unwrap();
        assert_eq!(put.input_limit(), kube_transfer::MAX_BYTES);
        assert_eq!(read.input_limit(), 0);
        assert!(execute(
            &runtime,
            put,
            br#"{"schema_version":1,"scan_runs":[72,41]}"#,
            || { panic!("malformed Kubernetes source reached the database") }
        )
        .is_none());
    }

    #[test]
    fn apache_archive_checks_destination_and_source_ids_before_connecting() {
        use ds_domain::x509::apache_tls::comparison::MAX_REQUEST_BYTES;

        let runtime = runtime().unwrap();
        let put = "put-apache-tls-certificate-comparison";
        let get = "get-apache-tls-certificate-comparison";
        let request = |command| Request::parse(command, Some(OsStr::new("521"))).unwrap();
        assert_eq!(request(put).input_limit(), MAX_REQUEST_BYTES);
        assert_eq!(request(get).input_limit(), 0);
        for operation in [put, get] {
            assert!(Request::parse(operation, None).is_none());
            for invalid in ["0", "001", "archive", "4294967296"] {
                assert!(Request::parse(operation, Some(OsStr::new(invalid))).is_none());
            }
        }
        let valid = serde_json::json!({
            "schema_version":1,
            "certificates":"520",
            "earlier":{"configuration":"501","proof":"511","declaration":1},
            "later":{"configuration":"502","proof":"512","declaration":2}
        });
        for field in [
            "/certificates",
            "/earlier/configuration",
            "/earlier/proof",
            "/later/configuration",
            "/later/proof",
        ] {
            let mut input = valid.clone();
            *input.pointer_mut(field).unwrap() = serde_json::json!("001");
            assert!(execute(
                &runtime,
                request(put),
                serde_json::to_vec(&input).unwrap(),
                || { panic!("invalid archive source reached the database") }
            )
            .is_none());
        }
        let mut began_session = false;
        assert!(execute(
            &runtime,
            request(put),
            serde_json::to_vec(&valid).unwrap(),
            || {
                began_session = true;
                None
            }
        )
        .is_none());
        assert!(began_session);
    }

    #[test]
    fn client_certificate_comparison_checks_source_ids_before_connecting() {
        let runtime = runtime().unwrap();
        let valid = serde_json::json!({
            "schema_version": 1,
            "certificates": "190",
            "earlier": {"configuration": "150", "proof": "170"},
            "later": {"configuration": "151", "proof": "171"},
            "workloads": [{"earlier": 1, "later": 2}]
        });
        for field in [
            "/certificates",
            "/earlier/configuration",
            "/earlier/proof",
            "/later/configuration",
            "/later/proof",
        ] {
            for invalid in ["0", "001", "archive", "4294967296"] {
                let mut request = valid.clone();
                *request.pointer_mut(field).unwrap() = serde_json::json!(invalid);
                assert!(execute(
                    &runtime,
                    Request::PutPostgresClientComparison(RunId::parse("1").unwrap()),
                    serde_json::to_vec(&request).unwrap(),
                    || panic!("invalid comparison source reached the database"),
                )
                .is_none());
            }
        }
    }

    #[test]
    fn capture_impact_archive_refuses_invalid_requests_before_connecting() {
        let runtime = runtime().unwrap();
        let archive = || RunId::parse("501").unwrap();
        let valid = serde_json::json!({
            "schema_version": 1,
            "label": "json-object",
            "earlier": {"run": "41", "as_of": "2026-03-01T00:00:00Z"},
            "later": {"run": "72", "as_of": "2026-03-02T00:00:00Z"},
            "alignment": {"workloads": []},
        });
        for invalid in ["041", "0", "archive", "4294967296"] {
            let mut query = valid.clone();
            query["earlier"]["run"] = serde_json::json!(invalid);
            assert!(execute(
                &runtime,
                Request::SaveCaptureImpactComparison(archive()),
                serde_json::to_vec(&query).unwrap(),
                || panic!("invalid capture identifiers must fail before connecting"),
            )
            .is_none());
        }
        assert_eq!(
            Request::ReplayCaptureImpactComparison(archive()).input_limit(),
            0
        );
    }

    #[test]
    fn refuses_invalid_openpgp_pair_operations_before_the_database_session() {
        let runtime = runtime().unwrap();
        let id = || RunId::parse("1").unwrap();
        for malformed in [
            br#"{"schema_version":1,"later_configuration_run":1,"key_pair_run":3}"#.as_slice(),
            br#"{"schema_version":1,"later_configuration_run":2,"key_pair_run":0}"#,
            br#"{"schema_version":1,"later_configuration_run":4294967296,"key_pair_run":3}"#,
            br#"{"schema_version":1,"later_configuration_run":2,"key_pair_run":3,"path":"synthetic-canary"}"#,
        ] {
            let request = Request::CompareGnuPgKeyrings(id());
            assert!(execute(&runtime, request, malformed, || {
                panic!("an invalid comparison must be refused before the database session")
            })
            .is_none());
        }
        let malformed = br#"{"schema_version":1,"earlier_scan_run":2,"later_scan_run":2}"#;
        assert!(execute(
            &runtime,
            Request::PutOpenPgpPairSource(id()),
            malformed,
            || { panic!("an invalid pair binding must be refused before the database session") }
        )
        .is_none());
    }

    #[test]
    fn refuses_invalid_gnupg_archive_requests_before_the_database_session() {
        let runtime = runtime().unwrap();
        for malformed in [
            br#"{"schema_version":1,"earlier_configuration":"2","later_configuration":"2","key_pair":"3"}"#.as_slice(),
            br#"{"schema_version":1,"earlier_configuration":"02","later_configuration":"3","key_pair":"4"}"#,
            br#"{"schema_version":1,"earlier_configuration":"2","later_configuration":"3","key_pair":"4294967296"}"#,
            br#"{"schema_version":1,"earlier_configuration":"2","later_configuration":"3","key_pair":"4","path":"synthetic-canary"}"#,
        ] {
            let request = Request::SaveGnuPgKeyringComparison(RunId::parse("1").unwrap());
            assert!(execute(&runtime, request, malformed, || {
                panic!("an invalid archive request must be refused before the database session")
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_invalid_gnupg_keyring_review_requests_before_the_database_session() {
        let runtime = runtime().unwrap();
        for malformed in [
            br#"{"schema_version":1,"inventory_run":0}"#.as_slice(),
            br#"{"schema_version":1,"inventory_run":4294967296}"#,
            br#"{"schema_version":1,"inventory_run":2,"path":"synthetic-canary"}"#,
            br#"{"schema_version":1,"inventory_run":2,"inventory_run":3}"#,
        ] {
            let request = Request::ReviewGnuPgKeyrings(RunId::parse("1").unwrap());
            assert!(execute(&runtime, request, malformed, || {
                panic!(
                    "an invalid keyring review request must be refused before the database session"
                )
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_malformed_format_lineage_sources_before_connecting() {
        let runtime = runtime().unwrap();
        let request = Request::PutFormatLineageSource(RunId::parse("1").unwrap());
        let malformed = br#"{"schema_version":1,"scan_run":71,"path":"synthetic-canary"}"#;
        assert!(execute(&runtime, request, malformed, || {
            panic!("a malformed format lineage source must be refused before connecting")
        })
        .is_none());
    }

    #[test]
    fn refuses_malformed_networkmanager_comparisons_before_connecting() {
        let runtime = runtime().unwrap();
        let request = Request::parse(
            "put-networkmanager-lineage-comparison",
            Some(std::ffi::OsStr::new("8")),
        )
        .unwrap();
        let malformed = br#"{"schema_version":2,"path":"synthetic-canary"}"#;
        assert!(execute(&runtime, request, malformed, || {
            panic!("a malformed NetworkManager comparison must be refused before connecting")
        })
        .is_none());
    }

    #[test]
    fn refuses_malformed_ownertrust_sources_before_starting_the_database_protocol() {
        let runtime = runtime().unwrap();
        for operation in ["put-gnupg-ownertrust", "put-gnupg-ownertrust-comparison"] {
            for bytes in [
                br#"{"schema_version":1,"scan_run":71,"path":"synthetic-canary"}"#.as_slice(),
                include_bytes!("../../../fixtures/openpgp-snapshot-v1.json"),
            ] {
                let request = Request::parse(operation, Some(std::ffi::OsStr::new("8"))).unwrap();
                assert!(execute(&runtime, request, bytes, || {
                    panic!("a malformed ownertrust source must be refused before starting the database protocol")
                }).is_none());
            }
        }
    }

    #[test]
    fn refuses_malformed_file_workload_archives_before_connecting() {
        let runtime = runtime().unwrap();
        let malformed = br#"{"schema_version":1,"path":"synthetic-canary"}"#;
        for operation in [
            "put-pip-tls-workload-comparison",
            "put-gradle-workload-comparison",
            "put-cargo-registry-workload-comparison",
        ] {
            let request = Request::parse(operation, Some(std::ffi::OsStr::new("1"))).unwrap();
            assert!(execute(&runtime, request, malformed, || {
                panic!("a malformed archive must be refused before connecting")
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_unbounded_or_ambiguous_gradle_replay_sources_before_connecting() {
        let runtime = runtime().unwrap();
        for bytes in [
            br#"{"schema_version":1,"earlier":"9","later":"9"}"#.as_slice(),
            br#"{"schema_version":1,"earlier":"09","later":"10"}"#,
            br#"{"schema_version":1,"earlier":"4294967296","later":"10"}"#,
            br#"{"schema_version":1,"earlier":"9","later":"10","known_at":"2026-03-01T00:00:00Z"}"#,
            br#"{"schema_version":1,"earlier":"9","earlier":"11","later":"10"}"#,
            &[b' '; gradle_workload_comparison::storage::MAX_REPLAY_REQUEST_BYTES + 1],
        ] {
            let request = Request::ReplayGradleWorkloadComparison(RunId::parse("1").unwrap());
            assert!(execute(&runtime, request, bytes, || {
                panic!("an invalid replay request must be refused before connecting")
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_invalid_file_history_requests_before_connecting() {
        let runtime = runtime().unwrap();
        let request = serde_json::json!({
            "schema_version":1,
            "history":{
                "schema_version":1,
                "origin":{"sequence":9,"completed_at":"2026-03-01T00:00:00Z",
                          "complete":true,"profile_registry_version":4,"candidates":1},
                "occurrence":{"ordinal":0,"profile":"dotenv"},
                "through":9,"after":9,"items":[],"next_after":null
            },
            "runs":[{"capture":9,"run":41}]
        });
        for (path, replacement) in [
            ("/runs/0/capture", serde_json::json!(10)),
            ("/runs/0/run", serde_json::json!(4294967296u64)),
            ("/runs/0/run", serde_json::json!(0)),
            ("/history/schema_version", serde_json::json!(5)),
            (
                "/history/occurrence",
                serde_json::json!({"ordinal":0,"profile":"dotenv","path":"synthetic-canary"}),
            ),
        ] {
            let mut invalid = request.clone();
            *invalid.pointer_mut(path).unwrap() = replacement;
            assert!(execute(
                &runtime,
                Request::ReviewFileObjectHistory,
                serde_json::to_vec(&invalid).unwrap(),
                || panic!("an invalid file history must be refused before connecting"),
            )
            .is_none());
        }
    }

    #[test]
    fn refuses_invalid_keepass_replay_sources_before_connecting() {
        let runtime = runtime().unwrap();
        for bytes in [
            br#"{"schema_version":1,"inventory_comparison":"8","earlier":"9","later":"9"}"#.as_slice(),
            br#"{"schema_version":1,"inventory_comparison":"08","earlier":"9","later":"10"}"#,
            br#"{"schema_version":1,"inventory_comparison":"8","earlier":"9","later":"4294967296"}"#,
            br#"{"schema_version":1,"inventory_comparison":"8","earlier":"9","later":"10","references_through":0}"#,
            &[b' '; keepass_workload_comparison::storage::MAX_REPLAY_REQUEST_BYTES + 1],
        ] {
            let request = Request::ReplayKeepassWorkloadComparison(RunId::parse("1").unwrap());
            assert!(execute(&runtime, request, bytes, || {
                panic!("an invalid KeePass replay request must be refused before connecting")
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_invalid_java_tls_replay_sources_before_connecting() {
        let runtime = runtime().unwrap();
        for bytes in [
            br#"{"schema_version":1,"certificates":"8","earlier":"9","later":"9"}"#.as_slice(),
            br#"{"schema_version":1,"certificates":"08","earlier":"9","later":"10"}"#,
            br#"{"schema_version":1,"certificates":"8","earlier":"9","later":"4294967296"}"#,
            br#"{"schema_version":1,"certificates":"8","earlier":"9","later":"10","references_through":0}"#,
            br#"{"schema_version":1,"certificates":"8","certificates":"9","earlier":"9","later":"10"}"#,
            &[b' '; java_tls_workload_comparison::storage::MAX_REPLAY_REQUEST_BYTES + 1],
        ] {
            let request = Request::ReplayJavaTlsWorkloadComparison(RunId::parse("1").unwrap());
            assert!(execute(&runtime, request, bytes, || {
                panic!("an invalid Java TLS replay request must be refused before connecting")
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_invalid_aws_profile_archive_requests_before_connecting() {
        let runtime = runtime().unwrap();
        for malformed in [
            br#"{"schema_version":1,"earlier":"4294967296","later":"2","alignment":{"profiles":[]}}"#.as_slice(),
            br#"{"schema_version":1,"earlier":"2","later":"2","alignment":{"profiles":[]}}"#,
            br#"{"schema_version":1,"earlier":"1","later":"2","alignment":{"profiles":[{"earlier":0,"later":0},{"earlier":1,"later":0}]}}"#,
            br#"{"schema_version":1,"earlier":"1","later":"2","alignment":{"profiles":[{"earlier":0,"later":0,"profile_name":"synthetic-canary"}]}}"#,
        ] {
            let request = Request::SaveAwsProfileComparison(RunId::parse("10").unwrap());
            assert!(execute(&runtime, request, malformed, || {
                panic!("an invalid AWS archive request must be refused before connecting")
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_unpinned_or_foreign_asset_history_requests_before_connecting() {
        let runtime = runtime().unwrap();
        for malformed in [
            br#"{"schema_version":1,"asset":7,"after":1}"#.as_slice(),
            br#"{"schema_version":1,"asset":7,"path":"synthetic-canary"}"#,
            br#"{"schema_version":1,"asset":0}"#,
        ] {
            assert!(
                execute(&runtime, Request::IdentityAssetHistory, malformed, || {
                    panic!("an invalid history request must be refused before connecting")
                })
                .is_none()
            );
        }
        for malformed in [
            br#"{"schema_version":1,"asset":7,"start_ns":1,"end_ns":9,"after":{"effective_ns":2,"sequence":1}}"#.as_slice(),
            br#"{"schema_version":1,"asset":7,"start_ns":1,"end_ns":9,"through":2,"after":[2,1]}"#,
            br#"{"schema_version":1,"asset":7,"start_ns":9,"end_ns":8}"#,
        ] {
            assert!(execute(&runtime, Request::IdentityAssetTimeline, malformed, || {
                panic!("an invalid timeline request must be refused before connecting")
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_unpinned_workload_receipt_pages_before_connecting() {
        let runtime = runtime().unwrap();
        assert!(Request::parse("workload-receipt-page", Some(std::ffi::OsStr::new("1"))).is_none());
        for malformed in [
            br#"{"schema_version":1,"after":1}"#.as_slice(),
            br#"{"schema_version":1,"through":3,"after":4}"#,
            br#"{"schema_version":1,"path":"synthetic-canary"}"#,
        ] {
            assert!(
                execute(&runtime, Request::WorkloadReceiptPage, malformed, || {
                    panic!("an invalid receipt page request must be refused before connecting")
                })
                .is_none()
            );
        }
    }

    #[test]
    fn refuses_malformed_file_workload_requests_before_connecting() {
        let runtime = runtime().unwrap();
        for malformed in [
            br#"{"schema_version":1,"path":"synthetic-canary"}"#.as_slice(),
            br#"{"schema_version":1,"references_through":-1}"#,
            br#"{"schema_version":1,"known_at":"invalid"}"#,
        ] {
            for request in [
                Request::ReviewKubeconfigWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewMavenWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewPipTlsWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewAwsProfileWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewGradleWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewCargoRegistryWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewGitCredentialWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewOpenVpnWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewNetworkManagerWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewComposeWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewAnsibleVaultWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewSshConfigWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewApacheAuthWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewGoogleExternalAccountWorkloads(RunId::parse("1").unwrap()),
                Request::ReviewSystemdWorkloads(RunId::parse("1").unwrap()),
            ] {
                assert!(execute(&runtime, request, malformed, || {
                    panic!("a malformed workload review request must be refused before connecting")
                })
                .is_none());
            }
        }
    }

    #[test]
    fn refuses_invalid_google_workload_comparison_before_connecting() {
        let runtime = runtime().unwrap();
        let command = "compare-google-external-account-workloads";
        assert!(Request::parse(command, Some(std::ffi::OsStr::new("1"))).is_none());
        let request = serde_json::json!({
            "schema_version": 1,
            "earlier_report": "1",
            "later_report": "2",
            "earlier": {"schema_version": 1},
            "later": {"schema_version": 1},
            "alignment": {"workloads": []},
        });
        for (field, invalid) in [
            ("earlier_report", serde_json::json!("01")),
            ("later_report", serde_json::json!("4294967296")),
            ("later_report", serde_json::json!("1")),
            (
                "earlier",
                serde_json::json!({"schema_version":1,"references_through":-1}),
            ),
            (
                "alignment",
                serde_json::json!({"workloads":[{"earlier":1,"later":1},{"earlier":2,"later":1}]}),
            ),
        ] {
            let mut malformed = request.clone();
            malformed[field] = invalid;
            let bytes = serde_json::to_vec(&malformed).unwrap();
            assert!(execute(
                &runtime,
                Request::parse(command, None).unwrap(),
                &bytes,
                || { panic!("an invalid workload comparison must be refused before connecting") }
            )
            .is_none());
        }
    }

    #[test]
    fn refuses_invalid_occurrence_filters_before_connecting() {
        let runtime = runtime().unwrap();
        for filter in [
            serde_json::json!({"kind":"evidence_pair","first":"json-object","second":"json-object"}),
            serde_json::json!({"kind":"profile","profile":"unprofiled-file",
                "observation":{"kind":"evidence_pair","first":"json-object","second":"json-object"}}),
            serde_json::json!({"kind":"evidence_pair","first":"json-object","second":"synthetic-canary"}),
            serde_json::json!({"kind":"evidence_pair","first":"json-object",
                "second":"credential-value-literal","source":"synthetic-canary"}),
            serde_json::json!({"kind":"read_gap","gap":"synthetic-canary"}),
            serde_json::json!({"kind":"read_gap","gap":"prefix_only","path":"synthetic-canary"}),
            serde_json::json!({"kind":"profile","profile":"unprofiled-file",
                "observation":{"kind":"read_gap","gap":null}}),
        ] {
            let request = Request::ReviewOccurrenceFormats(RunId::parse("1").unwrap());
            let input =
                serde_json::to_vec(&serde_json::json!({"schema_version":1,"filter":filter}))
                    .unwrap();
            assert!(execute(&runtime, request, &input, || {
                panic!("an invalid occurrence filter must be refused before connecting")
            })
            .is_none());
        }
    }

    #[test]
    fn refuses_invalid_coverage_groups_before_connecting() {
        let runtime = runtime().unwrap();
        for request in [
            serde_json::json!({"schema_version":1,"runs":[]}),
            serde_json::json!({"schema_version":1,"runs":["1","1"]}),
            serde_json::json!({"schema_version":1,"runs":["01"]}),
            serde_json::json!({"schema_version":1,"runs":["4294967296"]}),
            serde_json::json!({"schema_version":1,"runs":["1"],"through":-1}),
            serde_json::json!({"schema_version":1,"runs":["1"],"source_path":"synthetic-canary"}),
            serde_json::json!({"schema_version":2,"runs":["1"]}),
        ] {
            let input = serde_json::to_vec(&request).unwrap();
            assert!(
                execute(&runtime, Request::CaptureFormatCoverage, &input, || {
                    panic!("an invalid coverage group must be refused before connecting")
                })
                .is_none()
            );
        }
        assert!(Request::parse("capture-format-coverage", Some(OsStr::new("1"))).is_none());
    }

    #[test]
    fn refuses_invalid_impact_groups_before_connecting() {
        let runtime = runtime().unwrap();
        for runs in [
            serde_json::json!(["1"]),
            serde_json::json!(["1", "1"]),
            serde_json::json!(["1", "02"]),
            serde_json::json!(["1", "0"]),
        ] {
            let body = serde_json::json!({
                "runs": runs,
                "impact": {"schema_version":1, "label":"json-object", "as_of":"2023-11-14T22:13:23Z"},
            });
            let input = serde_json::to_vec(&body).unwrap();
            assert!(
                execute(&runtime, Request::CaptureFormatImpactSet, &input, || {
                    panic!("an invalid impact group must be refused before connecting")
                })
                .is_none()
            );
        }
        assert!(Request::parse("capture-format-impact-set", Some(OsStr::new("1"))).is_none());
    }

    #[test]
    fn refuses_invalid_impact_evidence_pairs_before_connecting() {
        let runtime = runtime().unwrap();
        for label in [
            serde_json::json!("json-object"),
            serde_json::json!("synthetic-canary"),
            serde_json::Value::Null,
        ] {
            for (request, mut body) in [
                (
                    Request::CaptureFormatImpact(RunId::parse("1").unwrap()),
                    serde_json::json!({
                        "schema_version": 1, "label": "json-object", "as_of": "2023-11-14T22:13:23Z",
                    }),
                ),
                (
                    Request::CompareCaptureFormatImpact,
                    serde_json::json!({
                        "schema_version": 1, "label": "json-object",
                        "earlier": {"run": "1", "as_of":"2023-11-14T22:13:23Z"},
                        "later": {"run": "2", "as_of":"2023-11-15T00:00:00Z"},
                        "alignment": {"workloads":[]},
                    }),
                ),
            ] {
                body["second_label"] = label.clone();
                let input = serde_json::to_vec(&body).unwrap();
                assert!(execute(&runtime, request, &input, || {
                    panic!("an invalid paired impact request must be refused before connecting")
                })
                .is_none());
            }
        }
    }

    #[test]
    fn refuses_malformed_workload_continuity_evidence_before_connecting() {
        let local = include_bytes!("../../../fixtures/identity-comparison-v4.json");
        let mut malformed: serde_json::Value = serde_json::from_slice(local).unwrap();
        malformed["workload_reviews"][0]["object_tag"] = serde_json::json!("synthetic-canary");
        let runtime = runtime().unwrap();
        let request = Request::PutIdentityComparison(RunId::parse("1").unwrap());
        assert!(execute(
            &runtime,
            request,
            serde_json::to_vec(&malformed).unwrap(),
            || { panic!("malformed workload reviews must be refused before connecting") }
        )
        .is_none());
    }

    #[test]
    fn refuses_unpinned_capture_comparison_continuation_before_connecting() {
        let runtime = runtime().unwrap();
        let query = br#"{"schema_version":1,"first_run":940,"second_run":420,
            "effective_ns":1700000005000000000,"after":196}"#;
        assert!(execute(&runtime, Request::CompareIdentities, query, || {
            panic!("a continuation requires its original journal cutoff")
        })
        .is_none());
    }

    #[test]
    fn refuses_undeclared_reuse_review_payload_before_connecting() {
        let runtime = runtime().unwrap();
        let mut review: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../fixtures/reuse-review-v1.json"))
                .unwrap();
        review["bindings"][0]["path"] = serde_json::json!("synthetic-canary");
        let bytes = serde_json::to_vec(&review).unwrap();
        let request = Request::PutReuseReview(RunId::parse("1").unwrap());
        assert!(execute(&runtime, request, &bytes, || {
            panic!("a malformed reuse review must be refused before connecting")
        })
        .is_none());
    }

    #[test]
    fn refuses_invalid_recorded_reuse_inputs_before_connecting() {
        let runtime = runtime().unwrap();
        let run = || RunId::parse("1").unwrap();
        for (request, bytes) in [
            (
                Request::PutReuseSource(run()),
                br#"{"schema_version":1}"#.as_slice(),
            ),
            (
                Request::ReviewRecordedReuse(run()),
                br#"{"schema_version":1,"references_through":0}"#,
            ),
            (
                Request::ReviewRecordedReuse(run()),
                br#"{"schema_version":1,"through":-1}"#,
            ),
            (
                Request::ReviewRecordedReuse(run()),
                br#"{"schema_version":1,"source_path":"SYNTHETIC-CANARY"}"#,
            ),
        ] {
            assert!(execute(&runtime, request, bytes, || panic!(
                "malformed recorded reuse input opened a session"
            ))
            .is_none());
        }
    }
}
