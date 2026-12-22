//! Recreate the prior SQLCipher format from its frozen migrations.
#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ds_storage::StorageError;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/java_tls_workload_archive.rs"]
mod java_tls_workload_archive;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/keepass.rs"]
mod keepass;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../src/graph/keys.rs"]
mod keys;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/move_review_archive.rs"]
mod move_review_archive;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(dead_code)] // Only the stored comparison fixture is needed here.
#[path = "common/openpgp_workload_archive.rs"]
mod openpgp_workload_archive;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/pip_tls_workload_archive.rs"]
mod pip_tls_workload_archive;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::{
        coverage::Summary,
        credential_reuse::{ReuseSnapshot, ReuseStore},
        file_objects::move_review::storage::Store as _,
        file_objects::{FileObject, FileObjectCapture},
        formats::{
            comparison as format_comparison,
            comparison::Store as _,
            lineage::{
                compose_comparison::{self, Store as _},
                pip_tls_workloads::comparison::storage::{
                    Store as _, MAX_STORED_BYTES as PIP_MAX_STORED_BYTES,
                    PAGE_SIZE as PIP_PAGE_SIZE,
                },
                systemd_comparison::{self, Store as _},
                FormatLineage, Store as _,
            },
            occurrence_review::capture_impact::comparison::storage::Store as _,
            CredentialValueKinds, Format, FormatSnapshot, FormatStore,
        },
        identity_lineage::snapshot::comparison::storage::{Store as _, StoredComparison},
        keepass::{
            workloads::{
                comparison as vault_workloads, comparison::storage::Store as _,
                Review as VaultReview, ReviewRequest as VaultReviewRequest,
            },
            KeepassComparison, KeepassComparisonStore, KeepassSnapshot, KeepassStore,
            RecordedKeepassSource,
        },
        kubernetes::{
            comparison::{Comparison, Store as _},
            Snapshot as KubernetesSnapshot, Store as _,
        },
        openpgp::{workloads::comparison::storage::Store as _, OpenPgpSnapshot, OpenPgpStore},
        scan_lineage::{
            capture::comparison::{storage::Store as _, Request as LineageComparisonRequest},
            LineageStore, ScanLineage,
        },
        snapshot::SnapshotReader,
        ssh::{SshSnapshot, SshStore},
        x509::{
            comparison::{self as x509_comparison, Store as _},
            java_tls::workloads::comparison::storage::{
                Store as _, MAX_STORED_BYTES as JAVA_MAX_STORED_BYTES, PAGE_SIZE as JAVA_PAGE_SIZE,
            },
            X509Snapshot, X509Store,
        },
        RunId, ScanReport,
    };
    use ds_storage::graph::{
        identities::{
            Declaration as IdentityDeclaration, OccurrenceFormatRequest, VerifiedFormatRequest,
            WorkloadReferences,
        },
        partition_capture::PartitionBinding,
        reviews::{Annotation, Purpose, State},
        GraphStoragePort, SqliteGraphCatalog as Db,
    };
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };
    const CURRENT_FORMAT: i64 = 53;
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let root = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("ds-migration-{}", std::process::id()));
    let old = root.join("old");
    let new = root.join("new");
    let keys = root.join("keys");
    for d in [&root, &old, &new, &keys] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    keys::init_key(&guard, &keys).unwrap();
    let key = keys::read_key(&guard, &keys).unwrap();
    let domain = "domain.synthetic";
    let at = "2026-01-01T00:00:00Z";
    let run = RunId::parse("before").unwrap();
    let initial_scan_report = ScanReport {
        visited: 1,
        regular_file_visits: 1,
        candidates: vec![ds_domain::Candidate {
            path_hex: ds_domain::path_hex(b"/synthetic/.env"),
            profile_id: "dotenv".into(),
            kind: ds_domain::CandidateKind::ConfigurationCandidate,
            evidence: ds_domain::Evidence::FilenameOnly,
            size_bytes: 0,
        }],
        ..Default::default()
    };
    let graph = ds_discovery::projection::snapshot(&initial_scan_report, domain, at, at).unwrap();
    let summary = serde_json::to_vec(&Summary::from_scan(&initial_scan_report).unwrap()).unwrap();
    let file = old.join("catalog.sqlite");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)
        .unwrap();
    let open = |path: &std::path::Path| {
        let db = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        keys::unlock(&db, &key).unwrap();
        db
    };
    {
        let c = open(&file);
        for migration in [
            include_str!("../../../migrations/sqlite/0002_graph_snapshots.sql"),
            include_str!("../../../migrations/sqlite/0003_domain.sql"),
            include_str!("../../../migrations/sqlite/0004_history.sql"),
        ] {
            c.execute_batch(migration).unwrap();
        }
        c.execute_batch(
            "PRAGMA application_id=0x44534731; PRAGMA user_version=2;
            INSERT INTO local_identity VALUES (1,randomblob(32));
            INSERT INTO catalog_domain VALUES (1,'domain.synthetic')",
        )
        .unwrap();
        c.execute(
            "INSERT INTO graph_snapshots VALUES ('before','domain.synthetic','catalog',1,?1)",
            [serde_json::to_vec(graph.graph()).unwrap()],
        )
        .unwrap();
        c.execute("INSERT INTO history VALUES(1,'before','domain.synthetic','catalog',randomblob(32),?1,?2)",rusqlite::params![summary,at]).unwrap();
        c.execute_batch("INSERT INTO locations VALUES ('before',randomblob(32),0,0,'dotenv')")
            .unwrap();
    }
    let before = fs::read(&file).unwrap();
    assert!(Db::local(&guard, &old, &keys, domain, true).is_err());
    let source = Db::local(&guard, &old, &keys, domain, false).unwrap();
    source.verify().unwrap();
    source.copy_to(&guard, &new, &keys).unwrap();
    assert_eq!(fs::read(&file).unwrap(), before);
    assert!(source.events(0).is_err());
    drop(source);
    let mut upgraded = Db::edit_existing(&guard, &new, &keys, domain).unwrap();
    assert_eq!(
        upgraded.load_graph(&run).unwrap().unwrap().graph(),
        graph.graph()
    );
    assert!(upgraded.events(0).unwrap().is_empty());
    assert!(upgraded
        .ingest_graph(&RunId::parse("unindexed").unwrap(), &graph)
        .is_err());
    upgraded
        .annotate(
            &run,
            "occ.00000",
            Annotation {
                event_id: 1,
                prior: None,
                owner: 7,
                purpose: Purpose::Test,
                state: State::Reviewed,
                effective: at,
            },
        )
        .unwrap();
    upgraded.verify().unwrap();
    drop(upgraded);
    {
        let c = open(&new.join("catalog.sqlite"));
        assert!(c.execute("UPDATE review_events SET owner=9", []).is_err());
        assert!(c.execute("DELETE FROM review_events", []).is_err());
    }
    assert_eq!(fs::read(&file).unwrap(), before);
    let v3 = root.join("v3");
    let upgraded_from_v3 = root.join("upgraded-from-v3");
    for d in [&v3, &upgraded_from_v3] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let file3 = v3.join("catalog.sqlite");
    fs::copy(&file, &file3).unwrap();
    let c = open(&file3);
    c.execute_batch(include_str!("../../../migrations/sqlite/0005_reviews.sql"))
        .unwrap();
    c.execute_batch("PRAGMA user_version=3").unwrap();
    drop(c);
    let bytes = fs::read(&file3).unwrap();
    assert!(Db::edit_existing(&guard, &v3, &keys, domain).is_err());
    let source = Db::local(&guard, &v3, &keys, domain, false).unwrap();
    source.copy_to(&guard, &upgraded_from_v3, &keys).unwrap();
    assert_eq!(fs::read(&file3).unwrap(), bytes);
    let mut target = Db::edit_existing(&guard, &upgraded_from_v3, &keys, domain).unwrap();
    for event in 1..=101 {
        target
            .declare_identity(
                &run,
                "occ.00000",
                ds_storage::graph::identities::Declaration {
                    event,
                    prior: (event > 1).then_some(event - 1),
                    asset: 1,
                    version: event,
                    effective: at,
                },
            )
            .unwrap();
    }
    let page = target.identity_page(None, None, 0).unwrap();
    assert_eq!(page.next_after, Some(100));
    assert_eq!(
        target
            .identity_page(None, Some(page.through), 100)
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        target
            .identity_page(Some((1, at)), None, 0)
            .unwrap()
            .items
            .len(),
        1
    );
    target.verify().unwrap();
    drop(target);
    let c = open(&upgraded_from_v3.join("catalog.sqlite"));
    assert!(c
        .execute("UPDATE identity_events SET version=9", [])
        .is_err());
    assert!(c.execute("DELETE FROM identity_events", []).is_err());
    drop(c);
    drop(source);

    let v4 = root.join("v4");
    let from_v4 = root.join("from-v4");
    let v5 = root.join("v5");
    let from_v5 = root.join("from-v5");
    let v6 = root.join("v6");
    let from_v6 = root.join("from-v6");
    let v7 = root.join("v7");
    let from_v7 = root.join("from-v7");
    let v8 = root.join("v8");
    let from_v8 = root.join("from-v8");
    let v9 = root.join("v9");
    let from_v9 = root.join("from-v9");
    let v10 = root.join("v10");
    let from_v10 = root.join("from-v10");
    let v11 = root.join("v11");
    let from_v11 = root.join("from-v11");
    let v12 = root.join("v12");
    let from_v12 = root.join("from-v12");
    let v13 = root.join("v13");
    let from_v13 = root.join("from-v13");
    let v14 = root.join("v14");
    let from_v14 = root.join("from-v14");
    let v15 = root.join("v15");
    let from_v15 = root.join("from-v15");
    let v16 = root.join("v16");
    let from_v16 = root.join("from-v16");
    let v17 = root.join("v17");
    let from_v17 = root.join("from-v17");
    let v18 = root.join("v18");
    let from_v18 = root.join("from-v18");
    let refused_copy = root.join("refused-copy");
    for dir in [
        &v4,
        &from_v4,
        &v5,
        &from_v5,
        &v6,
        &from_v6,
        &v7,
        &from_v7,
        &v8,
        &from_v8,
        &v9,
        &from_v9,
        &v10,
        &from_v10,
        &v11,
        &from_v11,
        &v12,
        &from_v12,
        &v13,
        &from_v13,
        &v14,
        &from_v14,
        &v15,
        &from_v15,
        &v16,
        &from_v16,
        &v17,
        &from_v17,
        &v18,
        &from_v18,
        &refused_copy,
    ] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file4 = v4.join("catalog.sqlite");
    fs::copy(&file3, &file4).unwrap();
    let c = open(&file4);
    c.execute_batch(include_str!(
        "../../../migrations/sqlite/0006_identities.sql"
    ))
    .unwrap();
    c.execute_batch("PRAGMA user_version=4").unwrap();
    drop(c);
    let mut source = Db::edit_existing(&guard, &v4, &keys, domain).unwrap();
    source
        .declare_identity(
            &run,
            "occ.00000",
            ds_storage::graph::identities::Declaration {
                event: 1,
                prior: None,
                asset: 5,
                version: 1,
                effective: at,
            },
        )
        .unwrap();
    let scan = source.read_snapshot(&run).unwrap().unwrap();
    let ns = ds_domain::graph::timestamp(at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let declarations =
        serde_json::json!([{"workload":5,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns}]);
    let lineage =
        ScanLineage::from_reference_bytes(scan, &serde_json::to_vec(&declarations).unwrap())
            .unwrap();
    let before_upgrade = fs::read(&file4).unwrap();
    assert_eq!(
        source.put_lineage(&run, &lineage),
        Err(StorageError::InvalidRecord)
    );
    assert!(source.read_lineage(&run).unwrap().is_none());
    source.copy_to(&guard, &from_v4, &keys).unwrap();
    assert_eq!(fs::read(&file4).unwrap(), before_upgrade);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v4, &keys, domain).unwrap();
    assert_eq!(
        target
            .identity_page(Some((5, at)), None, 0)
            .unwrap()
            .items
            .len(),
        1
    );
    assert!(target.read_lineage(&run).unwrap().is_none());
    target.put_lineage(&run, &lineage).unwrap();
    assert_eq!(target.read_lineage(&run).unwrap().unwrap(), lineage);
    target.verify().unwrap();
    drop(target);

    let file5 = v5.join("catalog.sqlite");
    fs::copy(&file4, &file5).unwrap();
    let c = open(&file5);
    c.execute_batch(include_str!("../../../migrations/sqlite/0007_lineage.sql"))
        .unwrap();
    c.execute_batch("PRAGMA user_version=5").unwrap();
    drop(c);
    let mut source = Db::edit_existing(&guard, &v5, &keys, domain).unwrap();
    source.put_lineage(&run, &lineage).unwrap();
    let format = FormatSnapshot::new(at, vec![(Format::Yaml, false)]).unwrap();
    assert_eq!(
        source.put_format(&run, &format),
        Err(StorageError::InvalidRecord)
    );
    assert!(source.read_format(&run).unwrap().is_none());
    assert!(source.list_formats(None).unwrap().runs.is_empty());
    let before_upgrade = fs::read(&file5).unwrap();
    source.copy_to(&guard, &from_v5, &keys).unwrap();
    assert_eq!(fs::read(&file5).unwrap(), before_upgrade);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v5, &keys, domain).unwrap();
    assert_eq!(target.read_lineage(&run).unwrap().unwrap(), lineage);
    target.put_format(&run, &format).unwrap();
    assert_eq!(target.read_format(&run).unwrap().unwrap(), format);
    target.verify().unwrap();
    drop(target);

    let c = open(&from_v5.join("catalog.sqlite"));
    assert_eq!(
        c.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        CURRENT_FORMAT
    );
    assert!(c
        .execute("UPDATE format_snapshots SET snapshot=snapshot", [])
        .is_err());
    assert!(c.execute("DELETE FROM format_snapshots", []).is_err());
    assert!(c
        .execute(
            "INSERT OR REPLACE INTO format_snapshots SELECT run_id,snapshot FROM format_snapshots",
            [],
        )
        .is_err());
    c.execute(
        "WITH RECURSIVE sequence(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM sequence WHERE n<100)
         INSERT INTO format_snapshots SELECT printf('%04d',n),?1 FROM sequence",
        [format.encode().unwrap()],
    )
    .unwrap();
    // The malformed record sorts immediately after a valid full page.
    c.execute_batch(
        "DROP TRIGGER format_snapshots_no_update;
        UPDATE format_snapshots SET snapshot=CAST(snapshot || ' ' AS BLOB) WHERE run_id='before'",
    )
    .unwrap();
    drop(c);
    let mut invalid = Db::local(&guard, &from_v5, &keys, domain, false).unwrap();
    assert_eq!(invalid.read_format(&run), Err(StorageError::Corrupt));
    assert_eq!(invalid.list_formats(None), Err(StorageError::Corrupt));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file6 = v6.join("catalog.sqlite");
    fs::copy(&file5, &file6).unwrap();
    let c = open(&file6);
    c.execute_batch(include_str!("../../../migrations/sqlite/0008_formats.sql"))
        .unwrap();
    c.execute_batch("PRAGMA user_version=6").unwrap();
    drop(c);
    let reuse = ReuseSnapshot::decode(
        br#"{"schema_version":1,"observed_at":"2026-03-01T00:00:00Z","slots":[
        {"scope":0,"asset":0,"ordinal":1,"kind":"token","representative":0},
        {"scope":0,"asset":1,"ordinal":1,"kind":"token","representative":0}
    ]}"#,
    )
    .unwrap();
    let mut source = Db::edit_existing(&guard, &v6, &keys, domain).unwrap();
    source.put_format(&run, &format).unwrap();
    let before_upgrade = fs::read(&file6).unwrap();
    assert_eq!(
        source.put_reuse(&run, &reuse),
        Err(StorageError::InvalidRecord)
    );
    assert!(source.read_reuse(&run).unwrap().is_none());
    assert!(source.list_reuse(None).unwrap().runs.is_empty());
    source.copy_to(&guard, &from_v6, &keys).unwrap();
    assert_eq!(fs::read(&file6).unwrap(), before_upgrade);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v6, &keys, domain).unwrap();
    assert_eq!(target.read_lineage(&run).unwrap().unwrap(), lineage);
    assert_eq!(target.read_format(&run).unwrap().unwrap(), format);
    target.put_reuse(&run, &reuse).unwrap();
    assert_eq!(target.read_reuse(&run).unwrap().unwrap(), reuse);
    target.verify().unwrap();
    drop(target);

    let c = open(&from_v6.join("catalog.sqlite"));
    assert_eq!(
        c.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        CURRENT_FORMAT
    );
    assert!(c
        .execute(
            "UPDATE credential_reuse_snapshots SET snapshot=snapshot",
            []
        )
        .is_err());
    assert!(c
        .execute("DELETE FROM credential_reuse_snapshots", [])
        .is_err());
    assert!(c.execute("INSERT OR REPLACE INTO credential_reuse_snapshots SELECT run_id,snapshot FROM credential_reuse_snapshots", []).is_err());
    c.execute(
        "WITH RECURSIVE sequence(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM sequence WHERE n<100)
         INSERT INTO credential_reuse_snapshots SELECT printf('%04d',n),?1 FROM sequence",
        [reuse.encode().unwrap()],
    )
    .unwrap();
    c.execute_batch(
        "DROP TRIGGER credential_reuse_no_update;
        UPDATE credential_reuse_snapshots SET snapshot=CAST(snapshot || ' ' AS BLOB) WHERE run_id='before'",
    ).unwrap();
    drop(c);
    let mut invalid = Db::local(&guard, &from_v6, &keys, domain, false).unwrap();
    assert_eq!(invalid.read_reuse(&run), Err(StorageError::Corrupt));
    assert_eq!(invalid.list_reuse(None), Err(StorageError::Corrupt));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file7 = v7.join("catalog.sqlite");
    fs::copy(&file6, &file7).unwrap();
    let c = open(&file7);
    c.execute_batch(include_str!(
        "../../../migrations/sqlite/0009_credential_reuse.sql"
    ))
    .unwrap();
    c.execute_batch("PRAGMA user_version=7").unwrap();
    drop(c);
    let report =
        OpenPgpSnapshot::decode(include_bytes!("../../../fixtures/openpgp-snapshot-v1.json"))
            .unwrap();
    let mut source = Db::edit_existing(&guard, &v7, &keys, domain).unwrap();
    source.put_reuse(&run, &reuse).unwrap();
    let before_upgrade = fs::read(&file7).unwrap();
    assert_eq!(
        source.put_openpgp(&run, &report),
        Err(StorageError::InvalidRecord)
    );
    assert!(source.read_openpgp(&run).unwrap().is_none());
    assert!(source.list_openpgp(None).unwrap().runs.is_empty());
    source.copy_to(&guard, &from_v7, &keys).unwrap();
    assert_eq!(fs::read(&file7).unwrap(), before_upgrade);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v7, &keys, domain).unwrap();
    assert_eq!(target.read_lineage(&run).unwrap().unwrap(), lineage);
    assert_eq!(target.read_format(&run).unwrap().unwrap(), format);
    assert_eq!(target.read_reuse(&run).unwrap().unwrap(), reuse);
    target.put_openpgp(&run, &report).unwrap();
    assert_eq!(target.read_openpgp(&run).unwrap().unwrap(), report);
    target.verify().unwrap();
    drop(target);
    let c = open(&from_v7.join("catalog.sqlite"));
    assert!(c
        .execute("UPDATE openpgp_snapshots SET snapshot=snapshot", [])
        .is_err());
    assert!(c.execute("DELETE FROM openpgp_snapshots", []).is_err());
    assert!(c.execute("INSERT OR REPLACE INTO openpgp_snapshots SELECT run_id,snapshot FROM openpgp_snapshots", []).is_err());
    c.execute(
        "WITH RECURSIVE sequence(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM sequence WHERE n<100)
         INSERT INTO openpgp_snapshots SELECT printf('%04d',n),?1 FROM sequence",
        [report.encode().unwrap()],
    )
    .unwrap();
    c.execute_batch(
        "DROP TRIGGER openpgp_no_update;
        UPDATE openpgp_snapshots SET snapshot=CAST(snapshot || ' ' AS BLOB) WHERE run_id='before'",
    )
    .unwrap();
    drop(c);
    let mut invalid = Db::local(&guard, &from_v7, &keys, domain, false).unwrap();
    assert_eq!(invalid.read_openpgp(&run), Err(StorageError::Corrupt));
    assert_eq!(invalid.list_openpgp(None), Err(StorageError::Corrupt));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file8 = v8.join("catalog.sqlite");
    fs::copy(&file7, &file8).unwrap();
    let c = open(&file8);
    c.execute_batch(include_str!("../../../migrations/sqlite/0010_openpgp.sql"))
        .unwrap();
    c.execute_batch("PRAGMA user_version=8").unwrap();
    drop(c);
    let ssh =
        SshSnapshot::decode(include_bytes!("../../../fixtures/ssh-snapshot-v1.json")).unwrap();
    let mut source = Db::edit_existing(&guard, &v8, &keys, domain).unwrap();
    source.put_openpgp(&run, &report).unwrap();
    let before_upgrade = fs::read(&file8).unwrap();
    assert_eq!(source.put_ssh(&run, &ssh), Err(StorageError::InvalidRecord));
    assert!(source.read_ssh(&run).unwrap().is_none());
    assert!(source.list_ssh(None).unwrap().runs.is_empty());
    source.copy_to(&guard, &from_v8, &keys).unwrap();
    assert_eq!(fs::read(&file8).unwrap(), before_upgrade);
    drop(source);

    let mut target = Db::edit_existing(&guard, &from_v8, &keys, domain).unwrap();
    assert_eq!(target.read_openpgp(&run).unwrap().unwrap(), report);
    assert!(target.list_ssh(None).unwrap().runs.is_empty());
    target.put_ssh(&run, &ssh).unwrap();
    assert_eq!(target.read_ssh(&run).unwrap().unwrap(), ssh);
    target.verify().unwrap();
    drop(target);

    let c = open(&from_v8.join("catalog.sqlite"));
    assert!(c
        .execute("UPDATE ssh_snapshots SET snapshot=snapshot", [])
        .is_err());
    assert!(c.execute("DELETE FROM ssh_snapshots", []).is_err());
    assert!(c
        .execute(
            "INSERT OR REPLACE INTO ssh_snapshots SELECT run_id,snapshot FROM ssh_snapshots",
            []
        )
        .is_err());
    c.execute_batch("DROP TRIGGER ssh_no_update; UPDATE ssh_snapshots SET snapshot=CAST(snapshot || ' ' AS BLOB)").unwrap();
    drop(c);
    let mut invalid = Db::local(&guard, &from_v8, &keys, domain, false).unwrap();
    assert_eq!(invalid.read_ssh(&run), Err(StorageError::Corrupt));
    assert_eq!(invalid.list_ssh(None), Err(StorageError::Corrupt));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file9 = v9.join("catalog.sqlite");
    fs::copy(&file8, &file9).unwrap();
    let c = open(&file9);
    c.execute_batch(include_str!("../../../migrations/sqlite/0011_ssh.sql"))
        .unwrap();
    c.execute_batch("PRAGMA user_version=9").unwrap();
    drop(c);
    let x509 =
        X509Snapshot::decode(include_bytes!("../../../fixtures/x509-snapshot-v1.json")).unwrap();
    let mut source = Db::edit_existing(&guard, &v9, &keys, domain).unwrap();
    source.put_ssh(&run, &ssh).unwrap();
    let before_upgrade = fs::read(&file9).unwrap();
    assert_eq!(
        source.put_x509(&run, &x509),
        Err(StorageError::InvalidRecord)
    );
    assert!(source.read_x509(&run).unwrap().is_none());
    assert!(source.list_x509(None).unwrap().runs.is_empty());
    source.copy_to(&guard, &from_v9, &keys).unwrap();
    assert_eq!(fs::read(&file9).unwrap(), before_upgrade);
    drop(source);

    let mut target = Db::edit_existing(&guard, &from_v9, &keys, domain).unwrap();
    assert_eq!(target.read_ssh(&run).unwrap().unwrap(), ssh);
    assert!(target.list_x509(None).unwrap().runs.is_empty());
    target.put_x509(&run, &x509).unwrap();
    assert_eq!(target.read_x509(&run).unwrap().unwrap(), x509);
    target.verify().unwrap();
    drop(target);

    let c = open(&from_v9.join("catalog.sqlite"));
    assert!(c
        .execute("UPDATE x509_snapshots SET snapshot=snapshot", [])
        .is_err());
    assert!(c.execute("DELETE FROM x509_snapshots", []).is_err());
    assert!(c
        .execute(
            "INSERT OR REPLACE INTO x509_snapshots SELECT run_id,snapshot FROM x509_snapshots",
            []
        )
        .is_err());
    c.execute_batch("DROP TRIGGER x509_no_update; UPDATE x509_snapshots SET snapshot=CAST(snapshot || ' ' AS BLOB)").unwrap();
    drop(c);
    let mut invalid = Db::local(&guard, &from_v9, &keys, domain, false).unwrap();
    assert_eq!(invalid.read_x509(&run), Err(StorageError::Corrupt));
    assert_eq!(invalid.list_x509(None), Err(StorageError::Corrupt));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file10 = v10.join("catalog.sqlite");
    fs::copy(&file9, &file10).unwrap();
    let c = open(&file10);
    c.execute_batch(include_str!("../../../migrations/sqlite/0012_x509.sql"))
        .unwrap();
    c.execute_batch("PRAGMA user_version=10").unwrap();
    drop(c);
    let report = KeepassSnapshot::decode(keepass::INVENTORY).unwrap();
    let mut source = Db::edit_existing(&guard, &v10, &keys, domain).unwrap();
    source.put_x509(&run, &x509).unwrap();
    let before_upgrade = fs::read(&file10).unwrap();
    assert_eq!(
        source.put_keepass(&run, &report),
        Err(StorageError::InvalidRecord)
    );
    assert!(source.read_keepass(&run).unwrap().is_none());
    assert!(source.list_keepass(None).unwrap().runs.is_empty());
    source.copy_to(&guard, &from_v10, &keys).unwrap();
    assert_eq!(fs::read(&file10).unwrap(), before_upgrade);
    drop(source);

    let mut target = Db::edit_existing(&guard, &from_v10, &keys, domain).unwrap();
    assert_eq!(target.read_x509(&run).unwrap().unwrap(), x509);
    keepass::exercise(&mut target);
    target.verify().unwrap();
    drop(target);

    let c = open(&from_v10.join("catalog.sqlite"));
    assert!(c
        .execute("UPDATE keepass_snapshots SET snapshot=snapshot", [])
        .is_err());
    assert!(c.execute("DELETE FROM keepass_snapshots", []).is_err());
    assert!(c.execute("INSERT OR REPLACE INTO keepass_snapshots SELECT run_id,snapshot FROM keepass_snapshots", []).is_err());
    c.execute_batch(
        "DROP TRIGGER keepass_no_update;
        UPDATE keepass_snapshots SET snapshot=CAST(snapshot || ' ' AS BLOB) WHERE run_id='8101'",
    )
    .unwrap();
    drop(c);
    let mut invalid = Db::local(&guard, &from_v10, &keys, domain, false).unwrap();
    assert_eq!(
        invalid.read_keepass(&RunId::parse("8101").unwrap()),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_keepass(Some(&RunId::parse("8000").unwrap())),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file11 = v11.join("catalog.sqlite");
    fs::copy(&file10, &file11).unwrap();
    let c = open(&file11);
    c.execute_batch(include_str!("../../../migrations/sqlite/0013_keepass.sql"))
        .unwrap();
    c.execute_batch("PRAGMA user_version=11").unwrap();
    drop(c);
    let comparison = KeepassComparison::decode(include_bytes!(
        "../../../fixtures/keepass-comparison-v1.json"
    ))
    .unwrap();
    let mut source = Db::edit_existing(&guard, &v11, &keys, domain).unwrap();
    source.put_keepass(&run, &report).unwrap();
    let before_upgrade = fs::read(&file11).unwrap();
    assert!(source.read_keepass_comparison(&run).unwrap().is_none());
    assert!(source
        .list_keepass_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    assert_eq!(
        source.put_keepass_comparison(&run, &comparison),
        Err(StorageError::InvalidRecord)
    );
    source.copy_to(&guard, &from_v11, &keys).unwrap();
    assert_eq!(fs::read(&file11).unwrap(), before_upgrade);
    drop(source);

    let mut target = Db::edit_existing(&guard, &from_v11, &keys, domain).unwrap();
    assert_eq!(target.read_x509(&run).unwrap().unwrap(), x509);
    assert_eq!(target.read_keepass(&run).unwrap().unwrap(), report);
    for id in 8001..=8101 {
        target
            .put_keepass_comparison(&RunId::parse(&id.to_string()).unwrap(), &comparison)
            .unwrap();
    }
    let start = RunId::parse("8000").unwrap();
    let page = target.list_keepass_comparisons(Some(&start)).unwrap();
    assert_eq!(page.runs.len(), 100);
    let cursor = RunId::parse(page.next_after.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.as_str(), "8100");
    let page = target.list_keepass_comparisons(Some(&cursor)).unwrap();
    assert!(page.next_after.is_none());
    assert_eq!(page.runs[0].run, "8101");
    let last = RunId::parse("8101").unwrap();
    assert_eq!(
        target.read_keepass_comparison(&last).unwrap().as_ref(),
        Some(&comparison)
    );
    target.verify().unwrap();
    drop(target);

    let c = open(&from_v11.join("catalog.sqlite"));
    for mutation in [
        "UPDATE keepass_comparisons SET snapshot=snapshot",
        "DELETE FROM keepass_comparisons",
        "INSERT OR REPLACE INTO keepass_comparisons SELECT run_id,snapshot FROM keepass_comparisons",
    ] {
        assert!(c.execute(mutation, []).is_err());
    }
    c.execute_batch(
        "DROP TRIGGER keepass_comparison_no_update;
        UPDATE keepass_comparisons SET snapshot=CAST(snapshot || ' ' AS BLOB) WHERE run_id='8101'",
    )
    .unwrap();
    drop(c);
    let mut invalid = Db::local(&guard, &from_v11, &keys, domain, false).unwrap();
    assert_eq!(
        invalid.read_keepass_comparison(&last),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_keepass_comparisons(Some(&start)),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file12 = v12.join("catalog.sqlite");
    fs::copy(&file11, &file12).unwrap();
    let c = open(&file12);
    c.execute_batch(include_str!(
        "../../../migrations/sqlite/0014_keepass_comparison.sql"
    ))
    .unwrap();
    c.execute_batch("PRAGMA user_version=12").unwrap();
    drop(c);
    let mut source = Db::edit_existing(&guard, &v12, &keys, domain).unwrap();
    source.put_keepass_comparison(&run, &comparison).unwrap();
    let before_upgrade = fs::read(&file12).unwrap();
    let fresh = RunId::parse("move-evidence").unwrap();
    let scan_report = ScanReport::default();
    let graph = ds_discovery::projection::snapshot(&scan_report, domain, at, at).unwrap();
    let roots = ["/synthetic".into()];
    let capture = FileObjectCapture {
        version_diagnostics: None,
        boot_id: *b"12345678-4321-1234-1234-123456789abc",
        objects: Vec::new(),
    };
    assert_eq!(
        source.record_scan_with_file_objects(
            &fresh,
            &graph,
            &scan_report,
            &roots,
            true,
            Some(&capture)
        ),
        Err(StorageError::InvalidRecord),
    );
    assert!(source.load_graph(&fresh).unwrap().is_none());
    source.copy_to(&guard, &from_v12, &keys).unwrap();
    assert_eq!(fs::read(&file12).unwrap(), before_upgrade);
    drop(source);

    let mut target = Db::edit_existing(&guard, &from_v12, &keys, domain).unwrap();
    assert_eq!(
        target.read_keepass_comparison(&run).unwrap(),
        Some(comparison)
    );
    assert_eq!(target.read_keepass(&run).unwrap().unwrap(), report);
    target
        .record_scan_with_file_objects(&fresh, &graph, &scan_report, &roots, true, Some(&capture))
        .unwrap();
    target.verify().unwrap();
    drop(target);
    let c = open(&from_v12.join("catalog.sqlite"));
    for sql in [
        "UPDATE file_object_captures SET epoch_tag=epoch_tag",
        "DELETE FROM file_object_captures",
        "INSERT OR REPLACE INTO file_object_captures SELECT snapshot_id,epoch_tag FROM file_object_captures",
    ] {
        assert!(c.execute(sql, []).is_err());
    }
    drop(c);

    let file13 = v13.join("catalog.sqlite");
    fs::copy(&file12, &file13).unwrap();
    let c = open(&file13);
    c.execute_batch(include_str!(
        "../../../migrations/sqlite/0015_file_objects.sql"
    ))
    .unwrap();
    c.execute_batch("PRAGMA user_version=13").unwrap();
    drop(c);
    let mut source = Db::edit_existing(&guard, &v13, &keys, domain).unwrap();
    source
        .record_scan_with_file_objects(&fresh, &graph, &scan_report, &roots, true, Some(&capture))
        .unwrap();
    let prior =
        serde_json::to_value(source.identity_at(&run, "occ.00000", at, None).unwrap()).unwrap();
    assert_eq!(prior["declaration"]["event"], 1);
    assert!(prior["declaration"].get("move_basis").is_none());
    let before_upgrade = fs::read(&file13).unwrap();
    source.copy_to(&guard, &from_v13, &keys).unwrap();
    assert_eq!(fs::read(&file13).unwrap(), before_upgrade);
    drop(source);
    let target = Db::local(&guard, &from_v13, &keys, domain, false).unwrap();
    assert_eq!(
        serde_json::to_value(target.identity_at(&run, "occ.00000", at, None).unwrap()).unwrap(),
        prior
    );
    target.verify().unwrap();
    drop(target);
    let c = open(&from_v13.join("catalog.sqlite"));
    let count: u32 = c
        .query_row(
            "SELECT count(*) FROM file_object_captures WHERE snapshot_id=?1",
            [fresh.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    drop(c);

    let file14 = v14.join("catalog.sqlite");
    fs::copy(&file13, &file14).unwrap();
    let c = open(&file14);
    c.execute_batch(include_str!(
        "../../../migrations/sqlite/0016_identity_move_review.sql"
    ))
    .unwrap();
    c.execute_batch("PRAGMA user_version=14").unwrap();
    drop(c);
    let frozen = fs::read(&file14).unwrap();
    let mut source = Db::local(&guard, &v14, &keys, domain, false).unwrap();
    assert_eq!(source.read_lineage(&run).unwrap().as_ref(), Some(&lineage));
    source.copy_to(&guard, &from_v14, &keys).unwrap();
    assert_eq!(fs::read(&file14).unwrap(), frozen);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v14, &keys, domain).unwrap();
    assert_eq!(target.read_lineage(&run).unwrap().as_ref(), Some(&lineage));
    target.put_lineage(&run, &lineage).unwrap();
    target.verify().unwrap();
    drop(target);
    let c = open(&from_v14.join("catalog.sqlite"));
    let sequence: i64 = c
        .query_row(
            "SELECT sequence FROM workload_lineage_receipts WHERE snapshot_id=?1",
            [run.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sequence, 1);
    for mutation in [
        "UPDATE workload_lineage_receipts SET sequence=2",
        "DELETE FROM workload_lineage_receipts",
        "INSERT OR REPLACE INTO workload_lineage_receipts SELECT sequence,snapshot_id FROM workload_lineage_receipts",
    ] {
        assert!(c.execute(mutation, []).is_err());
    }
    c.execute_batch(
        "DROP TRIGGER workload_lineage_receipt_no_delete; DELETE FROM workload_lineage_receipts",
    )
    .unwrap();
    drop(c);
    let invalid = Db::local(&guard, &from_v14, &keys, domain, false).unwrap();
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    drop(invalid);

    let file15 = v15.join("catalog.sqlite");
    fs::copy(&file14, &file15).unwrap();
    let c = open(&file15);
    c.execute_batch(include_str!(
        "../../../migrations/sqlite/0017_workload_lineage_receipts.sql"
    ))
    .unwrap();
    c.execute_batch("PRAGMA user_version=15").unwrap();
    drop(c);
    let snapshot = KubernetesSnapshot::decode(include_bytes!(
        "../../../fixtures/kubernetes-snapshot-v1.json"
    ))
    .unwrap();
    let frozen = fs::read(&file15).unwrap();
    let mut source = Db::edit_existing(&guard, &v15, &keys, domain).unwrap();
    assert_eq!(
        source.put_kubernetes(&run, &snapshot),
        Err(StorageError::InvalidRecord)
    );
    assert_eq!(source.read_kubernetes(&run).unwrap(), None);
    source.copy_to(&guard, &from_v15, &keys).unwrap();
    assert_eq!(fs::read(&file15).unwrap(), frozen);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v15, &keys, domain).unwrap();
    target.put_kubernetes(&run, &snapshot).unwrap();
    assert_eq!(target.read_kubernetes(&run).unwrap(), Some(snapshot));
    assert_eq!(target.read_lineage(&run).unwrap().as_ref(), Some(&lineage));
    target.verify().unwrap();
    drop(target);
    let c = open(&from_v15.join("catalog.sqlite"));
    for sql in [
        "UPDATE kubernetes_snapshots SET snapshot=snapshot",
        "DELETE FROM kubernetes_snapshots",
        "INSERT OR REPLACE INTO kubernetes_snapshots SELECT run_id,snapshot FROM kubernetes_snapshots",
    ] {
        assert!(c.execute(sql, []).is_err());
    }
    c.execute_batch("DROP TRIGGER kubernetes_snapshot_no_update; UPDATE kubernetes_snapshots SET snapshot=CAST('{}' AS BLOB)").unwrap();
    drop(c);
    let invalid = Db::local(&guard, &from_v15, &keys, domain, false).unwrap();
    assert_eq!(invalid.read_kubernetes(&run), Err(StorageError::Corrupt));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    drop(invalid);

    let file16 = v16.join("catalog.sqlite");
    fs::copy(&file15, &file16).unwrap();
    let c = open(&file16);
    c.execute_batch(include_str!(
        "../../../migrations/sqlite/0018_kubernetes.sql"
    ))
    .unwrap();
    c.execute_batch("PRAGMA user_version=16").unwrap();
    drop(c);
    let snapshot = KubernetesSnapshot::decode(include_bytes!(
        "../../../fixtures/kubernetes-snapshot-v1.json"
    ))
    .unwrap();
    let comparison = Comparison::decode(include_bytes!(
        "../../../fixtures/kubernetes-comparison-v1.json"
    ))
    .unwrap();
    let mut source = Db::edit_existing(&guard, &v16, &keys, domain).unwrap();
    source.put_kubernetes(&run, &snapshot).unwrap();
    assert_eq!(
        source.put_kubernetes_comparison(&run, &comparison),
        Err(StorageError::InvalidRecord)
    );
    assert_eq!(source.read_kubernetes_comparison(&run).unwrap(), None);
    assert!(source
        .list_kubernetes_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    let frozen = fs::read(&file16).unwrap();
    source.copy_to(&guard, &from_v16, &keys).unwrap();
    assert_eq!(fs::read(&file16).unwrap(), frozen);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v16, &keys, domain).unwrap();
    target.put_kubernetes_comparison(&run, &comparison).unwrap();
    assert_eq!(target.read_kubernetes(&run).unwrap(), Some(snapshot));
    assert_eq!(
        target.read_kubernetes_comparison(&run).unwrap().as_ref(),
        Some(&comparison)
    );
    target.verify().unwrap();
    drop(target);

    let c = open(&from_v16.join("catalog.sqlite"));
    for sql in [
        "UPDATE kubernetes_comparisons SET snapshot=snapshot",
        "DELETE FROM kubernetes_comparisons",
        "INSERT OR REPLACE INTO kubernetes_comparisons SELECT run_id,snapshot FROM kubernetes_comparisons",
    ] {
        assert!(c.execute(sql, []).is_err());
    }
    c.execute(
        "WITH RECURSIVE sequence(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM sequence WHERE n<100)
         INSERT INTO kubernetes_comparisons SELECT printf('%04d',n),?1 FROM sequence",
        [comparison.encode().unwrap()],
    )
    .unwrap();
    c.execute_batch(
        "DROP TRIGGER kubernetes_comparison_no_update;
         UPDATE kubernetes_comparisons SET snapshot=CAST(snapshot || ' ' AS BLOB) WHERE run_id='before'",
    ).unwrap();
    drop(c);
    let invalid = Db::local(&guard, &from_v16, &keys, domain, false).unwrap();
    assert_eq!(
        invalid.read_kubernetes_comparison(&run),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_kubernetes_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file17 = v17.join("catalog.sqlite");
    fs::copy(&file16, &file17).unwrap();
    let connection = open(&file17);
    connection
        .execute_batch(include_str!(
            "../../../migrations/sqlite/0019_kubernetes_comparison.sql"
        ))
        .unwrap();
    connection.execute_batch("PRAGMA user_version=17").unwrap();
    drop(connection);
    let earlier = FormatSnapshot::new(at, vec![(Format::OtherText, false)]).unwrap();
    let later =
        FormatSnapshot::new("2026-01-02T00:00:00Z", vec![(Format::JsonObject, true)]).unwrap();
    let pair =
        format_comparison::ComparisonSnapshot::from_snapshots(&earlier, &later, [0, 0]).unwrap();
    let mut source = Db::edit_existing(&guard, &v17, &keys, domain).unwrap();
    source.put_kubernetes_comparison(&run, &comparison).unwrap();
    assert_eq!(
        source.put_format_comparison(&run, &pair),
        Err(StorageError::InvalidRecord)
    );
    assert!(source.read_format_comparison(&run).unwrap().is_none());
    assert!(source
        .list_format_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    let frozen = fs::read(&file17).unwrap();
    source.copy_to(&guard, &from_v17, &keys).unwrap();
    assert_eq!(fs::read(&file17).unwrap(), frozen);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v17, &keys, domain).unwrap();
    assert_eq!(
        target.read_kubernetes_comparison(&run).unwrap().as_ref(),
        Some(&comparison)
    );
    target.put_format_comparison(&run, &pair).unwrap();
    assert_eq!(
        target.read_format_comparison(&run).unwrap().as_ref(),
        Some(&pair)
    );
    target.verify().unwrap();
    drop(target);

    let connection = open(&from_v17.join("catalog.sqlite"));
    for sql in [
        "UPDATE format_comparisons SET snapshot=snapshot",
        "DELETE FROM format_comparisons",
        "INSERT OR REPLACE INTO format_comparisons SELECT run_id,snapshot FROM format_comparisons",
    ] {
        assert!(connection.execute(sql, []).is_err());
    }
    connection
        .execute_batch(
            "DROP TRIGGER format_comparison_no_update;
        UPDATE format_comparisons SET snapshot=CAST(snapshot || ' ' AS BLOB)",
        )
        .unwrap();
    drop(connection);
    let invalid = Db::local(&guard, &from_v17, &keys, domain, false).unwrap();
    assert_eq!(
        invalid.read_format_comparison(&run),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_format_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let file18 = v18.join("catalog.sqlite");
    fs::copy(&file17, &file18).unwrap();
    let connection = open(&file18);
    connection
        .execute_batch(include_str!(
            "../../../migrations/sqlite/0020_format_comparison.sql"
        ))
        .unwrap();
    connection.execute_batch("PRAGMA user_version=18").unwrap();
    let prior = connection.query_row(
        "SELECT (SELECT event_id FROM identity_events WHERE snapshot_id='before' AND ordinal=0 ORDER BY sequence DESC LIMIT 1)",
        [], |row| row.get::<_, Option<u32>>(0),
    ).unwrap();
    drop(connection);
    let format_run = RunId::parse("linked-format").unwrap();
    let mut source = Db::edit_existing(&guard, &v18, &keys, domain).unwrap();
    source.put_format_comparison(&run, &pair).unwrap();
    source.put_format(&format_run, &earlier).unwrap();
    source
        .declare_identity(
            &run,
            "occ.00000",
            IdentityDeclaration {
                event: 9100,
                prior,
                asset: 99,
                version: 1,
                effective: at,
            },
        )
        .unwrap();
    assert_eq!(
        source.declare_identity_format(9100, 0, at, Some((&format_run, 0))),
        Err(StorageError::InvalidRecord)
    );
    let frozen = fs::read(&file18).unwrap();
    source.copy_to(&guard, &from_v18, &keys).unwrap();
    assert_eq!(fs::read(&file18).unwrap(), frozen);
    let mut target = Db::edit_existing(&guard, &from_v18, &keys, domain).unwrap();
    assert_eq!(target.read_format_comparison(&run).unwrap(), Some(pair));
    assert_eq!(
        target
            .declare_identity_format(9100, 0, at, Some((&format_run, 0)))
            .unwrap(),
        1
    );
    let reader = target
        .identity_views(99, None, WorkloadReferences::Omit)
        .unwrap()
        .with_format_evidence(None)
        .unwrap();
    let view = serde_json::to_value(reader.page(at, 0).unwrap().context).unwrap();
    assert_eq!(
        view["members"][0]["format_evidence"]["sample"]["observations"],
        serde_json::json!(["other-text"])
    );
    drop(reader);
    target.verify().unwrap();
    drop(target);

    let drop_archives_after_aws_profile = |connection: &rusqlite::Connection| {
        connection
            .execute_batch(
                "DROP TABLE partition_plan_archives;
                 DROP TABLE IF EXISTS file_version_reason_positions;
                 DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings;
                 DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; DROP TABLE apache_tls_certificate_comparisons; DROP TABLE partition_capture_plans; DROP TABLE postgres_client_certificate_comparisons; DROP TABLE cargo_registry_workload_comparisons;
                 DROP TABLE gradle_workload_comparisons;
                 DROP TABLE gnupg_ownertrust_comparisons;
                 DROP TABLE gnupg_ownertrust_reviews;
                 DROP TABLE gnupg_keyring_comparisons;",
            )
            .unwrap();
    };
    let drop_openpgp_workload_archive = |connection: &rusqlite::Connection| {
        drop_archives_after_aws_profile(connection);
        connection
            .execute_batch(
                "DROP TABLE aws_profile_comparisons; DROP TABLE capture_lineage_comparisons; DROP TABLE java_tls_workload_comparisons; DROP TABLE pip_tls_workload_comparisons; DROP TABLE keepass_workload_comparisons; DROP TABLE capture_impact_comparisons;
                 DROP TABLE move_reviews; DROP TABLE openpgp_workload_comparisons",
            )
            .unwrap();
    };
    let v29 = root.join("v29");
    let from_v29 = root.join("from-v29");
    let copied_v30 = root.join("copied-v30");
    for dir in [&v29, &from_v29, &copied_v30] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file29 = v29.join("catalog.sqlite");
    fs::copy(from_v18.join("catalog.sqlite"), &file29).unwrap();
    let connection = open(&file29);
    drop_openpgp_workload_archive(&connection);
    connection.execute_batch("PRAGMA user_version=29").unwrap();
    drop(connection);
    let frozen29 = fs::read(&file29).unwrap();
    let previous = Db::local(&guard, &v29, &keys, domain, false).unwrap();
    previous.verify().unwrap();
    assert!(previous
        .read_openpgp_workload_comparison(&run)
        .unwrap()
        .is_none());
    assert!(previous
        .list_openpgp_workload_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    previous.copy_to(&guard, &from_v29, &keys).unwrap();
    assert_eq!(fs::read(&file29).unwrap(), frozen29);
    drop(previous);
    let record = openpgp_workload_archive::comparison(true);
    let mut upgraded = Db::edit_existing(&guard, &from_v29, &keys, domain).unwrap();
    assert!(upgraded.read_format_comparison(&run).unwrap().is_some());
    upgraded
        .put_openpgp_workload_comparison(&run, &record)
        .unwrap();
    upgraded.verify().unwrap();
    upgraded.copy_to(&guard, &copied_v30, &keys).unwrap();
    drop(upgraded);
    let copied = Db::local(&guard, &copied_v30, &keys, domain, false).unwrap();
    assert_eq!(
        copied.read_openpgp_workload_comparison(&run).unwrap(),
        Some(record)
    );
    copied.verify().unwrap();
    drop(copied);

    let v30 = root.join("v30");
    let from_v30 = root.join("from-v30");
    for dir in [&v30, &from_v30] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file30 = v30.join("catalog.sqlite");
    fs::copy(copied_v30.join("catalog.sqlite"), &file30).unwrap();
    let connection = open(&file30);
    drop_archives_after_aws_profile(&connection);
    connection
        .execute_batch(
            "DROP TABLE aws_profile_comparisons; DROP TABLE capture_lineage_comparisons; DROP TABLE java_tls_workload_comparisons; DROP TABLE pip_tls_workload_comparisons; DROP TABLE keepass_workload_comparisons; DROP TABLE capture_impact_comparisons; DROP TABLE move_reviews;
             PRAGMA user_version=30",
        )
        .unwrap();
    drop(connection);
    let original = fs::read(&file30).unwrap();
    let mut previous = Db::edit_existing(&guard, &v30, &keys, domain).unwrap();
    let review = move_review_archive::fixture(true);
    assert_eq!(
        previous.put_move_review(&run, &review),
        Err(StorageError::InvalidRecord)
    );
    assert!(previous.list_move_reviews(None).unwrap().runs.is_empty());
    previous.copy_to(&guard, &from_v30, &keys).unwrap();
    assert_eq!(fs::read(&file30).unwrap(), original);
    drop(previous);
    let mut upgraded = Db::edit_existing(&guard, &from_v30, &keys, domain).unwrap();
    assert!(upgraded
        .read_openpgp_workload_comparison(&run)
        .unwrap()
        .is_some());
    move_review_archive::exercise(&mut upgraded);
    upgraded.verify().unwrap();
    drop(upgraded);

    let v31 = root.join("v31");
    let from_v31 = root.join("from-v31");
    for dir in [&v31, &from_v31] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file31 = v31.join("catalog.sqlite");
    fs::copy(from_v30.join("catalog.sqlite"), &file31).unwrap();
    let connection = open(&file31);
    drop_archives_after_aws_profile(&connection);
    connection
        .execute_batch("DROP TABLE aws_profile_comparisons; DROP TABLE capture_lineage_comparisons; DROP TABLE java_tls_workload_comparisons; DROP TABLE pip_tls_workload_comparisons; DROP TABLE keepass_workload_comparisons; DROP TABLE capture_impact_comparisons; PRAGMA user_version=31")
        .unwrap();
    drop(connection);
    let original = fs::read(&file31).unwrap();
    let previous = Db::local(&guard, &v31, &keys, domain, false).unwrap();
    assert!(previous
        .list_capture_impact_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    previous.copy_to(&guard, &from_v31, &keys).unwrap();
    assert_eq!(fs::read(&file31).unwrap(), original);
    let destination = Db::local(&guard, &from_v31, &keys, domain, false).unwrap();
    let review_id = RunId::parse("9201").unwrap();
    assert_eq!(
        destination.read_move_review(&review_id).unwrap(),
        previous.read_move_review(&review_id).unwrap()
    );
    assert!(destination
        .list_capture_impact_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    destination.verify().unwrap();
    drop((previous, destination));

    let v32 = root.join("v32");
    let from_v32 = root.join("from-v32");
    for dir in [&v32, &from_v32] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file32 = v32.join("catalog.sqlite");
    fs::copy(from_v31.join("catalog.sqlite"), &file32).unwrap();
    let connection = open(&file32);
    drop_archives_after_aws_profile(&connection);
    connection
        .execute_batch("DROP TABLE aws_profile_comparisons; DROP TABLE capture_lineage_comparisons; DROP TABLE java_tls_workload_comparisons; DROP TABLE pip_tls_workload_comparisons; DROP TABLE keepass_workload_comparisons; PRAGMA user_version=32")
        .unwrap();
    drop(connection);
    let original = fs::read(&file32).unwrap();
    let mut previous = Db::edit_existing(&guard, &v32, &keys, domain).unwrap();
    previous.verify().unwrap();
    let source = |sequence, completed_at: &str| RecordedKeepassSource {
        capture: ds_domain::file_objects::history::Capture {
            sequence,
            completed_at: completed_at.into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 2,
        },
        vault_ordinal: 0,
        key_file_ordinal: Some(1),
    };
    let paired = KeepassComparison::decode(include_bytes!(
        "../../../fixtures/keepass-comparison-v1.json"
    ))
    .unwrap()
    .with_recorded_sources([
        source(17, "2026-03-01T00:00:00Z"),
        source(18, "2026-03-02T00:00:00Z"),
    ])
    .unwrap();
    let [earlier, later] = paired.inventories().map(|snapshot| {
        VaultReview::new(
            KeepassSnapshot::decode(&snapshot.encode().unwrap()).unwrap(),
            &VaultReviewRequest::new(None, None, None).unwrap(),
            0,
            None,
        )
        .unwrap()
    });
    let comparison = vault_workloads::Comparison::new(
        paired,
        earlier,
        later,
        vault_workloads::Alignment {
            workloads: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        previous.put_keepass_workload_comparison(&run, &comparison),
        Err(StorageError::InvalidRecord)
    );
    previous.copy_to(&guard, &from_v32, &keys).unwrap();
    assert_eq!(fs::read(&file32).unwrap(), original);
    let mut destination = Db::edit_existing(&guard, &from_v32, &keys, domain).unwrap();
    assert_eq!(
        destination.read_move_review(&review_id).unwrap(),
        previous.read_move_review(&review_id).unwrap()
    );
    destination
        .put_keepass_workload_comparison(&run, &comparison)
        .unwrap();
    assert_eq!(
        destination.read_keepass_workload_comparison(&run).unwrap(),
        Some(comparison)
    );
    destination.verify().unwrap();
    drop((previous, destination));

    let v33 = root.join("v33");
    let from_v33 = root.join("from-v33");
    let pip_copy = root.join("pip-archive-copy");
    let pip_refused = root.join("pip-archive-refused");
    for dir in [&v33, &from_v33, &pip_copy, &pip_refused] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file33 = v33.join("catalog.sqlite");
    fs::copy(from_v32.join("catalog.sqlite"), &file33).unwrap();
    let connection = open(&file33);
    drop_archives_after_aws_profile(&connection);
    connection
        .execute_batch("DROP TABLE aws_profile_comparisons; DROP TABLE capture_lineage_comparisons; DROP TABLE java_tls_workload_comparisons; DROP TABLE pip_tls_workload_comparisons; PRAGMA user_version=33")
        .unwrap();
    drop(connection);
    let original = fs::read(&file33).unwrap();
    let mut previous = Db::edit_existing(&guard, &v33, &keys, domain).unwrap();
    let comparison = pip_tls_workload_archive::comparison(true);
    assert_eq!(
        previous.put_pip_tls_workload_comparison(&run, &comparison),
        Err(StorageError::InvalidRecord)
    );
    assert!(previous
        .list_pip_tls_workload_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    previous.copy_to(&guard, &from_v33, &keys).unwrap();
    assert_eq!(fs::read(&file33).unwrap(), original);
    let mut destination = Db::edit_existing(&guard, &from_v33, &keys, domain).unwrap();
    assert_eq!(
        destination.read_keepass_workload_comparison(&run).unwrap(),
        previous.read_keepass_workload_comparison(&run).unwrap()
    );
    pip_tls_workload_archive::exercise(&mut destination);
    destination.verify().unwrap();
    destination.copy_to(&guard, &pip_copy, &keys).unwrap();
    let copied = Db::local(&guard, &pip_copy, &keys, domain, false).unwrap();
    copied.verify().unwrap();
    let first = RunId::parse(&pip_tls_workload_archive::FIRST_RUN.to_string()).unwrap();
    assert_eq!(
        copied.read_pip_tls_workload_comparison(&first).unwrap(),
        Some(comparison)
    );
    drop((previous, destination, copied));

    let connection = open(&from_v33.join("catalog.sqlite"));
    assert!(connection
        .execute(
            "INSERT INTO pip_tls_workload_comparisons VALUES ('oversized', zeroblob(?1))",
            [PIP_MAX_STORED_BYTES + 1],
        )
        .is_err());
    for sql in [
        "INSERT OR REPLACE INTO pip_tls_workload_comparisons SELECT * FROM pip_tls_workload_comparisons",
        "UPDATE pip_tls_workload_comparisons SET snapshot=snapshot",
        "DELETE FROM pip_tls_workload_comparisons",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    let last = (pip_tls_workload_archive::FIRST_RUN + PIP_PAGE_SIZE).to_string();
    connection
        .execute_batch("DROP TRIGGER pip_tls_workload_comparison_no_update")
        .unwrap();
    connection.execute(
        "UPDATE pip_tls_workload_comparisons SET snapshot=CAST(snapshot||' ' AS BLOB) WHERE run_id=?1",
        [&last],
    ).unwrap();
    drop(connection);
    let invalid = Db::local(&guard, &from_v33, &keys, domain, false).unwrap();
    assert_eq!(
        invalid.read_pip_tls_workload_comparison(&RunId::parse(&last).unwrap()),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_pip_tls_workload_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &pip_refused, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&pip_refused).unwrap().next().is_none());
    drop(invalid);

    let v34 = root.join("v34");
    let from_v34 = root.join("from-v34");
    let java_copy = root.join("java-archive-copy");
    let java_refused = root.join("java-archive-refused");
    for dir in [&v34, &from_v34, &java_copy, &java_refused] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file34 = v34.join("catalog.sqlite");
    fs::copy(pip_copy.join("catalog.sqlite"), &file34).unwrap();
    let connection = open(&file34);
    drop_archives_after_aws_profile(&connection);
    connection
        .execute_batch("DROP TABLE aws_profile_comparisons; DROP TABLE capture_lineage_comparisons; DROP TABLE java_tls_workload_comparisons; PRAGMA user_version=34")
        .unwrap();
    drop(connection);
    let frozen = fs::read(&file34).unwrap();
    let mut previous = Db::edit_existing(&guard, &v34, &keys, domain).unwrap();
    let comparison = java_tls_workload_archive::comparison(true);
    assert_eq!(
        previous.put_java_tls_workload_comparison(&run, &comparison),
        Err(StorageError::InvalidRecord)
    );
    assert!(previous
        .list_java_tls_workload_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    previous.copy_to(&guard, &from_v34, &keys).unwrap();
    assert_eq!(fs::read(&file34).unwrap(), frozen);
    let mut destination = Db::edit_existing(&guard, &from_v34, &keys, domain).unwrap();
    let pip_first = RunId::parse(&pip_tls_workload_archive::FIRST_RUN.to_string()).unwrap();
    assert_eq!(
        destination
            .read_pip_tls_workload_comparison(&pip_first)
            .unwrap(),
        previous
            .read_pip_tls_workload_comparison(&pip_first)
            .unwrap()
    );
    java_tls_workload_archive::exercise(&mut destination);
    destination.verify().unwrap();
    destination.copy_to(&guard, &java_copy, &keys).unwrap();
    let copied = Db::local(&guard, &java_copy, &keys, domain, false).unwrap();
    let first = RunId::parse(&java_tls_workload_archive::FIRST_RUN.to_string()).unwrap();
    assert_eq!(
        copied.read_java_tls_workload_comparison(&first).unwrap(),
        Some(comparison)
    );
    drop((previous, destination, copied));

    let v35 = root.join("v35");
    let from_v35 = root.join("from-v35");
    let lineage_copy = root.join("lineage-archive-copy");
    let lineage_refused = root.join("lineage-archive-refused");
    for dir in [&v35, &from_v35, &lineage_copy, &lineage_refused] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file35 = v35.join("catalog.sqlite");
    fs::copy(java_copy.join("catalog.sqlite"), &file35).unwrap();
    let connection = open(&file35);
    drop_archives_after_aws_profile(&connection);
    connection
        .execute_batch("DROP TABLE aws_profile_comparisons; DROP TABLE capture_lineage_comparisons; PRAGMA user_version=35")
        .unwrap();
    drop(connection);
    let original = fs::read(&file35).unwrap();
    let previous = Db::local(&guard, &v35, &keys, domain, false).unwrap();
    let archive = RunId::parse("lineage-archive").unwrap();
    assert!(previous
        .read_capture_lineage_comparison(&archive)
        .unwrap()
        .is_none());
    previous.copy_to(&guard, &from_v35, &keys).unwrap();
    assert_eq!(fs::read(&file35).unwrap(), original);
    let mut upgraded = Db::edit_existing(&guard, &from_v35, &keys, domain).unwrap();
    assert!(upgraded
        .read_java_tls_workload_comparison(&first)
        .unwrap()
        .is_some());
    for (name, captured, workload) in [
        ("archive-before", "2026-10-01T00:00:00Z", 61),
        ("archive-after", "2026-10-02T00:00:00Z", 62),
    ] {
        let capture = RunId::parse(name).unwrap();
        let graph =
            ds_discovery::projection::snapshot(&initial_scan_report, domain, captured, captured)
                .unwrap();
        upgraded
            .record_scan(
                &capture,
                &graph,
                &initial_scan_report,
                &["/synthetic".into()],
                true,
            )
            .unwrap();
        let scan = upgraded.read_snapshot(&capture).unwrap().unwrap();
        let at_ns = scan.completed_ns();
        let declarations = serde_json::json!([{
            "workload":workload,"occurrence":0,"observed_ns":at_ns,"valid_from_ns":at_ns
        }]);
        let lineage =
            ScanLineage::from_reference_bytes(scan, &serde_json::to_vec(&declarations).unwrap())
                .unwrap();
        upgraded.put_lineage(&capture, &lineage).unwrap();
    }
    let request = LineageComparisonRequest::decode(
        br#"{"schema_version":1,
        "earlier":{"run":"archive-before","as_of":"2026-10-01T00:00:00Z"},
        "later":{"run":"archive-after","as_of":"2026-10-02T00:00:00Z"},
        "files":[{"earlier":0,"later":0}],"alignment":{"workloads":[{"earlier":61,"later":62}]}}"#,
    )
    .unwrap();
    upgraded
        .save_capture_lineage_comparison(&archive, request)
        .unwrap();
    let saved = upgraded
        .read_capture_lineage_comparison(&archive)
        .unwrap()
        .unwrap();
    upgraded.copy_to(&guard, &lineage_copy, &keys).unwrap();
    let copy = Db::local(&guard, &lineage_copy, &keys, domain, false).unwrap();
    assert_eq!(
        copy.read_capture_lineage_comparison(&archive).unwrap(),
        Some(saved)
    );
    drop((previous, upgraded, copy));
    let damaged = open(&lineage_copy.join("catalog.sqlite"));
    for sql in [
        "INSERT OR REPLACE INTO capture_lineage_comparisons SELECT * FROM capture_lineage_comparisons",
        "UPDATE capture_lineage_comparisons SET snapshot=snapshot",
        "DELETE FROM capture_lineage_comparisons",
    ] {
        assert!(damaged.execute(sql, []).is_err(), "{sql}");
    }
    damaged
        .execute_batch("DROP TRIGGER capture_lineage_comparison_no_update")
        .unwrap();
    assert_eq!(
        damaged
            .execute(
                "UPDATE capture_lineage_comparisons SET earlier_run_id=?1 WHERE run_id=?2",
                [run.as_str(), archive.as_str()],
            )
            .unwrap(),
        1
    );
    drop(damaged);
    let damaged = Db::local(&guard, &lineage_copy, &keys, domain, false).unwrap();
    assert_eq!(
        damaged.read_capture_lineage_comparison(&archive),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        damaged.list_capture_lineage_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(damaged.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        damaged.copy_to(&guard, &lineage_refused, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&lineage_refused).unwrap().next().is_none());
    drop(damaged);

    let connection = open(&from_v34.join("catalog.sqlite"));
    assert!(connection
        .execute(
            "INSERT INTO java_tls_workload_comparisons VALUES ('oversized', zeroblob(?1))",
            [JAVA_MAX_STORED_BYTES + 1],
        )
        .is_err());
    for sql in [
        "INSERT OR REPLACE INTO java_tls_workload_comparisons SELECT * FROM java_tls_workload_comparisons",
        "UPDATE java_tls_workload_comparisons SET snapshot=snapshot",
        "DELETE FROM java_tls_workload_comparisons",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    let last = (java_tls_workload_archive::FIRST_RUN + JAVA_PAGE_SIZE).to_string();
    connection
        .execute_batch("DROP TRIGGER java_tls_workload_comparison_no_update")
        .unwrap();
    connection.execute(
        "UPDATE java_tls_workload_comparisons SET snapshot=CAST(snapshot||' ' AS BLOB) WHERE run_id=?1",
        [&last],
    ).unwrap();
    drop(connection);
    let invalid = Db::local(&guard, &from_v34, &keys, domain, false).unwrap();
    assert_eq!(
        invalid.read_java_tls_workload_comparison(&RunId::parse(&last).unwrap()),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_java_tls_workload_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &java_refused, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&java_refused).unwrap().next().is_none());
    drop(invalid);

    let connection = open(&from_v30.join("catalog.sqlite"));
    for sql in [
        "INSERT OR REPLACE INTO move_reviews SELECT * FROM move_reviews",
        "UPDATE move_reviews SET snapshot=snapshot",
        "DELETE FROM move_reviews",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    connection
        .execute_batch(
            "DROP TRIGGER move_review_no_update;
         UPDATE move_reviews SET snapshot=CAST(snapshot||' ' AS BLOB) WHERE run_id='9217'",
        )
        .unwrap();
    drop(connection);
    let invalid = Db::local(&guard, &from_v30, &keys, domain, false).unwrap();
    assert!(invalid
        .read_move_review(&RunId::parse("9201").unwrap())
        .unwrap()
        .is_some());
    assert_eq!(invalid.list_move_reviews(None), Err(StorageError::Corrupt));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    drop(invalid);

    let connection = open(&from_v29.join("catalog.sqlite"));
    for sql in [
        "INSERT OR REPLACE INTO openpgp_workload_comparisons SELECT * FROM openpgp_workload_comparisons",
        "UPDATE openpgp_workload_comparisons SET snapshot=snapshot",
        "DELETE FROM openpgp_workload_comparisons",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    connection.execute_batch(
        "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<16)
         INSERT INTO openpgp_workload_comparisons SELECT printf('%04d',n),snapshot
         FROM seq CROSS JOIN openpgp_workload_comparisons WHERE run_id='before';
         DROP TRIGGER openpgp_workload_comparison_no_update;
         UPDATE openpgp_workload_comparisons SET snapshot=CAST(snapshot||' ' AS BLOB) WHERE run_id='before'",
    ).unwrap();
    drop(connection);
    let invalid = Db::local(&guard, &from_v29, &keys, domain, false).unwrap();
    assert!(invalid
        .read_openpgp_workload_comparison(&RunId::parse("0001").unwrap())
        .unwrap()
        .is_some());
    assert_eq!(
        invalid.read_openpgp_workload_comparison(&run),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_openpgp_workload_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);

    let drop_review_archive = |connection: &rusqlite::Connection| {
        drop_openpgp_workload_archive(connection);
        connection
            .execute_batch("DROP TABLE credential_reuse_reviews")
            .unwrap();
    };
    let drop_v27 = |connection: &rusqlite::Connection| {
        drop_review_archive(connection);
        connection
            .execute_batch(
                "DROP TRIGGER verified_format_event_scope; DROP TABLE verified_occurrence_formats",
            )
            .unwrap();
    };
    let drop_v26 = |connection: &rusqlite::Connection| {
        drop_v27(connection);
        connection
            .execute_batch("DROP TABLE verified_format_origins; DROP TABLE file_object_changes")
            .unwrap();
    };
    let v19 = root.join("v19");
    let from_v19 = root.join("from-v19");
    for dir in [&v19, &from_v19] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file19 = v19.join("catalog.sqlite");
    fs::copy(from_v18.join("catalog.sqlite"), &file19).unwrap();
    let connection = open(&file19);
    drop_v26(&connection);
    connection
        .execute_batch(
            "DROP TABLE identity_comparisons; DROP TABLE x509_comparisons;
             DROP TABLE format_lineage; DROP TABLE file_object_modifications;
             DROP TABLE systemd_comparisons;
             DROP TABLE compose_comparisons;
             DROP INDEX history_by_scope_sequence;
             PRAGMA user_version=19",
        )
        .unwrap();
    drop(connection);
    let frozen = fs::read(&file19).unwrap();
    let source = Db::edit_existing(&guard, &v19, &keys, domain).unwrap();
    let record = StoredComparison::decode(include_bytes!(
        "../../../fixtures/identity-comparison-v1.json"
    ))
    .unwrap();
    let mut source = source;
    assert_eq!(
        source.put_identity_comparison(&run, &record),
        Err(StorageError::InvalidRecord)
    );
    source.copy_to(&guard, &from_v19, &keys).unwrap();
    assert_eq!(fs::read(&file19).unwrap(), frozen);
    let mut upgraded = Db::edit_existing(&guard, &from_v19, &keys, domain).unwrap();
    upgraded.put_identity_comparison(&run, &record).unwrap();
    upgraded.verify().unwrap();
    drop(upgraded);
    let previous = root.join("v20");
    let destination = root.join("from-v20");
    for dir in [&previous, &destination] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let previous_file = previous.join("catalog.sqlite");
    fs::copy(from_v19.join("catalog.sqlite"), &previous_file).unwrap();
    let old = open(&previous_file);
    drop_v26(&old);
    old.execute_batch(
        "DROP TABLE x509_comparisons; DROP TABLE format_lineage;
         DROP TABLE file_object_modifications; DROP INDEX history_by_scope_sequence;
         DROP TABLE systemd_comparisons;
         DROP TABLE compose_comparisons;
         PRAGMA user_version=20",
    )
    .unwrap();
    drop(old);
    let frozen = fs::read(&previous_file).unwrap();
    let mut old = Db::local(&guard, &previous, &keys, domain, false).unwrap();
    assert!(old.read_x509_comparison(&run).unwrap().is_none());
    old.copy_to(&guard, &destination, &keys).unwrap();
    assert_eq!(fs::read(&previous_file).unwrap(), frozen);
    let mut new = Db::edit_existing(&guard, &destination, &keys, domain).unwrap();
    assert!(new.read_identity_comparison(&run).unwrap().is_some());
    let snapshot = x509_comparison::Comparison::decode(include_bytes!(
        "../../../fixtures/x509-comparison-v1.json"
    ))
    .unwrap();
    new.put_x509_comparison(&run, &snapshot).unwrap();
    assert_eq!(
        new.read_x509_comparison(&run).unwrap().as_ref(),
        Some(&snapshot)
    );
    let formats =
        FormatLineage::decode(include_bytes!("../../../fixtures/format-lineage-v1.json")).unwrap();
    let capture = RunId::parse("format-capture").unwrap();
    new.put_format(&capture, formats.format()).unwrap();
    new.verify().unwrap();
    drop(new);
    let connection = open(&destination.join("catalog.sqlite"));
    for sql in [
        "INSERT OR REPLACE INTO x509_comparisons SELECT * FROM x509_comparisons",
        "UPDATE x509_comparisons SET snapshot=snapshot",
        "DELETE FROM x509_comparisons",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    drop(connection);
    let v21 = root.join("v21");
    let from_v21 = root.join("from-v21");
    for dir in [&v21, &from_v21] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file21 = v21.join("catalog.sqlite");
    fs::copy(destination.join("catalog.sqlite"), &file21).unwrap();
    let connection = open(&file21);
    drop_v26(&connection);
    connection
        .execute_batch(
            "DROP TABLE format_lineage; DROP TABLE file_object_modifications;
             DROP INDEX history_by_scope_sequence; DROP TABLE systemd_comparisons;
             DROP TABLE compose_comparisons;
             PRAGMA user_version=21",
        )
        .unwrap();
    drop(connection);
    let frozen = fs::read(&file21).unwrap();
    let mut previous = Db::local(&guard, &v21, &keys, domain, false).unwrap();
    assert!(previous.read_format_lineage(&capture).unwrap().is_none());
    previous.copy_to(&guard, &from_v21, &keys).unwrap();
    assert_eq!(fs::read(&file21).unwrap(), frozen);
    let mut upgraded = Db::edit_existing(&guard, &from_v21, &keys, domain).unwrap();
    assert_eq!(
        upgraded.read_x509_comparison(&run).unwrap().as_ref(),
        Some(&snapshot)
    );
    assert_eq!(
        upgraded.read_format(&capture).unwrap().as_ref(),
        Some(formats.format())
    );
    let absent = RunId::parse("missing-format-capture").unwrap();
    assert_eq!(
        upgraded.put_format_lineage(&absent, &formats),
        Err(StorageError::InvalidRecord)
    );
    upgraded.put_format_lineage(&capture, &formats).unwrap();
    assert_eq!(
        upgraded.read_format_lineage(&capture).unwrap().as_ref(),
        Some(&formats)
    );
    upgraded.verify().unwrap();
    drop(upgraded);
    let v22 = root.join("v22");
    let from_v22 = root.join("from-v22");
    for dir in [&v22, &from_v22] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file22 = v22.join("catalog.sqlite");
    fs::copy(from_v21.join("catalog.sqlite"), &file22).unwrap();
    let connection = open(&file22);
    drop_v26(&connection);
    connection
        .execute_batch(
            "DROP TABLE file_object_modifications; DROP INDEX history_by_scope_sequence;
             DROP TABLE systemd_comparisons;
             DROP TABLE compose_comparisons;
             PRAGMA user_version=22",
        )
        .unwrap();
    drop(connection);
    let original = fs::read(&file22).unwrap();
    let previous = Db::local(&guard, &v22, &keys, domain, false).unwrap();
    previous.copy_to(&guard, &from_v22, &keys).unwrap();
    assert_eq!(fs::read(&file22).unwrap(), original);
    let mut upgraded = Db::local(&guard, &from_v22, &keys, domain, false).unwrap();
    assert_eq!(
        upgraded.read_format_lineage(&capture).unwrap().as_ref(),
        Some(&formats)
    );
    upgraded.verify().unwrap();
    drop(upgraded);
    let v23 = root.join("v23");
    let from_v23 = root.join("from-v23");
    let systemd_copy = root.join("systemd-copy");
    for dir in [&v23, &from_v23, &systemd_copy] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file23 = v23.join("catalog.sqlite");
    fs::copy(from_v22.join("catalog.sqlite"), &file23).unwrap();
    let connection = open(&file23);
    drop_v26(&connection);
    connection
        .execute_batch("DROP TABLE compose_comparisons; DROP TABLE systemd_comparisons; PRAGMA user_version=23")
        .unwrap();
    drop(connection);
    let frozen = fs::read(&file23).unwrap();
    let source = Db::local(&guard, &v23, &keys, domain, false).unwrap();
    assert_eq!(source.read_systemd_comparison(&run).unwrap(), None);
    assert!(source
        .list_systemd_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    source.copy_to(&guard, &from_v23, &keys).unwrap();
    assert_eq!(fs::read(&file23).unwrap(), frozen);
    let pair = systemd_comparison::Comparison::decode(include_bytes!(
        "../../../fixtures/systemd-lineage-comparison-v1.json"
    ))
    .unwrap();
    let mut upgraded = Db::edit_existing(&guard, &from_v23, &keys, domain).unwrap();
    for _ in 0..2 {
        upgraded.put_systemd_comparison(&run, &pair).unwrap();
    }
    assert_eq!(
        upgraded.read_systemd_comparison(&run).unwrap().as_ref(),
        Some(&pair)
    );
    assert_eq!(
        upgraded.read_format_lineage(&capture).unwrap().as_ref(),
        Some(&formats)
    );
    upgraded.verify().unwrap();
    upgraded.copy_to(&guard, &systemd_copy, &keys).unwrap();
    drop(upgraded);
    let replayed = Db::local(&guard, &systemd_copy, &keys, domain, false).unwrap();
    assert_eq!(
        replayed.read_systemd_comparison(&run).unwrap().as_ref(),
        Some(&pair)
    );
    assert_eq!(
        replayed.list_systemd_comparisons(None).unwrap().runs[0].paired_targets,
        2
    );
    drop(replayed);
    let v24 = root.join("v24");
    let from_v24 = root.join("from-v24");
    let compose_copy = root.join("compose-copy");
    for dir in [&v24, &from_v24, &compose_copy] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file24 = v24.join("catalog.sqlite");
    fs::copy(systemd_copy.join("catalog.sqlite"), &file24).unwrap();
    let connection = open(&file24);
    drop_v26(&connection);
    connection
        .execute_batch("DROP TABLE compose_comparisons; PRAGMA user_version=24")
        .unwrap();
    drop(connection);
    let frozen24 = fs::read(&file24).unwrap();
    let source = Db::local(&guard, &v24, &keys, domain, false).unwrap();
    assert!(source.read_compose_comparison(&run).unwrap().is_none());
    source.copy_to(&guard, &from_v24, &keys).unwrap();
    assert_eq!(fs::read(&file24).unwrap(), frozen24);
    let compose = compose_comparison::Comparison::decode(include_bytes!(
        "../../../fixtures/compose-lineage-comparison-v1.json"
    ))
    .unwrap();
    let mut upgraded = Db::edit_existing(&guard, &from_v24, &keys, domain).unwrap();
    assert_eq!(
        upgraded.read_systemd_comparison(&run).unwrap().as_ref(),
        Some(&pair)
    );
    for _ in 0..2 {
        upgraded.put_compose_comparison(&run, &compose).unwrap();
    }
    assert_eq!(
        upgraded.read_compose_comparison(&run).unwrap().as_ref(),
        Some(&compose)
    );
    upgraded.verify().unwrap();
    upgraded.copy_to(&guard, &compose_copy, &keys).unwrap();
    drop(upgraded);
    let replayed = Db::local(&guard, &compose_copy, &keys, domain, false).unwrap();
    assert_eq!(
        replayed.read_compose_comparison(&run).unwrap().as_ref(),
        Some(&compose)
    );
    assert_eq!(
        replayed.list_compose_comparisons(None).unwrap().runs[0].paired_targets,
        3
    );
    drop(replayed);
    let v25 = root.join("v25");
    let from_v25 = root.join("from-v25");
    for dir in [&v25, &from_v25] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file25 = v25.join("catalog.sqlite");
    fs::copy(compose_copy.join("catalog.sqlite"), &file25).unwrap();
    let connection = open(&file25);
    drop_v26(&connection);
    connection.pragma_update(None, "user_version", 25).unwrap();
    drop(connection);
    let frozen25 = fs::read(&file25).unwrap();
    let source = Db::local(&guard, &v25, &keys, domain, false).unwrap();
    source.verify().unwrap();
    source.copy_to(&guard, &from_v25, &keys).unwrap();
    assert_eq!(fs::read(&file25).unwrap(), frozen25);
    let upgraded = Db::local(&guard, &from_v25, &keys, domain, false).unwrap();
    upgraded.verify().unwrap();
    assert_eq!(
        upgraded.read_compose_comparison(&run).unwrap().as_ref(),
        Some(&compose)
    );
    drop(upgraded);
    let connection = open(&from_v25.join("catalog.sqlite"));
    for table in [
        "file_object_changes",
        "verified_format_origins",
        "verified_occurrence_formats",
    ] {
        let rows: i64 = connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0);
    }
    drop(connection);

    let v26 = root.join("v26");
    let from_v26 = root.join("from-v26");
    for dir in [&v26, &from_v26] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file26 = v26.join("catalog.sqlite");
    fs::copy(from_v25.join("catalog.sqlite"), &file26).unwrap();
    let connection = open(&file26);
    drop_v27(&connection);
    connection.pragma_update(None, "user_version", 26).unwrap();
    drop(connection);
    let source_file = root.join("tracked.env");
    fs::write(&source_file, b"synthetic metadata").unwrap();
    let stamp = guard
        .inspect_local_file_version(&source_file, 8192)
        .unwrap();
    let track = FileObjectCapture {
        version_diagnostics: None,
        boot_id: *stamp.boot(),
        objects: vec![Some(FileObject {
            mount: stamp.mount(),
            device: stamp.device(),
            inode: stamp.inode(),
            born_seconds: stamp.born().0,
            born_nanos: stamp.born().1,
            modified: Some(stamp.modified()),
            changed: Some(stamp.changed()),
        })],
    };
    let inventory = ScanReport {
        visited: 1,
        regular_file_visits: 1,
        candidates: vec![ds_domain::Candidate {
            path_hex: ds_domain::path_hex(source_file.as_os_str().as_encoded_bytes()),
            profile_id: "dotenv".into(),
            kind: ds_domain::CandidateKind::ConfigurationCandidate,
            evidence: ds_domain::Evidence::FilenameOnly,
            size_bytes: stamp.size(),
        }],
        ..Default::default()
    };
    let observed = "2026-03-03T00:00:00Z";
    let recorded = ds_discovery::projection::snapshot(&inventory, domain, at, at).unwrap();
    let tracked = RunId::parse("tracked-26").unwrap();
    let legacy_run = RunId::parse("verified-at-26").unwrap();
    let legacy_report = FormatSnapshot::new(observed, vec![(Format::OtherText, false)]).unwrap();
    let mut source = Db::edit_existing(&guard, &v26, &keys, domain).unwrap();
    source
        .record_scan_with_file_objects(
            &tracked,
            &recorded,
            &inventory,
            std::slice::from_ref(&source_file),
            true,
            Some(&track),
        )
        .unwrap();
    source
        .declare_identity(
            &tracked,
            "occ.00000",
            IdentityDeclaration {
                event: 65_000,
                prior: None,
                asset: 401,
                version: 1,
                effective: at,
            },
        )
        .unwrap();
    let sequence = source
        .record_verified_format(
            &VerifiedFormatRequest {
                event: 65_000,
                prior: 0,
                run: &legacy_run,
                observed_at: observed,
                effective_at: observed,
                path: &source_file,
            },
            &stamp,
            &legacy_report,
        )
        .unwrap();
    assert!(matches!(
        source.occurrence_formats(&tracked, "occ.00000", 0),
        Err(StorageError::InvalidRecord)
    ));
    let frozen = fs::read(&file26).unwrap();
    source.copy_to(&guard, &from_v26, &keys).unwrap();
    assert_eq!(fs::read(&file26).unwrap(), frozen);
    drop(source);
    let mut target = Db::edit_existing(&guard, &from_v26, &keys, domain).unwrap();
    target.verify().unwrap();
    assert_eq!(
        target.read_format(&legacy_run).unwrap().as_ref(),
        Some(&legacy_report)
    );
    let reader = target
        .identity_views(401, None, WorkloadReferences::Omit)
        .unwrap()
        .with_format_evidence(None)
        .unwrap();
    let page = serde_json::to_value(reader.page(observed, 0).unwrap().context).unwrap();
    assert_eq!(
        page["members"][0]["format_evidence"]["source_verification"],
        "recorded_file_version"
    );
    assert_eq!(page["members"][0]["format_evidence"]["sequence"], sequence);
    drop(reader);
    assert!(target
        .occurrence_formats(&tracked, "occ.00000", 0)
        .unwrap()
        .items
        .is_empty());
    let occurrence_run = RunId::parse("verified-at-27").unwrap();
    let request = OccurrenceFormatRequest {
        scan: &tracked,
        occurrence: "occ.00000",
        run: &occurrence_run,
        observed_at: observed,
        path: &source_file,
    };
    use ds_domain::snapshot::Profile;
    for (profile, expected) in [
        (Profile::Dotenv, Ok(())),
        (Profile::UnprofiledFile, Err(StorageError::InvalidRecord)),
    ] {
        assert_eq!(
            target.check_occurrence_format_inputs_for_profile(
                std::slice::from_ref(&request),
                std::slice::from_ref(&stamp),
                Some(profile),
            ),
            expected
        );
    }
    assert_eq!(
        target.record_pending_occurrence_formats_for_profile(
            std::slice::from_ref(&request),
            std::slice::from_ref(&stamp),
            std::slice::from_ref(&legacy_report),
            Some(Profile::UnprofiledFile),
        ),
        Err(StorageError::InvalidRecord)
    );
    assert_eq!(target.read_format(&occurrence_run).unwrap(), None);
    assert_eq!(
        target
            .record_occurrence_formats(
                std::slice::from_ref(&request),
                std::slice::from_ref(&stamp),
                std::slice::from_ref(&legacy_report)
            )
            .unwrap(),
        vec![1]
    );
    let another = RunId::parse("pending-conflict").unwrap();
    assert_eq!(
        target.record_pending_occurrence_formats(
            &[OccurrenceFormatRequest {
                run: &another,
                ..request
            }],
            std::slice::from_ref(&stamp),
            std::slice::from_ref(&legacy_report),
        ),
        Err(StorageError::Conflict)
    );
    assert_eq!(target.read_format(&another).unwrap(), None);
    target.verify().unwrap();
    drop(target);
    let v27 = root.join("v27");
    let from_v27 = root.join("from-v27");
    for dir in [&v27, &from_v27] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file27 = v27.join("catalog.sqlite");
    fs::copy(from_v26.join("catalog.sqlite"), &file27).unwrap();
    let connection = open(&file27);
    drop_review_archive(&connection);
    connection.pragma_update(None, "user_version", 27).unwrap();
    drop(connection);
    let frozen27 = fs::read(&file27).unwrap();
    let source = Db::local(&guard, &v27, &keys, domain, false).unwrap();
    source.verify().unwrap();
    assert_eq!(
        source.require_occurrence_headers(),
        Err(StorageError::InvalidRecord)
    );
    source.copy_to(&guard, &from_v27, &keys).unwrap();
    assert_eq!(fs::read(&file27).unwrap(), frozen27);
    let upgraded = Db::local(&guard, &from_v27, &keys, domain, false).unwrap();
    upgraded.require_occurrence_headers().unwrap();
    assert_eq!(
        upgraded
            .occurrence_formats(&tracked, "occ.00000", 0)
            .unwrap()
            .items[0]
            .format_run,
        occurrence_run.as_str()
    );
    upgraded.verify().unwrap();
    drop(upgraded);

    {
        use ds_domain::credential_reuse::review::{storage::Store, Review};
        let v28 = root.join("v28");
        let from_v28 = root.join("from-v28");
        for dir in [&v28, &from_v28] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let file28 = v28.join("catalog.sqlite");
        fs::copy(from_v27.join("catalog.sqlite"), &file28).unwrap();
        let connection = open(&file28);
        drop_review_archive(&connection);
        connection.pragma_update(None, "user_version", 28).unwrap();
        drop(connection);
        let frozen28 = fs::read(&file28).unwrap();
        let review =
            Review::decode(include_bytes!("../../../fixtures/reuse-review-v1.json")).unwrap();
        let mut source = Db::edit_existing(&guard, &v28, &keys, domain).unwrap();
        assert!(source.read_reuse_review(&run).unwrap().is_none());
        assert!(source.list_reuse_reviews(None).unwrap().runs.is_empty());
        assert_eq!(
            source.put_reuse_review(&run, &review),
            Err(StorageError::InvalidRecord)
        );
        source.copy_to(&guard, &from_v28, &keys).unwrap();
        assert_eq!(fs::read(&file28).unwrap(), frozen28);
        let mut target = Db::edit_existing(&guard, &from_v28, &keys, domain).unwrap();
        target.put_reuse_review(&run, &review).unwrap();
        assert_eq!(target.read_reuse_review(&run).unwrap().unwrap(), review);
        target.verify().unwrap();
        drop(target);
        let connection = open(&from_v28.join("catalog.sqlite"));
        for sql in [
            "INSERT OR REPLACE INTO credential_reuse_reviews SELECT * FROM credential_reuse_reviews",
            "UPDATE credential_reuse_reviews SET snapshot=snapshot",
            "DELETE FROM credential_reuse_reviews",
        ] {
            assert!(connection.execute(sql, []).is_err(), "{sql}");
        }
        connection
            .execute_batch(
                "DROP TRIGGER reuse_review_no_update;
          UPDATE credential_reuse_reviews SET snapshot=CAST(snapshot||' ' AS BLOB)",
            )
            .unwrap();
        drop(connection);
        let corrupt = Db::local(&guard, &from_v28, &keys, domain, false).unwrap();
        assert_eq!(corrupt.read_reuse_review(&run), Err(StorageError::Corrupt));
        assert_eq!(corrupt.list_reuse_reviews(None), Err(StorageError::Corrupt));
        assert_eq!(corrupt.verify(), Err(StorageError::Corrupt));
    }

    let connection = open(&from_v26.join("catalog.sqlite"));
    for sql in [
        "INSERT OR REPLACE INTO verified_occurrence_formats SELECT * FROM verified_occurrence_formats",
        "UPDATE verified_occurrence_formats SET sequence=2",
        "DELETE FROM verified_occurrence_formats",
        "INSERT INTO verified_format_origins VALUES('verified-at-27',65000)",
        "INSERT INTO verified_occurrence_formats(format_run_id,snapshot_id,ordinal) VALUES('verified-at-26','tracked-26',0)",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    let early =
        FormatSnapshot::new("2020-01-01T00:00:00Z", vec![(Format::OtherText, false)]).unwrap();
    let prefix = FormatSnapshot::with_prefix_samples(
        observed,
        vec![(Format::KdbxHeader, CredentialValueKinds::default())],
        None,
        vec![0],
    )
    .unwrap();
    connection
        .execute_batch("DROP TRIGGER format_snapshots_no_update")
        .unwrap();
    drop(connection);
    for invalid in [prefix, early] {
        let connection = open(&from_v26.join("catalog.sqlite"));
        connection
            .execute(
                "UPDATE format_snapshots SET snapshot=?1 WHERE run_id='verified-at-27'",
                [invalid.encode().unwrap()],
            )
            .unwrap();
        drop(connection);
        let corrupt = Db::local(&guard, &from_v26, &keys, domain, false).unwrap();
        assert!(matches!(
            corrupt.occurrence_formats(&tracked, "occ.00000", 0),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(corrupt.verify(), Err(StorageError::Corrupt));
    }

    let connection = open(&from_v24.join("catalog.sqlite"));
    for sql in [
        "INSERT OR REPLACE INTO compose_comparisons SELECT * FROM compose_comparisons",
        "UPDATE compose_comparisons SET snapshot=snapshot",
        "DELETE FROM compose_comparisons",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    connection
        .execute_batch(
            "DROP TRIGGER compose_comparison_no_update;
         UPDATE compose_comparisons SET snapshot=CAST(snapshot||' ' AS BLOB)",
        )
        .unwrap();
    drop(connection);
    let invalid = Db::local(&guard, &from_v24, &keys, domain, false).unwrap();
    assert_eq!(
        invalid.read_compose_comparison(&run),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_compose_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    drop(invalid);
    let connection = open(&from_v23.join("catalog.sqlite"));
    assert_eq!(
        connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        CURRENT_FORMAT
    );
    for sql in [
        "INSERT OR REPLACE INTO systemd_comparisons SELECT * FROM systemd_comparisons",
        "UPDATE systemd_comparisons SET snapshot=snapshot",
        "DELETE FROM systemd_comparisons",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    connection
        .execute_batch(
            "DROP TRIGGER systemd_comparison_no_update;
         UPDATE systemd_comparisons SET snapshot=CAST(snapshot||' ' AS BLOB)",
        )
        .unwrap();
    drop(connection);
    let invalid = Db::local(&guard, &from_v23, &keys, domain, false).unwrap();
    assert_eq!(
        invalid.read_systemd_comparison(&run),
        Err(StorageError::Corrupt)
    );
    assert_eq!(
        invalid.list_systemd_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    drop(invalid);
    let connection = open(&from_v21.join("catalog.sqlite"));
    for sql in [
        "INSERT OR REPLACE INTO format_lineage SELECT * FROM format_lineage",
        "UPDATE format_lineage SET snapshot=snapshot",
        "DELETE FROM format_lineage",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    let mut changed = serde_json::to_value(formats.format()).unwrap();
    changed["observed_at"] = serde_json::json!("2026-02-28T00:00:00Z");
    let changed = FormatSnapshot::decode(&serde_json::to_vec(&changed).unwrap())
        .unwrap()
        .encode()
        .unwrap();
    connection
        .execute_batch("DROP TRIGGER format_snapshots_no_update")
        .unwrap();
    connection
        .execute(
            "UPDATE format_snapshots SET snapshot=?1 WHERE run_id=?2",
            rusqlite::params![changed, capture.as_str()],
        )
        .unwrap();
    drop(connection);
    let mut invalid = Db::local(&guard, &from_v21, &keys, domain, false).unwrap();
    assert!(matches!(
        invalid.read_format_lineage(&capture),
        Err(StorageError::Corrupt)
    ));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    drop(invalid);
    let connection = open(&from_v19.join("catalog.sqlite"));
    let version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .unwrap();
    assert_eq!(version, CURRENT_FORMAT);
    assert_eq!(
        connection
            .query_row("SELECT count(*) FROM identity_format_evidence", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
    {
        let prior_plan_catalog = root.join("v52-plan");
        let new_plan_catalog = root.join("from-v52-plan");
        for dir in [&prior_plan_catalog, &new_plan_catalog] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let prior_file = prior_plan_catalog.join("catalog.sqlite");
        fs::copy(from_v19.join("catalog.sqlite"), &prior_file).unwrap();
        let connection = open(&prior_file);
        connection
            .execute_batch("DROP TABLE partition_plan_archives; PRAGMA user_version=52")
            .unwrap();
        drop(connection);
        let plan_prefix = RunId::parse("archived-batch").unwrap();
        let plan_bytes = serde_json::to_vec(&serde_json::json!({
        "mode": "scan_partitions",
        "schema_version": 1,
        "visited": 1,
        "skipped": {},
        "complete_directory_listing": true,
        "partitions": [{"recursive": true, "targets_hex": [ds_domain::path_hex(b"/synthetic/target")]}],
    })).unwrap();
        assert!(ds_discovery::partitions::Plan::decode(&plan_bytes).is_some());
        let plan_binding = PartitionBinding {
            prefix: &plan_prefix,
            canonical_plan: &plan_bytes,
            profile_registry: Some(5),
            stream: false,
            metadata_only: true,
            with_headers: false,
        };
        let mut previous = Db::edit_existing(&guard, &prior_plan_catalog, &keys, domain).unwrap();
        assert_eq!(previous.bind_partition_registry(plan_binding).unwrap(), 5);
        assert_eq!(
            previous.archive_partition_plan(plan_binding),
            Err(StorageError::InvalidRecord)
        );
        drop(previous);
        let before = fs::read(&prior_file).unwrap();
        let previous = Db::local(&guard, &prior_plan_catalog, &keys, domain, false).unwrap();
        previous.copy_to(&guard, &new_plan_catalog, &keys).unwrap();
        assert_eq!(fs::read(prior_file).unwrap(), before);
        let mut migrated = Db::edit_existing(&guard, &new_plan_catalog, &keys, domain).unwrap();
        assert_eq!(migrated.bound_partition_registry(plan_binding).unwrap(), 5);
        assert_eq!(migrated.archive_partition_plan(plan_binding).unwrap(), 5);
        assert_eq!(
            migrated
                .read_archived_partition_plan(&plan_prefix, false, Some(5))
                .unwrap(),
            (5, plan_bytes.clone())
        );
        migrated.verify().unwrap();
        drop(migrated);
        let connection = open(&new_plan_catalog.join("catalog.sqlite"));
        for sql in [
            "INSERT OR REPLACE INTO partition_plan_archives SELECT * FROM partition_plan_archives",
            "UPDATE partition_plan_archives SET canonical_plan=canonical_plan",
            "DELETE FROM partition_plan_archives",
        ] {
            assert!(connection.execute(sql, []).is_err(), "{sql}");
        }
        connection
            .execute_batch(
                "DROP TRIGGER partition_plan_archives_no_update;
                 UPDATE partition_plan_archives
                 SET canonical_plan=CAST(substr(canonical_plan,1,length(canonical_plan)-1)||' ' AS BLOB)",
            )
            .unwrap();
        drop(connection);
        let mut corrupt = Db::edit_existing(&guard, &new_plan_catalog, &keys, domain).unwrap();
        assert_eq!(
            corrupt.archive_partition_plan(plan_binding),
            Err(StorageError::Corrupt)
        );
        assert_eq!(
            corrupt.read_archived_partition_plan(&plan_prefix, false, None),
            Err(StorageError::Corrupt)
        );
        assert_eq!(corrupt.verify(), Err(StorageError::Corrupt));
        assert_eq!(
            corrupt.copy_to(&guard, &refused_copy, &keys),
            Err(StorageError::Corrupt)
        );
        drop(corrupt);
    }

    // An older catalog could contain a canonical local report from a catalog
    // with different source captures. Exercise that case in the lookahead.
    let detached = root.join("detached-comparison");
    fs::DirBuilder::new().mode(0o700).create(&detached).unwrap();
    let detached_file = detached.join("catalog.sqlite");
    fs::copy(from_v19.join("catalog.sqlite"), &detached_file).unwrap();
    let detached_run = RunId::parse("zz-detached").unwrap();
    let detached_report = StoredComparison::decode(include_bytes!(
        "../../../fixtures/identity-comparison-v4.json"
    ))
    .unwrap();
    let archived = open(&detached_file);
    for portable in ["portable-a", "portable-b", "portable-c"] {
        archived
            .execute(
                "INSERT INTO identity_comparisons SELECT ?1,snapshot FROM identity_comparisons WHERE run_id=?2",
                rusqlite::params![portable, run.as_str()],
            )
            .unwrap();
    }
    archived
        .execute(
            "INSERT INTO identity_comparisons VALUES (?1,?2)",
            rusqlite::params![detached_run.as_str(), detached_report.encode().unwrap()],
        )
        .unwrap();
    drop(archived);
    let archived = Db::local(&guard, &detached, &keys, domain, false).unwrap();
    assert!(archived.read_identity_comparison(&run).unwrap().is_some());
    assert!(matches!(
        archived.read_identity_comparison(&detached_run),
        Err(StorageError::Corrupt)
    ));
    assert_eq!(
        archived.list_identity_comparisons(None),
        Err(StorageError::Corrupt)
    );
    assert_eq!(archived.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        archived.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    drop(archived);
    for sql in [
        "INSERT OR REPLACE INTO identity_comparisons SELECT * FROM identity_comparisons",
        "UPDATE identity_comparisons SET snapshot=snapshot",
        "DELETE FROM identity_comparisons",
    ] {
        assert!(connection.execute(sql, []).is_err(), "{sql}");
    }
    connection
        .execute_batch(
            "DROP TRIGGER identity_comparison_no_update;
        UPDATE identity_comparisons SET snapshot=CAST(snapshot||' ' AS BLOB)",
        )
        .unwrap();
    drop(connection);
    let corrupt = Db::local(&guard, &from_v19, &keys, domain, false).unwrap();
    assert!(matches!(
        corrupt.read_identity_comparison(&run),
        Err(StorageError::Corrupt)
    ));
    assert_eq!(corrupt.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        corrupt.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );

    let connection = open(&from_v18.join("catalog.sqlite"));
    assert!(connection
        .execute("UPDATE identity_format_evidence SET sample_position=2", [])
        .is_err());
    assert!(connection
        .execute("DELETE FROM identity_format_evidence", [])
        .is_err());
    connection
        .execute_batch(
            "DROP TRIGGER identity_format_evidence_no_update;
        UPDATE identity_format_evidence SET sample_position=2",
        )
        .unwrap();
    drop(connection);
    let invalid = Db::local(&guard, &from_v18, &keys, domain, false).unwrap();
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    drop(invalid);

    let c = open(&from_v4.join("catalog.sqlite"));
    assert!(c
        .execute(
            "UPDATE workload_lineage SET declarations=CAST('[]' AS BLOB)",
            []
        )
        .is_err());
    assert!(c.execute("DELETE FROM workload_lineage", []).is_err());
    c.execute_batch("DROP TRIGGER workload_lineage_no_update; UPDATE workload_lineage SET declarations=CAST('synthetic malformed' AS BLOB)").unwrap();
    drop(c);
    let mut invalid = Db::local(&guard, &from_v4, &keys, domain, false).unwrap();
    assert_eq!(invalid.read_lineage(&run), Err(StorageError::Corrupt));
    assert_eq!(invalid.verify(), Err(StorageError::Corrupt));
    assert_eq!(
        invalid.copy_to(&guard, &refused_copy, &keys),
        Err(StorageError::Corrupt)
    );
    assert!(fs::read_dir(&refused_copy).unwrap().next().is_none());
    drop(invalid);
    fs::remove_dir_all(&root).unwrap();
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
