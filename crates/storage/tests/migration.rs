//! Recreate the prior SQLCipher format from its frozen migrations.
#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ds_storage::StorageError;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../src/graph/keys.rs"]
mod keys;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::{coverage::Summary, RunId, ScanReport};
    use ds_storage::graph::{
        reviews::{Annotation, Purpose, State},
        GraphStoragePort, SqliteGraphCatalog as Db,
    };
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };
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
    let report = ScanReport {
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
    let graph = ds_discovery::projection::snapshot(&report, domain, at, at).unwrap();
    let summary = serde_json::to_vec(&Summary::from_scan(&report).unwrap()).unwrap();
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
    fs::remove_dir_all(&root).unwrap();
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
