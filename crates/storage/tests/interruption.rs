//! Simulate abrupt exit with a live SQLCipher transaction. All writes are
//! confined to a fresh synthetic directory created by the child itself.
#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ds_storage::StorageError;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../src/graph/keys.rs"]
mod keys;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::{coverage::CoverageReader, RunId, ScanReport};
    use ds_storage::graph::SqliteGraphCatalog as Db;
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        process::{self, Command},
    };
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let exe = std::env::current_exe().unwrap();
    let directory = |id| exe.parent().unwrap().join(format!("ds-interrupted-{id}"));
    let create = |d| fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    let domain = "domain.synthetic";
    let run = RunId::parse("before").unwrap();
    if std::env::args().nth(1).as_deref() == Some("--interrupt") {
        let root = directory(process::id());
        create(&root);
        let db = root.join("db");
        let key = root.join("keys");
        let backup = root.join("backup");
        for d in [&db, &key, &backup] {
            create(d);
        }
        keys::init_key(&guard, &key).unwrap();
        let mut catalog = Db::local(&guard, &db, &key, domain, true).unwrap();
        let at = "2026-01-01T00:00:00Z";
        let report = ScanReport {
            visited: 1,
            ..Default::default()
        };
        let g = ds_discovery::projection::snapshot(&report, domain, at, at).unwrap();
        catalog
            .record_scan(&run, &g, &report, &["/synthetic".into()], false)
            .unwrap();
        catalog.copy_to(&guard, &backup, &key).unwrap();
        drop(catalog);
        let session = rusqlite::Connection::open(db.join("catalog.sqlite")).unwrap();
        keys::unlock(&session, &keys::read_key(&guard, &key).unwrap()).unwrap();
        session
            .execute_batch(
                "PRAGMA synchronous=FULL; PRAGMA cache_size=2;
          BEGIN IMMEDIATE; DELETE FROM history; CREATE TABLE pending(value BLOB);
          INSERT INTO pending VALUES(zeroblob(524288))",
            )
            .unwrap();
        assert!(db.join("catalog.sqlite-journal").is_file());
        // No Rust destructors. The OS closes the DB and journal descriptors.
        process::exit(42);
    }
    let mut child = Command::new(&exe)
        .env_clear()
        .arg("--interrupt")
        .spawn()
        .unwrap();
    let root = directory(child.id());
    assert_eq!(child.wait().unwrap().code(), Some(42));
    let db = root.join("db");
    let key = root.join("keys");
    let journal = db.join("catalog.sqlite-journal");
    let original = fs::read(&journal).unwrap();
    assert!(!original.is_empty());
    for writable in [false, true] {
        assert!(Db::local(&guard, &db, &key, domain, writable).is_err());
    }
    assert_eq!(fs::read(journal).unwrap(), original);
    let restored = root.join("restored");
    create(&restored);
    Db::local(&guard, &root.join("backup"), &key, domain, false)
        .unwrap()
        .copy_to(&guard, &restored, &key)
        .unwrap();
    let mut recovered = Db::local(&guard, &restored, &key, domain, false).unwrap();
    assert_eq!(recovered.coverage(&run).unwrap().unwrap().visited, 1);
    recovered.verify().unwrap();
    drop(recovered);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
