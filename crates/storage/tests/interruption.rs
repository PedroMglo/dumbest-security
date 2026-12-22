//! Exercise abandoned SQLCipher transactions and unpublished encrypted copies.
//! All writes stay in a fresh synthetic directory created by the child.
#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ds_storage::StorageError;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../src/graph/keys.rs"]
mod keys;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::{coverage::CoverageReader, RunId, ScanReport};
    use ds_isolation::{CATALOG_COPY_FILE_NAME, CATALOG_FILE_NAME};
    use ds_storage::graph::SqliteGraphCatalog as Db;
    use std::{
        fs,
        io::{self, Read, Write},
        os::unix::fs::DirBuilderExt,
        path::Path,
        process::{self, Command, Stdio},
    };
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let exe = std::env::current_exe().unwrap();
    let directory = |id| exe.parent().unwrap().join(format!("ds-interrupted-{id}"));
    let create = |d| fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    let domain = "domain.synthetic";
    let run = RunId::parse("before").unwrap();
    let mut args = std::env::args();
    let action = args.nth(1);
    if action.as_deref() == Some("--recover") {
        let [source, keys, selected_domain, destination]: [String; 4] =
            args.collect::<Vec<_>>().try_into().unwrap();
        let recovered = Db::recover_copy_from(
            &guard,
            Path::new(&source),
            Path::new(&keys),
            &selected_domain,
            Path::new(&destination),
        );
        process::exit(if recovered.is_ok() { 0 } else { 1 });
    }
    if action.as_deref() == Some("--interrupt") {
        let root = directory(process::id());
        create(&root);
        let db = root.join("db");
        let key = root.join("keys");
        let backup = root.join("backup");
        let staged = root.join("staged");
        for d in [&db, &key, &backup, &staged] {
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
        // Represent the on-disk state after copy verification and before
        // publication, independently of the size and speed of the backup.
        fs::copy(
            backup.join(CATALOG_FILE_NAME),
            staged.join(CATALOG_COPY_FILE_NAME),
        )
        .unwrap();
        drop(catalog);
        let session = rusqlite::Connection::open_with_flags_and_vfs(
            db.join(CATALOG_FILE_NAME),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
            "unix",
        )
        .unwrap();
        keys::unlock(&session, &keys::read_key(&guard, &key).unwrap()).unwrap();
        session
            .execute_batch(
                "PRAGMA synchronous=FULL; PRAGMA cache_size=2;
          BEGIN IMMEDIATE; DELETE FROM history; CREATE TABLE pending(value BLOB);
          INSERT INTO pending VALUES(zeroblob(524288))",
            )
            .unwrap();
        assert!(db.join("catalog.sqlite-journal").is_file());
        io::stdout().write_all(b"R").unwrap();
        io::stdout().flush().unwrap();
        let mut release = [0];
        io::stdin().read_exact(&mut release).unwrap();
        assert_eq!(release, *b"X");
        // No Rust destructors. The OS closes the DB and journal descriptors.
        process::exit(42);
    }
    let mut child = Command::new(&exe)
        .env_clear()
        .arg("--interrupt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let root = directory(child.id());
    let mut ready = [0];
    child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
    assert_eq!(ready, *b"R");
    let db = root.join("db");
    let key = root.join("keys");
    let journal = db.join("catalog.sqlite-journal");
    let original = fs::read(&journal).unwrap();
    let original_db = fs::read(db.join(CATALOG_FILE_NAME)).unwrap();
    assert!(!original.is_empty());
    let recover = |source: &Path, destination: &Path, selected_domain: &str| {
        let mut command = Command::new(&exe);
        command
            .env_clear()
            .arg("--recover")
            .arg(source)
            .arg(&key)
            .arg(selected_domain)
            .arg(destination);
        command
    };
    let direct = root.join("direct");
    create(&direct);
    assert!(!recover(&db, &direct, domain).status().unwrap().success());
    assert_eq!(fs::read_dir(&direct).unwrap().count(), 0);
    assert_eq!(fs::read(&journal).unwrap(), original);
    assert_eq!(fs::read(db.join(CATALOG_FILE_NAME)).unwrap(), original_db);
    child.stdin.take().unwrap().write_all(b"X").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(42));
    for writable in [false, true] {
        assert!(Db::local(&guard, &db, &key, domain, writable).is_err());
    }
    assert_eq!(fs::read(&journal).unwrap(), original);

    assert!(!recover(&db, &db, domain).status().unwrap().success());
    assert!(!recover(&db, &key, domain).status().unwrap().success());
    assert!(!recover(&root.join("backup"), &direct, domain)
        .status()
        .unwrap()
        .success());
    assert_eq!(fs::read_dir(&direct).unwrap().count(), 0);

    let sidecar = db.join("catalog.sqlite-wal");
    fs::write(&sidecar, b"unexpected synthetic sidecar").unwrap();
    assert!(!recover(&db, &direct, domain).status().unwrap().success());
    assert_eq!(fs::read_dir(&direct).unwrap().count(), 0);
    assert_eq!(fs::read(&sidecar).unwrap(), b"unexpected synthetic sidecar");
    fs::remove_file(sidecar).unwrap();

    let wrong_domain = root.join("wrong-domain");
    create(&wrong_domain);
    assert!(!recover(&db, &wrong_domain, "domain.other")
        .status()
        .unwrap()
        .success());
    assert!(!wrong_domain.join(CATALOG_FILE_NAME).exists());

    let mut first = recover(&db, &direct, domain).spawn().unwrap();
    let mut second = recover(&db, &direct, domain).spawn().unwrap();
    assert_ne!(
        first.wait().unwrap().success(),
        second.wait().unwrap().success()
    );
    assert_eq!(fs::read_dir(&direct).unwrap().count(), 1);
    let mut recovered = Db::local(&guard, &direct, &key, domain, false).unwrap();
    assert_eq!(recovered.coverage(&run).unwrap().unwrap().visited, 1);
    recovered.verify().unwrap();
    drop(recovered);
    assert_eq!(fs::read(&journal).unwrap(), original);
    assert_eq!(fs::read(db.join(CATALOG_FILE_NAME)).unwrap(), original_db);

    let recovery = root.join("recovery");
    create(&recovery);
    let recovery_db = recovery.join(CATALOG_COPY_FILE_NAME);
    let recovery_journal = recovery.join(format!("{CATALOG_COPY_FILE_NAME}-journal"));
    fs::copy(db.join(CATALOG_FILE_NAME), &recovery_db).unwrap();
    assert!(matches!(
        Db::recover_staged_copy(&guard, &recovery, &key, domain),
        Err(StorageError::Unavailable)
    ));
    fs::copy(&journal, &recovery_journal).unwrap();
    let unexpected = recovery.join("catalog.copy.sqlite-wal");
    fs::write(&unexpected, b"synthetic fixture").unwrap();
    assert!(matches!(
        Db::recover_staged_copy(&guard, &recovery, &key, domain),
        Err(StorageError::Unavailable)
    ));
    assert_eq!(fs::read(&unexpected).unwrap(), b"synthetic fixture");
    fs::remove_file(unexpected).unwrap();
    Db::recover_staged_copy(&guard, &recovery, &key, domain).unwrap();
    assert!(!recovery_db.exists() && !recovery_journal.exists());
    let mut rolled_back = Db::local(&guard, &recovery, &key, domain, false).unwrap();
    assert_eq!(rolled_back.coverage(&run).unwrap().unwrap().visited, 1);
    rolled_back.verify().unwrap();
    drop(rolled_back);
    assert_eq!(fs::read(&journal).unwrap(), original);
    assert_eq!(fs::read(db.join(CATALOG_FILE_NAME)).unwrap(), original_db);

    let staged = root.join("staged");
    let staged_file = staged.join(CATALOG_COPY_FILE_NAME);
    let verified_copy = fs::read(&staged_file).unwrap();
    assert!(!verified_copy.is_empty());
    assert!(!staged.join(CATALOG_FILE_NAME).exists());
    for writable in [false, true] {
        assert!(Db::local(&guard, &staged, &key, domain, writable).is_err());
    }
    let backup = root.join("backup");
    let source_lock = guard.catalog_recovery_input(&backup).unwrap();
    drop(guard.private_input(&backup, CATALOG_FILE_NAME).unwrap());
    let writer = rusqlite::Connection::open_with_flags_and_vfs(
        backup.join(CATALOG_FILE_NAME),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        "unix",
    )
    .unwrap();
    keys::unlock(&writer, &keys::read_key(&guard, &key).unwrap()).unwrap();
    writer.busy_timeout(std::time::Duration::ZERO).unwrap();
    let transaction = "BEGIN IMMEDIATE; ROLLBACK";
    assert_eq!(
        writer
            .execute_batch(transaction)
            .unwrap_err()
            .sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy)
    );
    drop(source_lock);
    writer.execute_batch(transaction).unwrap();
    drop(writer);

    let catalog = Db::local(&guard, &backup, &key, domain, false).unwrap();
    assert!(matches!(
        catalog.copy_to(&guard, &staged, &key),
        Err(StorageError::Unavailable)
    ));
    assert_eq!(fs::read(&staged_file).unwrap(), verified_copy);
    assert!(!staged.join(CATALOG_FILE_NAME).exists());

    let collision = root.join("collision");
    create(&collision);
    let existing = collision.join(CATALOG_FILE_NAME);
    let candidate = collision.join(CATALOG_COPY_FILE_NAME);
    let existing_contents = b"existing synthetic destination";
    fs::write(&existing, existing_contents).unwrap();
    fs::copy(&staged_file, &candidate).unwrap();
    assert_eq!(
        guard.publish_catalog_copy(&collision).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&existing).unwrap(), existing_contents);
    assert_eq!(fs::read(&candidate).unwrap(), verified_copy);

    let restored = root.join("restored");
    create(&restored);
    catalog.copy_to(&guard, &restored, &key).unwrap();
    assert!(!restored.join(CATALOG_COPY_FILE_NAME).exists());
    assert_eq!(
        fs::read(backup.join(CATALOG_FILE_NAME)).unwrap(),
        verified_copy
    );
    let mut recovered = Db::local(&guard, &restored, &key, domain, false).unwrap();
    assert_eq!(recovered.coverage(&run).unwrap().unwrap().visited, 1);
    recovered.verify().unwrap();
    drop(recovered);
    drop(catalog);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
