#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/projection.rs"]
mod projection;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::{
        coverage::CoverageReader,
        snapshot::{SnapshotReader, DOMAIN},
    };
    use ds_storage::graph::{init_key, SqliteGraphCatalog as Db};
    use std::{fs, os::unix::fs::DirBuilderExt};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let root = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("ds-projection-{}", std::process::id()));
    let keys = root.join("keys");
    let db = root.join("catalog");
    for d in [&root, &keys, &db] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    init_key(&guard, &keys).unwrap();
    projection::exercise(|run, report, graph, _| {
        let mut writer = Db::local(&guard, &db, &keys, DOMAIN, true).unwrap();
        writer
            .record_scan(run, graph, report, &["/synthetic".into()], true)
            .unwrap();
        drop(writer);
        let mut reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        (
            reader.coverage(run).unwrap().unwrap(),
            reader.read_snapshot(run).unwrap().unwrap(),
        )
    });
    let store = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
    store.verify().unwrap();
    assert_eq!(store.history(0).unwrap().len(), 3);
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
