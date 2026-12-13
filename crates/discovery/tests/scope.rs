#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::{scan, Limits};
    use ds_domain::SkipReason;
    use std::{
        fs,
        os::unix::fs::{symlink, DirBuilderExt},
        sync::atomic::AtomicBool,
    };
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let root = std::env::temp_dir().join(format!("ds-scope-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let original = root.join("scope");
    let other = root.join("unrelated");
    fs::create_dir(&original).unwrap();
    fs::create_dir(&other).unwrap();
    fs::write(original.join("sample.env"), b"a").unwrap();
    fs::write(other.join("sample.env"), b"other").unwrap();
    let pinned = guard.target(&original).unwrap();
    fs::rename(&original, root.join("renamed")).unwrap();
    symlink(&other, &original).unwrap();
    let replaced = original.join("sample.env");
    assert_eq!(
        guard
            .child(&pinned, &replaced)
            .unwrap()
            .metadata()
            .unwrap()
            .len(),
        1
    );
    assert!(guard.target(&replaced).is_err());
    let cancelled = scan(
        &guard,
        &[original],
        true,
        Limits::default(),
        &AtomicBool::new(true),
    )
    .unwrap();
    assert_eq!(cancelled.visited, 0);
    assert_eq!(cancelled.skipped[&SkipReason::Cancelled], 1);
    assert!(!cancelled.complete_within_requested_scope);
    fs::remove_dir_all(&root).unwrap();
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
