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
    // Drive a deterministic rename while the directory stream is open.
    for replace in [true, false] {
        let path = root.join(if replace { "swapped" } else { "modified" });
        fs::create_dir(&path).unwrap();
        for n in 0..300 {
            fs::File::create_new(path.join(format!("{n}.env"))).unwrap();
        }
        let mut changed = false;
        let result = ds_discovery::scan_with_progress(
            &guard,
            std::slice::from_ref(&path),
            true,
            Limits::default(),
            &AtomicBool::new(false),
            &mut |p| {
                if p.visited == 256 && !p.finished {
                    assert!(p.candidates > 0);
                    if replace {
                        fs::rename(&path, root.join("detached")).unwrap();
                        fs::create_dir(&path).unwrap();
                    } else {
                        // A change in the directory mode updates ctime.
                        use std::os::unix::fs::PermissionsExt;
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
                    }
                    changed = true;
                }
            },
        )
        .unwrap();
        assert!(changed && result.structurally_valid());
        assert!(!result.complete_within_requested_scope && result.candidates.is_empty());
        assert_eq!(result.skipped[&SkipReason::InaccessibleOrChanged], 1);
        if !replace {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    fs::remove_dir_all(&root).unwrap();
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
