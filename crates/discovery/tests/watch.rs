#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::{
        profiles::Registry,
        watch::{follow, follow_reports_with_registry, End},
    };
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        sync::atomic::{AtomicBool, Ordering},
    };
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("ds-watch-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let cancel = AtomicBool::new(false);
    let nested = dir.join("child");
    let mut last = 0;
    let end = follow(&guard, &dir, 5, &cancel, |event| {
        last = event.pass;
        let view = serde_json::to_string(&event).unwrap();
        assert!(!view.contains("CANARY") && !view.contains("path_hex"));
        match event.pass {
            1 => {
                assert_eq!(event.directories, 1);
                fs::create_dir(&nested)?;
                fs::write(nested.join("CANARY.env"), b"synthetic")?;
            }
            2 => {
                assert!(!event.selective);
                assert_eq!(event.directories, 2);
                assert_eq!(event.coverage.unique_candidates, 1);
                fs::rename(nested.join("CANARY.env"), nested.join("unknown"))?;
            }
            3 => {
                assert!(event.selective);
                assert_eq!(event.entries_checked, 2);
                assert_eq!(event.coverage.unmatched_regular_file_visits, 1);
                assert_eq!(event.coverage.unique_candidates, 1);
                assert_eq!(event.coverage.unprofiled_candidates, Some(1));
                cancel.store(true, Ordering::Relaxed);
            }
            _ => panic!("unexpected watch pass"),
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(last, 3);
    assert_eq!(end, End::Cancelled);
    cancel.store(false, Ordering::Relaxed);
    let registry = Registry::from_version(ds_domain::UNPROFILED_INVENTORY_VERSION).unwrap();
    let end =
        follow_reports_with_registry(&guard, &dir, 5, &cancel, registry, |update, report, _| {
            assert_eq!(update.coverage.unique_candidates, 1);
            match update.pass {
                1 => {
                    assert_eq!(update.coverage.unmatched_regular_file_visits, 1);
                    assert_eq!(update.coverage.unprofiled_candidates, Some(1));
                    assert_eq!(
                        report.candidates[0].evidence,
                        ds_domain::Evidence::MetadataOnly
                    );
                    fs::rename(nested.join("unknown"), nested.join("known.env"))?;
                }
                2 => {
                    assert!(update.selective);
                    assert_eq!(update.coverage.unmatched_regular_file_visits, 0);
                    assert_eq!(update.coverage.unprofiled_candidates, Some(0));
                    assert_eq!(
                        report.candidates[0].evidence,
                        ds_domain::Evidence::FilenameOnly
                    );
                    fs::rename(nested.join("known.env"), nested.join("unknown"))?;
                    cancel.store(true, Ordering::Relaxed);
                }
                _ => panic!("unexpected watch pass"),
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(end, End::Cancelled);
    cancel.store(false, Ordering::Relaxed);
    // Two changes in different directories and a quiet sibling. Compare
    // every update to an independent complete scan, including a symlink.
    let quiet = dir.join("quiet");
    fs::create_dir(&quiet).unwrap();
    for i in 0..250 {
        fs::File::create_new(quiet.join(format!("{i}.json"))).unwrap();
    }
    let final_state = follow(&guard, &dir, 8, &cancel, |update| {
        let expected = ds_discovery::scan(
            &guard,
            std::slice::from_ref(&dir),
            true,
            Default::default(),
            &cancel,
        )
        .unwrap();
        assert_eq!(
            update.coverage,
            ds_domain::coverage::Summary::from_scan(&expected).unwrap()
        );
        match update.pass {
            1 => {
                fs::File::create_new(nested.join("one.json"))?;
                fs::File::create_new(dir.join("two.env"))?;
            }
            2 => {
                assert!(update.selective && update.entries_checked < 10);
                assert_eq!(update.coverage.unique_candidates, 253);
                fs::rename(nested.join("one.json"), dir.join("moved.unknown"))?;
            }
            3 => {
                assert!(update.selective && update.entries_checked < 10);
                assert_eq!(update.coverage.unique_candidates, 253);
                assert_eq!(update.coverage.unprofiled_candidates, Some(2));
                std::os::unix::fs::symlink(&quiet, nested.join("alias"))?;
            }
            4 => {
                assert!(!update.selective && !update.coverage.complete_within_requested_scope);
                fs::remove_file(nested.join("alias"))?;
            }
            5 => {
                assert!(!update.selective && update.coverage.complete_within_requested_scope);
                cancel.store(true, Ordering::Relaxed);
            }
            _ => panic!("unexpected pass"),
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(final_state, End::Cancelled);
    cancel.store(false, Ordering::Relaxed);
    let old = dir.with_extension("moved");
    assert!(follow(&guard, &dir, 2, &cancel, |_| {
        fs::rename(&dir, &old)?;
        fs::create_dir(&dir)?;
        Ok(())
    })
    .is_err());
    fs::remove_dir_all(old).unwrap();
    assert!(follow(&guard, &dir, 0, &cancel, |_| Ok(())).is_err());
    for i in 0..256 {
        fs::create_dir(dir.join(i.to_string())).unwrap();
    }
    assert!(follow(&guard, &dir, 2, &cancel, |_| panic!("watch cap bypassed")).is_err());
    fs::remove_dir_all(dir).unwrap();
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
