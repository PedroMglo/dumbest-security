#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::watch::{follow, End};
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
                assert_eq!(event.directories, 2);
                assert_eq!(event.coverage.unique_candidates, 1);
                fs::rename(nested.join("CANARY.env"), nested.join("unknown"))?;
            }
            3 => {
                assert_eq!(event.coverage.unmatched_regular_file_visits, 1);
                assert_eq!(event.coverage.unique_candidates, 0);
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
