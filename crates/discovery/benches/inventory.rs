//! Single process, synthetic empty files. Creation and cleanup excluded.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::{profiles::Registry, scan_with_options, Limits, ScanOptions};
    use std::{fs, os::unix::fs::DirBuilderExt, sync::atomic::AtomicBool, time::Instant};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let root = std::env::temp_dir().join(format!("ds-bench-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    for n in 0..2000 {
        let ext = if n % 4 == 0 { "env" } else { "unknown" };
        fs::File::create_new(root.join(format!("synthetic-{n}.{ext}"))).unwrap();
    }
    let cancel_scan = AtomicBool::new(false);
    for (registry, candidates) in [
        (Registry::from_version(3).unwrap(), 500),
        (Registry::default(), 2000),
    ] {
        let mut times = Vec::new();
        for _ in 0..11 {
            let start = Instant::now();
            let r = scan_with_options(
                &guard,
                std::slice::from_ref(&root),
                ScanOptions {
                    recursive: true,
                    limits: Limits::default(),
                    registry,
                },
                &cancel_scan,
                &mut |_| {},
            )
            .unwrap();
            times.push(start.elapsed().as_micros());
            assert!(r.structurally_valid() && r.complete_within_requested_scope);
            assert_eq!(r.profile_registry_version, registry.version());
            assert_eq!(
                (
                    r.regular_file_visits,
                    r.unmatched_regular_file_visits,
                    r.candidates.len()
                ),
                (2000, 1500, candidates)
            );
        }
        times.sort_unstable();
        println!(
            "registry_version={} files=2000 samples=11 median_us={} min_us={} max_us={}",
            registry.version(),
            times[5],
            times[0],
            times[10]
        );
    }
    // Each batch reverses a single rename. Never use kernel event names
    // to choose an input. Bound the complete run even when events are lost.
    use ds_discovery::watch::{follow, End};
    use std::sync::atomic::Ordering;
    let cancel = AtomicBool::new(false);
    let mut dirty = Vec::new();
    let mut changed = None::<Instant>;
    let active = root.join("active");
    fs::create_dir(&active).unwrap();
    let candidate = active.join("synthetic-0.env");
    fs::rename(root.join("synthetic-0.env"), &candidate).unwrap();
    let other = active.join("synthetic-0.unknown");
    let start = Instant::now();
    let end = follow(&guard, &root, 10, &cancel, |update| {
        if let Some(t) = changed {
            dirty.push(t.elapsed().as_micros());
            assert!(update.selective);
            assert_eq!(update.entries_checked, 2);
            assert_eq!(update.coverage.visited, 2002);
        }
        let present = update.pass % 2 == 1;
        assert!(update.coverage.complete_within_requested_scope && !update.overflow_or_saturation);
        assert_eq!(update.coverage.unique_candidates, 2000);
        assert_eq!(
            update.coverage.unprofiled_candidates,
            Some(if present { 1500 } else { 1501 })
        );
        if dirty.len() == 7 {
            cancel.store(true, Ordering::Relaxed);
            return Ok(());
        }
        changed = Some(Instant::now());
        if present {
            fs::rename(&candidate, &other)
        } else {
            fs::rename(&other, &candidate)
        }
    })
    .unwrap();
    let total = start.elapsed();
    assert_eq!(end, End::Cancelled);
    assert_eq!(dirty.len(), 7);
    dirty.sort_unstable();
    println!(
        "watch_renames=7 checked_per_change=2 scope_entries=2002 interval_ms=100 median_notification_to_report_us={} total_ms={}",
        dirty[3],
        total.as_millis()
    );
    fs::remove_dir_all(root).unwrap();
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    panic!("requires validated Linux guard");
}
