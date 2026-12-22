#![forbid(unsafe_code)]
//! Synthetic Linux metadata benchmark. Larger tiers require an explicit choice.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::{profiles::Registry, projection, scan_with_options, Limits, ScanOptions};
    use ds_domain::{
        coverage::Summary,
        snapshot::{Snapshot, DOMAIN, MAX_PROFILES},
        SkipReason,
    };
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        sync::atomic::AtomicBool,
        time::{Duration, Instant},
    };
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let files = match std::env::var("DS_SCALE").as_deref() {
        Ok("1000000") => 1_000_000,
        Ok("100000") => 100_000,
        Ok("10000") | Err(std::env::VarError::NotPresent) => 10_000,
        _ => panic!("expected 10000, 100000 or 1000000"),
    };
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("synthetic cleanup");
        }
    }
    let dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("ds-bench-scale-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let fixture = Fixture(dir);
    let mut groups = Vec::new();
    for i in 0..files / 1000 {
        let group = fixture.0.join(format!("group-{i:04}"));
        fs::create_dir(&group).unwrap();
        for n in 0..1000 {
            let ext = if n % 100 == 0 { "json" } else { "unknown" };
            fs::File::create_new(group.join(format!("empty-{n}.{ext}"))).unwrap();
        }
        groups.push(group);
    }
    let limits = Limits {
        entries: 1_000_000,
        time: Duration::from_secs(300),
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let at = "2026-01-01T00:00:00.123456789+00:00";
    let legacy = Registry::from_version(3).unwrap();
    let scan = |paths: &[PathBuf], registry, limits| {
        scan_with_options(
            &guard,
            paths,
            ScanOptions {
                recursive: true,
                registry,
                limits,
            },
            &cancel,
            &mut |_| {},
        )
        .unwrap()
    };
    for (registry, retained_per_group) in [(legacy, 10), (Registry::default(), 1000)] {
        // Each disjoint scope must fit both the portable projection and the
        // complete traversal, including its directory visits.
        let groups_per_scope = (MAX_PROFILES / retained_per_group).min(500);
        let limits = Limits {
            candidates: MAX_PROFILES,
            ..limits
        };
        let mut elapsed = Duration::ZERO;
        let mut projected = Duration::ZERO;
        for paths in groups.chunks(groups_per_scope) {
            let now = Instant::now();
            let report = scan(paths, registry, limits);
            elapsed += now.elapsed();
            assert!(report.complete_within_requested_scope && report.structurally_valid());
            assert_eq!(report.visited, paths.len() as u64 * 1001);
            assert_eq!(report.regular_file_visits, paths.len() as u64 * 1000);
            assert_eq!(
                report.unmatched_regular_file_visits,
                paths.len() as u64 * 990
            );
            assert_eq!(report.candidates.len(), paths.len() * retained_per_group);
            let now = Instant::now();
            let graph = projection::snapshot(&report, DOMAIN, at, at).unwrap();
            let wire = Snapshot::from_graph(Summary::from_scan(&report).unwrap(), &graph).unwrap();
            let bytes = serde_json::to_vec(&wire).unwrap();
            assert_eq!(
                Snapshot::decode(&bytes).unwrap().graph().unwrap().graph(),
                graph.graph()
            );
            projected += now.elapsed();
        }
        println!(
            "registry_version={} files={files} scopes={} scan_ms={} projection_roundtrip_ms={} candidates={}",
            registry.version(),
            groups.chunks(groups_per_scope).len(),
            elapsed.as_millis(),
            projected.as_millis(),
            groups.len() * retained_per_group,
        );
    }
    if files == 1_000_000 {
        // The name-only registry can reach the entry limit without filling
        // the retained path budget first.
        let report = scan(&groups, legacy, limits);
        assert_eq!(report.visited, limits.entries);
        assert!(!report.complete_within_requested_scope && report.structurally_valid());
        assert_eq!(report.skipped[&SkipReason::BudgetExhausted], 1);
        println!("single_scope_visits={} partial=true", report.visited);
    }
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    panic!("requires validated Linux guard");
}
