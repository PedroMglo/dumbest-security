#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
static COUNTER: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ds-synthetic-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn metadata_only_synthetic_scan() {
    let f = Fixture::new();
    fs::write(f.0.join(".env"), "SYNTHETIC-CANARY-NOT-A-SECRET").unwrap();
    fs::write(f.0.join("sample.kdbx"), b"synthetic").unwrap();
    fs::write(f.0.join("ordinary.txt"), b"synthetic").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .arg("scan")
        .arg(&f.0)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: ds_domain::ScanReport = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report.candidates.len(), 2);
    assert_eq!(report.schema_version, 2);
    assert_eq!(report.regular_file_visits, 3);
    assert_eq!(report.unmatched_regular_file_visits, 1);
    assert!(report.candidates.iter().any(|c| c.profile_id == "dotenv"));
    assert!(!String::from_utf8_lossy(&result.stdout).contains("SYNTHETIC-CANARY"));
}
#[test]
fn symlink_refused_and_budget_visible() {
    let f = Fixture::new();
    std::os::unix::fs::symlink(&f.0, f.0.join("loop")).unwrap();
    fs::write(f.0.join("a.env"), b"synthetic").unwrap();
    let run = |limited: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
        cmd.arg("scan");
        if limited {
            cmd.args(["--max-entries", "1"]);
        }
        let out = cmd.arg(&f.0).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<ds_domain::ScanReport>(&out.stdout).unwrap()
    };
    assert!(run(false)
        .skipped
        .contains_key(&ds_domain::SkipReason::Symlink));
    assert!(run(true)
        .skipped
        .contains_key(&ds_domain::SkipReason::BudgetExhausted));
}

#[test]
fn profiles_are_visible_without_scanning() {
    let result = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .arg("profiles")
        .output()
        .unwrap();
    assert!(result.status.success());
    let json: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(json["registry_version"], 1);
    assert_eq!(json["content_parsers_enabled"], false);
    assert!(json["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["id"] == "keepass"));
}
