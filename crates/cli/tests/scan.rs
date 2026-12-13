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

use ds_domain::{ScanReport, SkipReason};
use std::path::Path;
fn run(args: &[&str], paths: &[&Path]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .arg("scan")
        .args(args)
        .args(paths)
        .output()
        .unwrap()
}
fn report(args: &[&str], paths: &[&Path]) -> ScanReport {
    let output = run(args, paths);
    let r: ScanReport = serde_json::from_slice(&output.stdout).unwrap();
    assert!(r.structurally_valid() && output.stderr.is_empty());
    assert_eq!(
        output.status.code(),
        Some(if r.complete_within_requested_scope {
            0
        } else {
            2
        })
    );
    r
}

#[test]
fn explicit_files_hardlinks_plans_and_overlapping_scopes() {
    let f = Fixture::new();
    let a = f.0.join("a.crt");
    let b = f.0.join("b.crt");
    fs::write(&a, b"synthetic").unwrap();
    fs::hard_link(&a, &b).unwrap();
    let one = report(&[], &[&a, &a]);
    assert_eq!(one.visited, 1);
    assert_eq!(
        one.candidates[0].kind,
        ds_domain::CandidateKind::CertificateCandidate
    );
    let both = report(&[], &[&f.0, &a]);
    assert_eq!(both.candidates.len(), 2);
    assert_eq!(both.regular_file_visits, 3);
    assert!(both
        .candidates
        .iter()
        .all(|c| c.evidence == ds_domain::Evidence::FilenameOnly));
    let plan = run(&["--plan"], &[&a, &b]);
    assert!(plan.status.success());
    assert_eq!(plan.stdout, run(&["--plan"], &[&b, &a, &a]).stdout);
}

#[test]
fn special_files_symlink_ancestors_and_nonrecursive_limits() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    let f = Fixture::new();
    let sub = f.0.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join(".env"), b"synthetic").unwrap();
    symlink(&sub, f.0.join("link")).unwrap();
    let fifo = std::ffi::CString::new(f.0.join("pipe.env").as_os_str().as_bytes()).unwrap();
    // SAFETY: a private synthetic directory and a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let r = report(&["--no-recursive"], &[&f.0, &f.0.join("link/.env")]);
    for reason in [
        SkipReason::NonrecursiveDirectory,
        SkipReason::SpecialFile,
        SkipReason::Symlink,
        SkipReason::InaccessibleOrChanged,
    ] {
        assert_eq!(r.skipped[&reason], 1);
    }
    assert!(r.candidates.is_empty());
    assert_eq!(
        report(&["--max-depth", "0"], &[&f.0]).skipped[&SkipReason::DepthLimit],
        1
    );
}

#[test]
fn empty_scope_denied_missing_and_invalid_budget() {
    let f = Fixture::new();
    let r = report(
        &[],
        &[
            Path::new("/"),
            Path::new("/proc"),
            Path::new(""),
            &f.0.join("missing"),
        ],
    );
    assert_eq!(r.skipped[&SkipReason::DeniedPath], 3);
    assert_eq!(r.skipped[&SkipReason::InaccessibleOrChanged], 1);
    assert!(r.candidates.is_empty());
    assert_eq!(run(&["--max-entries", "0"], &[&f.0]).status.code(), Some(1));
    assert_eq!(run(&[], &[]).status.code(), Some(1));
}

#[test]
fn permission_denial_is_partial_and_redacted() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let dir = f.0.join("inaccessible");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join(".env"), b"synthetic").unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let output = run(&[], &[&dir]);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        output.status.code(),
        Some(2),
        "run tests as an unprivileged user"
    );
    let r: ScanReport = serde_json::from_slice(&output.stdout).unwrap();
    assert!(r.candidates.is_empty() && output.stderr.is_empty());
    assert_eq!(r.skipped[&SkipReason::InaccessibleOrChanged], 1);
}
