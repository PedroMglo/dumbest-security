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
        let path = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!(
                "ds-synthetic-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Fixture {
    fn keys(&self) -> PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        let keys = self.0.join("keys");
        fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
        let output = cli(&["init-key", keys.to_str().unwrap()]);
        assert!(output.status.success() && output.stdout.is_empty() && output.stderr.is_empty());
        keys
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
    assert_eq!(json["registry_version"], 2);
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

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(args)
        .output()
        .unwrap()
}
fn query(args: &[&str]) -> serde_json::Value {
    let out = cli(args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn offline_scan_reopen_query_review_and_domain_boundary() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let k = f.keys();
    let keys = k.to_str().unwrap();
    let dir = f.0.join("db");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.to_str().unwrap();
    let file = f.0.join("synthetic-canary.env");
    fs::write(&file, b"SYNTHETIC-CONTENT-CANARY").unwrap();
    let save = ["--save", path, keys, "domain.test", "first"];
    let result = run(&save, &[&file]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let db = dir.join("catalog.sqlite");
    assert_eq!(
        fs::metadata(&db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let bytes = fs::read(&db).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"));
    for token in [
        "profile.v2.dotenv",
        "domain.test",
        "graph_snapshots",
        "synthetic-canary",
        "SYNTHETIC-CONTENT-CANARY",
        &ds_domain::path_hex(file.as_os_str().as_encoded_bytes()),
    ] {
        assert!(!bytes.windows(token.len()).any(|x| x == token.as_bytes()));
    }
    let catalog = query(&["catalog", path, keys, "domain.test", "first"]);
    assert_eq!(
        catalog["result"]["observations"][0]["rule_id"],
        "profile.v2.dotenv"
    );
    let plan = query(&[
        "plan",
        path,
        keys,
        "domain.test",
        "first",
        "occ.00000",
        "remove-file",
    ]);
    assert_eq!(plan["result"]["read_only"], true);
    assert_eq!(fs::read(&file).unwrap(), b"SYNTHETIC-CONTENT-CANARY");
    assert_eq!(fs::read(&db).unwrap(), bytes);
    let lineage = query(&["lineage", path, keys, "domain.test", "first", "occ.00000"]);
    assert_eq!(lineage["result"]["reached"][0]["id"], "source.scan");
    let impact = query(&["impact", path, keys, "domain.test", "first", "source.scan"]);
    assert_eq!(impact["result"]["reached"][0]["id"], "occ.00000");
    let review = query(&[
        "review",
        path,
        keys,
        "domain.test",
        "first",
        "2026-01-01T00:00:00Z",
    ]);
    assert_eq!(
        review["result"]["findings"][0]["rule"],
        "occurrence_without_version"
    );
    let wrong = cli(&["catalog", path, keys, "domain.other", "first"]);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(wrong.stdout.is_empty());
    assert_eq!(run(&save, &[&f.0.join("missing")]).status.code(), Some(1));
    assert_eq!(
        query(&["catalog", path, keys, "domain.test", "first"]),
        catalog
    );
    let partial = run(
        &["--save", path, keys, "domain.test", "second"],
        &[&file, &f.0.join("missing")],
    );
    assert_eq!(partial.status.code(), Some(2));
    assert_eq!(
        query(&["catalog", path, keys, "domain.test", "second"])["result"]["page"]
            ["incomplete_source_coverage"],
        true
    );
}

#[test]
fn rejects_insecure_storage_and_never_falls_back() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    let k = f.keys();
    let keys = k.to_str().unwrap();
    let dir = f.0.join("db");
    fs::create_dir(&dir).unwrap();
    let file = f.0.join("sample.env");
    fs::write(&file, b"synthetic").unwrap();
    let db = dir.join("catalog.sqlite");
    let reject = |p: &Path| {
        let result = run(
            &["--save", p.to_str().unwrap(), keys, "domain.test", "first"],
            &[&file],
        );
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&result.stderr).trim(),
            r#"{"error":"catalog_unavailable"}"#
        );
    };
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    reject(&dir);
    assert!(!db.exists());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let alias = f.0.join("alias");
    symlink(&dir, &alias).unwrap();
    reject(&alias);
    symlink(&file, &db).unwrap();
    reject(&dir);
    fs::remove_file(&db).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&file, &db).unwrap();
    reject(&dir);
    assert_eq!(fs::read(file).unwrap(), b"synthetic");
}

#[test]
fn demo_distinguishes_inferred_consumers_and_reuse() {
    let demo = query(&["demo", "impact", "asset.a"]);
    assert_eq!(demo["synthetic"], true);
    let reached = demo["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|r| r["id"] == "workload.demo" && r["confirmed_path_found"] == false));
    assert!(reached.iter().all(|r| r["id"] != "v.b1"));
}

#[test]
fn rejects_ambiguous_recovery_state_and_corrupt_database() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let k = f.keys();
    let keys = k.to_str().unwrap();
    let dir = f.0.join("db");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.to_str().unwrap();
    let db = dir.join("catalog.sqlite");
    let refused = || {
        let r = cli(&["catalog", path, keys, "domain.test", "first"]);
        assert_eq!(r.status.code(), Some(1));
        assert!(r.stdout.is_empty());
    };
    refused();
    assert!(!db.exists());
    let file = f.0.join("a.env");
    fs::write(&file, b"synthetic").unwrap();
    assert!(
        run(&["--save", path, keys, "domain.test", "first"], &[&file])
            .status
            .success()
    );
    let journal = dir.join("catalog.sqlite-journal");
    fs::write(&journal, b"synthetic").unwrap();
    refused();
    fs::remove_file(journal).unwrap();
    fs::write(&db, b"synthetic corrupt").unwrap();
    refused();
    assert_eq!(fs::read(db).unwrap(), b"synthetic corrupt");
}

#[test]
fn summary_omits_locations_and_content() {
    let f = Fixture::new();
    let file = f.0.join("canary-name.env");
    fs::write(&file, b"SYNTHETIC-CANARY").unwrap();
    let out = run(&["--summary"], &[&file]);
    assert!(out.status.success() && out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["unique_candidates"], 1);
    assert_eq!(v["content_examined"], false);
    for marker in [
        "canary-name",
        "SYNTHETIC-CANARY",
        "path_hex",
        &ds_domain::path_hex(b"canary-name.env"),
    ] {
        assert!(!text.contains(marker));
    }
}

#[test]
fn historical_lineage_uses_only_visible_assertions() {
    let early = query(&["demo", "lineage", "v.a2", "--as-of", "2025-01-01T00:00:00Z"]);
    assert_eq!(early["result"]["includes_unversioned_structure"], false);
    assert!(early["result"]["links"].as_array().unwrap().is_empty());
    let later = query(&["demo", "lineage", "v.a2", "--as-of", "2026-01-01T00:00:00Z"]);
    assert!(!later["result"]["links"].as_array().unwrap().is_empty());
    assert_eq!(
        cli(&["demo", "lineage", "v.a2", "--as-of", "invalid"])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn encrypted_copy_restore_refuses_wrong_keys_corruption_and_overwrite() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let other = Fixture::new();
    let key = f.keys();
    let newkey = other.keys();
    let key = key.to_str().unwrap();
    let newkey = newkey.to_str().unwrap();
    let dirs = ["db", "backup", "restored"].map(|s| {
        let p = f.0.join(s);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    });
    let [db, backup, restored] = dirs.each_ref().map(|p| p.to_str().unwrap());
    assert!(!cli(&["init-key", key]).status.success());
    let file = f.0.join("config.json");
    fs::write(&file, b"synthetic").unwrap();
    assert!(run(&["--save", db, key, "lab", "r1"], &[&file])
        .status
        .success());
    let original = query(&["catalog", db, key, "lab", "r1"]);
    assert_eq!(query(&["verify", db, key, "lab"])["verified"], true);
    let refused = |args: &[&str]| {
        let r = cli(args);
        assert_eq!(r.status.code(), Some(1));
        assert!(r.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&r.stderr).trim(),
            r#"{"error":"query_failed"}"#
        );
    };
    refused(&["verify", db, newkey, "lab"]);
    assert_eq!(
        query(&["copy", db, key, "lab", backup, newkey])["verified"],
        true
    );
    refused(&["copy", db, key, "lab", backup, newkey]);
    refused(&["verify", backup, key, "lab"]);
    assert_eq!(
        query(&["copy", backup, newkey, "lab", restored, key])["verified"],
        true
    );
    assert_eq!(query(&["catalog", restored, key, "lab", "r1"]), original);
    let path = dirs[0].join("catalog.sqlite");
    let mut bytes = fs::read(&path).unwrap();
    bytes[100] ^= 1;
    fs::write(path, bytes).unwrap();
    refused(&["verify", db, key, "lab"]);
    assert_eq!(query(&["catalog", backup, newkey, "lab", "r1"]), original);
}

#[test]
fn history_matches_scoped_locations_across_reordering_and_preserves_partial_coverage() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let k = f.keys();
    let keys = k.to_str().unwrap();
    let db = f.0.join("db");
    let root = f.0.join("scope");
    for d in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let db = db.to_str().unwrap();
    let save =
        |name: &str, paths: &[&Path]| run(&["--summary", "--save", db, keys, "lab", name], paths);
    let b = root.join("b.env");
    fs::write(&b, b"synthetic").unwrap();
    fs::write(root.join("c.pem"), b"synthetic").unwrap();
    for target in [&f.0, &k, &k.join("catalog.key"), Path::new(db)] {
        let rejected = save("overlap", &[target]);
        assert_eq!(rejected.status.code(), Some(1));
        assert_eq!(rejected.stderr, b"{\"error\":\"unsafe_catalog_scope\"}\n");
        assert!(rejected.stdout.is_empty());
    }
    let first = save("a", &[&root]);
    assert!(first.status.success());
    assert_eq!(
        query(&["coverage", db, keys, "lab", "a"]),
        serde_json::from_slice::<serde_json::Value>(&first.stdout).unwrap()
    );
    fs::write(&b, b"longer synthetic").unwrap();
    fs::remove_file(root.join("c.pem")).unwrap();
    fs::write(root.join("a.env"), b"synthetic").unwrap();
    assert!(save("b", &[&root, &root]).status.success());
    let diff = query(&["diff", db, keys, "lab", "a", "b"]);
    assert_eq!(
        diff["comparison"],
        serde_json::json!({"both_complete":true,"shared_locations":1,"changed_size_or_profile":1,"only_in_first":1,"only_in_second":1,"absence_is_not_proof":true})
    );
    std::os::unix::fs::symlink(&root, root.join("loop")).unwrap();
    assert_eq!(save("partial", &[&root]).status.code(), Some(2));
    assert_eq!(
        query(&["diff", db, keys, "lab", "b", "partial"])["comparison"]["both_complete"],
        false
    );
    assert!(save("other", &[&b]).status.success());
    assert_eq!(
        cli(&["diff", db, keys, "lab", "a", "other"]).status.code(),
        Some(1)
    );
    let t = query(&["trace", db, keys, "lab", "a", "occ.00000"]);
    assert_eq!(t["observations"].as_array().unwrap().len(), 3);
    assert_eq!(t["observations"][1]["occurrence"], "occ.00001");
    assert_eq!(
        t["observations"][1]["changed_size_or_profile_from_anchor"],
        true
    );
    assert!(!t.to_string().contains("location_tag"));
    assert!(!t.to_string().contains("b.env"));
    let t = query(&["trace", db, keys, "lab", "a", "occ.00001", "1"]);
    assert_eq!(t["observations"][0]["occurrence"], serde_json::Value::Null);
    assert_eq!(t["observations"][1]["complete"], false);
    assert_eq!(t["absence_is_not_proof"], true);
    assert_eq!(
        cli(&["trace", db, keys, "lab", "a", "occ.01"])
            .status
            .code(),
        Some(1)
    );
    let page = query(&["history", db, keys, "lab", "2"]);
    assert_eq!(page["runs"][0]["run"], "partial");
    assert_eq!(page["runs"][0]["summary"]["skipped"]["symlink"], 1);
    assert_eq!(page["runs"].as_array().unwrap().len(), 2);
    assert!(!page.to_string().contains("location_tag"));
    assert!(!page.to_string().contains("b.env"));
    assert_eq!(query(&["verify", db, keys, "lab"])["verified"], true);
}

#[test]
fn rejects_inherited_named_fifo_before_scan() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let f = Fixture::new();
    let pipe = f.0.join("named-pipe");
    let name = CString::new(pipe.as_os_str().as_bytes()).unwrap();
    // SAFETY: synthetic private fixture, NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let fd = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pipe)
        .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["scan", "--summary"])
        .arg(&f.0)
        .stdin(fd)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"{\"error\":\"offline_guard_unavailable\"}\n");
}

#[test]
fn doctor_never_enables_content_on_success_or_refusal() {
    let out = cli(&["doctor"]);
    if out.status.success() {
        let proof: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(proof["landlock_abi"].as_u64().unwrap() >= 3);
        assert_eq!(proof["directory_open_denied"], true);
        assert_eq!(proof["ipv4_socket_denied"], true);
        assert_eq!(proof["content_scanning_enabled"], false);
    } else {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            out.stderr,
            b"{\"error\":\"worker_isolation_unavailable\"}\n"
        );
    }
}

#[test]
fn cli_search_scopes_evidence_and_plans_stay_read_only() {
    let membership = query(&["demo", "identity", "occ.copy"]);
    assert_eq!(membership["result"]["asset"], "asset.a");
    assert_eq!(
        membership["result"]["same_version"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let out = query(&["demo", "find", "asset."]);
    assert!(out["result"]["page"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["id"].as_str().unwrap().starts_with("asset.")));
    let out = query(&["demo", "plan", "asset.a", "rotate"]);
    assert_eq!(out["schema_version"], 1);
    assert_eq!(out["result"]["read_only"], true);
    assert!(out["result"]["review"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("check_unconfirmed_paths")));
    for args in [
        vec!["demo", "plan", "asset.a", "remove-file"],
        vec!["demo", "plan", "asset.a", "rotate", "--execute"],
        vec!["demo", "find", "../"],
        vec!["demo", "catalog", "asset.a", "ignored"],
    ] {
        assert_eq!(cli(&args).status.code(), Some(1));
    }
}

#[test]
fn logical_quota_counts_unknown_visits_and_progress_is_redacted() {
    let f = Fixture::new();
    let a = f.0.join("a-canary.unknown");
    let b = f.0.join("b-canary.env");
    fs::write(&a, b"1234").unwrap();
    fs::hard_link(&a, &b).unwrap();
    let targets = [a.as_path(), b.as_path()];
    let r = report(&["--max-bytes", "7"], &targets);
    assert_eq!(r.regular_file_visits, 2);
    assert_eq!(r.unmatched_regular_file_visits, 1);
    assert_eq!(r.skipped[&SkipReason::BudgetExhausted], 1);
    assert!(r.candidates.is_empty());
    let out = run(&["--summary", "--max-bytes", "8", "--progress"], &targets);
    assert!(out.status.success());
    let text = std::str::from_utf8(&out.stderr).unwrap();
    assert!(!text.contains("canary") && !text.contains("1234"));
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events[0]["progress"]["visited"], 0);
    assert_eq!(
        events.last().unwrap()["progress"],
        serde_json::json!({"visited":2,"candidates":1,"logical_bytes":8,"finished":true})
    );
    assert_eq!(run(&["--max-bytes", "0"], &targets).status.code(), Some(1));
    assert_eq!(
        run(&["--plan", "--progress"], &targets).status.code(),
        Some(1)
    );
}

#[test]
fn sealed_synthetic_parsers_omit_values_and_refuse_invalid_input() {
    use std::{io::Write, process::Stdio};
    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let redacted = |out: &std::process::Output| {
        for bytes in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains("SYNTHETIC-CANARY"));
        }
    };
    let format = ["synthetic-format"];
    let classified = pipe(&format, br#"{"password":"SYNTHETIC-CANARY"}"#);
    assert!(classified.status.success());
    redacted(&classified);
    let hint: serde_json::Value = serde_json::from_slice(&classified.stdout).unwrap();
    assert_eq!(hint["hint"]["format"], "json_object");
    assert_eq!(hint["hint"]["potential_credential_field"], true);
    let too_large = pipe(&format, &[b'a'; 8193]);
    assert_eq!(too_large.status.code(), Some(1));
    assert!(too_large.stdout.is_empty());
    let regular = Fixture::new();
    let path = regular.0.join("source.json");
    fs::write(&path, br#"{"password":"SYNTHETIC-CANARY"}"#).unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(format)
        .stdin(fs::File::open(path).unwrap())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());

    let certificate = rcgen::generate_simple_self_signed(vec!["SYNTHETIC-CANARY.invalid".into()])
        .unwrap()
        .cert;
    let pki = ["synthetic-pki", "2026-01-01T00:00:00Z", "catalog"];
    let catalog = pipe(&pki, certificate.der());
    assert!(catalog.status.success(), "{:?}", catalog.stderr);
    redacted(&catalog);
    let listing: serde_json::Value = serde_json::from_slice(&catalog.stdout).unwrap();
    assert_eq!(listing["synthetic"], true);
    assert!(listing["result"]["page"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == "certificate.0"));
    let invalid = pipe(&pki, b"-----BEGIN PRIVATE KEY-----\nSYNTHETIC-CANARY\n");
    assert_eq!(invalid.status.code(), Some(1));
    assert!(invalid.stdout.is_empty());
    redacted(&invalid);
    let context = [
        "synthetic-pki-context",
        "2026-01-01T00:00:00Z",
        "impact",
        "certificate.0",
    ];
    let with_header = |header: &[u8]| [header, b"\n", certificate.der().as_ref()].concat();
    let result = pipe(
        &context,
        &with_header(br#"{"schema_version":1,"stores":[[1,0]],"deployments":[[2,0]]}"#),
    );
    assert!(result.status.success());
    redacted(&result);
    let report = String::from_utf8_lossy(&result.stdout);
    assert!(report.contains("deployment.2"));
    for header in [
        br#"{"schema_version":1,"stores":[[1,1]],"deployments":[]}"#.as_slice(),
        br#"{"schema_version":1,"stores":[],"deployments":[[1,0]],"password":"SYNTHETIC-CANARY"}"#,
    ] {
        let invalid = pipe(&context, &with_header(header));
        assert_eq!(invalid.status.code(), Some(1));
        assert!(invalid.stdout.is_empty());
        redacted(&invalid);
    }
}

#[test]
fn snapshot_transport_roundtrip_keeps_only_typed_evidence() {
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};
    let f = Fixture::new();
    let file = f.0.join("SYNTHETIC-CANARY.env");
    fs::write(&file, b"SYNTHETIC-CANARY").unwrap();
    let direct = run(&["--snapshot"], &[&file]);
    assert!(direct.status.success());
    let transport = |bytes: &[u8]| {
        let mut p = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .args(["from-snapshot", "catalog"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(bytes).unwrap();
        p.wait_with_output().unwrap()
    };
    let decoded = transport(&direct.stdout);
    assert!(decoded.status.success());
    let db = f.0.join("db");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let keys = f.keys();
    let (path, key, d) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    );
    assert!(run(&["--summary", "--save", path, key, d, "1"], &[&file])
        .status
        .success());
    assert!(!run(&["--snapshot", "--save", path, key, d, "2"], &[&file])
        .status
        .success());
    let saved = cli(&["snapshot", path, key, d, "1"]);
    assert!(saved.status.success());
    assert_eq!(
        transport(&saved.stdout).stdout,
        cli(&["catalog", path, key, d, "1"]).stdout
    );
    for bytes in [&direct.stdout, &saved.stdout] {
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(
            !text.contains("CANARY")
                && !text.contains("location_tag")
                && !text.contains("path")
                && !text.contains("size_bytes")
        );
        let mut v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(v["profiles"], serde_json::json!(["dotenv"]));
        for (field, val) in [
            ("profiles", serde_json::json!(["SYNTHETIC-CANARY"])),
            ("completed_ns", serde_json::json!(0)),
            ("profiles", serde_json::json!([])),
            ("path", serde_json::json!("SYNTHETIC-CANARY")),
        ] {
            let old = v.clone();
            v[field] = val;
            let bad = transport(&serde_json::to_vec(&v).unwrap());
            assert_eq!(bad.status.code(), Some(1));
            assert!(bad.stdout.is_empty());
            assert_eq!(bad.stderr, b"{\"error\":\"query_failed\"}\n");
            v = old;
        }
    }
}

#[test]
fn location_reviews_replay_corrections_without_promoting_carried_claims() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let keys = f.keys();
    let dir = f.0.join("db");
    let root = f.0.join("scope");
    let backup = f.0.join("backup");
    for d in [&dir, &root, &backup] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let (db, key) = (dir.to_str().unwrap(), keys.to_str().unwrap());
    let file = root.join("SYNTHETIC-CANARY.env");
    fs::write(&file, b"synthetic").unwrap();
    let save = |id: &str, path: &Path| run(&["--summary", "--save", db, key, "lab", id], &[path]);
    let first = "2026-03-01T00:00:00Z";
    let earlier = "2026-02-01T00:00:00Z";
    let add = |id: &str, prior: &str, owner: &str, at: &str| {
        cli(&[
            "annotate",
            db,
            key,
            "lab",
            "r1",
            "occ.00000",
            id,
            prior,
            owner,
            "service",
            "reviewed",
            at,
        ])
    };
    assert!(!add("1", "0", "12", first).status.success());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    assert!(save("r1", &root).status.success());
    assert!(add("1", "0", "12", first).status.success());
    assert_eq!(
        add("1", "0", "12", first).stdout,
        add("1", "0", "12", first).stdout
    );
    assert!(!add("1", "0", "13", first).status.success());
    assert!(!add("2", "0", "13", first).status.success());
    assert!(!add("2", "1", "SYNTHETIC-CANARY", first).status.success());
    assert!(!add("2", "1", "13", "bad").status.success());
    assert!(add("2", "1", "13", earlier).status.success());
    assert!(add("1", "0", "12", first).status.success());
    let past = query(&["reviews", db, key, "lab", "r1", earlier, "--through", "1"]);
    assert_eq!(past["page"]["items"][0]["owner"], 0);
    let known = query(&["reviews", db, key, "lab", "r1", first, "--through", "1"]);
    assert_eq!(known["page"]["items"][0]["owner"], 12);
    assert_eq!(known["page"]["items"][0]["requires_review"], false);
    let current = query(&["reviews", db, key, "lab", "r1", first]);
    assert_eq!(current["page"]["items"][0]["owner"], 13);
    assert_eq!(current["page"]["through"], 2);
    assert!(
        !cli(&["reviews", db, key, "lab", "r1", first, "--through", "3"])
            .status
            .success()
    );
    fs::write(&file, b"changed size").unwrap();
    for i in 0..103 {
        fs::write(root.join(format!("0{i}.env")), b"").unwrap();
    }
    assert!(save("r2", &root).status.success());
    let page = query(&["reviews", db, key, "lab", "r2", first]);
    assert_eq!(page["page"]["next_after"], 99);
    assert_eq!(page["page"]["items"].as_array().unwrap().len(), 100);
    let carried = query(&[
        "reviews", db, key, "lab", "r2", first, "--owner", "13", "--state", "reviewed", "--after",
        "99",
    ]);
    let entry = &carried["page"]["items"][0];
    assert_eq!(entry["occurrence"], "occ.00103");
    assert_eq!(entry["size_or_profile_changed"], true);
    assert_eq!(entry["carried_from_another_scan"], true);
    assert_eq!(entry["requires_review"], true);
    assert!(save("other", &file).status.success());
    let other = query(&["reviews", db, key, "lab", "other", first]);
    assert_eq!(other["page"]["items"][0]["owner"], 0);
    let pending = query(&[
        "reviews",
        db,
        key,
        "lab",
        "r2",
        first,
        "--purpose",
        "service",
        "--profile",
        "dotenv",
        "--requires-review",
        "true",
    ]);
    assert_eq!(pending["page"]["items"][0], *entry);
    assert_eq!(entry["profile"], "dotenv");
    assert_eq!(
        query(&[
            "reviews",
            db,
            key,
            "lab",
            "r2",
            first,
            "--requires-review",
            "false"
        ])["page"]["items"],
        serde_json::json!([])
    );
    let annotate = cli(&[
        "annotate",
        db,
        key,
        "lab",
        "r2",
        "occ.00103",
        "3",
        "2",
        "13",
        "service",
        "reviewed",
        first,
    ]);
    assert!(annotate.status.success());
    // Filtering attention must precede the page limit even when the only
    // resolved location occurs after 100 pending entries.
    let resolved = query(&[
        "reviews",
        db,
        key,
        "lab",
        "r2",
        first,
        "--requires-review",
        "false",
    ]);
    assert_eq!(resolved["page"]["items"][0]["occurrence"], "occ.00103");
    assert!(resolved["page"]["next_after"].is_null());
    for (flag, value) in [
        ("--purpose", "other"),
        ("--profile", "CANARY"),
        ("--requires-review", "1"),
    ] {
        assert!(!cli(&["reviews", db, key, "lab", "r2", first, flag, value])
            .status
            .success());
    }
    let events = query(&["events", db, key, "lab", "1"]);
    assert_eq!(events["events"].as_array().unwrap().len(), 2);
    assert_eq!(events["events"][0]["prior"], 1);
    for marker in ["CANARY", "location_tag", "scope", "path_hex"] {
        assert!(!events.to_string().contains(marker));
    }
    let to = backup.to_str().unwrap();
    query(&["copy", db, key, "lab", to, key]);
    assert_eq!(events, query(&["events", to, key, "lab", "1"]));
    assert_eq!(query(&["verify", to, key, "lab"])["verified"], true);
}

#[test]
fn bounded_idle_watch_emits_one_summary_and_no_path() {
    let f = Fixture::new();
    fs::write(f.0.join("SYNTHETIC-CANARY.env"), b"synthetic").unwrap();
    let dir = f.0.to_str().unwrap();
    let idle = cli(&["watch", "1", dir]);
    assert!(idle.status.success());
    let json = std::str::from_utf8(&idle.stdout).unwrap();
    let lines: Vec<serde_json::Value> = json
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["update"]["coverage"]["unique_candidates"], 1);
    assert_eq!(lines[1]["end"], "elapsed");
    assert!(!json.contains("CANARY") && !json.contains("path_hex"));
    for args in [
        ["watch", "0", dir],
        ["watch", "61", dir],
        ["watch", "1", "/proc"],
    ] {
        assert_eq!(cli(&args).status.code(), Some(1));
    }
}

#[test]
fn watch_persists_selective_reconciliation_with_unchanged_evidence() {
    use std::{io::BufRead, os::unix::fs::DirBuilderExt, process::Stdio};
    let f = Fixture::new();
    let scope = f.0.join("scope");
    let hot = scope.join("hot");
    let cold = scope.join("cold");
    fs::create_dir_all(&hot).unwrap();
    fs::create_dir(&cold).unwrap();
    let old = hot.join("SYNTHETIC-CANARY.env");
    fs::write(&old, b"synthetic").unwrap();
    fs::write(cold.join("settings.toml"), b"synthetic").unwrap();
    let db = f.0.join("db");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let keys = f.keys();
    let (db, keys, scope) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        scope.to_str().unwrap(),
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["watch", "2", scope, "--save", db, keys, "lab", "watch"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut updates = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || {
        let line = updates.next().unwrap().unwrap();
        assert!(!line.contains("CANARY") && !line.contains("path_hex"));
        serde_json::from_str::<serde_json::Value>(&line).unwrap()
    };
    assert_eq!(next()["saved_run"], "watch-1");
    fs::rename(old, hot.join("example.pem")).unwrap();
    let changed = next();
    assert_eq!(changed["saved_run"], "watch-2");
    assert_eq!(changed["update"]["selective"], true);
    assert_eq!(changed["update"]["entries_checked"], 2);
    assert_eq!(next()["end"], "elapsed");
    assert!(child.wait().unwrap().success());
    let before = query(&["overview", db, keys, "lab", "watch-1"]).to_string();
    let after = query(&["overview", db, keys, "lab", "watch-2"]).to_string();
    assert!(before.contains("dotenv") && before.contains("structured-config"));
    assert!(after.contains("crypto-material") && after.contains("structured-config"));
    assert!(!after.contains("dotenv") && !after.contains("CANARY"));
}

#[test]
fn timeline_knowledge_cutoff_and_review_evidence() {
    let a = "2025-12-31T23:59:59Z";
    let b = "2026-01-01T00:00:00Z";
    let history = query(&["demo", "timeline", "asset.a", a, b]);
    let items = history["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    assert!(items
        .iter()
        .all(|i| i["transition"] == "began" && i["start_from_observation"] == true));
    let earlier = query(&["demo", "timeline", "asset.a", a, b, "--known-at", a]);
    assert_eq!(earlier["result"]["total"], 0);
    for args in [
        vec!["demo", "timeline", "asset.a", b, a],
        vec!["demo", "timeline", "asset.a", a, b, "--known-at"],
        vec![
            "demo",
            "timeline",
            "asset.a",
            a,
            b,
            "--known-at",
            a,
            "extra",
        ],
    ] {
        assert!(!cli(&args).status.success());
    }
    let report = query(&["demo", "review", b]);
    assert_eq!(report["result"]["policy_version"], "builtin.v2");
    let findings = report["result"]["findings"].as_array().unwrap();
    let rotation = findings
        .iter()
        .find(|f| f["rule"] == "rotation_with_recorded_occurrence")
        .unwrap();
    assert_eq!(rotation["observation_ids"][0], "obs.2");
    assert_eq!(rotation["related_id"], "occ.copy");
    assert!(!findings
        .iter()
        .any(|f| f["rule"] == "rotation_with_recorded_consumer"));
}

#[test]
fn candidate_limit_preserves_partial_coverage_for_sqlite_and_pipes() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let keys = f.keys();
    let dir = f.0.join("db");
    let root = f.0.join("scope");
    for d in [&dir, &root] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    for i in 0..3 {
        fs::write(root.join(format!("SYNTHETIC-CANARY-{i}.env")), b"").unwrap();
    }
    let (db, key, path) = (
        dir.to_str().unwrap(),
        keys.to_str().unwrap(),
        root.to_str().unwrap(),
    );
    for invalid in ["0", "1000001", "bad"] {
        assert_eq!(
            cli(&["scan", "--max-candidates", invalid, path])
                .status
                .code(),
            Some(1)
        );
    }
    let exact = query(&["scan", "--summary", "--max-candidates", "3", path]);
    assert_eq!(exact["complete_within_requested_scope"], true);
    let save = cli(&[
        "scan",
        "--summary",
        "--max-candidates",
        "2",
        "--save",
        db,
        key,
        "lab",
        "r1",
        path,
    ]);
    assert_eq!(save.status.code(), Some(2));
    let coverage = query(&["coverage", db, key, "lab", "r1"]);
    assert_eq!(coverage["unique_candidates"], 2);
    assert_eq!(coverage["skipped"]["budget_exhausted"], 1);
    assert_eq!(coverage["complete_within_requested_scope"], false);
    let wire = cli(&["scan", "--snapshot", "--max-candidates", "2", path]);
    assert_eq!(wire.status.code(), Some(2));
    let snapshot: serde_json::Value = serde_json::from_slice(&wire.stdout).unwrap();
    assert_eq!(snapshot["summary"], coverage);
    assert!(!snapshot.to_string().contains("CANARY"));
}

#[test]
fn reconcile_scoped_locations_without_leaking_paths_or_promoting_gaps() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let keys = f.keys();
    let dir = f.0.join("db");
    let root = f.0.join("scope");
    for d in [&dir, &root] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let (db, key) = (dir.to_str().unwrap(), keys.to_str().unwrap());
    let save = |name: &str, opts: &[&str]| {
        let mut args = vec!["--save", db, key, "lab", name, "--summary"];
        args.extend_from_slice(opts);
        run(&args, &[&root]).status.code()
    };
    for file in ["A-CANARY.env", "b.json", "c.json"] {
        fs::write(root.join(file), b"x").unwrap();
    }
    assert_eq!(save("before", &[]), Some(0));
    fs::rename(root.join("A-CANARY.env"), root.join("z.env")).unwrap();
    fs::write(root.join("b.json"), b"xx").unwrap();
    assert_eq!(save("gap", &["--max-entries", "1"]), Some(2));
    assert_eq!(save("after", &[]), Some(0));
    let compare = |a: &str, b: &str, opts: &[&str]| {
        let mut args = vec!["reconcile", db, key, "lab", a, b];
        args.extend_from_slice(opts);
        query(&args)["page"].clone()
    };
    let result = compare("before", "after", &[]);
    let rows = result["items"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for (row, status) in rows.iter().zip([
        "only_in_first",
        "metadata_changed",
        "metadata_equal",
        "only_in_second",
    ]) {
        assert_eq!(row["status"], status);
    }
    assert_eq!(rows[1]["first"]["occurrence"], "occ.00001");
    assert_eq!(rows[1]["second"]["occurrence"], "occ.00000");
    assert!(rows[0]["second"].is_null() && rows[3]["first"].is_null());
    assert_eq!(result["absence_is_not_proof"], true);
    for s in ["CANARY", "size_bytes", "path_hex", "location_tag", "scope"] {
        assert!(!result.to_string().contains(s));
    }
    for (a, b, status) in [
        ("before", "gap", "unknown_in_second"),
        ("gap", "after", "unknown_in_first"),
    ] {
        let p = compare(a, b, &[]);
        assert_eq!(p["items"].as_array().unwrap().len(), 3);
        assert!(p["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["status"] == status));
    }
    let one = compare(
        "before",
        "after",
        &["--profile", "dotenv", "--status", "only_in_second"],
    );
    assert_eq!(one["items"].as_array().unwrap().len(), 1);
    assert_eq!(save("shallow", &["--no-recursive"]), Some(0));
    for args in [
        vec!["after", "before"],
        vec!["after", "shallow"],
        vec!["before", "before"],
        vec!["before", "after", "--after", "39998"],
        vec!["before", "after", "--profile", "CANARY"],
        vec!["before", "after", "--status", "deleted"],
        vec!["before", "after", "--after", "1", "--after", "2"],
    ] {
        let mut command = vec!["reconcile", db, key, "lab"];
        command.extend(args);
        let out = cli(&command);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
    for i in 0..103 {
        fs::write(root.join(format!("{i}.json")), b"").unwrap();
    }
    assert_eq!(save("wide", &[]), Some(0));
    let first = compare("after", "wide", &["--status", "only_in_second"]);
    assert_eq!(first["items"].as_array().unwrap().len(), 100);
    let cursor = first["next_after"].as_u64().unwrap().to_string();
    let rest = compare(
        "after",
        "wide",
        &["--status", "only_in_second", "--after", &cursor],
    );
    assert!(rest["next_after"].is_null());
    assert_eq!(rest["items"].as_array().unwrap().len(), 3);
    assert_eq!(rest["items"][0]["second"]["occurrence"], "occ.00100");
}

#[test]
fn guarded_snapshot_reader_handles_maximum_graph_and_rejects_overflow() {
    use std::{io::Write, process::Stdio};
    let n = ds_domain::snapshot::MAX_PROFILES;
    let request = |count: usize| {
        let value = serde_json::json!({"schema_version":1,
        "started_ns":1700000000000000000i64,"completed_ns":1700000000001000000i64,
        "profiles":vec!["structured-config";count],"summary":{
            "schema_version":1,"profile_registry_version":2,"mode":"metadata_summary",
            "visited":count,"regular_file_visits":count,"unmatched_regular_file_visits":0,
            "unique_candidates":count,"skipped":{},"complete_within_requested_scope":true,"content_examined":false
        }});
        serde_json::to_vec(&value).unwrap()
    };
    let invoke = |data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .args(["from-snapshot", "catalog"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(data);
        child.wait_with_output().unwrap()
    };
    let ok = invoke(&request(n));
    assert!(
        ok.status.success(),
        "status {:?} {}",
        ok.status,
        String::from_utf8_lossy(&ok.stderr)
    );
    let out: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(
        out["result"]["page"]["items"].as_array().unwrap().len(),
        100
    );
    let mut oversized = request(1);
    oversized.resize(ds_domain::snapshot::MAX_BYTES + 1, b' ');
    for payload in [request(n + 1), oversized] {
        let out = invoke(&payload);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
}

#[test]
fn overview_summarizes_one_snapshot_with_closed_labels() {
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};
    let demo = query(&["demo", "overview"]);
    assert_eq!(demo["synthetic"], true);
    let g = &demo["result"];
    assert_eq!(g["inventory"]["versions"], 5);
    assert_eq!(g["inventory"]["assets"], 4);
    assert_eq!(g["inventory"]["occurrences_without_version"], 0);
    assert_eq!(
        g["relationships"],
        serde_json::json!({"confirmed":3,"declared":5,"inferred":1,"unknown":0})
    );
    assert_eq!(g["runs"]["partial"], 1);
    assert_eq!(g["incomplete_source_coverage"], true);
    assert!(!demo.to_string().contains("asset.a"));
    assert!(!cli(&["demo", "overview", "extra"]).status.success());
    let f = Fixture::new();
    let keys = f.keys();
    let dir = f.0.join("db");
    let root = f.0.join("scope");
    for d in [&dir, &root] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    for name in ["CANARY.json", "CANARY.env", "also.env", "other.unknown"] {
        fs::write(root.join(name), b"").unwrap();
    }
    let (db, key, domain) = (
        dir.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    );
    assert!(
        run(&["--summary", "--save", db, key, domain, "first"], &[&root])
            .status
            .success()
    );
    let stored = query(&["overview", db, key, domain, "first"]);
    assert_eq!(
        stored["result"]["filename_profiles"],
        serde_json::json!({"dotenv":2,"structured-config":1})
    );
    assert_eq!(
        stored["result"]["inventory"]["occurrences_without_version"],
        3
    );
    assert_eq!(stored["result"]["runs"]["complete"], 1);
    for marker in [
        "CANARY",
        "domain.synthetic",
        "occ.",
        "path_hex",
        "size_bytes",
        "location_tag",
    ] {
        assert!(!stored.to_string().contains(marker));
    }
    let wire = cli(&["snapshot", db, key, domain, "first"]);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["from-snapshot", "overview"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cmd.stdin.take().unwrap().write_all(&wire.stdout).unwrap();
    let other = cmd.wait_with_output().unwrap();
    assert!(other.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&other.stdout).unwrap(),
        stored
    );
}

#[test]
fn explicit_identity_across_runs_and_corrections() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let keys = f.keys();
    let [dir, root, backup] = ["db", "scope", "copy"].map(|p| f.0.join(p));
    for d in [&dir, &root, &backup] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let (db, key) = (dir.to_str().unwrap(), keys.to_str().unwrap());
    let file = root.join("SYNTHETIC-CANARY.env");
    fs::write(&file, b"synthetic").unwrap();
    let save = |id: &str| run(&["--summary", "--save", db, key, "lab", id], &[&root]);
    save("r1");
    fs::rename(&file, root.join("renamed")).unwrap();
    save("unknown");
    fs::rename(root.join("renamed"), root.join("renamed.env")).unwrap();
    save("r2");
    let at = "2026-03-01T00:00:00Z";
    let earlier = "2026-02-01T00:00:00Z";
    let add = |r: &str, id: &str, p: &str, a: &str, v: &str, t: &str| {
        cli(&["assign", db, key, "lab", r, "occ.00000", id, p, a, v, t])
            .status
            .success()
    };
    let members = |a: &str| {
        query(&["members", db, key, "lab", a, at])["page"]["items"]
            .as_array()
            .unwrap()
            .clone()
    };
    assert!(add("r1", "1", "0", "7", "5", at));
    assert!(add("r1", "1", "0", "7", "5", at));
    assert_eq!(members("7").len(), 1);
    assert!(!add("unknown", "2", "0", "7", "5", at));
    assert!(add("r2", "2", "0", "7", "5", at));
    assert_eq!(members("7").len(), 2);
    assert!(!add("r2", "2", "0", "7", "6", at));
    assert!(!add("r2", "3", "1", "8", "5", at));
    assert!(!add("r2", "3", "2", "8", "0", at));
    assert!(add("r2", "3", "2", "8", "6", earlier));
    assert_eq!(members("7").len(), 1);
    assert_eq!(members("8")[0]["version"], 6);
    assert_eq!(
        query(&["members", db, key, "lab", "7", at, "--through", "2"])["page"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(add("r2", "4", "3", "0", "0", at));
    assert!(members("8").is_empty());
    assert_eq!(
        query(&["members", db, key, "lab", "8", earlier])["page"]["items"][0]["event"],
        3
    );
    let log = query(&["identity-events", db, key, "lab"]);
    assert_eq!(log["page"]["through"], 4);
    assert!(!log.to_string().contains("CANARY"));
    assert!(!cli(&["identity-events", db, key, "other"]).status.success());
    assert!(
        !cli(&["members", db, key, "lab", "7", at, "--through", "5"])
            .status
            .success()
    );
    query(&["verify", db, key, "lab"]);
    let dest = backup.to_str().unwrap();
    query(&["copy", db, key, "lab", dest, key]);
    assert_eq!(query(&["identity-events", dest, key, "lab"]), log);
}

#[test]
fn impact_endpoints_share_one_knowledge_horizon() {
    let a = "2025-12-31T23:59:59Z";
    let b = "2026-01-01T00:00:00Z";
    let diff = query(&["demo", "impact-diff", "asset.a", a, b]);
    let result = &diff["result"];
    assert_eq!(result["gained"], serde_json::json!(["workload.demo"]));
    assert_eq!(result["known_at"], b);
    assert_eq!(
        result["after"],
        query(&["demo", "impact", "asset.a", "--as-of", b])["result"]
    );
    assert_eq!(
        result["before"],
        query(&["demo", "impact", "asset.a", "--as-of", b, "--known-at", a])["result"]
    );
    assert_eq!(
        query(&["demo", "impact-diff", "asset.a", a, b, "--known-at", a])["result"]["gained"],
        serde_json::json!([])
    );
    for args in [
        vec!["impact-diff", "asset.a", b, a],
        vec!["impact", "asset.a", "--known-at", a],
        vec![
            "impact",
            "asset.a",
            "--as-of",
            a,
            "--known-at",
            "synthetic-invalid",
        ],
    ] {
        let output = cli(&[&["demo"][..], &args].concat());
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("synthetic-invalid"));
    }
}
