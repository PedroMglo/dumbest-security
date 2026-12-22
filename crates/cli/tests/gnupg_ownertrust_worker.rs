#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        path::{Path, PathBuf},
        process::{Command, Output, Stdio},
    };
    const AT: &str = "2026-03-01T00:00:00Z";
    const CLI: &str = env!("CARGO_BIN_EXE_dumbest-security");
    struct FixtureDir(PathBuf);
    impl Drop for FixtureDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    use ds_domain::openpgp::gnupg::ownertrust::{comparison::Comparison, Review};
    use ds_isolation::{FileVersion, OfflineGuard};

    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("ownertrust-worker-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let root = FixtureDir(root);
    let keyring = root.0.join("synthetic-keyring.kbx");
    let export = root.0.join("synthetic-ownertrust.txt");
    let later_export = root.0.join("synthetic-later-ownertrust.txt");
    let key_bytes = include_bytes!("../../../fixtures/openpgp-rsa-binding-v4.kbx");
    let trust_bytes = include_bytes!("../../../fixtures/gnupg-ownertrust-v1.txt");
    fs::write(&keyring, key_bytes).unwrap();
    fs::write(&export, trust_bytes).unwrap();
    let changed = std::str::from_utf8(trust_bytes)
        .unwrap()
        .replace(":134:", ":5:");
    fs::write(&later_export, changed).unwrap();
    let guard = OfflineGuard::enter().unwrap();
    let versions =
        [&keyring, &export].map(|path| guard.inspect_local_file_version(path, 64 * 1024).unwrap());
    let execute = |mut command: Command, versions: &[FileVersion]| {
        let mut child = command
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        if versions.is_empty() {
            drop(stdin);
        } else {
            FileVersion::write_selection_to(versions, stdin).unwrap();
        }
        child.wait_with_output().unwrap()
    };
    let run = |versions: &[FileVersion]| {
        let mut command = Command::new(CLI);
        command
            .args(["__recorded-gnupg-ownertrust-worker", AT])
            .args([&keyring, &export]);
        execute(command, versions)
    };
    let refuse = |output: Output| {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    refuse(run(&[]));
    let output = run(&versions);
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let review = Review::decode(&output.stdout).unwrap();
    assert!(review.recorded_sources().is_none());
    let report = review.report().unwrap();
    assert_eq!(report.assignments.len(), 1);
    assert!(report.assignments[0].disabled);
    let [key, ownertrust] = versions;
    let swapped = [ownertrust, key];
    refuse(run(&swapped));
    let [ownertrust, key] = swapped;

    let later = guard
        .inspect_local_file_version(&later_export, 64 * 1024)
        .unwrap();
    let compare = |versions: &[FileVersion]| {
        let mut command = Command::new(CLI);
        command
            .args([
                "__recorded-gnupg-ownertrust-comparison-worker",
                AT,
                "2026-03-02T00:00:00Z",
                "2026-03-03T00:00:00Z",
                "[[0,1],[0,2]]",
            ])
            .args([&keyring, &export, &later_export]);
        execute(command, versions)
    };
    let ordered = [key, ownertrust, later];
    let output = compare(&ordered);
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let comparison = Comparison::decode(&output.stdout).unwrap();
    let report = serde_json::to_value(comparison.report().unwrap()).unwrap();
    assert_eq!(report["changes"][0]["key"], "key.00");
    assert_eq!(report["changes"][0]["outcome"], "changed");
    assert_eq!(report["changes"][0]["earlier"]["disabled"], true);
    assert_eq!(report["changes"][0]["later"]["disabled"], false);
    let [key, ownertrust, later] = ordered;
    refuse(compare(&[key, later, ownertrust]));
    let ordered =
        [&keyring, &export].map(|path| guard.inspect_local_file_version(path, 64 * 1024).unwrap());
    let mut updated_export = trust_bytes.to_vec();
    updated_export[1] = b'!';
    fs::write(&export, updated_export).unwrap();
    refuse(run(&ordered));
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {}
