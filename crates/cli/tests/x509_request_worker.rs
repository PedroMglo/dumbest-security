#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::x509::request::{Comparison, MAX_FILE_BYTES};
    use ds_isolation::{FileVersion, OfflineGuard};
    use rcgen::{CertificateParams, KeyPair};
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        path::{Path, PathBuf},
        process::{Command, Output, Stdio},
        time::{SystemTime, UNIX_EPOCH},
    };

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const CLI: &str = env!("CARGO_BIN_EXE_dumbest-security");
    const AT: &str = "2026-03-01T00:00:00Z";
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("x509-request-worker-{nonce}"));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let fixture = Fixture(root);
    let paths = [
        fixture.0.join("request-canary"),
        fixture.0.join("certificate-canary"),
    ];
    let params = CertificateParams::new(vec!["worker-canary.invalid".into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let request = params.serialize_request(&key).unwrap();
    let cert = params.self_signed(&key).unwrap();
    fs::write(&paths[0], request.der()).unwrap();
    fs::write(&paths[1], cert.der()).unwrap();

    let guard = OfflineGuard::enter().unwrap();
    let pin = || {
        paths.each_ref().map(|path| {
            guard
                .inspect_local_file_version(path, MAX_FILE_BYTES)
                .unwrap()
        })
    };
    let run = |versions: &[FileVersion]| {
        let mut child = Command::new(CLI)
            .env_clear()
            .args([
                "__recorded-certificates-worker",
                "compare-request",
                "1772323200",
            ])
            .args(&paths)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        if versions.is_empty() {
            drop(input);
        } else {
            let _ = FileVersion::write_selection_to(versions, input);
        }
        child.wait_with_output().unwrap()
    };
    let accepted = |output: Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
        Comparison::decode(&output.stdout).unwrap()
    };
    let refused = |output: Output| {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("canary"));
    };
    let portable = accepted(
        Command::new(CLI)
            .env_clear()
            .args(["synthetic-pki-request", AT])
            .args(&paths)
            .arg("snapshot")
            .output()
            .unwrap(),
    );
    refused(run(&[]));
    let mut approval = pin();
    assert_eq!(accepted(run(&approval)), portable);
    approval.swap(0, 1);
    refused(run(&approval));
    approval.swap(0, 1);

    let different = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
    fs::write(&paths[1], different.der()).unwrap();
    refused(run(&approval));
    assert_ne!(accepted(run(&pin())), portable);
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {}
