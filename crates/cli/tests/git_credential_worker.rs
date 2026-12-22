#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use ds_domain::formats::{lineage::FormatLineage, MAX_FORMAT_INPUT_BYTES};
    use ds_isolation::{FileVersion, OfflineGuard};
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        path::{Path, PathBuf},
        process::{Command, Output, Stdio},
    };

    const CLI: &str = env!("CARGO_BIN_EXE_dumbest-security");
    const AT: &str = "2026-03-01T00:00:00Z";
    const WORKER: &str = "__recorded-git-credential-lineage-worker";

    struct Fixture(PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub fn run() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = Path::new(CLI).parent().unwrap().join(format!(
            "git-credential-worker-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Fixture(root);
        let config = fixture.0.join("config-CANARY");
        let list = fixture.0.join("accounts-CANARY");
        fs::write(
            &config,
            "[credential]\nhelper = store --file accounts-CANARY\n",
        )
        .unwrap();
        fs::write(&list, "https://user:CANARY@synthetic.invalid\n").unwrap();

        let guard = OfflineGuard::enter().unwrap();
        let inspect = || {
            [&config, &list].map(|file| {
                guard
                    .inspect_local_file_version(file, MAX_FORMAT_INPUT_BYTES)
                    .unwrap()
            })
        };
        let project = |versions: &[FileVersion]| {
            let mut worker = Command::new(CLI)
                .env_clear()
                .args([WORKER, AT, "--base"])
                .arg(&fixture.0)
                .arg("--")
                .arg(&config)
                .arg(&list)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let pipe = worker.stdin.take().unwrap();
            if versions.is_empty() {
                drop(pipe);
            } else {
                FileVersion::write_selection_to(versions, pipe).unwrap();
            }
            worker.wait_with_output().unwrap()
        };
        let refused = |output: Output| {
            assert_eq!(output.status.code(), Some(1), "{:?}", output.status);
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
        };
        let accepted = |output: Output| {
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{:?}",
                output.status
            );
            assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
            FormatLineage::decode(&output.stdout).unwrap()
        };

        let mut versions = inspect();
        refused(project(&[]));
        let report = accepted(project(&versions));
        assert_eq!(report.reference_count(), 1);
        assert!(report.git_credential_files().is_some());
        versions.swap(0, 1);
        refused(project(&versions));
        versions.swap(0, 1);
        fs::write(&list, "https://user:CANARY@synthetic.invalid/new-record\n").unwrap();
        refused(project(&versions));
        assert_eq!(accepted(project(&inspect())), report);
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    linux::run();
}
