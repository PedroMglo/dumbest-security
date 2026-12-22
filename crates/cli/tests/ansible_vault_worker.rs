#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{
            lineage::{FormatLineage, RecordedFormatSources},
            MAX_FORMAT_INPUT_BYTES,
        },
    };
    use ds_isolation::{FileVersion, OfflineGuard};
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
    };

    const CLI: &str = env!("CARGO_BIN_EXE_dumbest-security");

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
            "ansible-vault-worker-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Fixture(root);
        let config = fixture.0.join("config-CANARY");
        let source = fixture.0.join("source-CANARY");
        let vault = fixture.0.join("vault-CANARY");
        let vars = fixture.0.join("vars-CANARY");
        fs::write(
            &config,
            "[defaults]\nvault_identity_list = team-CANARY@./source-CANARY\n",
        )
        .unwrap();
        fs::write(&source, "#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
        let write_envelope = |label| {
            fs::write(
                &vault,
                format!("$ANSIBLE_VAULT;1.2;AES256;{label}\n{}\n", "a".repeat(80)),
            )
            .unwrap();
        };
        write_envelope("team-CANARY");
        let write_vars = |label| {
            fs::write(
                &vars,
                format!(
                    "password: !vault |\n  $ANSIBLE_VAULT;1.2;AES256;{label}\n  {}\n",
                    "a".repeat(80)
                ),
            )
            .unwrap();
        };
        write_vars("team-CANARY");

        let guard = OfflineGuard::enter().unwrap();
        let files = [&config, &source, &vault, &vars];
        let inspect = || {
            files.map(|file| {
                guard
                    .inspect_local_file_version(file, MAX_FORMAT_INPUT_BYTES)
                    .unwrap()
            })
        };
        let project = |versions: &[FileVersion]| {
            let mut worker = Command::new(CLI)
                .env_clear()
                .args([
                    "__recorded-ansible-vault-lineage-worker",
                    "2026-03-01T00:00:00Z",
                    "--base",
                ])
                .arg(&fixture.0)
                .arg("--")
                .args(files)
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
            let output = worker.wait_with_output().unwrap();
            for channel in [&output.stdout, &output.stderr] {
                assert!(!String::from_utf8_lossy(channel).contains("CANARY"));
            }
            output
        };
        let read = |versions: &[FileVersion]| {
            let output = project(versions);
            assert!(output.status.success() && output.stderr.is_empty());
            FormatLineage::decode(&output.stdout).unwrap()
        };
        let refused = |versions: &[FileVersion]| {
            let output = project(versions);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
        };

        let mut versions = inspect();
        refused(&[]);
        let report = read(&versions);
        assert_eq!(report.reference_count(), 3);
        assert_eq!(
            report.ansible_vault_files().unwrap().declarations[0].vaults,
            [2, 3]
        );
        let recorded = report
            .with_recorded_sources(RecordedFormatSources {
                capture: Capture {
                    sequence: 1,
                    completed_at: "2026-02-28T00:00:00Z".into(),
                    complete: true,
                    profile_registry_version: 4,
                    candidates: 4,
                },
                ordinals: vec![1, 2, 0, 3],
            })
            .unwrap();
        let bytes = recorded.encode().unwrap();
        let portable: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(portable["schema_version"], 48);
        assert_eq!(FormatLineage::decode_stored(&bytes), Some(recorded));
        versions.swap(1, 2);
        refused(&versions);
        versions.swap(1, 2);
        write_vars("different-CANARY");
        refused(&versions);
        assert_eq!(
            read(&inspect()).ansible_vault_files().unwrap().declarations[0].vaults,
            [2]
        );
        write_envelope("different-CANARY");
        refused(&versions);
        let updated = read(&inspect());
        assert_eq!(updated.reference_count(), 1);
        assert!(updated.ansible_vault_files().unwrap().declarations[0]
            .vaults
            .is_empty());
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    linux::run();
}
