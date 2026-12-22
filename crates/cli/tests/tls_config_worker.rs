#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use ds_domain::formats::{
        lineage::{apache_auth_files::Scope, apache_tls_files::Role, FormatLineage},
        MAX_APACHE_TLS_CONFIG_BYTES, MAX_FORMAT_INPUT_BYTES, MAX_NGINX_TLS_CONFIG_BYTES,
    };
    use ds_isolation::{FileVersion, OfflineGuard};
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        path::{Path, PathBuf},
        process::{Command, Output, Stdio},
    };

    const AT: &str = "2099-03-01T00:00:00Z";
    const CLI: &str = env!("CARGO_BIN_EXE_dumbest-security");

    struct Fixture(PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub fn run() {
        let guard = OfflineGuard::enter().unwrap();
        let mut apache = b"<VirtualHost *:443>\n".to_vec();
        apache.extend_from_slice(&b"# REDACTED-CANARY\n".repeat(2044));
        let apache = exercise(
            &guard,
            "apache",
            MAX_APACHE_TLS_CONFIG_BYTES,
            apache,
            b"\nSSLCertificateFile cert-CANARY\n</VirtualHost>\n",
        );
        let declaration = &apache.apache_tls_files().unwrap().declarations[0];
        assert_eq!(declaration.role, Role::Certificate);
        assert_eq!(declaration.scope, Scope::VirtualHost);

        let mut nginx = b"http { server {\n".to_vec();
        nginx.extend_from_slice(&b"add_header X-Demo REDACTED-CANARY;\n".repeat(512));
        let nginx = exercise(
            &guard,
            "nginx",
            MAX_NGINX_TLS_CONFIG_BYTES,
            nginx,
            b"\nssl_certificate cert-CANARY;\n} }\n",
        );
        assert_eq!(
            nginx.nginx_tls_files().unwrap().declarations[0].block,
            Some(2)
        );
    }

    fn exercise(
        guard: &OfflineGuard,
        server: &str,
        config_limit: usize,
        mut source: Vec<u8>,
        suffix: &[u8],
    ) -> FormatLineage {
        let synthetic = format!("synthetic-{server}-tls-lineage");
        let worker = format!("__recorded-{server}-tls-lineage-worker");
        let root = Path::new(CLI)
            .parent()
            .unwrap()
            .join(format!("{server}-tls-worker-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Fixture(root);
        let config = fixture.0.join("config-CANARY");
        let certificate = fixture.0.join("cert-CANARY");
        source.push(b'#');
        let comment_start = source.len();
        source.resize(config_limit - suffix.len(), b' ');
        source.extend_from_slice(suffix);
        fs::write(&config, &source).unwrap();
        let certificate_bytes = vec![b'x'; MAX_FORMAT_INPUT_BYTES];
        fs::write(&certificate, &certificate_bytes).unwrap();

        let run = |operation: &str, versions: &[FileVersion]| {
            let mut command = Command::new(CLI);
            command
                .env_clear()
                .args([operation, AT, "--base"])
                .arg(&fixture.0);
            if operation == synthetic {
                command.arg(&config).arg("--");
            } else {
                command.arg("--").arg(&config);
            }
            let mut child = command
                .arg(&certificate)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let stdin = child.stdin.take().unwrap();
            if versions.is_empty() {
                drop(stdin);
            } else {
                let _ = FileVersion::write_selection_to(versions, stdin);
            }
            child.wait_with_output().unwrap()
        };
        let refuse = |output: Output| {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
        };
        let accept = |output: Output| {
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{output:?}"
            );
            assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
            FormatLineage::decode(&output.stdout).unwrap()
        };
        let general = Command::new(CLI)
            .env_clear()
            .arg("synthetic-format-file")
            .arg(&config)
            .output()
            .unwrap();
        refuse(general);
        let report = accept(run(&synthetic, &[]));
        assert_eq!(report.reference_count(), 1);

        let versions = |target_limit| {
            [
                guard
                    .inspect_local_file_version(&config, config_limit)
                    .unwrap(),
                guard
                    .inspect_local_file_version(&certificate, target_limit)
                    .unwrap(),
            ]
        };
        let initial = versions(MAX_FORMAT_INPUT_BYTES);
        refuse(run(&worker, &[]));
        assert_eq!(accept(run(&worker, &initial)), report);
        source[comment_start] = b'!';
        fs::write(&config, &source).unwrap();
        refuse(run(&worker, &initial));
        assert_eq!(
            accept(run(&worker, &versions(MAX_FORMAT_INPUT_BYTES))),
            report
        );

        if server == "apache" {
            // Add one line within the byte limit, leaving the TLS declaration unchanged.
            source[comment_start + 1] = b'\n';
            fs::write(&config, &source).unwrap();
            refuse(run(&synthetic, &[]));
            refuse(run(&worker, &versions(MAX_FORMAT_INPUT_BYTES)));
            source[comment_start + 1] = b' ';
            fs::write(&config, &source).unwrap();
        }

        fs::write(&certificate, [certificate_bytes.as_slice(), b"x"].concat()).unwrap();
        refuse(run(&synthetic, &[]));
        // The test can observe this version but neither worker may read it as a target.
        refuse(run(&worker, &versions(config_limit)));
        fs::write(&certificate, certificate_bytes).unwrap();

        let before_growth = versions(MAX_FORMAT_INPUT_BYTES);
        source.push(b'\n');
        fs::write(&config, source).unwrap();
        refuse(run(&synthetic, &[]));
        refuse(run(&worker, &before_growth));
        report
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    linux::run();
}
