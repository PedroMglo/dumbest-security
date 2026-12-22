use super::{
    broker_preview::{accepted, broker_command, refused, submit},
    Target, NAME, PASSWORD, PORT,
};
use ds_domain::{coverage::Summary, scan_lineage::ScanLineage, snapshot::Snapshot};
use std::{
    env, fs, io,
    io::Write,
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
};

mod file_workloads;
pub(super) mod history_continuity;
mod npm_auth;
mod openpgp_workloads;
mod ssh_workloads;

struct Bundle(PathBuf);

impl Bundle {
    fn create(ca: &[u8], group: &str) -> Self {
        let directory = env::current_dir()
            .unwrap()
            .join(format!(".ds-synthetic-pg-input-{group}-{}", process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let bundle = Self(directory);
        bundle.write("ca.der", ca);
        bundle.write("password", PASSWORD);
        bundle
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.0.join(name))
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        for name in [
            "ca.der",
            "password",
            "saved-ca.der",
            "password-link",
            "scope.env",
            "unprofiled-canary",
            "after-canary",
            "compose-source-canary",
            "dockerfile-source-canary",
            "compose-links-canary",
            "format-scope/scope.env",
            "format-scope/link-canary",
        ] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(self.0.join("format-scope"));
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) fn exercise(target: Target, ca: &[u8], coverage: &[u8]) {
    let bundle = Bundle::create(ca, "core");
    let invoke = |op, run, input: &[u8]| {
        submit(
            broker_command(target, op, run, NAME, PORT, Some(&bundle.0)),
            input,
        )
    };
    assert_eq!(
        Summary::decode(&accepted(invoke("get", Some("1"), b""))),
        Summary::decode(coverage)
    );
    assert_eq!(
        accepted(invoke("put", Some("55"), coverage)),
        b"{\"stored\":true}\n"
    );
    assert_eq!(
        Summary::decode(&accepted(invoke("get", Some("55"), b""))),
        Summary::decode(coverage)
    );
    let password_file = bundle.0.join("password");
    fs::write(&password_file, b"other-synthetic-database-password").unwrap();
    refused(invoke("get", Some("55"), b""));
    fs::write(&password_file, PASSWORD).unwrap();
    assert_eq!(
        Summary::decode(&accepted(invoke("get", Some("55"), b""))),
        Summary::decode(coverage)
    );
    match target {
        Target::Loopback => check_refusals(&bundle, target, coverage),
        Target::Overlay => {
            if let Some(scanner) = env::var_os("DS_PG_SCAN_BIN") {
                check_scanner(target, &bundle, Path::new(&scanner));
            }
        }
        Target::Lan => {
            for name in ["ca.der", "password"] {
                fs::set_permissions(bundle.0.join(name), fs::Permissions::from_mode(0o400))
                    .unwrap();
            }
            fs::set_permissions(&bundle.0, fs::Permissions::from_mode(0o500)).unwrap();
            let result = invoke("get", Some("55"), b"");
            fs::set_permissions(&bundle.0, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                Summary::decode(&accepted(result)),
                Summary::decode(coverage)
            );
        }
    }
}

pub(super) fn exercise_continuity(target: Target, ca: &[u8], administer: &mut impl FnMut(&str)) {
    if let Some(scanner) = env::var_os("DS_PG_SCAN_BIN") {
        let fixture = env::var_os("DS_PG_CONTINUITY_FIXTURE")
            .expect("prepare the continuity fixture before running the live test");
        let bundle = Bundle::create(ca, "continuity");
        history_continuity::exercise(
            target,
            &bundle,
            Path::new(&scanner),
            Path::new(&fixture),
            administer,
        );
    }
}

fn check_refusals(bundle: &Bundle, target: Target, coverage: &[u8]) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let put = |body: &[u8]| {
        refused(submit(
            broker_command(target, "put", Some("56"), NAME, port, Some(&bundle.0)),
            body,
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    };
    let mut internal = Command::new(env!("CARGO_BIN_EXE_ds-pg-store"));
    internal
        .env_clear()
        .arg("__private-tcp-frame")
        .arg(&bundle.0)
        .args([
            "get",
            "127.0.0.1",
            "127.0.0.1",
            &port.to_string(),
            "lo",
            NAME,
            super::DATABASE,
            "1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    refused(submit(internal, b""));

    let password = bundle.0.join("password");
    fs::set_permissions(&password, fs::Permissions::from_mode(0o640)).unwrap();
    put(coverage);
    fs::set_permissions(&password, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&bundle.0, fs::Permissions::from_mode(0o750)).unwrap();
    put(coverage);
    fs::set_permissions(&bundle.0, fs::Permissions::from_mode(0o700)).unwrap();

    let link = bundle.0.join("password-link");
    fs::hard_link(&password, &link).unwrap();
    put(coverage);
    fs::remove_file(link).unwrap();

    let ca = bundle.0.join("ca.der");
    let saved = bundle.0.join("saved-ca.der");
    fs::rename(&ca, &saved).unwrap();
    symlink(&saved, &ca).unwrap();
    put(coverage);
    fs::remove_file(&ca).unwrap();
    fs::rename(saved, &ca).unwrap();

    put(b"");
    put(b"{\"arbitrary_raw\":\"synthetic-canary\"}");
    put(&[0; 4097]);
}

fn check_scanner(target: Target, bundle: &Bundle, binary: &Path) {
    assert!(binary.is_absolute());
    bundle.write(
        "scope.env",
        b"PASSWORD=synthetic-source-canary\nAuthorization: Bearer synthetic-pattern-canary\nDB_URI=postgres://account-uri-canary:credential-uri-canary@db.example.invalid/config\n",
    );
    bundle.write(
        "unprofiled-canary",
        b"{\"token\":\"synthetic-source-canary\"}\n",
    );
    for (run, extra, status, filename) in [
        ("57", [].as_slice(), 0, "scope.env"),
        ("58", ["--max-bytes", "1"].as_slice(), 2, "scope.env"),
        ("100", [].as_slice(), 0, "unprofiled-canary"),
    ] {
        let unprofiled = filename == "unprofiled-canary";
        let mut scanner = Command::new(binary);
        scanner
            .args(["scan", "--snapshot"])
            .args(extra)
            .arg(bundle.0.join(filename));
        let store = broker_command(target, "put-scan", Some(run), NAME, PORT, Some(&bundle.0));
        store_projection(scanner, store, status);
        let snapshot = accepted(submit(
            broker_command(target, "get-scan", Some(run), NAME, PORT, Some(&bundle.0)),
            b"",
        ));
        let report = Snapshot::decode(&snapshot).unwrap();
        assert_eq!(
            report.summary().profile_registry_version,
            ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
        );
        assert_eq!(
            report.summary().unprofiled_candidates,
            Some(u64::from(unprofiled))
        );
        assert_eq!(report.summary().visited, 1);
        assert_eq!(
            report.summary().complete_within_requested_scope,
            status == 0
        );
        let wire: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
        assert_eq!(wire["summary"]["content_examined"], false);
        let output = String::from_utf8(snapshot).unwrap();
        assert_eq!(output.contains("\"dotenv\""), status == 0 && !unprofiled);
        assert_eq!(output.contains("\"unprofiled-file\""), unprofiled);
        assert!(!output.contains(filename) && !output.contains("synthetic-source-canary"));

        let mut reader = broker_command(target, "get-scan", Some(run), NAME, PORT, Some(&bundle.0))
            .spawn()
            .unwrap();
        drop(reader.stdin.take());
        let overview = Command::new(binary)
            .env_clear()
            .args(["from-snapshot", "overview"])
            .stdin(Stdio::from(reader.stdout.take().unwrap()))
            .output()
            .unwrap();
        assert!(reader.wait_with_output().unwrap().status.success());
        let bytes = accepted(overview);
        let view: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let result = &view["result"];
        assert_eq!(result["incomplete_source_coverage"], status == 2);
        assert_eq!(
            result["filename_profiles"]["dotenv"].as_u64().unwrap_or(0),
            u64::from(status == 0 && !unprofiled)
        );
        assert_eq!(
            result["unprofiled_occurrences"].as_u64(),
            unprofiled.then_some(1)
        );
    }

    let format_scope = bundle.0.join("format-scope");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&format_scope)
        .unwrap();
    fs::copy(bundle.0.join("scope.env"), format_scope.join("scope.env")).unwrap();
    symlink("../scope.env", format_scope.join("link-canary")).unwrap();
    let mut format = Command::new(binary);
    format
        .args([
            "synthetic-format-tree",
            "2026-03-01T00:00:00Z",
            "--skip-unsupported",
            "--after-sample",
            "0",
            "--",
        ])
        .arg(format_scope);
    store_projection(
        format,
        broker_command(
            target,
            "put-format",
            Some("59"),
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        0,
    );
    let report = accepted(submit(
        broker_command(
            target,
            "get-format",
            Some("59"),
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        b"",
    ));
    let value: serde_json::Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(value["schema_version"], 7);
    assert_eq!(
        value["tree_skips"],
        serde_json::json!({"symlinks":1,"special":0,"hard_links":0})
    );
    assert_eq!(value["tree_coverage"]["files_classified"], 1);
    assert_eq!(value["credential_patterns"], "a");
    assert_eq!(value["credential_value_kinds"], "4");
    let report = String::from_utf8(report).unwrap();
    assert!(
        !report.contains("synthetic-pattern-canary")
            && !report.contains("synthetic-source-canary")
            && !report.contains("credential-uri-canary")
            && !report.contains("account-uri-canary")
            && !report.contains("db.example.invalid")
            && !report.contains("link-canary")
            && !report.contains("scope.env")
    );
    let mut reader = broker_command(
        target,
        "get-format",
        Some("59"),
        NAME,
        PORT,
        Some(&bundle.0),
    )
    .spawn()
    .unwrap();
    drop(reader.stdin.take());
    let selected = Command::new(binary)
        .env_clear()
        .args([
            "from-format-snapshot",
            "find-evidence",
            "credential-pattern-uri-user-password",
        ])
        .stdin(Stdio::from(reader.stdout.take().unwrap()))
        .output()
        .unwrap();
    assert!(reader.wait_with_output().unwrap().status.success());
    let selected = accepted(selected);
    assert!(!String::from_utf8_lossy(&selected).contains("canary"));
    let selected: serde_json::Value = serde_json::from_slice(&selected).unwrap();
    let items = selected["result"]["page"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], "sample.00");
    assert_eq!(
        selected["result"]["page"]["incomplete_source_coverage"],
        true
    );

    let after = bundle.0.join("after-canary");
    bundle.write("after-canary", b"Synthetic entry after review\n");
    let mut format = Command::new(binary);
    format
        .arg("synthetic-format-file")
        .arg(&after)
        .args(["--snapshot", "2026-03-02T00:00:00Z"]);
    store_projection(
        format,
        broker_command(
            target,
            "put-format",
            Some("60"),
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        0,
    );
    let mut reports = report.into_bytes();
    reports.extend(accepted(submit(
        broker_command(
            target,
            "get-format",
            Some("60"),
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        b"",
    )));
    let reopen_comparison = |reports: &[u8], options: &[&str], run: &str| {
        let mut compare = Command::new(binary);
        compare
            .env_clear()
            .args(["compare-format-snapshots", "0", "0"])
            .args(options)
            .arg("snapshot")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let comparison = accepted(submit(compare, reports));
        assert_eq!(
            accepted(submit(
                broker_command(
                    target,
                    "put-format-comparison",
                    Some(run),
                    NAME,
                    PORT,
                    Some(&bundle.0),
                ),
                &comparison,
            )),
            b"{\"stored\":true}\n"
        );
        let reopened = accepted(submit(
            broker_command(
                target,
                "get-format-comparison",
                Some(run),
                NAME,
                PORT,
                Some(&bundle.0),
            ),
            b"",
        ));
        assert_eq!(reopened, comparison);
        let mut replay = Command::new(binary);
        replay
            .env_clear()
            .args(["from-format-comparison", "changes"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let result = accepted(submit(replay, &reopened));
        assert!(!String::from_utf8_lossy(&result).contains("canary"));
        serde_json::from_slice::<serde_json::Value>(&result).unwrap()
    };
    let comparison = reopen_comparison(&reports, &[], "59");
    let observations = comparison["result"]["observed_earlier_only"]
        .as_array()
        .unwrap();
    assert!(observations
        .iter()
        .any(|label| label == "credential-pattern-http-bearer"));
    assert!(observations
        .iter()
        .any(|label| label == "credential-pattern-uri-user-password"));
    let changes = comparison["result"]["credential_evidence_changes"]
        .as_array()
        .unwrap();
    assert!(changes.contains(&serde_json::json!({
        "label": "credential-pattern-http-bearer",
        "earlier": {"status": "observed"},
        "later": {"status": "no_match"}
    })));
    assert!(changes.contains(&serde_json::json!({
        "label": "credential-pattern-uri-user-password",
        "earlier": {"status": "observed"},
        "later": {"status": "no_match"}
    })));
    assert!(changes.contains(&serde_json::json!({
        "label": "potential-credential-field",
        "earlier": {"status": "observed"},
        "later": {"status": "unassessed", "reason": "unsupported_format"}
    })));

    let separator = reports.iter().position(|byte| *byte == b'\n').unwrap();
    let mut archived: serde_json::Value = serde_json::from_slice(&reports[..separator]).unwrap();
    archived["rule_version"] = 15.into();
    archived["credential_patterns"] = "2".into();
    let reports = [
        serde_json::to_vec(&archived).unwrap().as_slice(),
        &reports[separator..],
    ]
    .concat();
    let mixed = reopen_comparison(&reports, &["--allow-different-rules"], "60");
    assert_eq!(mixed["schema_version"], 2);
    let result = &mixed["result"];
    assert_eq!(result["earlier_rule_version"], 15);
    assert_eq!(
        result["later_rule_version"],
        ds_domain::formats::RULE_VERSION
    );
    assert_eq!(result["comparability"], "different_detector_rules");
    assert!(result["recorded_earlier"]
        .as_array()
        .unwrap()
        .iter()
        .any(|label| label == "credential-pattern-http-bearer"));
    assert!(result.get("observed_earlier_only").is_none());
    assert!(result.get("credential_evidence_changes").is_none());

    let comparison = dense_identity_comparison();
    assert!(comparison.len() > ds_domain::scan_lineage::MAX_BYTES);
    assert_eq!(
        accepted(submit(
            broker_command(
                target,
                "put-identity-comparison",
                Some("60"),
                NAME,
                PORT,
                Some(&bundle.0)
            ),
            &comparison,
        )),
        b"{\"stored\":true}\n"
    );
    let reopened = accepted(submit(
        broker_command(
            target,
            "get-identity-comparison",
            Some("60"),
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        b"",
    ));
    let pair =
        ds_domain::identity_lineage::snapshot::comparison::storage::StoredComparison::decode(
            &reopened,
        )
        .unwrap();
    assert_eq!(pair.encode().unwrap(), comparison);
    let mut replay = Command::new(binary);
    replay
        .env_clear()
        .arg("from-identity-comparison-snapshot")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let impact: serde_json::Value =
        serde_json::from_slice(&accepted(submit(replay, &reopened))).unwrap();
    assert_eq!(impact["result"]["comparison_complete"], true);
    assert_eq!(
        impact["result"]["changes"],
        serde_json::json!({"changed":[],"gained":[],"lost":[]})
    );
    assert_eq!(
        impact["result"]["format_evidence"],
        serde_json::json!({"through":32,"changes":[]})
    );
    assert!(
        impact["result"]["before"]["impact"]["links"]
            .as_array()
            .unwrap()
            .len()
            > 4000
    );

    check_identity_journal(target, bundle, binary);
    check_systemd_comparison(target, bundle, binary);
    check_capture_impact(target, bundle, binary);
    check_move_review(target, bundle, binary);
    check_x509_workloads(target, bundle, binary);
    openpgp_workloads::exercise(target, bundle, binary);
    ssh_workloads::exercise(target, bundle, binary);
    let fixture = include_bytes!("../../../../fixtures/x509-comparison-v1.json");
    assert_eq!(
        accepted(submit(
            broker_command(
                target,
                "put-x509-comparison",
                Some("77"),
                NAME,
                PORT,
                Some(&bundle.0)
            ),
            fixture,
        )),
        b"{\"stored\":true}\n"
    );
    let reopened = accepted(submit(
        broker_command(
            target,
            "get-x509-comparison",
            Some("77"),
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        b"",
    ));
    use ds_domain::x509::comparison::Comparison;
    assert_eq!(Comparison::decode(&reopened), Comparison::decode(fixture));

    use ds_domain::formats::lineage::FormatLineage;
    use ds_domain::formats::Format;
    let fixture: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../fixtures/format-lineage-v1.json"
    ))
    .unwrap();
    bundle.write(
        "compose-source-canary",
        b"services:\n  app-canary:\n    image: example.invalid/lab\n    environment: [APP_TOKEN=value-canary]\n",
    );
    bundle.write(
        "dockerfile-source-canary",
        b"FROM scratch\nRUN --mount=type=secret,id=build-canary true\n",
    );
    let source = accepted(
        Command::new(binary)
            .env_clear()
            .args(["synthetic-format-files", "2026-03-01T00:00:00Z", "--"])
            .arg(bundle.0.join("compose-source-canary"))
            .arg(bundle.0.join("dockerfile-source-canary"))
            .output()
            .unwrap(),
    );
    assert!(!String::from_utf8_lossy(&source).contains("canary"));
    let lineage = FormatLineage::from_records(
        &[source, serde_json::to_vec(&fixture["references"]).unwrap()].concat(),
    )
    .unwrap();
    assert!(lineage
        .format()
        .sample_evidence(0)
        .unwrap()
        .observations
        .contains(&Format::ComposeManifest.label()));
    assert!(lineage
        .format()
        .sample_evidence(1)
        .unwrap()
        .observations
        .contains(&Format::Dockerfile.label()));
    let broker = |operation, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some("94"), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    assert_eq!(
        broker("put-format", &lineage.format().encode().unwrap()),
        b"{\"stored\":true}\n"
    );
    assert_eq!(
        broker("put-format-lineage", &lineage.encode().unwrap()),
        b"{\"stored\":true}\n"
    );
    let reopened = broker("get-format-lineage", b"");
    assert_eq!(FormatLineage::decode(&reopened), Some(lineage));
    for (label, date, workload, observation_id) in [
        (
            "compose-manifest",
            "2026-03-01T00:00:00Z",
            "workload.7",
            "observation.format.00",
        ),
        (
            "compose-manifest",
            "2026-03-03T00:00:00Z",
            "workload.9",
            "observation.format.00",
        ),
        (
            "dockerfile",
            "2026-03-01T00:00:00Z",
            "workload.8",
            "observation.format.01",
        ),
    ] {
        let mut impact = Command::new(binary);
        impact
            .env_clear()
            .args([
                "from-format-lineage",
                "impact-evidence",
                label,
                "--as-of",
                date,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = accepted(submit(impact, &reopened));
        let response: serde_json::Value = serde_json::from_slice(&output).unwrap();
        let result = &response["result"];
        assert_eq!(result["workloads"].as_array().unwrap().len(), 1);
        assert_eq!(result["workloads"][0]["id"], workload);
        assert_eq!(
            result["matched_samples"][0]["observation_id"],
            observation_id
        );
    }
    let mut comparison = Command::new(binary);
    comparison
        .env_clear()
        .args([
            "from-format-lineage",
            "compare-evidence-impact",
            "compose-manifest",
            "--from",
            "2026-03-01T00:00:00Z",
            "--to",
            "2026-03-03T00:00:00Z",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = accepted(submit(comparison, &reopened));
    let response: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let groups = response["result"]["workloads"].as_array().unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["id"], "workload.7");
    assert_eq!(groups[0]["references"][0]["transition"], "ended");
    assert_eq!(groups[1]["id"], "workload.9");
    assert_eq!(groups[1]["references"][0]["transition"], "began");

    bundle.write(
        "compose-links-canary",
        b"services:\n  app-canary: {build: {dockerfile: dockerfile-source-canary, secrets: [{source: key-canary, target: build-canary}]}}\nsecrets:\n  key-canary: {file: after-canary}\n",
    );
    let recipe = bundle.0.join("dockerfile-source-canary");
    let capture = |date| {
        accepted(
            Command::new(binary)
                .env_clear()
                .args(["synthetic-compose-lineage", date, "--include-secret-mounts"])
                .arg(bundle.0.join("compose-links-canary"))
                .arg("--")
                .arg(&after)
                .arg(&recipe)
                .output()
                .unwrap(),
        )
    };
    let linked = capture("2026-03-03T00:00:00Z");
    assert!(!String::from_utf8_lossy(&linked).contains("canary"));
    let lineage = FormatLineage::decode(&linked).unwrap();
    use ds_domain::formats::lineage::compose_builds::ComposeBuild;
    assert_eq!(lineage.reference_count(), 2);
    assert!(lineage.compose_secrets().is_some());
    assert_eq!(lineage.compose_mounts().unwrap().bindings[0].mounts, 1);
    assert_eq!(
        lineage.compose_builds(),
        Some([ComposeBuild::Selected { occurrence: 2 }].as_slice())
    );
    let broker = |operation, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some("95"), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    assert_eq!(
        broker("put-format", &lineage.format().encode().unwrap()),
        b"{\"stored\":true}\n"
    );
    assert_eq!(
        broker("put-format-lineage", &linked),
        b"{\"stored\":true}\n"
    );
    let restored = broker("get-format-lineage", b"");
    assert_eq!(restored, linked);
    let mut impact = Command::new(binary);
    impact
        .env_clear()
        .args([
            "from-format-lineage",
            "impact-evidence",
            "dockerfile",
            "--as-of",
            "2026-03-03T00:00:00Z",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let reply: serde_json::Value =
        serde_json::from_slice(&accepted(submit(impact, &restored))).unwrap();
    assert_eq!(reply["result"]["workloads"][0]["id"], "workload.1");

    fs::write(&recipe, b"FROM scratch\nRUN true\n").unwrap();
    let next = capture("2026-03-04T00:00:00Z");
    let pair = serde_json::json!({
        "schema_version":1,
        "earlier":serde_json::from_slice::<serde_json::Value>(&linked).unwrap(),
        "later":serde_json::from_slice::<serde_json::Value>(&next).unwrap(),
        "alignment":{
            "services":[{"earlier":1,"later":1}],
            "targets":[{"earlier":1,"later":1},{"earlier":2,"later":2}]
        }
    });
    let pair = serde_json::to_vec(&pair).unwrap();
    assert_eq!(
        broker("put-compose-lineage-comparison", &pair),
        b"{\"stored\":true}\n"
    );
    let pair = broker("get-compose-lineage-comparison", b"");
    let mut compare = Command::new(binary);
    compare
        .env_clear()
        .args(["from-compose-lineage-comparison", "changes"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let compared = accepted(submit(compare, &pair));
    let report: serde_json::Value = serde_json::from_slice(&compared).unwrap();
    let changed = &report["result"]["references"][0];
    assert_eq!(changed["mount_count_changed"], true);
    assert_eq!(changed["earlier"]["secret_mounts"], 1);
    assert_eq!(changed["later"]["secret_mounts"], 0);
    let fixture = PathBuf::from(env::var_os("DS_PG_OCCURRENCE_FIXTURE").unwrap());
    npm_auth::exercise(target, bundle, binary, &fixture);
    file_workloads::exercise(target, bundle, binary, &fixture);
}

pub(super) struct CaptureImpactFixture(pub(super) PathBuf);

impl Drop for CaptureImpactFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli(binary: &Path, args: &[&str], data: &[u8]) -> Vec<u8> {
    let mut command = Command::new(binary);
    command
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let response = accepted(submit(command, data));
    assert!(!String::from_utf8_lossy(&response).contains("canary"));
    response
}

pub(super) fn prepare_capture_impact(binary: &Path) -> CaptureImpactFixture {
    use ds_domain::graph::timestamp;
    use serde_json::json;

    let root = binary
        .parent()
        .unwrap()
        .join(format!("ds-synthetic-impact-{}", process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let fixture = CaptureImpactFixture(root);
    let archive = fixture.0.join("archive");
    let catalog = archive.join("catalog");
    let keys = archive.join("keys");
    for directory in [&archive, &catalog, &keys] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let catalog = catalog.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    let source = archive.join("unprofiled-canary");
    let waiting = archive.join("waiting-canary");
    let wide = archive.join("wide-canary");
    let wider = archive.join("wider-canary");
    fs::write(&source, br#"{"token":"synthetic-source-canary"}"#).unwrap();
    fs::write(&waiting, b"synthetic metadata-only fixture\n").unwrap();
    let oversized = vec![b'x'; ds_domain::formats::MAX_FORMAT_INPUT_BYTES + 1];
    fs::write(&wide, &oversized).unwrap();
    fs::write(&wider, &oversized).unwrap();
    let source = source.to_str().unwrap();
    let wide = wide.to_str().unwrap();
    let scope = [catalog, keys, "domain.synthetic", "synthetic-capture"];
    let cli = |args: &[&str], data: &[u8]| cli(binary, args, data);
    let observed = "2099-06-02T00:00:00Z";
    let effective = "2099-06-03T00:00:00Z";
    cli(&["init-key", keys], b"");
    cli(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &[
                "--",
                source,
                waiting.to_str().unwrap(),
                wide,
                wider.to_str().unwrap(),
            ],
        ]
        .concat(),
        b"",
    );
    cli(
        &[
            &["observe-occurrence-formats"][..],
            &scope,
            &[
                observed,
                "--with-headers",
                "--",
                "occ.00000",
                "sample-report",
                source,
                "occ.00002",
                "header-report",
                wide,
            ],
        ]
        .concat(),
        b"",
    );

    let observed_ns = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
    let references = serde_json::to_vec(&json!([{"workload":7,"occurrence":0,
        "observed_ns":observed_ns,"valid_from_ns":observed_ns}]))
    .unwrap();
    let lineage = cli(&[&["lineage-snapshot"][..], &scope].concat(), &references);
    cli(&[&["put-lineage"][..], &scope].concat(), &lineage);
    let export = cli(
        &[
            &["export-occurrence-formats"][..],
            &scope,
            &["--", "occ.00000", "occ.00002"],
        ]
        .concat(),
        b"",
    );
    let archive_page = cli(
        &[
            &["export-occurrence-format-page"][..],
            &scope,
            &["--through", "2"],
        ]
        .concat(),
        b"",
    );
    let label = "credential-value-literal";
    let query =
        serde_json::to_vec(&json!({"schema_version":1,"label":label,"as_of":effective})).unwrap();
    let local = cli(
        &[
            &["capture-format-impact"][..],
            &scope,
            &[label, "--as-of", effective],
        ]
        .concat(),
        b"",
    );
    let eligibility = cli(
        &[&["export-occurrence-eligibility"][..], &scope].concat(),
        b"",
    );
    let review = cli(
        &[
            &["review-occurrence-formats"][..],
            &scope,
            &["--with-references", "--assess", label],
        ]
        .concat(),
        b"",
    );
    cli(
        &[
            &["observe-occurrence-formats"][..],
            &scope,
            &[effective, "--", "occ.00000", "followup-report", source],
        ]
        .concat(),
        b"",
    );
    let history = cli(
        &[&["occurrence-format-history"][..], &scope].concat(),
        br#"{"schema_version":1,"ordinal":0}"#,
    );
    let selected = br#"{"schema_version":1,"selections":[{"ordinal":0,"source_sequence":3},{"ordinal":0,"source_sequence":1}]}"#;
    let revisions = cli(
        &[&["export-occurrence-formats"][..], &scope, &["--request"]].concat(),
        selected,
    );
    for rejected in [
        br#"{"schema_version":1,"selections":[{"ordinal":0,"source_sequence":2}]}"#.as_slice(),
        br#"{"schema_version":1,"through":2,"selections":[{"ordinal":0,"source_sequence":3}]}"#,
    ] {
        let mut command = Command::new(binary);
        command
            .env_clear()
            .arg("export-occurrence-formats")
            .args(scope)
            .arg("--request")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = submit(command, rejected);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    }
    let later_scope = [catalog, keys, "domain.synthetic", "synthetic-next"];
    let pending = archive.join("a-pending-canary");
    fs::write(&pending, b"synthetic metadata fixture\n").unwrap();
    fs::write(source, br#"{"status":"ready"}"#).unwrap();
    cli(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &later_scope,
            &["--", pending.to_str().unwrap(), source],
        ]
        .concat(),
        b"",
    );
    cli(
        &[
            &["observe-occurrence-formats"][..],
            &later_scope,
            &[
                "2099-06-04T00:00:00Z",
                "--",
                "occ.00001",
                "next-report",
                source,
            ],
        ]
        .concat(),
        b"",
    );
    let later_observations = cli(
        &[
            &["export-occurrence-formats"][..],
            &later_scope,
            &["--", "occ.00001"],
        ]
        .concat(),
        b"",
    );
    let mut comparison_request = json!({"schema_version":1,"earlier":scope[3],"later":later_scope[3],"credential_rule":label,"pairs":[
        {"earlier":{"ordinal":0,"source_sequence":1},"later":{"ordinal":1}},
        {"earlier":{"ordinal":1},"later":{"ordinal":0}},
    ]});
    let local_comparison = cli(
        &[&["compare-occurrence-formats"][..], &scope[..3]].concat(),
        &serde_json::to_vec(&comparison_request).unwrap(),
    );
    comparison_request["earlier"] = json!("101");
    comparison_request["later"] = json!("103");
    for (ordinal, event, prior, version, date) in [
        ("occ.00000", "801", "0", "1", observed),
        ("occ.00001", "802", "0", "1", observed),
        ("occ.00002", "803", "0", "1", observed),
        ("occ.00000", "804", "801", "2", effective),
    ] {
        cli(
            &[
                &["assign"][..],
                &scope,
                &[ordinal, event, prior, "87", version, date],
            ]
            .concat(),
            b"",
        );
    }
    let identity = cli(
        &[
            &["identity-snapshot"][..],
            &scope[..3],
            &[
                "87",
                effective,
                "--with-references",
                "--verified-formats-through",
                "2",
            ],
        ]
        .concat(),
        b"",
    );
    let identity_comparison = cli(
        &[
            &["identity-comparison-snapshot"][..],
            &scope[..3],
            &[
                "87",
                observed,
                effective,
                "--with-references",
                "--verified-formats-through",
                "2",
            ],
        ]
        .concat(),
        b"",
    );
    for (name, bytes) in [
        ("lineage", lineage),
        ("observations", export),
        ("archive-page", archive_page),
        ("query", query),
        ("local", local),
        ("eligibility", eligibility),
        ("local-review", review),
        ("local-history", history),
        ("revisions", revisions),
        ("revision-selection", selected.to_vec()),
        ("later-observations", later_observations),
        ("local-occurrence-comparison", local_comparison),
        ("local-verified-identity", identity),
        ("local-verified-identity-comparison", identity_comparison),
        (
            "occurrence-comparison-request",
            serde_json::to_vec(&comparison_request).unwrap(),
        ),
    ] {
        fs::write(fixture.0.join(name), bytes).unwrap();
    }
    fs::remove_dir_all(archive).unwrap();
    prepare_move_review(binary, &fixture.0);
    prepare_x509_workloads(binary, &fixture.0);
    npm_auth::prepare(binary, &fixture.0);
    file_workloads::prepare(binary, &fixture.0);
    openpgp_workloads::prepare(binary, &fixture.0);
    ssh_workloads::prepare(binary, &fixture.0);
    fixture
}

fn prepare_move_review(binary: &Path, fixture: &Path) {
    use ds_domain::file_objects::move_review::{Assessment, Review};

    let archive = fixture.join("move-archive");
    let catalog = archive.join("catalog");
    let keys = archive.join("keys");
    let source = archive.join("source");
    for directory in [&archive, &catalog, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let [catalog, keys, scope] = [&catalog, &keys, &source].map(|path| path.to_str().unwrap());
    let dirs = [catalog, keys, "domain.synthetic"];
    cli(binary, &["init-key", keys], b"");
    let mut previous = None;
    for (run, name) in [
        ("origin", "a-canary.env"),
        ("intermediate", "b-canary.env"),
        ("destination", "c-canary.env"),
    ] {
        let path = source.join(name);
        if let Some(previous) = previous {
            fs::rename(previous, &path).unwrap();
        } else {
            fs::write(&path, b"synthetic-canary").unwrap();
        }
        let args = [
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &dirs,
            &[run, scope],
        ];
        cli(binary, &args.concat(), b"");
        previous = Some(path);
    }
    let review = cli(
        binary,
        &[
            &["move-review"][..],
            &dirs,
            &[
                "origin",
                "occ.00000",
                "destination",
                "occ.00000",
                "--snapshot",
            ],
        ]
        .concat(),
        b"",
    );
    assert_eq!(
        Review::decode(&review).unwrap().report().assessment,
        Assessment::ObservedThroughout
    );
    fs::write(fixture.join("move-review"), review).unwrap();
    fs::remove_dir_all(archive).unwrap();
}

fn check_move_review(target: Target, bundle: &Bundle, binary: &Path) {
    use ds_domain::file_objects::move_review::Review;

    let fixture = PathBuf::from(env::var_os("DS_PG_OCCURRENCE_FIXTURE").unwrap());
    let snapshot = fs::read(fixture.join("move-review")).unwrap();
    let broker = |operation, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some("601"), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    assert_eq!(broker("put-move-review", &snapshot), b"{\"stored\":true}\n");
    let reopened = broker("get-move-review", b"");
    assert_eq!(Review::decode(&reopened), Review::decode(&snapshot));
    assert_eq!(
        cli(binary, &["from-move-review"], &reopened),
        cli(binary, &["from-move-review"], &snapshot),
    );
}

fn prepare_x509_workloads(binary: &Path, fixture: &Path) {
    use rcgen::{
        date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams, IsCa,
        Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams,
    };
    use serde_json::json;

    let archive = fixture.join("x509-archive");
    let catalog = archive.join("catalog");
    let keys = archive.join("keys");
    for directory in [&archive, &catalog, &keys] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let leaf_path = archive.join("leaf-canary");
    let root_path = archive.join("root-canary");
    let crl_path = archive.join("status-canary");
    let revoked_crl_path = archive.join("status-revoked-canary");
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let root = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let mut leaf =
        CertificateParams::new(vec!["synthetic-workload-canary.invalid".into()]).unwrap();
    leaf.serial_number = Some(29u64.into());
    let leaf = leaf
        .signed_by(&KeyPair::generate().unwrap(), &issuer)
        .unwrap();
    fs::write(&leaf_path, leaf.der()).unwrap();
    fs::write(&root_path, root.der()).unwrap();
    let mut list = CertificateRevocationListParams {
        this_update: date_time_ymd(2099, 6, 2),
        next_update: date_time_ymd(2099, 6, 4),
        crl_number: 1u64.into(),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = list.signed_by(&issuer).unwrap();
    super::write_pem(&crl_path, "X509 CRL", crl.der());
    list.crl_number = 2u64.into();
    list.revoked_certs.push(RevokedCertParams {
        serial_number: 29u64.into(),
        revocation_time: date_time_ymd(2099, 6, 1),
        reason_code: None,
        invalidity_date: None,
    });
    let crl = list.signed_by(&issuer).unwrap();
    super::write_pem(&revoked_crl_path, "X509 CRL", crl.der());

    let keys = keys.to_str().unwrap();
    let dirs = [catalog.to_str().unwrap(), keys, "domain.synthetic"];
    let scope = [&dirs[..], &["pk-capture"]].concat();
    let paths =
        [&leaf_path, &root_path, &crl_path, &revoked_crl_path].map(|path| path.to_str().unwrap());
    let observed = "2099-06-03T00:00:00Z";
    cli(binary, &["init-key", keys], b"");
    cli(
        binary,
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &["--", paths[0], paths[1], paths[2], paths[3]],
        ]
        .concat(),
        b"",
    );
    let request = b"{\"schema_version\":6,\"leaf\":0,\"anchors\":[1],\"server_name\":\"synthetic-workload-canary.invalid\"}\n";
    let at = ds_domain::graph::timestamp(observed)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let references = serde_json::to_vec(&json!([
        {"workload":19,"occurrence":0,"observed_ns":at,"valid_from_ns":at},
        {"workload":21,"occurrence":1,"observed_ns":at,"valid_from_ns":at},
        {"workload":23,"occurrence":2,"observed_ns":at,"valid_from_ns":at},
        {"workload":24,"occurrence":3,"observed_ns":at,"valid_from_ns":at},
    ]))
    .unwrap();
    let lineage = cli(
        binary,
        &[&["lineage-snapshot"][..], &scope].concat(),
        &references,
    );
    cli(binary, &[&["put-lineage"][..], &scope].concat(), &lineage);
    fs::write(fixture.join("x509-lineage"), lineage).unwrap();
    for (state, occurrence, file) in [
        ("verified", "occ.00002", paths[2]),
        ("revoked", "occ.00003", paths[3]),
    ] {
        let proof = cli(
            binary,
            &[
                &["verify-occurrence-certificates"][..],
                &scope,
                &[
                    observed,
                    "snapshot",
                    "--",
                    "occ.00000",
                    paths[0],
                    "occ.00001",
                    paths[1],
                    "--",
                    occurrence,
                    file,
                ],
            ]
            .concat(),
            request,
        );
        let stored = [&dirs[..], &[state]].concat();
        cli(binary, &[&["put-x509"][..], &stored].concat(), &proof);
        let source = cli(
            binary,
            &[&["export-x509-source"][..], &stored, &["102"]].concat(),
            b"",
        );
        let local = cli(
            binary,
            &[&["review-x509-workloads"][..], &stored, &["snapshot"]].concat(),
            b"",
        );
        fs::write(fixture.join(format!("x509-source-{state}")), source).unwrap();
        fs::write(fixture.join(format!("x509-local-{state}")), local).unwrap();
    }
    fs::remove_dir_all(archive).unwrap();
}

fn check_x509_workloads(target: Target, bundle: &Bundle, binary: &Path) {
    use serde_json::{json, Value};

    let fixture = PathBuf::from(env::var_os("DS_PG_OCCURRENCE_FIXTURE").unwrap());
    let read = |name: &str| fs::read(fixture.join(name)).unwrap();
    let broker = |operation, run, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some(run), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    broker("put-lineage", "102", &read("x509-lineage"));
    let receipt: Value =
        serde_json::from_slice(&broker("attach-workload-references", "102", b"")).unwrap();
    let request =
        serde_json::to_vec(&json!({"schema_version":1,"references_through":receipt["sequence"]}))
            .unwrap();
    for (state, id, ordinal, workloads) in [
        ("verified", "502", 2, &[19, 21][..]),
        ("revoked", "503", 3, &[19][..]),
    ] {
        let source = read(&format!("x509-source-{state}"));
        broker("put-x509-source", id, &source);
        let reopened: Value = serde_json::from_slice(&broker("get-x509", id, b"")).unwrap();
        assert_eq!(
            reopened,
            serde_json::from_slice::<Value>(&source).unwrap()["proof"]
        );
        let restored = broker("review-x509-workloads", id, &request);
        let local_snapshot = read(&format!("x509-local-{state}"));
        let report = |snapshot| {
            serde_json::from_slice::<Value>(&cli(
                binary,
                &["from-x509-workload-review", "report"],
                snapshot,
            ))
            .unwrap()
        };
        let replayed = report(&restored);
        let mut local = report(&local_snapshot);
        local["result"]["references_through"] = receipt["sequence"].clone();
        local["result"]["reference_coverage"]["receipt"] = receipt["sequence"].clone();
        assert_eq!(replayed["result"]["outcome"], state);
        assert_eq!(replayed["result"]["workloads"], json!(workloads));
        assert_eq!(replayed["result"]["recorded_crl_files"], json!([ordinal]));
        assert_eq!(replayed, local);
        let file = replayed["result"]["recorded_crl_checks"][0]["file"]
            .as_str()
            .unwrap();
        let impact = |snapshot| {
            cli(
                binary,
                &["from-x509-workload-review", "impact", file],
                snapshot,
            )
        };
        let projected = impact(&restored);
        assert_eq!(projected, impact(&local_snapshot));
        let view: Value = serde_json::from_slice(&projected).unwrap();
        let reached = view["result"]["reached"].as_array().unwrap();
        let consumers: Vec<_> = reached
            .iter()
            .filter_map(|node| node["id"].as_str())
            .filter(|id| id.starts_with("workload."))
            .collect();
        assert_eq!(consumers, ["workload.1.19"]);
    }
}

fn check_capture_impact(target: Target, bundle: &Bundle, binary: &Path) {
    use ds_domain::{
        formats::occurrence_review::{
            transfer::{history::Page as HistoryPage, Batch},
            Page,
        },
        graph::timestamp,
    };
    use serde_json::{json, Value};

    let fixture = PathBuf::from(env::var_os("DS_PG_OCCURRENCE_FIXTURE").unwrap());
    let read = |name| fs::read(fixture.join(name)).unwrap();
    let broker = |operation, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some("101"), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    assert_eq!(
        broker("put-lineage", &read("lineage")),
        b"{\"stored\":true}\n"
    );
    let receipt: Value =
        serde_json::from_slice(&broker("attach-workload-references", b"")).unwrap();
    let archived: Value =
        serde_json::from_slice(&broker("put-occurrence-format-page", &read("archive-page")))
            .unwrap();
    assert_eq!(
        archived,
        json!({"source_through":2,"after":null,"next_after":null,"sequences":[1,2]})
    );
    let reply: Value =
        serde_json::from_slice(&broker("put-occurrence-formats", &read("observations"))).unwrap();
    assert_eq!(reply, json!({"sequences":[1,2]}));
    let restored = broker("capture-format-impact", &read("query"));
    let replayed: Value =
        serde_json::from_slice(&cli(binary, &["from-capture-format-impact"], &restored)).unwrap();
    let effective = replayed["result"]["effective_at"]
        .as_str()
        .unwrap()
        .to_owned();
    let local: Value = serde_json::from_slice(&read("local")).unwrap();
    assert_eq!(replayed["result"]["capture"]["sequence"], 101);
    assert_eq!(replayed["result"]["workloads"], json!([7]));
    for field in [
        "workloads",
        "occurrences",
        "referenced_unobserved",
        "referenced_occurrences",
        "effective_at",
        "known_at",
    ] {
        assert_eq!(replayed["result"][field], local["result"][field], "{field}");
    }

    assert_eq!(
        broker("put-occurrence-eligibility", &read("eligibility")),
        b"{\"stored\":true}\n"
    );
    let request =
        br#"{"schema_version":1,"assess":"credential-value-literal","with_references":true}"#;
    let review = broker("review-occurrence-formats", request);
    let page = Page::decode(&review).unwrap();
    assert_eq!(page.coverage.observed, 2);
    assert_eq!(page.coverage.awaiting_observation, 1);
    assert_eq!(page.coverage.above_read_limit, 1);
    let coverage = accepted(submit(
        broker_command(
            target,
            "capture-format-coverage",
            None,
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        br#"{"schema_version":1,"runs":["101"],"through":2}"#,
    ));
    let coverage =
        ds_domain::formats::occurrence_review::capture_coverage::Snapshot::decode(&coverage)
            .unwrap();
    assert_eq!(coverage.through(), 2);
    assert_eq!(coverage.captures()[0].capture, page.capture);
    assert_eq!(coverage.captures()[0].coverage, page.coverage);
    assert_eq!(coverage.captures()[0].prefix_observed, 1);
    assert_eq!(
        page.workload_references().unwrap().for_ordinal(0)[0].workload(),
        7
    );
    let replay: Value = serde_json::from_slice(&review).unwrap();
    let mut local: Value = serde_json::from_slice(&read("local-review")).unwrap();
    assert_eq!(replay["capture"]["sequence"], 101);
    let date = |page: &Value| timestamp(page["capture"]["completed_at"].as_str().unwrap()).unwrap();
    assert_eq!(date(&local), date(&replay));
    local["capture"]["sequence"] = json!(101);
    local["capture"]["completed_at"] = replay["capture"]["completed_at"].clone();
    local["workload_references"]["through"] = receipt["sequence"].clone();
    local["workload_references"]["batch"]["summary"]["receipt"] = receipt["sequence"].clone();
    assert_eq!(replay, local);
    let coverage: Value = serde_json::from_slice(&cli(
        binary,
        &[
            "from-occurrence-format-review",
            "credential-coverage",
            "credential-value-literal",
        ],
        &review,
    ))
    .unwrap();
    assert_eq!(
        coverage["result"]["capture_assessment"]["counts"]["observed"],
        1
    );

    let revision_selection = read("revision-selection");
    let revisions = read("revisions");
    let returned: Value =
        serde_json::from_slice(&broker("put-occurrence-formats", &revisions)).unwrap();
    assert_eq!(returned, json!({"sequences":[1,3]}));
    let history = broker(
        "occurrence-format-history",
        br#"{"schema_version":1,"ordinal":0}"#,
    );
    let local_history = HistoryPage::decode(&read("local-history")).unwrap();
    let history = HistoryPage::decode(&history).unwrap();
    assert_eq!(history.capture.sequence, 101);
    assert_eq!(history.through, 3);
    assert_eq!(local_history.through, 3);
    assert_eq!(history.items, local_history.items);
    assert_eq!(history.position, local_history.position);
    let reexported = broker("export-occurrence-formats", &revision_selection);
    assert_eq!(
        Batch::decode(&reexported).unwrap(),
        Batch::decode(&revisions).unwrap()
    );

    let later_observations = read("later-observations");
    let later = Batch::decode(&later_observations).unwrap();
    let later_broker = |operation, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some("103"), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    assert_eq!(
        later_broker("put-scan", &serde_json::to_vec(later.scan()).unwrap()),
        b"{\"stored\":true}\n"
    );
    let imported: Value =
        serde_json::from_slice(&later_broker("put-occurrence-formats", &later_observations))
            .unwrap();
    assert_eq!(imported, json!({"sequences":[4]}));
    let projection = accepted(submit(
        broker_command(
            target,
            "compare-occurrence-formats",
            None,
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        &read("occurrence-comparison-request"),
    ));
    let replay: Value = serde_json::from_slice(&cli(
        binary,
        &["from-occurrence-format-comparison"],
        &projection,
    ))
    .unwrap();
    let mut local: Value = serde_json::from_slice(&cli(
        binary,
        &["from-occurrence-format-comparison"],
        &read("local-occurrence-comparison"),
    ))
    .unwrap();
    assert_eq!(replay["result"]["through"], 4);
    for (side, run) in [("earlier", 101), ("later", 103)] {
        assert_eq!(replay["result"][side]["sequence"], run);
        assert_eq!(
            date(&json!({"capture":local["result"][side]})),
            date(&json!({"capture":replay["result"][side]}))
        );
        local["result"][side]["sequence"] = json!(run);
        local["result"][side]["completed_at"] = replay["result"][side]["completed_at"].clone();
    }
    assert_eq!(replay, local);
    let rows = replay["result"]["rows"].as_array().unwrap();
    assert_eq!(
        rows[0]["credential"]["transition"],
        "observed_only_in_first"
    );
    assert_eq!(rows[0]["earlier"]["observation"]["source_sequence"], 1);
    assert_eq!(rows[0]["later"]["position"]["ordinal"], 1);
    assert_eq!(rows[1]["status"], "missing_observation");

    let later_at = "2099-06-04T00:00:00Z";
    let observed_ns = timestamp(later_at).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = json!([{
        "workload":12,"occurrence":1,"observed_ns":observed_ns,"valid_from_ns":observed_ns,
    }]);
    let later_lineage = ds_domain::scan_lineage::ScanLineage::from_reference_bytes(
        later.scan().clone(),
        &serde_json::to_vec(&declarations).unwrap(),
    )
    .unwrap();
    later_broker("put-lineage", &serde_json::to_vec(&later_lineage).unwrap());
    let later_receipt: Value =
        serde_json::from_slice(&later_broker("attach-workload-references", b"")).unwrap();
    let lineage_query = json!({
        "schema_version":1,
        "earlier":{"run":"101","as_of":effective},
        "later":{"run":"103","as_of":later_at},
        "references_through":later_receipt["sequence"],
        "files":[{"earlier":0,"later":1}],
        "alignment":{"workloads":[{"earlier":7,"later":12}]}
    });
    let comparison = accepted(submit(
        broker_command(
            target,
            "compare-capture-lineage",
            None,
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        &serde_json::to_vec(&lineage_query).unwrap(),
    ));
    let replayed: Value = serde_json::from_slice(&cli(
        binary,
        &["from-capture-lineage-comparison", "report"],
        &comparison,
    ))
    .unwrap();
    let lineage = &replayed["result"];
    assert_eq!(lineage["references_through"], later_receipt["sequence"]);
    assert_eq!(lineage["files"][0]["earlier"]["ordinal"], 0);
    assert_eq!(lineage["files"][0]["later"]["ordinal"], 1);
    assert_eq!(
        lineage["files"][0]["paired"][0]["earlier"]["state"],
        "active"
    );
    assert_eq!(lineage["files"][0]["paired"][0]["later"]["state"], "active");
    let archive_broker = |operation, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some("407"), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    let receipt: Value = serde_json::from_slice(&archive_broker(
        "save-capture-lineage-comparison",
        &serde_json::to_vec(&lineage_query).unwrap(),
    ))
    .unwrap();
    assert_eq!(
        receipt,
        json!({"stored":true, "references_through":later_receipt["sequence"]})
    );
    assert_eq!(
        archive_broker("get-capture-lineage-comparison", b""),
        comparison
    );

    let request = json!({
        "schema_version":1,"label":"credential-value-literal",
        "earlier":{"run":"101","as_of":effective},
        "later":{"run":"103","as_of":later_at},
        "through":4,"references_through":later_receipt["sequence"],
        "alignment":{"workloads":[{"earlier":7,"later":12}]},
    });
    let comparison = accepted(submit(
        broker_command(
            target,
            "compare-capture-format-impact",
            None,
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        &serde_json::to_vec(&request).unwrap(),
    ));
    let replayed: Value = serde_json::from_slice(&cli(
        binary,
        &["from-capture-format-impact-comparison"],
        &comparison,
    ))
    .unwrap();
    let report = &replayed["result"];
    assert_eq!(report["earlier"]["through"], 4);
    assert_eq!(report["later"]["through"], 4);
    assert_eq!(
        report["earlier"]["references_through"],
        later_receipt["sequence"]
    );
    assert_eq!(
        report["later"]["references_through"],
        later_receipt["sequence"]
    );
    assert_eq!(report["workloads"][0]["outcome"], "recorded_earlier_only");
    let archive = |operation, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some("501"), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    assert_eq!(
        archive("put-capture-format-impact-comparison", &comparison),
        b"{\"stored\":true}\n"
    );
    let archived = archive("get-capture-format-impact-comparison", b"");
    assert_eq!(archived, comparison);
    assert_eq!(
        serde_json::from_slice::<Value>(&cli(
            binary,
            &["from-capture-format-impact-comparison"],
            &archived,
        ))
        .unwrap(),
        replayed
    );
    check_verified_identity_impact(target, bundle, binary, &fixture);
}

fn check_verified_identity_impact(target: Target, bundle: &Bundle, binary: &Path, fixture: &Path) {
    use ds_domain::{
        graph::timestamp,
        identity_lineage::snapshot::{comparison::ComparisonSnapshot, IdentitySnapshot},
    };
    use serde_json::{json, Value};

    let at = |date| timestamp(date).unwrap().timestamp_nanos_opt().unwrap();
    let earlier = at("2099-06-02T00:00:00Z");
    let later = at("2099-06-03T00:00:00Z");
    let invoke = |operation, request: Value| {
        accepted(submit(
            broker_command(target, operation, None, NAME, PORT, Some(&bundle.0)),
            &serde_json::to_vec(&request).unwrap(),
        ))
    };
    for (ordinal, event, prior, version, date) in [
        (0, 801, None, 1, earlier),
        (1, 802, None, 1, earlier),
        (2, 803, None, 1, earlier),
        (0, 804, Some(801), 2, later),
    ] {
        invoke(
            "put-identity-event",
            json!({"schema_version":1,"event":event,"prior":prior,
            "run":101,"ordinal":ordinal,"asset":87,"version":version,"effective_ns":date}),
        );
    }
    let page = invoke(
        "identity-snapshot",
        json!({"schema_version":1,"asset":87,"effective_ns":later,
        "with_references":true,"verified_formats_through":2}),
    );
    let local_page = fs::read(fixture.join("local-verified-identity")).unwrap();
    let [local, exported] = [&local_page, &page].map(|bytes| {
        IdentitySnapshot::decode_page(bytes)
            .unwrap()
            .verified_formats
            .unwrap()
    });
    let evidence = |reports: ds_domain::identity_lineage::snapshot::VerifiedOccurrences| {
        reports
            .observations()
            .iter()
            .map(|record| (record.ordinal, record.sequence, record.sample.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(exported.through(), 2);
    assert!(exported
        .observations()
        .iter()
        .all(|report| report.capture == 101));
    assert_eq!(evidence(exported), evidence(local));
    let [local, actual] = [&local_page, &page].map(|bytes| {
        serde_json::from_slice::<Value>(&cli(
            binary,
            &[
                "from-identity-snapshot",
                "impact-verified-evidence",
                "credential-value-literal",
            ],
            bytes,
        ))
        .unwrap()
    });
    for (field, expected) in [
        ("page_member_count", 3),
        ("observed_member_count", 2),
        ("prefix_only_member_count", 1),
        ("workload_count", 1),
        ("verified_formats_through", 2),
    ] {
        assert_eq!(actual["result"][field], expected);
        assert_eq!(actual["result"][field], local["result"][field]);
    }

    let comparison = invoke(
        "identity-comparison-snapshot",
        json!({"schema_version":1,"asset":87,
        "earlier_ns":earlier,"later_ns":later,"with_references":true,"verified_formats_through":2}),
    );
    let local_comparison = fs::read(fixture.join("local-verified-identity-comparison")).unwrap();
    let archive_run = Some("8701");
    let archive = |operation, input: &[u8]| {
        submit(
            broker_command(target, operation, archive_run, NAME, PORT, Some(&bundle.0)),
            input,
        )
    };
    refused(archive("put-identity-comparison", &local_comparison));
    refused(archive("get-identity-comparison", b""));
    for _ in 0..2 {
        assert_eq!(
            accepted(archive("put-identity-comparison", &comparison)),
            b"{\"stored\":true}\n"
        );
    }
    let reopened = accepted(archive("get-identity-comparison", b""));
    assert_eq!(reopened, comparison);
    let listed: Value = serde_json::from_slice(&accepted(submit(
        broker_command(
            target,
            "list-identity-comparisons",
            Some("8700"),
            NAME,
            PORT,
            Some(&bundle.0),
        ),
        b"",
    )))
    .unwrap();
    assert_eq!(listed["runs"][0]["run"], "8701");
    assert_eq!(listed["runs"][0]["verified_formats_through"], 2);
    for input in [&local_comparison, &reopened] {
        let report = ComparisonSnapshot::decode(input).unwrap();
        assert_eq!(report.verified_formats_through(), Some(2));
        let [before, after] = report.endpoints();
        assert_eq!(before[0].verified_formats(), after[0].verified_formats());
        let review: Value = serde_json::from_slice(&cli(
            binary,
            &[
                "from-identity-comparison-snapshot",
                "workloads",
                "--verified-evidence",
                "credential-value-literal",
            ],
            input,
        ))
        .unwrap();
        let rows = review["result"]["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["kind"], "versions_changed");
    }
}

fn check_systemd_comparison(target: Target, bundle: &Bundle, binary: &Path) {
    use ds_domain::formats::lineage::systemd_comparison::Comparison;
    use serde_json::{json, Value};

    let mut fixture: Value = serde_json::from_slice(include_bytes!(
        "../../../../fixtures/systemd-lineage-comparison-v1.json"
    ))
    .unwrap();
    fixture["later"]["schema_version"] = json!(4);
    fixture["later"]["format"]["rule_version"] = json!(ds_domain::formats::RULE_VERSION);
    fixture["later"]["format"]["samples"][1] = json!(["systemd_environment_file", true]);
    fixture["later"]["environment_files"] = json!({
        "services":[{"unmatched_required":0,"unmatched_optional":1,"deferred":0}],
        "bindings":[{"workload":1,"occurrence":1,"requirement":"optional","environment_only":false}]
    });
    let fixture = serde_json::to_vec(&fixture).unwrap();
    let invoke = |operation, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some("62"), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    assert_eq!(
        invoke("put-systemd-lineage-comparison", &fixture),
        b"{\"stored\":true}\n"
    );
    let stored = invoke("get-systemd-lineage-comparison", b"");
    assert_eq!(Comparison::decode(&stored), Comparison::decode(&fixture));
    let mut replay = Command::new(binary);
    replay
        .env_clear()
        .args(["from-systemd-lineage-comparison", "changes"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let changes: Value = serde_json::from_slice(&accepted(submit(replay, &stored))).unwrap();
    let rows = changes["result"]["references"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["status"], "recorded_earlier_only");
    assert_eq!(
        rows[0]["later"],
        json!({"service":0,"target":2,"recorded":false})
    );
    assert_eq!(rows[1]["status"], "recorded_later_only");
    assert_eq!(rows[1]["later"]["environment_file"], "optional");
    let evidence = changes["result"]["target_evidence"].as_array().unwrap();
    assert_eq!(evidence.len(), 2);
    let target = &evidence[1];
    assert_eq!(target["later"]["position"], 1);
    assert_eq!(target["comparability"], "different_detector_rules");
    assert!(target["recorded_later"]
        .as_array()
        .unwrap()
        .contains(&json!("systemd-environment-file")));
    assert!(target.get("credential_evidence_changes").is_none());
}

fn check_identity_journal(target: Target, bundle: &Bundle, binary: &Path) {
    use ds_domain::identity_lineage::journal::{
        asset_history, asset_timeline, occurrence_comparison, occurrence_snapshot, ComparisonQuery,
        Decision, DecisionQuery, Event, History, HistoryQuery,
    };
    use serde_json::{json, Value};
    let broker = |operation, run, bytes: &[u8]| {
        accepted(submit(
            broker_command(target, operation, run, NAME, PORT, Some(&bundle.0)),
            bytes,
        ))
    };
    let invoke =
        |operation, input: Value| broker(operation, None, &serde_json::to_vec(&input).unwrap());
    let earlier_ns = 1700000003000000000;
    let later_ns = 1700000005000000000;
    let first = Event {
        schema_version: 1,
        event: 10,
        prior: None,
        run: 57,
        ordinal: 0,
        asset: 7,
        version: 1,
        effective_ns: earlier_ns,
    };
    let second = Event {
        event: 11,
        prior: Some(10),
        version: 2,
        effective_ns: later_ns,
        ..first
    };
    assert_eq!(
        invoke("put-identity-event", json!(first)),
        b"{\"sequence\":1}\n"
    );
    assert_eq!(
        invoke("put-identity-event", json!(second)),
        b"{\"sequence\":2}\n"
    );
    let decision: Decision = serde_json::from_slice(&invoke(
        "identity-at",
        json!(DecisionQuery {
            schema_version: 1,
            run: 57,
            ordinal: 0,
            effective_ns: later_ns,
            through: Some(1),
        }),
    ))
    .unwrap();
    assert_eq!(decision.through, 1);
    assert_eq!(decision.declaration.unwrap().declaration, first);
    let history: History = serde_json::from_slice(&invoke(
        "identity-events",
        json!(HistoryQuery {
            schema_version: 1,
            run: 57,
            ordinal: 0,
            through: Some(2),
            after: 1,
        }),
    ))
    .unwrap();
    assert_eq!(history.previous_event, Some(first.event));
    assert_eq!(history.items.len(), 1);
    assert_eq!(history.items[0].declaration, second);
    let asset_page = invoke(
        "identity-asset-history",
        json!({"schema_version":1,"asset":7,"through":2,"after":1}),
    );
    let asset_page_replay: Value =
        serde_json::from_slice(&cli(binary, &["from-identity-asset-history"], &asset_page))
            .unwrap();
    let asset_page = asset_history::Page::decode(&asset_page).unwrap();
    assert_eq!(asset_page.items.len(), 1);
    assert_eq!(asset_page.items[0].current, history.items[0]);
    assert_eq!(asset_page.items[0].previous.unwrap().declaration, first);
    assert_eq!(asset_page_replay["result"], json!(asset_page));
    let timeline = invoke(
        "identity-asset-timeline",
        json!({"schema_version":1,"asset":7,"start_ns":earlier_ns,
        "end_ns":later_ns,"through":2}),
    );
    let timeline_replay: Value =
        serde_json::from_slice(&cli(binary, &["from-identity-asset-timeline"], &timeline)).unwrap();
    let timeline = asset_timeline::Page::decode(&timeline).unwrap();
    assert_eq!(timeline.items, asset_page.items);
    assert_eq!(timeline_replay["result"], json!(timeline));
    let evidence = occurrence_snapshot::Snapshot::decode(&invoke(
        "identity-occurrence-snapshot",
        json!(occurrence_snapshot::Query {
            schema_version: 1,
            run: 57,
            ordinal: 0,
            effective_ns: earlier_ns,
            through: Some(2),
            after: 1,
        }),
    ))
    .unwrap();
    assert_eq!(evidence.history(), &history);
    assert_eq!(evidence.decision().declaration.unwrap().declaration, first);
    let paired = occurrence_comparison::Comparison::decode(&invoke(
        "identity-occurrence-comparison",
        json!(occurrence_comparison::Query {
            schema_version: 1,
            run: 57,
            ordinal: 0,
            earlier_ns,
            later_ns,
            through: Some(2),
            after: 1,
        }),
    ))
    .unwrap();
    assert_eq!(paired.history(), &history);
    assert_eq!(paired.earlier(), evidence.decision());
    assert_eq!(paired.later().declaration.unwrap().declaration, second);
    assert_eq!(
        paired.change(),
        occurrence_comparison::Change::VersionChanged
    );
    let scan: Value = serde_json::from_slice(&broker("get-scan", Some("57"), b"")).unwrap();
    let observed = &scan["completed_ns"];
    let lineage = json!({
        "schema_version": 1,
        "scan": scan,
        "references": [
            {"workload":7,"occurrence":0,"observed_ns":observed,"valid_from_ns":earlier_ns,"valid_to_ns":later_ns},
            {"workload":9,"occurrence":0,"observed_ns":observed,"valid_from_ns":later_ns},
            {"workload":10,"occurrence":0,"observed_ns":observed,"valid_from_ns":earlier_ns}
        ]
    });
    let projection = serde_json::to_vec(&lineage).unwrap();
    for _ in 0..2 {
        let receipt = broker("put-lineage-with-receipt", Some("57"), &projection);
        assert_eq!(
            serde_json::from_slice::<Value>(&receipt).unwrap(),
            json!({"stored":true,"sequence":1})
        );
    }
    let capture = broker(
        "capture-lineage-snapshot",
        Some("57"),
        br#"{"schema_version":1,"references_through":1}"#,
    );
    let snapshot = ds_domain::scan_lineage::capture::CaptureLineage::decode(&capture).unwrap();
    assert_eq!(snapshot.source().reference_coverage.receipt, Some(1));
    let expected = ScanLineage::decode(&projection).unwrap();
    assert_eq!(
        snapshot.graph().unwrap().graph(),
        expected.graph().unwrap().graph()
    );
    use ds_domain::formats::{Format, FormatSnapshot};
    use ds_domain::identity_lineage::journal::formats::{Command as FormatCommand, Source};
    for (event, run, format, sequence) in [
        (first, "401", Format::JsonObject, 1),
        (second, "402", Format::Yaml, 2),
    ] {
        let report = FormatSnapshot::new(&event.effective_at(), vec![(format, false)]).unwrap();
        assert_eq!(
            broker(
                "put-format",
                Some(run),
                &serde_json::to_vec(&report).unwrap()
            ),
            b"{\"stored\":true}\n"
        );
        let receipt = invoke(
            "declare-identity-format",
            json!(FormatCommand {
                schema_version: 1,
                event: event.event,
                prior: 0,
                effective_ns: event.effective_ns,
                source: Some(Source {
                    run: run.parse().unwrap(),
                    position: 0
                }),
            }),
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&receipt).unwrap(),
            json!({"sequence": sequence})
        );
    }
    let page = invoke(
        "identity-snapshot",
        json!({"schema_version": 1, "asset": 7, "effective_ns": later_ns,
               "through": 2, "formats_through": 2, "references_through": 1}),
    );
    let query_evidence = |query, label| {
        let mut reader = Command::new(binary);
        reader
            .env_clear()
            .args(["from-identity-snapshot", query, label])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let bytes = accepted(submit(reader, &page));
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let found = &query_evidence("find-evidence", "yaml")["result"];
    assert_eq!(found["page"]["items"][0]["id"], "occ.57.00000");
    assert_eq!(found["formats_through"], 2);
    let declaration = &found["declarations"]["occ.57.00000"];
    assert_eq!(declaration["sequence"], 2);
    assert_eq!(declaration["membership_sequence"], 2);
    assert_eq!(declaration["sample"]["observations"], json!(["yaml"]));
    assert_eq!(
        query_evidence("find-evidence", "json-object")["result"]["page"]["items"],
        json!([])
    );
    let impact = &query_evidence("impact-evidence", "yaml")["result"];
    assert_eq!(impact["workload_count"], 2);
    let workloads = impact["workloads"].as_array().unwrap();
    assert_eq!(
        workloads
            .iter()
            .map(|workload| workload["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["workload.57.10", "workload.57.9"]
    );
    assert_eq!(
        impact["members"]["occ.57.00000"]["membership"]["to_id"],
        "version.7.2"
    );
    assert_eq!(
        impact["members"]["occ.57.00000"]["declaration"],
        *declaration
    );
    assert_eq!(
        query_evidence("impact-evidence", "json-object")["result"]["workload_count"],
        0
    );
    let snapshot = invoke(
        "identity-comparison-snapshot",
        json!(ComparisonQuery {
            schema_version: 1,
            asset: 7,
            earlier_ns,
            later_ns,
            through: Some(2),
            with_membership_decisions: false,
            with_references: true,
            references_through: Some(1),
            with_format_evidence: true,
            formats_through: Some(2),
            with_verified_formats: false,
            verified_formats_through: None,
        }),
    );
    assert_eq!(
        broker("put-identity-comparison", Some("61"), &snapshot),
        b"{\"stored\":true}\n"
    );
    let persisted = broker("get-identity-comparison", Some("61"), b"");
    assert_eq!(persisted, snapshot);
    let mut replay = Command::new(binary);
    replay
        .env_clear()
        .arg("from-identity-comparison-snapshot")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let bytes = accepted(submit(replay, &persisted));
    let impact: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        impact["result"]["changes"],
        json!({"gained":["version.7.2","workload.57.9"],"lost":["version.7.1","workload.57.7"],"changed":[]})
    );
    let assertions = impact["result"]["assertion_changes"].as_array().unwrap();
    assert!(assertions.iter().any(|change| {
        change["kind"] == "later_only"
            && change["from_id"] == "workload.57.9"
            && change["relation"] == "REFERENCES"
            && change["to_id"] == "occ.57.00000"
            && change["after"][0]["confidence"] == "declared"
    }));
    let formats = &impact["result"]["format_evidence"];
    assert_eq!(formats["through"], 2);
    assert_eq!(formats["changes"][0]["kind"], "membership_changed");
    assert_eq!(formats["changes"][0]["after"]["sequence"], 2);
    for forbidden in ["scope.env", "synthetic-source-canary"] {
        assert!(!String::from_utf8_lossy(&bytes).contains(forbidden));
    }
    let mut inspect = Command::new(binary);
    inspect
        .env_clear()
        .args([
            "from-identity-comparison-snapshot",
            "assertion",
            "reference.57.7.00000",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let detail = accepted(submit(inspect, &persisted));
    let detail: Value = serde_json::from_slice(&detail).unwrap();
    let before = &detail["result"]["before"]["evidence"];
    assert_eq!(before["relationship"]["valid_to"], second.effective_at());
    assert_eq!(
        before["observations"][0]["rule_id"],
        "synthetic.workload-reference.v1"
    );
    assert!(detail["result"]["after"]["evidence"].is_null());
    let mut trace = Command::new(binary);
    trace
        .env_clear()
        .args(["from-identity-comparison-snapshot", "path", "workload.57.9"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let path: Value = serde_json::from_slice(&accepted(submit(trace, &persisted))).unwrap();
    assert!(path["result"]["before"]["shortest"].is_null());
    let steps = path["result"]["after"]["shortest"]["steps"]
        .as_array()
        .unwrap();
    assert_eq!(
        steps
            .iter()
            .map(|step| step["to_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["version.7.2", "occ.57.00000", "workload.57.9"]
    );
    assert_eq!(steps[2]["link"]["relationship_id"], "reference.57.9.00000");

    let mut workloads = Command::new(binary);
    workloads
        .env_clear()
        .args(["from-identity-comparison-snapshot", "workloads"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let workloads: Value =
        serde_json::from_slice(&accepted(submit(workloads, &persisted))).unwrap();
    let items = workloads["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["workload_id"], "workload.57.10");
    assert_eq!(items[0]["kind"], "versions_changed");
    assert_eq!(items[0]["before"]["versions"], json!(["version.7.1"]));
    assert_eq!(items[0]["after"]["versions"], json!(["version.7.2"]));
    assert_eq!(
        items[0]["before"]["references"][0]["reference_id"],
        "reference.57.10.00000"
    );
    assert_eq!(
        items[0]["after"]["references"][0]["reference_id"],
        "reference.57.10.00000"
    );
    assert_eq!(
        items[0]["after"]["references"][0]["membership_id"],
        "membership.occurrence.2"
    );
    assert_eq!(items[1]["kind"], "earlier_only");
    assert_eq!(items[2]["kind"], "later_only");
    let retained = &items[0]["reference_changes"][0];
    assert_eq!(retained["membership"]["kind"], "version_changed");
    assert!(retained.get("boundary").is_none());
    let expired = &items[1]["reference_changes"][0];
    assert_eq!(expired["boundary"]["kind"], "ended");
    assert_eq!(expired["boundary"]["effective_at"], second.effective_at());
    assert_eq!(expired["membership"]["kind"], "version_changed");
    let activated = &items[2]["reference_changes"][0];
    assert_eq!(activated["boundary"]["kind"], "began");
    assert_eq!(
        activated["membership"]["after"]["membership_id"],
        "membership.occurrence.2"
    );
    let mut filtered = Command::new(binary);
    filtered
        .env_clear()
        .args([
            "from-identity-comparison-snapshot",
            "workloads",
            "--evidence",
            "yaml",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let filtered: Value = serde_json::from_slice(&accepted(submit(filtered, &persisted))).unwrap();
    let report = &filtered["result"];
    assert_eq!(
        report["evidence"],
        json!({"label": "yaml", "formats_through": 2})
    );
    let filtered_rows = report["items"].as_array().unwrap();
    assert_eq!(filtered_rows.len(), 2);
    assert_eq!(filtered_rows[0]["workload_id"], "workload.57.10");
    assert_eq!(filtered_rows[0]["kind"], "later_only");
    let retained = &filtered_rows[0]["reference_changes"][0];
    assert!(retained.get("boundary").is_none());
    assert_eq!(retained["membership"]["kind"], "version_changed");
    assert_eq!(retained["format_evidence"]["before"]["sequence"], 1);
    assert_eq!(retained["format_evidence"]["after"]["sequence"], 2);
    assert_eq!(filtered_rows[1]["workload_id"], "workload.57.9");
    assert_eq!(
        filtered_rows[1]["reference_changes"][0]["boundary"]["kind"],
        "began"
    );
    let another_capture = broker("get-scan", Some("57"), b"");
    assert_eq!(
        broker("put-scan", Some("157"), &another_capture),
        b"{\"stored\":true}\n"
    );
    let attachment: Value = serde_json::from_slice(&invoke(
        "put-identity-event",
        json!(Event {
            event: 12,
            run: 157,
            ..first
        }),
    ))
    .unwrap();
    let comparison = invoke(
        "compare-identities",
        json!({
            "schema_version":1,
            "first_run":57,
            "second_run":157,
            "effective_ns":later_ns,
            "through":attachment["sequence"]
        }),
    );
    let mut reopen = Command::new(binary);
    reopen
        .env_clear()
        .arg("from-capture-comparison")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let replayed = accepted(submit(reopen, &comparison));
    let value = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
    assert_eq!(value(&replayed), value(&comparison));
    let page =
        ds_domain::identity_lineage::journal::capture_comparison::Page::decode(&replayed).unwrap();
    assert_eq!(page.items[0].asset, 7);
    assert_eq!(
        page.items[0].unique_pair,
        Some(
            ds_domain::identity_lineage::journal::capture_comparison::Pair {
                same_recorded_location: None,
                same_declared_version: false,
            }
        )
    );
    let withdrawal: Value = serde_json::from_slice(&invoke(
        "put-identity-event",
        json!(Event {
            event: 13,
            prior: Some(second.event),
            asset: 0,
            version: 0,
            effective_ns: later_ns + 1,
            ..second
        }),
    ))
    .unwrap();
    let proof = invoke(
        "identity-comparison-snapshot",
        json!({
            "schema_version":1,"asset":7,"earlier_ns":later_ns,"later_ns":later_ns+1,
            "through":withdrawal["sequence"],"references_through":1,"with_membership_decisions":true
        }),
    );
    assert_eq!(
        broker("put-identity-comparison", Some("65"), &proof),
        b"{\"stored\":true}\n"
    );
    let reopened = broker("get-identity-comparison", Some("65"), b"");
    assert_eq!(reopened, proof);
    let decisions: Value = serde_json::from_slice(&cli(
        binary,
        &["from-identity-comparison-snapshot", "membership-decisions"],
        &reopened,
    ))
    .unwrap();
    assert_eq!(decisions["result"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(decisions["result"]["items"][0]["receipt"]["event"], 13);
    assert_eq!(decisions["result"]["items"][0]["receipt"]["asset"], 0);
}

fn dense_identity_comparison() -> Vec<u8> {
    use ds_domain::identity_lineage::snapshot::comparison::storage::StoredComparison;
    use serde_json::{json, Value};

    let mut pair: Value = serde_json::from_slice(include_bytes!(
        "../../../../fixtures/identity-comparison-v2.json"
    ))
    .unwrap();
    let template = pair["before"][0]["captures"][0].clone();
    let evidence = pair["before"][0]["formats"]["declarations"][0].clone();
    let mut captures = Vec::new();
    let mut references = Vec::new();
    let mut formats = Vec::new();
    for sequence in 1..=32 {
        let mut capture = template.clone();
        capture["sequence"] = json!(sequence);
        capture["members"].as_array_mut().unwrap().truncate(1);
        capture["members"][0]["sequence"] = json!(sequence);
        captures.push(capture);
        let declarations: Vec<_> = (1..=128)
            .map(|workload| {
                json!({
                    "workload": workload,
                    "occurrence": 0,
                    "observed_ns": 1700000003000000000i64,
                    "valid_from_ns": 1700000002000000000i64
                })
            })
            .collect();
        references.push(json!({"sequence": sequence, "declarations": declarations}));
        let mut declaration = evidence.clone();
        declaration["membership_sequence"] = json!(sequence);
        declaration["sequence"] = json!(sequence);
        formats.push(declaration);
    }
    for endpoint in ["before", "after"] {
        let page = &mut pair[endpoint][0];
        page["captures"] = json!(captures);
        page["references"] = json!(references);
        page["formats"] = json!({"through":32,"declarations":formats});
        page["context"]["through"] = json!(32);
        page["context"]["references_through"] = json!(32);
    }
    StoredComparison::decode(&serde_json::to_vec(&pair).unwrap())
        .unwrap()
        .encode()
        .unwrap()
}

fn store_projection(mut producer: Command, mut store: Command, exit_code: i32) {
    let mut producer = producer
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stored = store
        .stdin(Stdio::from(producer.stdout.take().unwrap()))
        .output()
        .unwrap();
    assert_eq!(
        producer.wait_with_output().unwrap().status.code(),
        Some(exit_code)
    );
    assert_eq!(accepted(stored), b"{\"stored\":true}\n");
}
