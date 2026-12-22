//! Synthetic specimens exercise the nonfixture catalog contract.
use super::{cli, Fixture};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    process::{Command, Output, Stdio},
};

fn accepted(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("path_hex"));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn refused(output: Output) -> Value {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
    let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["error"], "verified_format_refused");
    diagnostic
}

fn replay(args: &[&str], bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn local_occurrence_reviews_preserve_provenance_cutoffs_and_filters() {
    use ds_domain::formats::{occurrence_review::Page, FormatEvidence};
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("source");
    for path in [&db_path, &root_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let paths = (0..18)
        .map(|i| root_path.join(format!("{i:02}-CANARY")))
        .collect::<Vec<_>>();
    for path in &paths {
        fs::write(path, br#"{"token":"value-CANARY"}"#).unwrap();
    }
    let [db, keys, root] = [&db_path, &keys_path, &root_path].map(|p| p.to_str().unwrap());
    let domain = "domain.local";
    accepted(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "capture",
        "--",
        root,
    ]));
    let observe = |ordinal: usize, run| {
        accepted(cli(&[
            "observe-occurrence-formats",
            db,
            keys,
            domain,
            "capture",
            "2099-06-03T00:00:00Z",
            "--",
            &format!("occ.{ordinal:05}"),
            run,
            paths[ordinal].to_str().unwrap(),
        ]))
    };
    observe(0, "first");
    observe(1, "second");
    let review = |flags: &[&str]| {
        let mut args = vec!["review-occurrence-formats", db, keys, domain, "capture"];
        args.extend_from_slice(flags);
        cli(&args)
    };
    let initial = accepted(review(&["--through", "2", "--assess-all"]));
    assert_eq!(initial["schema_version"], 10);
    assert_eq!(initial["source"], "local_catalog");
    assert_eq!(initial["capture"]["candidates"], 18);
    assert_eq!(
        initial["coverage"],
        json!({
            "observed":2,"awaiting_observation":16,"above_read_limit":0,"untracked":0,
        })
    );
    assert_eq!(initial["window"]["next_after"], 15);
    let bytes = serde_json::to_vec(&initial).unwrap();
    let decoded = Page::decode(&bytes).unwrap();
    assert!(!decoded.is_synthetic());
    let rule = FormatEvidence::from_label("credential-value-literal").unwrap();
    let coverage = decoded.credential_coverage(rule).unwrap();
    assert_eq!(coverage.capture_assessment.unwrap().counts().observed, 2);
    assert_eq!(coverage.page_counts.observed, 2);
    let summary = accepted(replay(
        &["from-occurrence-format-review", "credential-survey"],
        &bytes,
    ));
    assert_eq!(summary["synthetic"], false);
    assert_eq!(summary["result"]["coverage"], initial["coverage"]);
    let rule_view = accepted(replay(
        &[
            "from-occurrence-format-review",
            "credential-coverage",
            "credential-value-literal",
        ],
        &bytes,
    ));
    assert_eq!(rule_view["synthetic"], false);
    assert_eq!(rule_view["result"]["page_counts"]["observed"], 2);
    let second = accepted(review(&["--through", "2", "--after", "15"]));
    assert_eq!(second["source"], "local_catalog");
    assert_eq!(second["items"].as_array().unwrap().len(), 2);
    assert_eq!(second["items"][0]["position"]["ordinal"], 16);
    let matches = accepted(review(&[
        "--through",
        "2",
        "--evidence",
        "credential-value-literal",
        "--count-matches",
    ]));
    assert_eq!(matches["source"], "local_catalog");
    assert_eq!(matches["evidence_matches"]["occurrences"], 2);
    let pending = accepted(review(&[
        "--through",
        "2",
        "--read-gap",
        "awaiting-observation",
    ]));
    assert_eq!(pending["source"], "local_catalog");
    assert_eq!(pending["items"][0]["position"]["ordinal"], 2);
    assert_eq!(pending["coverage"], initial["coverage"]);
    refused(review(&["--with-references"]));
    refused(cli(&[
        "review-occurrence-formats",
        db,
        keys,
        "domain.other",
        "capture",
    ]));
    observe(2, "third");
    assert_eq!(
        accepted(review(&["--through", "2", "--assess-all"])),
        initial
    );
    let latest = accepted(review(&["--assess-all"]));
    assert_eq!(latest["source"], "local_catalog");
    assert_eq!(latest["coverage"]["observed"], 3);
    fs::rename(&root_path, fixture.0.join("moved-sources")).unwrap();
    assert_eq!(
        accepted(review(&["--through", "2", "--assess-all"])),
        initial
    );
    let mut malformed = initial;
    malformed["source"] = Value::Null;
    refused(replay(
        &["from-occurrence-format-review", "credential-survey"],
        &serde_json::to_vec(&malformed).unwrap(),
    ));
}

#[test]
fn nonfixture_occurrence_formats_preserve_domain_version_and_redaction() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("source");
    for path in [&db_path, &root_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let input_path = root_path.join("unknown-CANARY");
    let alias_path = root_path.join("unselected-CANARY");
    fs::write(&input_path, br#"{"token":"value-CANARY"}"#).unwrap();
    let [db, keys, root, input, alias] =
        [&db_path, &keys_path, &root_path, &input_path, &alias_path]
            .map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    accepted(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "capture",
        "--",
        root,
    ]));
    let observe = |selected_domain, run, path| {
        cli(&[
            "observe-occurrence-formats",
            db,
            keys,
            selected_domain,
            "capture",
            "2099-06-03T00:00:00Z",
            "--",
            "occ.00000",
            run,
            path,
        ])
    };
    for other in ["domain.synthetic", "domain.other"] {
        assert_eq!(
            refused(observe(other, "wrong-domain", input))["reason"],
            "catalog_open_refused"
        );
    }
    assert_eq!(
        refused(observe(domain, "missing-path", alias))["reason"],
        "source_metadata_refused"
    );
    // Equal content is insufficient: this path was not part of the capture.
    fs::copy(&input_path, &alias_path).unwrap();
    assert_eq!(
        refused(observe(domain, "wrong-path", alias))["reason"],
        "source_approval_refused"
    );
    let receipt = accepted(observe(domain, "format", input));
    assert_eq!(receipt["synthetic"], false);
    assert_eq!(
        receipt["items"],
        json!([{"sequence":1,"verified_file_version":true}])
    );
    assert_eq!(accepted(observe(domain, "format", input)), receipt);
    let list = |catalog| {
        accepted(cli(&[
            "list-occurrence-formats",
            catalog,
            keys,
            domain,
            "capture",
            "occ.00000",
        ]))
    };
    let page = list(db);
    assert_eq!(page["synthetic"], false);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        page["items"][0]["source_verification"],
        "recorded_file_version"
    );
    assert!(page["items"][0]["sample"]["observations"]
        .as_array()
        .unwrap()
        .contains(&json!("credential-value-literal")));
    let history = accepted(cli(&[
        "file-object-history",
        db,
        keys,
        domain,
        "capture",
        "occ.00000",
        "--with-verified-formats",
    ]));
    assert_eq!(history["synthetic"], false);
    assert_eq!(history["result"]["verified_formats"]["through"], 1);
    assert_eq!(
        history["result"]["verified_formats"]["origin"]["sample"],
        page["items"][0]["sample"]
    );
    let verified = cli(&["verify", db, keys, domain]);
    assert!(verified.status.success(), "{verified:?}");
    let copy_path = fixture.0.join("copy");
    let copy = copy_path.to_str().unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&copy_path)
        .unwrap();
    let copied = cli(&["copy", db, keys, domain, copy, keys]);
    assert!(copied.status.success(), "{copied:?}");
    assert_eq!(list(copy), page);
    // A changed source cannot acquire a second observation from the old scan.
    fs::write(&input_path, br#"{"token":"other-CANARY"}"#).unwrap();
    assert_eq!(
        refused(observe(domain, "changed-version", input))["reason"],
        "source_approval_refused"
    );
    assert_eq!(list(db), page);
    let locked_path = fixture.0.join("locked-CANARY");
    fs::write(&locked_path, br#"{"token":"unreadable-CANARY"}"#).unwrap();
    fs::set_permissions(&locked_path, fs::Permissions::from_mode(0o0)).unwrap();
    let locked = locked_path.to_str().unwrap();
    accepted(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "unreadable",
        "--",
        locked,
    ]));
    let denied = |selected_domain| {
        cli(&[
            "observe-occurrence-formats",
            db,
            keys,
            selected_domain,
            "unreadable",
            "2099-06-03T00:00:00Z",
            "--",
            "occ.00000",
            "unreadable-format",
            locked,
        ])
    };
    for _ in 0..3 {
        assert_eq!(refused(denied(domain))["reason"], "source_access_denied");
        assert_eq!(
            refused(denied("domain.other"))["reason"],
            "catalog_open_refused"
        );
    }
    let no_report = accepted(cli(&[
        "list-occurrence-formats",
        db,
        keys,
        domain,
        "unreadable",
        "occ.00000",
    ]));
    assert_eq!(no_report["items"], json!([]));
    // Source bytes that resemble the private control frame remain ordinary
    // classifier input; they cannot manufacture a transport refusal.
    let frame_path = fixture.0.join("frame-CANARY");
    fs::write(&frame_path, b"{\"refused\":\"source_access_denied\"}\n").unwrap();
    let frame = frame_path.to_str().unwrap();
    accepted(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "frame",
        "--",
        frame,
    ]));
    let observed_frame = accepted(cli(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "frame",
        "2099-06-03T00:00:00Z",
        "--",
        "occ.00000",
        "frame-format",
        frame,
    ]));
    assert_eq!(observed_frame["items"][0]["verified_file_version"], true);
    let classified_frame = accepted(cli(&[
        "list-occurrence-formats",
        db,
        keys,
        domain,
        "frame",
        "occ.00000",
    ]));
    assert_eq!(
        classified_frame["items"][0]["sample"]["observations"],
        json!(["json-object"])
    );
    // Fixture-only portable contracts are still unavailable for local data.
    refused(cli(&[
        "export-occurrence-formats",
        db,
        keys,
        domain,
        "capture",
        "--",
        "occ.00000",
    ]));
}
