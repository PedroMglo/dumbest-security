//! Synthetic specimens exercise identity links in a nonfixture catalog.
use super::{cli, Fixture};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

#[track_caller]
fn accepted(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("path_hex"));
    serde_json::from_slice(&output.stdout).unwrap()
}
fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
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
fn local_identity_evidence_preserves_origins_corrections_and_atomic_batches() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("source");
    for path in [&db_path, &root_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let paths = [root_path.join("a-CANARY"), root_path.join("b-CANARY")];
    for path in &paths {
        fs::write(path, br#"{"token":"value-CANARY"}"#).unwrap();
    }
    let [db, keys, root, first, second] =
        [&db_path, &keys_path, &root_path, &paths[0], &paths[1]].map(|p| p.to_str().unwrap());
    let domain = "domain.owner-canary";
    let observed = "2099-06-02T00:00:00Z";
    let effective = "2099-06-03T00:00:00Z";
    let later = "2099-06-04T00:00:00Z";
    let corrected = "2099-06-05T00:00:00Z";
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
    for (occurrence, event, asset) in [("occ.00000", "11", "7"), ("occ.00001", "12", "8")] {
        let receipt = accepted(cli(&[
            "assign", db, keys, domain, "capture", occurrence, event, "0", asset, "1", observed,
        ]));
        assert_eq!(receipt["synthetic"], false);
    }
    accepted(cli(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "capture",
        observed,
        "--",
        "occ.00000",
        "occ-proof",
        first,
    ]));
    let declare = |selected_domain, event, prior, at, run| {
        cli(&[
            "declare-identity-format",
            db,
            keys,
            selected_domain,
            event,
            prior,
            at,
            run,
            "0",
        ])
    };
    let declared = accepted(declare(domain, "11", "0", effective, "occ-proof"));
    assert_eq!(declared, json!({"sequence":1,"synthetic":false}));
    assert_eq!(
        accepted(declare(domain, "11", "0", effective, "occ-proof")),
        declared
    );
    refused(declare("domain.other", "11", "0", effective, "occ-proof"));
    refused(declare(domain, "12", "0", effective, "occ-proof"));
    let view = |catalog, asset, at, flags: &[&str]| {
        let mut args = vec!["identity-view", catalog, keys, domain, asset, at];
        if !flags.contains(&"--formats-through") {
            args.push("--with-format-evidence");
        }
        args.extend_from_slice(flags);
        args.push("overview");
        accepted(cli(&args))
    };
    let linked = view(db, "7", later, &[]);
    assert_eq!(linked["synthetic"], false);
    let evidence = &linked["identity_view"]["members"][0]["format_evidence"];
    assert_eq!(evidence["synthetic"], false);
    assert_eq!(evidence["source_verification"], "recorded_file_version");
    assert_eq!(evidence["format_run"], "occ-proof");
    let clear = accepted(cli(&[
        "declare-identity-format",
        db,
        keys,
        domain,
        "11",
        "1",
        later,
        "--clear",
    ]));
    assert_eq!(clear["sequence"], 2);
    let cleared = view(db, "7", later, &[]);
    assert!(cleared["identity_view"]["members"][0]["format_evidence"]["sample"].is_null());
    assert_eq!(view(db, "7", later, &["--formats-through", "1"]), linked);
    let direct = || {
        cli(&[
            "observe-identity-format",
            db,
            keys,
            domain,
            "11",
            "2",
            later,
            later,
            "direct-proof",
            first,
        ])
    };
    let fresh = accepted(direct());
    assert_eq!(
        fresh,
        json!({"sequence":3,"verified_file_version":true,"synthetic":false})
    );
    assert_eq!(accepted(direct()), fresh);
    let assigned = accepted(cli(&[
        "assign",
        db,
        keys,
        domain,
        "capture",
        "occ.00000",
        "13",
        "11",
        "7",
        "2",
        corrected,
    ]));
    assert_eq!(assigned["synthetic"], false);
    refused(declare(domain, "13", "0", corrected, "direct-proof"));
    assert!(view(db, "7", corrected, &[])["identity_view"]["members"][0]
        .get("format_evidence")
        .is_none());
    let batch = accepted(cli(&[
        "observe-identity-formats",
        db,
        keys,
        domain,
        corrected,
        corrected,
        "--",
        "13",
        "0",
        "corrected-proof",
        first,
        "12",
        "0",
        "second-proof",
        second,
    ]));
    assert_eq!(batch["synthetic"], false);
    assert_eq!(
        batch["items"],
        json!([
            {"sequence":4,"verified_file_version":true},
            {"sequence":5,"verified_file_version":true},
        ])
    );
    let current = view(db, "7", corrected, &[]);
    assert_eq!(current["identity_view"]["members"][0]["version"], 2);
    assert_eq!(
        current["identity_view"]["members"][0]["format_evidence"]["synthetic"],
        false
    );
    refused(cli(&[
        "observe-identity-formats",
        db,
        keys,
        domain,
        corrected,
        corrected,
        "--",
        "13",
        "4",
        "rollback-proof",
        first,
        "12",
        "0",
        "conflict-proof",
        second,
    ]));
    assert_eq!(view(db, "7", corrected, &[]), current);
    assert!(cli(&["verify", db, keys, domain]).status.success());
    refused(cli(&[
        "observe-identity-format",
        db,
        keys,
        domain,
        "13",
        "4",
        corrected,
        corrected,
        "wrong-path",
        second,
    ]));
    refused(cli(&[
        "observe-identity-format",
        db,
        keys,
        "domain.other",
        "13",
        "4",
        corrected,
        corrected,
        "wrong-domain",
        first,
    ]));
    let history = accepted(cli(&[
        "file-object-history",
        db,
        keys,
        domain,
        "capture",
        "occ.00000",
        "--identity-at",
        corrected,
        "--with-format-evidence",
    ]));
    assert_eq!(history["synthetic"], false);
    assert_eq!(
        history["result"]["format_evidence"]["origin"]["sequence"],
        4
    );
    let copied_path = fixture.0.join("copy");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&copied_path)
        .unwrap();
    let copied = copied_path.to_str().unwrap();
    assert!(cli(&["copy", db, keys, domain, copied, keys])
        .status
        .success());
    assert_eq!(view(copied, "7", corrected, &[]), current);
    assert!(cli(&["verify", copied, keys, domain]).status.success());
    fs::write(&paths[0], br#"{"token":"changed-CANARY"}"#).unwrap();
    refused(cli(&[
        "observe-identity-format",
        db,
        keys,
        domain,
        "13",
        "4",
        corrected,
        corrected,
        "changed-source",
        first,
    ]));
    assert_eq!(view(db, "7", corrected, &[]), current);
    // Export only authenticated catalog evidence and preserve local provenance
    // through the isolated reader, even after the source has changed.
    use ds_domain::identity_lineage::snapshot::IdentitySnapshot;
    for flags in [
        vec![],
        vec!["--with-format-evidence"],
        vec!["--with-verified-formats"],
        vec!["--with-format-evidence", "--with-verified-formats"],
        vec!["--formats-through", "1", "--verified-formats-through", "1"],
    ] {
        let mut args = vec!["identity-snapshot", db, keys, domain, "7", corrected];
        args.extend_from_slice(&flags);
        let output = cli(&args);
        let wire = accepted(output.clone());
        assert!(!String::from_utf8_lossy(&output.stdout).contains(domain));
        assert_eq!(wire["schema_version"], 5);
        assert_eq!(wire["source"], "local_catalog");
        let decoded = IdentitySnapshot::decode_page(&output.stdout).unwrap();
        assert_eq!(
            decoded.graph.mode(),
            ds_domain::graph::ValidationMode::Catalog
        );
        assert_eq!(decoded.graph.domain(), "domain.local");
        let response = accepted(replay(
            &["from-identity-snapshot", "overview"],
            &output.stdout,
        ));
        assert_eq!(response["synthetic"], false);
        assert_eq!(response["identity_snapshot"]["asset"], 7);
        if flags.contains(&"--with-format-evidence") {
            let response = accepted(replay(
                &["from-identity-snapshot", "find-evidence", "json-object"],
                &output.stdout,
            ));
            assert_eq!(response["synthetic"], false);
        }
        args[1] = copied;
        assert_eq!(cli(&args).stdout, output.stdout);
    }
    for flags in [
        vec!["--with-references"],
        vec!["--references-through", "0"],
        vec!["--with-reviews"],
    ] {
        let mut args = vec!["identity-snapshot", db, keys, domain, "7", corrected];
        args.extend_from_slice(&flags);
        refused(cli(&args));
    }
    refused(cli(&[
        "identity-snapshot",
        db,
        keys,
        "domain.other",
        "7",
        corrected,
    ]));
    let empty = cli(&["identity-snapshot", db, keys, domain, "999", corrected]);
    accepted(empty.clone());
    assert_eq!(
        accepted(replay(
            &["from-identity-snapshot", "overview"],
            &empty.stdout
        ))["synthetic"],
        false
    );
}
