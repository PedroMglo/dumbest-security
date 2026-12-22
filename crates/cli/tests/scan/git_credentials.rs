use super::{cli, Fixture};
use ds_domain::{
    file_objects::history::Capture,
    formats::{
        credential_coverage::{Status, UnassessedReason},
        lineage::{
            git_credential_workloads, transfer::Source, FormatLineage, RecordedFormatSources,
        },
        Format, FormatEvidence, FormatSnapshot,
    },
    scan_lineage::{ReferenceReceipt, ScanLineage},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const AT: &str = "2026-03-01T00:00:00Z";

fn replay(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{:?}",
        output.status
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
}

#[test]
fn finds_inline_git_credentials_in_extensionless_configs_with_versioned_evidence() {
    let fixture = Fixture::new();
    let path = fixture.0.join("config-CANARY");
    let detect = |source: &str| {
        fs::write(&path, source).unwrap();
        accepted(cli(&[
            "synthetic-format-file",
            path.to_str().unwrap(),
            "--snapshot",
            AT,
        ]))
    };
    for (source, label) in [
        (
            "[http \"https://scope-CANARY.invalid\"]\nextraHeader = \"Authorization: Bearer TOKEN-CANARY\" # CANARY\n",
            "credential-value-literal",
        ),
        (
            "[remote \"upstream-CANARY\"]\npushurl = \"https://user:CANARY@host.invalid/repo\"\n",
            "credential-value-literal",
        ),
        (
            "[remote.origin]\nurl = https://user:@host.invalid/repo\n",
            "credential-value-empty",
        ),
        (
            "[http]\nextraHeader = Proxy-Authorization:\n",
            "credential-value-empty",
        ),
        (
            "[http]\nextraHeader = Authorization: Bearer ${TOKEN_CANARY}\n",
            "credential-value-unclassified",
        ),
    ] {
        let bytes = detect(source);
        let snapshot = FormatSnapshot::decode(&bytes).unwrap();
        let evidence = snapshot.sample_evidence(0).unwrap();
        assert_eq!(
            &evidence.observations[..3],
            &["git-credential-config", "potential-credential-field", label]
        );
        if label == "credential-value-unclassified" {
            assert!(matches!(
                evidence.credential_status(FormatEvidence::from_label("credential-value-literal").unwrap()),
                Some(Status::Unassessed { reason: UnassessedReason::UnclassifiedValue })
            ));
        }
        let mut old: Value = serde_json::from_slice(&bytes).unwrap();
        old["rule_version"] = json!(62);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&old).unwrap()).is_none());
    }

    for source in [
        "[http]\nextraHeader = X-Trace: Authorization: Bearer CANARY\nextraHeader =\n",
        "[remote \"origin\"]\nurl = https://host.invalid/repo\n",
        "[other]\nextraHeader = Authorization: Basic CANARY\n",
        "[http]\nextraHeader = \"Authorization: Bearer CANARY\n",
    ] {
        let snapshot = FormatSnapshot::decode(&detect(source)).unwrap();
        let evidence = snapshot.sample_evidence(0).unwrap();
        assert_ne!(evidence.observations[0], "git-credential-config");
        assert!(!evidence.observations.contains(&"credential-value-literal"));
    }

    let reference = detect("[credential]\nhelper = store --file CANARY\n");
    let mut old: Value = serde_json::from_slice(&reference).unwrap();
    old["rule_version"] = json!(62);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&old).unwrap()).is_some());
}

#[test]
fn sealed_git_store_links_only_literal_paths_in_the_selected_scope() {
    let fixture = Fixture::new();
    let root = fixture.0.to_str().unwrap();
    let config = fixture.0.join("config-CANARY");
    let list = fixture.0.join("chosen CANARY");
    let empty = fixture.0.join("empty-CANARY");
    fs::write(&list, "https://user:CANARY@synthetic.invalid/path\n").unwrap();
    fs::write(&empty, "").unwrap();
    let text = format!(
        r#"[credential]
helper = store --file 'chosen CANARY' # comment CANARY
helper =
helper = store
helper = cache --timeout 1200
helper = store --file '$HOME/CANARY'
helper = store --file /synthetic/not-selected-CANARY
[credential "https://scope-CANARY.invalid/#fragment"]
helper = "store --file 'chosen CANARY'"
helper = store --file="{ignored}"
helper = store --file {empty_file}
helper = !helper-CANARY
helper = store --file ../outside-CANARY
[includeIf "gitdir:CANARY"]
path = include-CANARY
"#,
        ignored = "CANARY unsupported double quoting",
        empty_file = empty.display(),
    );
    fs::write(&config, &text).unwrap();
    let paths = [&config, &list, &empty].map(|path| path.to_str().unwrap());
    let detection: Value = serde_json::from_slice(&accepted(cli(&[
        "synthetic-format-file",
        paths[0],
        "--snapshot",
        AT,
    ])))
    .unwrap();
    assert_eq!(
        detection["samples"],
        json!([["git_credential_config", true]])
    );
    assert_eq!(detection["rule_version"], ds_domain::formats::RULE_VERSION);
    let bytes = accepted(cli(&[
        "synthetic-git-credential-lineage",
        AT,
        "--base",
        root,
        paths[0],
        "--",
        paths[1],
        paths[2],
    ]));
    let lineage = FormatLineage::decode(&bytes).unwrap();
    assert_eq!(
        FormatLineage::decode_stored(&lineage.encode().unwrap()).as_ref(),
        Some(&lineage)
    );
    assert_eq!(lineage.reference_count(), 3);
    assert_eq!(
        lineage.format().sample_evidence(1).unwrap().observations[0],
        Format::HttpCredentialUrlList.label()
    );

    let report: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "git-credential-coverage"],
        &bytes,
    )))
    .unwrap();
    assert_eq!(
        report["result"]["git_credential_files"]["includes_declared"],
        true
    );
    let declarations = report["result"]["git_credential_files"]["declarations"]
        .as_array()
        .unwrap();
    let expected = [
        (
            "unscoped",
            json!({"kind":"store","file":{"status":"selected","occurrence":1}}),
        ),
        ("unscoped", json!({"kind":"reset"})),
        (
            "unscoped",
            json!({"kind":"store","file":{"status":"deferred"}}),
        ),
        ("unscoped", json!({"kind":"other"})),
        (
            "unscoped",
            json!({"kind":"store","file":{"status":"deferred"}}),
        ),
        (
            "unscoped",
            json!({"kind":"store","file":{"status":"unselected"}}),
        ),
        (
            "url_scoped",
            json!({"kind":"store","file":{"status":"selected","occurrence":1}}),
        ),
        (
            "url_scoped",
            json!({"kind":"store","file":{"status":"deferred"}}),
        ),
        (
            "url_scoped",
            json!({"kind":"store","file":{"status":"selected","occurrence":2}}),
        ),
        ("url_scoped", json!({"kind":"other"})),
        (
            "url_scoped",
            json!({"kind":"store","file":{"status":"deferred"}}),
        ),
    ];
    assert_eq!(declarations.len(), expected.len());
    for (directive, (scope, helper)) in declarations.iter().zip(expected) {
        assert_eq!(directive, &json!({"scope":scope, "helper":helper}));
    }

    let impact: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "impact", "sample.01"],
        &bytes,
    )))
    .unwrap();
    let reached = impact["result"]["reached"].as_array().unwrap();
    assert!(reached.iter().any(|node| node["id"] == "workload.1"));
    assert!(reached.iter().any(|node| node["id"] == "workload.7"));
    assert!(!reached.iter().any(|node| node["id"] == "workload.9"));

    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["schema_version"], 45);
    let mut wrong = wire.clone();
    wrong["references"][0]["occurrence"] = json!(2);
    let mut private = wire.clone();
    private["git_credential_files"]["declarations"][0]["helper"]["path"] = json!("CANARY");
    let mut without_store = wire.clone();
    without_store["git_credential_files"]["declarations"] =
        json!([{"scope":"unscoped","helper":{"kind":"reset"}}]);
    without_store["references"] = json!([]);
    let mut old = wire;
    old["schema_version"] = json!(43);
    for rejected in [wrong, private, without_store, old] {
        refused(replay(
            &["from-format-lineage", "git-credential-coverage"],
            &serde_json::to_vec(&rejected).unwrap(),
        ));
    }

    let pair = accepted(cli(&[
        "synthetic-git-credential-lineage",
        AT,
        "--base",
        root,
        paths[0],
        "--",
        paths[1],
    ]));
    let recorded = FormatLineage::decode(&pair)
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: 17,
                completed_at: "2023-11-14T22:13:21Z".into(),
                complete: true,
                profile_registry_version: 2,
                candidates: 2,
            },
            ordinals: vec![1, 0],
        })
        .unwrap();
    let scan =
        ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json")).unwrap();
    let source = Source::new(72, scan.scan().clone(), recorded).unwrap();
    let coverage: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage-source", "git-credential-coverage"],
        &source.encode().unwrap(),
    )))
    .unwrap();
    assert_eq!(
        coverage["result"]["recorded_sources"]["ordinals"],
        json!([1, 0])
    );
    assert_eq!(coverage["result"]["source_inventory"]["scan_run"], 72);

    check_workload_review(lineage);
}

fn check_workload_review(lineage: FormatLineage) {
    let captured_at = "2026-02-28T00:00:00Z";
    let declared_ns = ds_domain::graph::timestamp(captured_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let lineage = lineage
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: 17,
                completed_at: captured_at.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 4,
            },
            ordinals: vec![3, 0, 2],
        })
        .unwrap()
        .encode()
        .unwrap();
    let declarations = json!([
        {"occurrence":0,"workload":8,"observed_ns":declared_ns,"valid_from_ns":declared_ns},
        {"occurrence":1,"workload":9,"observed_ns":declared_ns,"valid_from_ns":declared_ns},
        {"occurrence":3,"workload":7,"observed_ns":declared_ns,"valid_from_ns":declared_ns},
    ]);
    let review = |effective_at: Option<&str>| {
        let request = git_credential_workloads::ReviewRequest::new(
            effective_at.map(str::to_owned),
            None,
            Some(2),
        )
        .unwrap();
        git_credential_workloads::Review::new(
            FormatLineage::decode_stored(&lineage).unwrap(),
            &request,
            2,
            Some(ReferenceReceipt {
                sequence: 1,
                declarations: serde_json::from_value(declarations.clone()).unwrap(),
            }),
        )
        .unwrap()
    };
    let current = review(None);
    let graph = current.graph().unwrap();
    assert_eq!(
        graph
            .graph()
            .relationships
            .iter()
            .filter(|edge| edge.from_id == "sample.00" && edge.to_id == "sample.01")
            .count(),
        1
    );
    let current = current.encode().unwrap();
    let command = "from-git-credential-workload-review";
    let report: Value =
        serde_json::from_slice(&accepted(replay(&[command, "report"], &current))).unwrap();
    let result = &report["result"];
    assert_eq!(result["reference_coverage"]["receipt"], 1);
    assert_eq!(result["files"][0]["ordinal"], 3);
    assert_eq!(result["files"][1]["ordinal"], 0);
    assert_eq!(
        result["files"][1]["settings"],
        json!([
            {"declaration":1,"scope":"unscoped"},
            {"declaration":7,"scope":"url_scoped"}
        ])
    );
    let reached = |snapshot: &[u8]| {
        let impact: Value = serde_json::from_slice(&accepted(replay(
            &[command, "impact", "sample.01"],
            snapshot,
        )))
        .unwrap();
        let mut workloads = impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|node| node["id"].as_str()?.strip_prefix("workload.consumer."))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        workloads.sort_unstable();
        workloads
    };
    assert_eq!(reached(&current), ["7", "8"]);
    assert_eq!(reached(&review(Some(captured_at)).encode().unwrap()), ["8"]);

    let mut forged: Value = serde_json::from_slice(&current).unwrap();
    forged["references"]["items"][0]["occurrence"] = json!(1);
    refused(replay(&[command], &serde_json::to_vec(&forged).unwrap()));
}

#[test]
fn recorded_git_helpers_reopen_from_the_catalog_after_the_source_moves() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let scope = fixture.0.join("scope");
    for directory in [&catalog, &scope] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let config = scope.join("a-config-CANARY");
    let store = scope.join("b-store-CANARY");
    fs::write(
        &config,
        concat!(
            "[credential]\nhelper = store --file b-store-CANARY\n",
            "[http]\nextraHeader = Authorization: Basic CANARY\n",
        ),
    )
    .unwrap();
    fs::write(&store, "https://user:CANARY@synthetic.invalid\n").unwrap();
    let [db, keys, base, config, store] =
        [&catalog, &keys, &scope, &config, &store].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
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
        base,
    ]));
    let observe = [
        "observe-occurrence-git-credential-lineage",
        db,
        keys,
        domain,
        "capture",
        "2099-03-01T00:00:00Z",
        "--base",
        base,
        "--",
        "occ.00000",
        config,
        "occ.00001",
        store,
    ];
    let report = accepted(cli(&observe));
    let normalized = report.strip_suffix(b"\n").unwrap();
    let lineage = FormatLineage::decode_stored(normalized).unwrap();
    assert_eq!(lineage.recorded_sources().unwrap().ordinals, [0, 1]);
    let evidence = lineage.format().sample_evidence(0).unwrap();
    assert!(evidence.observations.contains(&"credential-value-literal"));
    assert!(evidence
        .observations
        .contains(&"credential-value-reference"));
    let snapshot = accepted(replay(&["from-format-lineage", "snapshot"], &report));
    accepted(replay(
        &["put-format", db, keys, domain, "report"],
        &snapshot,
    ));
    accepted(replay(
        &["put-format-lineage", db, keys, domain, "report"],
        &report,
    ));

    fs::rename(&scope, fixture.0.join("moved")).unwrap();
    refused(cli(&observe));
    let archived = accepted(cli(&[
        "export-format-lineage-source",
        db,
        keys,
        domain,
        "report",
        "17",
    ]));
    let source = Source::decode(&archived).unwrap();
    assert_eq!(source.lineage().encode().as_deref(), Some(normalized));
}
