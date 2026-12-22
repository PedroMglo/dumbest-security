use super::{cli, Fixture};
use ds_domain::{
    file_objects::history::Capture,
    formats::lineage::{
        gradle_workloads::{Review, ReviewRequest},
        FormatLineage, RecordedFormatSources,
    },
    graph::timestamp,
    scan_lineage::ReferenceReceipt,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

const AT: &str = "2099-06-03T00:00:00Z";
const INPUT: &[u8] = include_bytes!("../../../../fixtures/gradle-file-references-v1");

fn pipe(args: &[&str], input: &[u8]) -> Output {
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
        "{output:?}"
    );
    let text = std::str::from_utf8(&output.stdout)
        .unwrap()
        .to_ascii_lowercase();
    for private in [
        "canary",
        "synthetic_ca",
        "path_hex",
        "synthetic-jks",
        "openpgp-keybox-v1",
    ] {
        assert!(!text.contains(private), "{private}");
    }
    output.stdout
}

fn sources(fixture: &Fixture) -> [std::path::PathBuf; 3] {
    let [config, store, keyring] = [
        "CANARY-extensionless",
        "synthetic-jks-trust-v1.bin",
        "openpgp-keybox-v1.kbx",
    ]
    .map(|name| fixture.0.join(name));
    fs::write(&config, INPUT).unwrap();
    fs::write(
        &store,
        include_bytes!("../../../../fixtures/synthetic-jks-trust-v1.bin"),
    )
    .unwrap();
    fs::write(
        &keyring,
        include_bytes!("../../../../fixtures/openpgp-keybox-v1.kbx"),
    )
    .unwrap();
    [config, store, keyring]
}

#[test]
fn sealed_gradle_lineage_distinguishes_roles_and_links_a_shared_target_once() {
    let fixture = Fixture::new();
    let paths = sources(&fixture);
    let base = fixture.0.to_str().unwrap();
    let [config, store, keyring] = paths.each_ref().map(|path| path.to_str().unwrap());
    let exported = accepted(cli(&[
        "synthetic-gradle-lineage",
        AT,
        "--base",
        base,
        config,
        "--",
        store,
        keyring,
    ]));
    let decoded = FormatLineage::decode(&exported).unwrap();
    assert_eq!(decoded.reference_count(), 2);
    let coverage: Value = serde_json::from_slice(&accepted(pipe(
        &["from-format-lineage", "gradle-coverage"],
        &exported,
    )))
    .unwrap();
    assert_eq!(
        coverage["result"]["gradle_files"],
        json!({
            "system_key_store": {"status":"selected","occurrence":1},
            "system_trust_store": {"status":"unselected"},
            "jvm_key_store": {"status":"selected","occurrence":1},
            "jvm_trust_store": {"status":"deferred"},
            "signing_keyring": {"status":"selected","occurrence":2},
        })
    );
    assert_eq!(coverage["result"]["incomplete_source_coverage"], true);
    let graph = decoded.graph().unwrap();
    assert_eq!(graph.graph().relationships.len(), 2);
    let evidence = graph
        .graph()
        .observations
        .iter()
        .find(|entry| entry.rule_id == "synthetic.gradle-properties-source.v1")
        .unwrap();
    assert!(graph.graph().relationships.iter().all(|edge| {
        edge.observation_ids.contains(&evidence.id) && edge.from_id == evidence.subject_id
    }));
    let unbased = accepted(cli(&[
        "synthetic-gradle-lineage",
        AT,
        config,
        "--",
        store,
        keyring,
    ]));
    let unbased = FormatLineage::decode(&unbased).unwrap();
    assert_eq!(unbased.reference_count(), 0);

    fs::write(
        config,
        concat!(
            "systemProp.javax.net.ssl.keyStore=synthetic-jks-trust-v1.bin\n",
            "systemProp.javax.net.ssl.keyStoreType=PKCS11\n",
            "systemProp.javax.net.ssl.trustStore=NONE\n",
            "org.gradle.jvmargs=-Djavax.net.ssl.keyStore=synthetic-jks-trust-v1.bin ",
            "-Djavax.net.ssl.keyStore=unselected-CANARY -Djavax.net.ssl.trustStore=\n",
            "signing.secretKeyRingFile=../openpgp-keybox-v1.kbx\n",
        ),
    )
    .unwrap();
    let fallback = accepted(cli(&[
        "synthetic-gradle-lineage",
        AT,
        "--base",
        base,
        config,
        "--",
        store,
        keyring,
    ]));
    let fallback: Value = serde_json::from_slice(&fallback).unwrap();
    assert_eq!(fallback["references"], json!([]));
    assert_eq!(
        fallback["gradle_files"],
        json!({
            "system_key_store": {"status":"deferred"},
            "system_trust_store": {"status":"deferred"},
            "jvm_key_store": {"status":"deferred"},
            "jvm_trust_store": {"status":"empty"},
            "signing_keyring": {"status":"deferred"},
        })
    );

    fs::write(
        config,
        b"org.gradle.jvmargs=--class-path -Djavax.net.ssl.keyStore=synthetic-jks-trust-v1.bin\nsigning.secretKeyRingFile=openpgp-keybox-v1.kbx\n",
    )
    .unwrap();
    let ambiguous = accepted(cli(&[
        "synthetic-gradle-lineage",
        AT,
        "--base",
        base,
        config,
        "--",
        store,
        keyring,
    ]));
    let ambiguous: Value = serde_json::from_slice(&ambiguous).unwrap();
    assert_eq!(
        ambiguous["gradle_files"],
        json!({"signing_keyring":{"status":"selected","occurrence":2}})
    );
}

#[test]
fn gradle_lineage_binds_approved_occurrences_and_reopens_a_catalog_report() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let scan_root = fixture.0.join("scan-sources");
    use std::os::unix::fs::DirBuilderExt;
    for path in [&db, &scan_root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let input = Fixture(scan_root);
    let paths = sources(&input);
    let root = input.0.to_str().unwrap();
    let [config, store, keyring] = paths.each_ref().map(|path| path.to_str().unwrap());
    let [db, keys] = [&db, &keys].map(|path| path.to_str().unwrap());
    let capture = [db, keys, "domain.synthetic", "gradle-capture"];
    let report = [db, keys, "domain.synthetic", "gradle-report"];
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &capture,
        &["--", root],
    ]
    .concat()));
    let args = [
        &["observe-occurrence-gradle-lineage"][..],
        &capture,
        &[
            AT,
            "--base",
            root,
            "--",
            "occ.00000",
            config,
            "occ.00002",
            store,
            "occ.00001",
            keyring,
        ],
    ]
    .concat();
    let observed = accepted(cli(&args));
    let wire: Value = serde_json::from_slice(&observed).unwrap();
    assert_eq!(wire["schema_version"], 26);
    assert_eq!(wire["recorded_sources"]["ordinals"], json!([0, 2, 1]));
    let format = accepted(pipe(&["from-format-lineage", "snapshot"], &observed));
    accepted(pipe(&[&["put-format"][..], &report].concat(), &format));
    accepted(pipe(
        &[&["put-format-lineage"][..], &report].concat(),
        &observed,
    ));
    fs::write(config, b"changed synthetic sample").unwrap();
    let refused = cli(&args);
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let replay = accepted(cli(&[&["get-format-lineage"][..], &report].concat()));
    assert_eq!(
        FormatLineage::decode(&replay),
        FormatLineage::decode(&observed)
    );
    let source = accepted(cli(&[
        &["export-format-lineage-source"][..],
        &report,
        &["41"],
    ]
    .concat()));
    let transfer = ds_domain::formats::lineage::transfer::Source::decode(&source).unwrap();
    assert_eq!(transfer.scan_run(), 41);
    assert_eq!(
        Some(transfer.into_lineage()),
        FormatLineage::decode(&observed)
    );
    let ns = timestamp(AT).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = serde_json::to_vec(&json!([
        {"workload":43,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":67,"occurrence":2,"observed_ns":ns,"valid_from_ns":ns}
    ]))
    .unwrap();
    let lineage = accepted(pipe(
        &[&["lineage-snapshot"][..], &capture].concat(),
        &declarations,
    ));
    accepted(pipe(&[&["put-lineage"][..], &capture].concat(), &lineage));
    let query = br#"{"schema_version":1}"#;
    let live = accepted(pipe(
        &[&["review-gradle-workloads"][..], &report].concat(),
        query,
    ));
    let portable = accepted(pipe(
        &[&["review-gradle-workloads"][..], &report, &["--snapshot"]].concat(),
        query,
    ));
    assert_eq!(
        accepted(pipe(&["from-gradle-workload-review"], &portable)),
        live
    );
    let live: Value = serde_json::from_slice(&live).unwrap();
    assert_eq!(
        live["result"]["files"][1]["declarations"]["active"][0]["workload"],
        67
    );
}

#[test]
fn from_gradle_workload_review_replays_only_declared_consumers_of_the_selected_samples() {
    let fixture = Fixture::new();
    let paths = sources(&fixture);
    let [config, store, keyring] = paths.each_ref().map(|path| path.to_str().unwrap());
    let exported = accepted(cli(&[
        "synthetic-gradle-lineage",
        AT,
        "--base",
        fixture.0.to_str().unwrap(),
        config,
        "--",
        store,
        keyring,
    ]));
    let observed = FormatLineage::decode(&exported)
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: 17,
                completed_at: "2099-06-02T00:00:00Z".into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 4,
            },
            ordinals: vec![0, 2, 1],
        })
        .unwrap();
    let ns = timestamp(AT).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = serde_json::from_value(json!([
        {"workload":87,"occurrence":2,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":93,"occurrence":3,"observed_ns":ns,"valid_from_ns":ns}
    ]))
    .unwrap();
    let review = Review::new(
        observed,
        &ReviewRequest::new(None, None, Some(4)).unwrap(),
        4,
        Some(ReferenceReceipt {
            sequence: 3,
            declarations,
        }),
    )
    .unwrap()
    .encode()
    .unwrap();
    let report: Value =
        serde_json::from_slice(&accepted(pipe(&["from-gradle-workload-review"], &review))).unwrap();
    let result = &report["result"];
    assert_eq!(
        result["reference_coverage"],
        json!({"receipt":3,"declared":2})
    );
    assert_eq!(result["files"][1]["ordinal"], 2);
    assert_eq!(
        result["files"][1]["settings"],
        json!(["system-property-key-store", "jvm-key-store"])
    );
    assert_eq!(
        result["files"][1]["declarations"]["active"][0]["workload"],
        87
    );
    let impact = accepted(pipe(
        &["from-gradle-workload-review", "impact", "sample.01"],
        &review,
    ));
    let impact = std::str::from_utf8(&impact).unwrap();
    assert!(impact.contains("workload.consumer.87") && !impact.contains("workload.consumer.93"));
    let mut invalid: Value = serde_json::from_slice(&review).unwrap();
    invalid["references"]["items"][0]["occurrence"] = json!(3);
    let refused = pipe(
        &["from-gradle-workload-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    );
    assert!(!refused.status.success() && refused.stdout.is_empty());
}

#[test]
fn gradle_workload_comparison_replays_explicit_alignment_and_separate_graphs() {
    use ds_domain::formats::{
        lineage::{
            gradle_files::GradleFiles, gradle_workloads::comparison::Comparison, FileReference,
        },
        CredentialValueKind, Format, FormatSnapshot,
    };

    let review = |capture, captured: &str, at: &str, workload| {
        let ns = timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
        let lineage = FormatLineage::from_gradle_files(
            FormatSnapshot::with_credential_values(
                at,
                vec![
                    (
                        Format::GradleProperties,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::JksKeystore, Default::default()),
                ],
                None,
            )
            .unwrap(),
            GradleFiles {
                system_key_store: Some(FileReference::Selected { occurrence: 1 }),
                ..Default::default()
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: capture,
                completed_at: captured.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 2,
            },
            ordinals: vec![1, 0],
        })
        .unwrap();
        Review::new(
            lineage,
            &ReviewRequest::new(None, None, Some(1)).unwrap(),
            1,
            Some(ReferenceReceipt {
                sequence: 1,
                declarations: serde_json::from_value(json!([{
                    "workload":workload,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns
                }]))
                .unwrap(),
            }),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let earlier = review(41, "2099-06-01T00:00:00Z", "2099-06-02T00:00:00Z", 8);
    let later = review(72, "2099-06-02T00:00:00Z", "2099-06-03T00:00:00Z", 12);
    let input = [
        earlier.as_slice(),
        b"\n",
        later.as_slice(),
        b"\n",
        br#"{"workloads":[{"earlier":8,"later":12}]}"#,
    ]
    .concat();
    let portable = accepted(pipe(
        &["compare-gradle-workload-reviews", "--snapshot"],
        &input,
    ));
    assert!(Comparison::decode(&portable).is_some());
    let direct = accepted(pipe(&["compare-gradle-workload-reviews"], &input));
    assert_eq!(
        direct,
        accepted(pipe(&["from-gradle-workload-comparison"], &portable))
    );
    let report: Value = serde_json::from_slice(&direct).unwrap();
    let changes = &report["result"]["workloads"];
    assert_eq!(changes.as_array().unwrap().len(), 1);
    assert_eq!(
        changes[0]["files"][0]["role"]["kind"],
        "system_property_key_store"
    );
    assert_eq!(changes[0]["files"][0]["change"], "active_in_both");
    let impact = accepted(pipe(
        &[
            "from-gradle-workload-comparison",
            "impact",
            "later.sample.01",
        ],
        &portable,
    ));
    let impact = std::str::from_utf8(&impact).unwrap();
    assert!(impact.contains("later.workload.consumer.12"));
    assert!(!impact.contains("earlier.workload.consumer.8"));
    let wrong_type = pipe(&["from-pip-tls-workload-comparison"], &portable);
    assert!(!wrong_type.status.success() && wrong_type.stdout.is_empty());
}
