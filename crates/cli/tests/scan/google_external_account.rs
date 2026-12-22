use super::{cli, Fixture};
use ds_domain::formats::lineage::{transfer::Source, FormatLineage};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const AT: &str = "2099-06-03T00:00:00Z";
const DOMAIN: &str = "domain.synthetic";

fn input(args: &[&str], bytes: &[u8]) -> Output {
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

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("synthetic.invalid"));
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}

#[test]
fn google_external_account_lineage_replays_only_the_selected_token_file() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let scope = fixture.0.join("scope");
    let catalog = fixture.0.join("catalog");
    for path in [&scope, &catalog] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = scope.join("00-config-CANARY");
    let decoy = scope.join("10-decoy-CANARY");
    let token = scope.join("20-token-CANARY");
    let mut document = json!({
        "type":"external_account",
        "audience":"AUDIENCE-CANARY",
        "subject_token_type":"urn:ietf:params:oauth:token-type:jwt",
        "token_url":"https://synthetic.invalid/token",
        "credential_source":{
            "file":"20-token-CANARY",
            "format":{"type":"json","subject_token_field_name":"FIELD-CANARY"}
        }
    });
    fs::write(&token, br#"{"FIELD-CANARY":"VALUE-CANARY"}"#).unwrap();
    fs::copy(&token, &decoy).unwrap();
    let [base, config_path, decoy_path, token_path, db, keys] =
        [&scope, &config, &decoy, &token, &catalog, &keys].map(|p| p.to_str().unwrap());
    let args = ["synthetic-google-external-account-lineage", AT];
    let project = |options: &[&str], selected: &[&str]| {
        let mut command = args.to_vec();
        command.extend_from_slice(options);
        command.extend([config_path, "--"]);
        command.extend_from_slice(selected);
        cli(&command)
    };
    fs::write(&config, serde_json::to_vec(&document).unwrap()).unwrap();

    for (options, selected, status) in [
        (&[][..], &[token_path][..], "deferred"),
        (&["--base", base][..], &[decoy_path][..], "unselected"),
    ] {
        let wire: Value = serde_json::from_slice(&accepted(project(options, selected))).unwrap();
        assert_eq!(
            wire["google_external_account"]["token_file"]["status"],
            status
        );
        assert_eq!(wire["references"], json!([]));
    }
    let bytes = accepted(project(&["--base", base], &[decoy_path, token_path]));
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["schema_version"], 37);
    assert_eq!(
        wire["google_external_account"],
        json!({"token_format":"json","token_file":{"status":"selected","occurrence":2}})
    );
    let impact: Value = serde_json::from_slice(&accepted(input(
        &["from-format-lineage", "impact", "sample.02"],
        &bytes,
    )))
    .unwrap();
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "workload.1"));
    let mut invalid = wire.clone();
    invalid["references"] = json!([]);
    assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    let mut invalid = wire;
    invalid["google_external_account"]["token_file"]["occurrence"] = json!(0);
    assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());

    document["credential_source"]["url"] = json!("https://synthetic.invalid/source");
    fs::write(&config, serde_json::to_vec(&document).unwrap()).unwrap();
    refused(project(&["--base", base], &[token_path]));
    document["credential_source"]
        .as_object_mut()
        .unwrap()
        .remove("url");
    let source = document["credential_source"].clone();
    document["credential_source"]["format"] = json!({"type":"json"});
    fs::write(&config, serde_json::to_vec(&document).unwrap()).unwrap();
    refused(project(&["--base", base], &[token_path]));
    document["credential_source"] = source.clone();
    document["credential_source"]["file"] = json!("alias/../20-token-CANARY");
    fs::write(&config, serde_json::to_vec(&document).unwrap()).unwrap();
    let deferred: Value =
        serde_json::from_slice(&accepted(project(&["--base", base], &[token_path]))).unwrap();
    assert_eq!(
        deferred["google_external_account"]["token_file"]["status"],
        "deferred"
    );
    assert_eq!(deferred["references"], json!([]));
    document["credential_source"] = source;
    fs::write(&config, serde_json::to_vec(&document).unwrap()).unwrap();

    accepted(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        DOMAIN,
        "capture",
        "--",
        base,
    ]));
    let observe = |ordinal| {
        cli(&[
            "observe-occurrence-google-external-account-lineage",
            db,
            keys,
            DOMAIN,
            "capture",
            AT,
            "--base",
            base,
            "--",
            "occ.00000",
            config_path,
            ordinal,
            token_path,
        ])
    };
    refused(observe("occ.00001"));
    let recorded = accepted(observe("occ.00002"));
    let value: Value = serde_json::from_slice(&recorded).unwrap();
    assert_eq!(value["schema_version"], 38);
    assert_eq!(value["recorded_sources"]["ordinals"], json!([0, 2]));
    fs::write(&token, br#"{"FIELD-CANARY":"CHANGED-CANARY"}"#).unwrap();
    refused(observe("occ.00002"));
    let snapshot = accepted(input(&["from-format-lineage", "snapshot"], &recorded));
    accepted(input(
        &["put-format", db, keys, DOMAIN, "report"],
        &snapshot,
    ));
    accepted(input(
        &["put-format-lineage", db, keys, DOMAIN, "report"],
        &recorded,
    ));
    fs::rename(&scope, fixture.0.join("moved")).unwrap();
    let envelope = accepted(cli(&[
        "export-format-lineage-source",
        db,
        keys,
        DOMAIN,
        "report",
        "17",
    ]));
    let source = Source::decode(&envelope).unwrap();
    assert_eq!(
        source.lineage().encode().as_deref(),
        recorded.strip_suffix(b"\n")
    );
    let report: Value = serde_json::from_slice(&accepted(input(
        &[
            "from-format-lineage-source",
            "google-external-account-coverage",
        ],
        &envelope,
    )))
    .unwrap();
    assert_eq!(
        report["result"]["google_external_account"]["token_file"],
        json!({
            "status":"selected","occurrence":1
        })
    );
    assert_eq!(report["result"]["source_inventory"]["scan_run"], 17);
    check_workload_review(db, keys);
}

fn check_workload_review(db: &str, keys: &str) {
    const BEFORE: &str = "2099-06-02T00:00:00Z";
    const LATER: &str = "2099-06-04T00:00:00Z";
    const REPLAY: &str = "from-google-external-account-workload-review";
    let ns = |at| {
        ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let declarations = serde_json::to_vec(&json!([
        {"workload":6,"occurrence":0,"observed_ns":ns(BEFORE),"valid_from_ns":ns(BEFORE)},
        {"workload":7,"occurrence":2,"observed_ns":ns(BEFORE),"valid_from_ns":ns(BEFORE)},
        {"workload":8,"occurrence":1,"observed_ns":ns(BEFORE),"valid_from_ns":ns(BEFORE)},
        {"workload":9,"occurrence":0,"observed_ns":ns(LATER),"valid_from_ns":ns(BEFORE)},
        {"workload":10,"occurrence":2,"observed_ns":ns(BEFORE),"valid_from_ns":ns(BEFORE),"valid_to_ns":ns(AT)}
    ]))
    .unwrap();
    let snapshot = accepted(input(
        &["lineage-snapshot", db, keys, DOMAIN, "capture"],
        &declarations,
    ));
    accepted(input(
        &["put-lineage", db, keys, DOMAIN, "capture"],
        &snapshot,
    ));
    let review = |effective_at, known_at, through| {
        accepted(input(
            &[
                "review-google-external-account-workloads",
                db,
                keys,
                DOMAIN,
                "report",
                "--snapshot",
            ],
            &serde_json::to_vec(&json!({
                "schema_version":1,
                "effective_at":effective_at,
                "known_at":known_at,
                "references_through":through
            }))
            .unwrap(),
        ))
    };
    let active = review(AT, AT, 1);
    let report: Value =
        serde_json::from_slice(&accepted(input(&[REPLAY, "report"], &active))).unwrap();
    let result = &report["result"];
    assert_eq!(result["reference_coverage"]["receipt"], 1);
    let files = result["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0]["ordinal"], 0);
    assert_eq!(files[0]["declared_after_known_at"], 1);
    assert_eq!(files[1]["ordinal"], 2);
    assert_eq!(files[1]["settings"], json!(["Subject token JSON file"]));
    assert_eq!(files[1]["declarations"]["ended"], 1);

    let mut forged: Value = serde_json::from_slice(&active).unwrap();
    let items = forged["references"]["items"].as_array_mut().unwrap();
    items.iter_mut().find(|item| item["workload"] == 7).unwrap()["occurrence"] = json!(1);
    refused(input(
        &[REPLAY, "report"],
        &serde_json::to_vec(&forged).unwrap(),
    ));

    let consumer_impact = |bytes: &[u8]| {
        let response: Value =
            serde_json::from_slice(&accepted(input(&[REPLAY, "impact", "sample.01"], bytes)))
                .unwrap();
        response["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str()?.strip_prefix("workload.consumer."))
            .map(|slot| slot.parse::<u16>().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(consumer_impact(&active), [6, 7].into());
    assert_eq!(consumer_impact(&review(BEFORE, AT, 1)), [7, 10].into());
    assert_eq!(consumer_impact(&review(AT, LATER, 1)), [6, 7, 9].into());
    assert!(consumer_impact(&review(AT, LATER, 0)).is_empty());
}

#[test]
fn google_external_account_workload_comparison_keeps_both_capture_positions() {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                google_external_account::{GoogleExternalAccountFiles, TokenFormat},
                google_external_account_workloads::{Review, ReviewRequest},
                FileReference, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        scan_lineage::ReferenceReceipt,
    };

    let review = |capture, at, ordinals: Vec<u32>, workload, token_format| {
        let lineage = FormatLineage::from_google_external_account(
            FormatSnapshot::with_credential_values(
                at,
                vec![
                    (
                        Format::GoogleExternalAccountJson,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::OtherText, Default::default()),
                ],
                None,
            )
            .unwrap(),
            GoogleExternalAccountFiles {
                token_format,
                token_file: FileReference::Selected { occurrence: 1 },
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: capture,
                completed_at: at.into(),
                candidates: 6,
                complete: true,
                profile_registry_version: 2,
            },
            ordinals: ordinals.clone(),
        })
        .unwrap();
        let ns = ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let declarations = serde_json::from_value(json!([
            {"workload":42,"occurrence":ordinals[0],"observed_ns":ns,"valid_from_ns":ns},
            {"workload":workload,"occurrence":ordinals[1],"observed_ns":ns,"valid_from_ns":ns}
        ]))
        .unwrap();
        Review::new(
            lineage,
            &ReviewRequest::new(None, None, Some(capture)).unwrap(),
            capture,
            Some(ReferenceReceipt {
                sequence: capture,
                declarations,
            }),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let earlier = review(1, "2099-06-02T00:00:00Z", vec![1, 3], 7, TokenFormat::Text);
    let later = review(2, "2099-06-03T00:00:00Z", vec![0, 2], 9, TokenFormat::Json);
    let alignment = br#"{"workloads":[{"earlier":7,"later":9}]}"#;
    let records = |earlier: &[u8], later: &[u8], alignment: &[u8]| {
        [earlier, b"\n", later, b"\n", alignment].concat()
    };
    const COMPARE: &str = "compare-google-external-account-workload-reviews";
    const REPLAY: &str = "from-google-external-account-workload-comparison";
    let input_bytes = records(&earlier, &later, alignment);
    let archive = accepted(input(&[COMPARE, "--snapshot"], &input_bytes));
    let report_bytes = accepted(input(&[REPLAY, "report"], &archive));
    assert_eq!(
        report_bytes,
        accepted(input(&[COMPARE, "report"], &input_bytes))
    );
    let report: Value = serde_json::from_slice(&report_bytes).unwrap();
    let result = &report["result"];
    assert_eq!(
        result["earlier"]["google_external_account"]["token_format"],
        "text"
    );
    assert_eq!(
        result["later"]["google_external_account"]["token_format"],
        "json"
    );
    let workloads = result["workloads"].as_array().unwrap();
    assert_eq!(workloads.len(), 3);
    let subject = &workloads[0]["files"][0];
    assert_eq!(subject["role"], "subject_token_file");
    assert_eq!(subject["earlier"]["ordinal"], 3);
    assert_eq!(subject["later"]["ordinal"], 2);
    assert_eq!(subject["change"], "active_in_both");
    assert_eq!(workloads[1]["files"][0]["change"], "workload_unpaired");
    assert_eq!(workloads[2]["files"][0]["change"], "workload_unpaired");
    refused(input(&[COMPARE], &records(&later, &earlier, alignment)));
    refused(input(
        &[COMPARE],
        &records(
            &earlier,
            &later,
            br#"{"workloads":[{"earlier":8,"later":9}]}"#,
        ),
    ));
}
