use super::{fs, Command, Fixture};
use ds_domain::{
    formats::occurrence_review::capture_impact::comparison::{Comparison, MAX_BYTES},
    graph::timestamp,
};
use serde_json::{json, Value};
use std::{io::Write, os::unix::fs::DirBuilderExt, path::Path, process::Stdio};

const OBSERVED: &str = "2099-06-02T00:00:00Z";
const EARLIER: &str = "2099-06-03T00:00:00Z";
const LATER: &str = "2099-06-04T00:00:00Z";
const FUTURE: &str = "2099-06-05T00:00:00Z";
const LABEL: &str = "credential-value-literal";

fn pipe(args: &[&str], data: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(data) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn accepted(output: std::process::Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(!output.contains("CANARY") && !output.contains("path_hex"));
    output.into_bytes()
}

fn refused(output: std::process::Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"{\"error\":\"verified_format_refused\"}\n");
}

#[test]
fn read_gap_review_replays_coverage_without_sources() {
    let wire = json!({
        "schema_version":8,
        "capture":{"sequence":7,"completed_at":"2023-11-14T22:13:21Z","complete":false,
            "profile_registry_version":5,"candidates":5},
        "coverage":{"observed":2,"awaiting_observation":1,"above_read_limit":1,"untracked":1},
        "selected_prefix_observed":1,
        "window":{"through":4,"after":null,"next_after":null,
            "filter":{"kind":"read_gap","gap":"any"}},
        "items":[
            {"position":{"ordinal":0,"profile":"unprofiled-file"},
             "observation":{"status":"observed","sequence":4,"sample":{
                "position":0,"observed_at":"2023-11-14T22:13:22Z","rule_version":22,
                "prefix_only":true,"observations":["sqlite-header","prefix-sample"]}}},
            {"position":{"ordinal":2,"profile":"dotenv"},"observation":{"status":"awaiting_observation"}},
            {"position":{"ordinal":3,"profile":"unprofiled-file"},"observation":{"status":"above_read_limit"}},
            {"position":{"ordinal":4,"profile":"unprofiled-file"},"observation":{"status":"untracked"}}
        ]
    });
    let command = ["from-occurrence-format-review", "read-gaps"];
    let output: Value = serde_json::from_slice(&accepted(pipe(
        &command,
        &serde_json::to_vec(&wire).unwrap(),
    )))
    .unwrap();
    assert_eq!(output["result"]["matching_occurrences"], 4);
    assert_eq!(
        output["result"]["items"],
        json!([
            {"position":{"ordinal":0,"profile":"unprofiled-file"},"gap":"prefix_only"},
            {"position":{"ordinal":2,"profile":"dotenv"},"gap":"awaiting_observation"},
            {"position":{"ordinal":3,"profile":"unprofiled-file"},"gap":"above_read_limit"},
            {"position":{"ordinal":4,"profile":"unprofiled-file"},"gap":"file_version_unavailable"}
        ])
    );
    for (field, invalid) in [
        ("/schema_version", json!(7)),
        ("/selected_prefix_observed", json!(null)),
        ("/selected_prefix_observed", json!(3)),
        ("/window/filter/gap", json!("prefix_only")),
        ("/items/0/observation/status", json!("untracked")),
    ] {
        let mut changed = wire.clone();
        *changed.pointer_mut(field).unwrap() = invalid;
        refused(pipe(&command, &serde_json::to_vec(&changed).unwrap()));
    }
    let mut missing = wire;
    missing["items"].as_array_mut().unwrap().remove(0);
    refused(pipe(&command, &serde_json::to_vec(&missing).unwrap()));
    missing["window"]["after"] = json!(0);
    missing["items"] = json!([]);
    refused(pipe(&command, &serde_json::to_vec(&missing).unwrap()));
}

#[test]
fn legacy_registry_observation_survives_a_move_and_traces_its_declared_workload() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("sources");
    for path in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let legacy = source.join("00-legacy-CANARY");
    let modern = source.join("01-modern-CANARY");
    let auth = data_encoding::BASE64.encode(b"SYNTHETIC:user-password-CANARY");
    let rows = json!({"https://registry-canary.invalid/v1/":{"auth":auth}});
    fs::write(&legacy, serde_json::to_vec(&rows).unwrap()).unwrap();
    fs::write(&modern, serde_json::to_vec(&json!({"auths":rows})).unwrap()).unwrap();

    let scope = [
        catalog.to_str().unwrap(),
        keys_path.to_str().unwrap(),
        "domain.synthetic",
        "capture",
    ];
    accepted(pipe(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &["--", source.to_str().unwrap()],
        ]
        .concat(),
        b"",
    ));
    accepted(pipe(
        &[
            &["observe-occurrence-formats"][..],
            &scope,
            &[
                OBSERVED,
                "--",
                "occ.00000",
                "legacy",
                legacy.to_str().unwrap(),
                "occ.00001",
                "modern",
                modern.to_str().unwrap(),
            ],
        ]
        .concat(),
        b"",
    ));
    let at = timestamp(OBSERVED).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = json!([
        {"workload":7,"occurrence":0,"observed_ns":at,"valid_from_ns":at},
        {"workload":9,"occurrence":1,"observed_ns":at,"valid_from_ns":at}
    ]);
    let lineage = accepted(pipe(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    ));
    accepted(pipe(&[&["put-lineage"][..], &scope].concat(), &lineage));
    fs::rename(source, fixture.0.join("moved-synthetic-files")).unwrap();

    let snapshot = accepted(pipe(
        &[
            &["capture-format-impact"][..],
            &scope,
            &["dockercfg-json", LABEL, "--as-of", EARLIER, "--snapshot"],
        ]
        .concat(),
        b"",
    ));
    let output = accepted(pipe(&["from-capture-format-impact"], &snapshot));
    let output: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(output["result"]["workloads"], json!([7]));
    let text = std::str::from_utf8(&snapshot).unwrap();
    assert!(text.contains("dockercfg-json"));
    for forbidden in [auth.as_str(), "registry-canary.invalid", "CANARY"] {
        assert!(!text.contains(forbidden));
    }
}

#[test]
fn wireguard_key_patterns_replay_distinct_declared_consumers() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("sources");
    for path in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [interface, peer, public] = [
        "00-private-CANARY",
        "01-preshared-CANARY",
        "02-public-CANARY",
    ]
    .map(|name| source.join(name));
    let shaped = |marker: &str| format!("{marker}{}=", "A".repeat(43 - marker.len()));
    let private = shaped("PRIVATECANARY");
    let psk = shaped("PRESHAREDCANARY");
    let public_key = shaped("PUBLICCANARY");
    fs::write(
        &interface,
        format!("# SYNTHETIC-CANARY\r\n[interface]\r\nPrivateKey = {private} # comment\r\nAddress = 192.0.2.1/32\r\n"),
    ).unwrap();
    fs::write(
        &peer,
        format!("[Interface]\nPrivateKey = ${{PRIVATE_CANARY}}\n[Peer]\nPublicKey = {public_key}\nPresharedKey = {psk}\n[Peer]\nPublicKey = {public_key}\n"),
    ).unwrap();
    fs::write(
        &public,
        format!("[Interface]\n[Peer]\nPublicKey = {public_key}\n"),
    )
    .unwrap();
    let scope = [
        catalog.to_str().unwrap(),
        keys_path.to_str().unwrap(),
        "domain.synthetic",
        "capture",
    ];
    let run = |cmd, args: &[&str]| accepted(pipe(&[&[cmd][..], &scope, args].concat(), b""));
    accepted(pipe(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &["--", source.to_str().unwrap()],
        ]
        .concat(),
        b"",
    ));
    run(
        "observe-occurrence-formats",
        &[
            OBSERVED,
            "--",
            "occ.00000",
            "interface",
            interface.to_str().unwrap(),
            "occ.00001",
            "peer",
            peer.to_str().unwrap(),
            "occ.00002",
            "public",
            public.to_str().unwrap(),
        ],
    );
    let at = timestamp(OBSERVED).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = json!([
        {"workload":7,"occurrence":0,"observed_ns":at,"valid_from_ns":at},
        {"workload":9,"occurrence":1,"observed_ns":at,"valid_from_ns":at},
        {"workload":11,"occurrence":2,"observed_ns":at,"valid_from_ns":at}
    ]);
    let lineage = accepted(pipe(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    ));
    accepted(pipe(&[&["put-lineage"][..], &scope].concat(), &lineage));
    fs::rename(source, fixture.0.join("moved-synthetic-files")).unwrap();
    for (label, workloads) in [
        ("credential-pattern-wireguard-private-key", json!([7])),
        ("credential-pattern-wireguard-preshared-key", json!([9])),
    ] {
        let report = run(
            "capture-format-impact",
            &["wireguard-config", label, "--as-of", EARLIER, "--snapshot"],
        );
        let output = accepted(pipe(&["from-capture-format-impact"], &report));
        let output: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(output["result"]["workloads"], workloads);
    }
    let all = run(
        "capture-format-impact",
        &["wireguard-config", "--as-of", EARLIER],
    );
    let all: Value = serde_json::from_slice(&all).unwrap();
    assert_eq!(all["result"]["workloads"], json!([7, 9, 11]));
}

#[test]
fn paired_capture_impact_replays_without_catalog() {
    use ds_domain::{
        file_objects::history::{Capture, Position, VerifiedFormatObservation},
        formats::{
            occurrence_review::{
                capture_impact::{Query, Snapshot, Target},
                Coverage, Entry, Filter, Observation, Page, Window,
            },
            CredentialValueKind::Literal,
            Format, FormatEvidence, FormatSnapshot,
        },
        scan_lineage::{ReferenceReceipt, ScanLineage},
        snapshot::Profile,
    };
    let at = "2023-11-14T22:13:23Z";
    let capture = || Capture {
        sequence: 4,
        completed_at: "2023-11-14T22:13:21Z".into(),
        complete: true,
        profile_registry_version: 4,
        candidates: 1,
    };
    let format = Format::CargoRegistryCredentials;
    let sample = FormatSnapshot::with_credential_values(
        "2023-11-14T22:13:22Z",
        vec![(format, Literal.into())],
        None,
    )
    .unwrap()
    .sample_evidence(0)
    .unwrap();
    let receipt = || ReferenceReceipt {
        sequence: 3,
        declarations: ScanLineage::decode(include_bytes!(
            "../../../../fixtures/scan-lineage-v1.json"
        ))
        .unwrap()
        .into_references(),
    };
    let position = Position {
        ordinal: 0,
        profile: Profile::UnprofiledFile,
    };
    let query = Query::with_labels(
        FormatEvidence::Detected(format),
        Some(FormatEvidence::CredentialValue(Literal)),
        at,
        None,
    )
    .unwrap();
    let snapshot = Snapshot::new(
        capture(),
        query,
        5,
        3,
        Some(receipt()),
        vec![Target {
            position,
            observation: Some(VerifiedFormatObservation {
                sequence: 5,
                capture: 4,
                ordinal: 0,
                sample: sample.clone(),
            }),
        }],
    )
    .unwrap();
    let result: Value = serde_json::from_slice(&accepted(pipe(
        &["from-capture-format-impact"],
        &snapshot.encode().unwrap(),
    )))
    .unwrap();
    assert_eq!(result["result"]["workloads"], json!([7]));
    assert_eq!(result["result"]["second_label"], LABEL);

    let page = Page::new(
        capture(),
        Coverage {
            observed: 1,
            ..Coverage::default()
        },
        Window {
            through: 5,
            after: None,
            next_after: None,
            filter: Filter::All,
        },
        vec![Entry {
            position,
            observation: Observation::Observed {
                sequence: 5,
                sample,
            },
        }],
    )
    .unwrap()
    .with_workload_references(3, Some(receipt()))
    .unwrap();
    let page = serde_json::to_vec(&page).unwrap();
    let cmd = "from-occurrence-format-review";
    let results = |second| -> Value {
        serde_json::from_slice(&accepted(pipe(
            &[
                cmd,
                "impact",
                "cargo-registry-credentials",
                second,
                "--as-of",
                at,
            ],
            &page,
        )))
        .unwrap()
    };
    assert_eq!(results(LABEL)["result"]["workloads"], json!([7]));
    assert_eq!(
        results("credential-value-empty")["result"]["workloads"],
        json!([])
    );
    for label in ["cargo-registry-credentials", "unknown-label"] {
        refused(pipe(
            &[
                cmd,
                "impact",
                "cargo-registry-credentials",
                label,
                "--as-of",
                at,
            ],
            &page,
        ));
    }
}

#[test]
fn identity_impact_can_exclude_samples_observed_after_each_effective_time() {
    let mut comparison: Value = serde_json::from_slice(include_bytes!(
        "../../../../fixtures/identity-comparison-v3.json"
    ))
    .unwrap();
    let literal_only = json!({
        "sequence": 6, "capture": 1, "ordinal": 0, "sample": {
            "position": 0, "observed_at": "2023-11-14T22:13:22Z", "rule_version": 36,
            "prefix_only": false, "observations": ["json-object", "potential-credential-field", LABEL],
        },
    });
    for endpoint in ["before", "after"] {
        let observations = comparison[endpoint][0]["verified_formats"]["observations"]
            .as_array_mut()
            .unwrap();
        observations[0]["sample"]["observed_at"] = json!("2023-11-14T22:13:25Z");
        observations.insert(0, literal_only.clone());
    }
    let mut continuing = comparison["before"][0]["references"][0]["declarations"][0].clone();
    continuing.as_object_mut().unwrap().remove("valid_to_ns");
    comparison["before"][0]["references"][0]["declarations"][0] = continuing.clone();
    comparison["after"][0]["references"][0]["declarations"]
        .as_array_mut()
        .unwrap()
        .insert(0, continuing);

    let before = serde_json::to_vec(&comparison["before"][0]).unwrap();
    let after = serde_json::to_vec(&comparison["after"][0]).unwrap();
    let portable = serde_json::to_vec(&comparison).unwrap();
    let query = |args: &[&str], bytes: &[u8]| -> Value {
        let out = pipe(args, bytes);
        assert!(out.status.success(), "{args:?}: {out:?}");
        serde_json::from_slice::<Value>(&accepted(out)).unwrap()["result"].clone()
    };
    let impact = [
        "from-identity-snapshot",
        "impact-verified-evidence",
        "sqlite-header",
    ];
    let all = query(&impact, &before);
    assert_eq!(all["workload_count"], 1);
    assert!(all.get("observed_after_effective_time").is_none());
    let pair = [
        &impact[..],
        &[
            "--second-label",
            "prefix-sample",
            "--observed-by-effective-time",
        ],
    ]
    .concat();
    let earlier = query(&pair, &before);
    assert_eq!(earlier["workload_count"], 0);
    assert_eq!(earlier["members"], json!({}));
    assert_eq!(earlier["observed_member_count"], 2);
    assert_eq!(earlier["observed_after_effective_time"], 1);
    let later = query(&pair, &after);
    assert_eq!(later["workload_count"], 1);
    assert_eq!(later["observed_after_effective_time"], 0);
    assert_eq!(later["workloads"][0]["id"], "workload.1.17");
    assert_eq!(later["second_label"], "prefix-sample");

    let workload = [
        "from-identity-comparison-snapshot",
        "workloads",
        "--verified-evidence",
        "sqlite-header",
    ];
    let impact_diff = query(&[&workload[..], &pair[3..]].concat(), &portable);
    assert_eq!(
        impact_diff["verified_evidence"]["verified_formats_through"],
        7
    );
    assert_eq!(
        impact_diff["verified_evidence"]["before"]["observed_after_effective_time"],
        1
    );
    assert_eq!(
        impact_diff["verified_evidence"]["after"]["observed_after_effective_time"],
        0
    );
    assert_eq!(impact_diff["items"].as_array().unwrap().len(), 1);
    assert_eq!(impact_diff["items"][0]["kind"], "later_only");
    assert_eq!(impact_diff["items"][0]["workload_id"], "workload.1.17");
    assert_eq!(
        impact_diff["items"][0]["reference_changes"][0]["verified_format"]["sequence"],
        7
    );
    assert_eq!(
        impact_diff["items"][0]["reference_changes"][0]["verified_observed_after_effective_time"],
        "earlier"
    );
    assert!(impact_diff["items"][0]["reference_changes"][0]
        .get("boundary")
        .is_none());
    assert_eq!(
        query(
            &[&workload[..], &["--second-label", LABEL]].concat(),
            &portable
        )["items"],
        json!([])
    );
    for flags in [
        &["--second-label", "sqlite-header"][..],
        &[
            "--observed-by-effective-time",
            "--observed-by-effective-time",
        ][..],
        &["--second-label", "unknown"][..],
    ] {
        let out = pipe(&[&workload[..], flags].concat(), &portable);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
}

fn archive(scope: [&str; 4], root: &Path, later: bool) -> Vec<u8> {
    let ns = |time| timestamp(time).unwrap().timestamp_nanos_opt().unwrap();
    let paths: Vec<_> = (0..8)
        .map(|ordinal| root.join(format!("{ordinal:02}-CANARY")))
        .collect();
    for (ordinal, path) in paths.iter().enumerate() {
        let body: &[u8] = if ordinal == 5 || (later && ordinal == 1) {
            br#"{"mode":"fixture-CANARY"}"#
        } else {
            br#"{"token":"fixture-CANARY"}"#
        };
        fs::write(path, body).unwrap();
    }
    accepted(pipe(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &["--", root.to_str().unwrap()],
        ]
        .concat(),
        b"",
    ));
    for (ordinal, path) in paths.iter().enumerate() {
        if later && ordinal == 2 {
            continue;
        }
        let when = if later && ordinal == 3 {
            FUTURE
        } else {
            OBSERVED
        };
        accepted(pipe(
            &[
                &["observe-occurrence-formats"][..],
                &scope,
                &[
                    when,
                    "--",
                    &format!("occ.{ordinal:05}"),
                    &format!("{}-observation-{ordinal}", scope[3]),
                    path.to_str().unwrap(),
                ],
            ]
            .concat(),
            b"",
        ));
    }
    let mut declarations: Vec<_> = (0..8).map(|ordinal| {
        let workload = if later && ordinal != 6 { 11 + ordinal } else { 1 + ordinal };
        let observed_at = if later && ordinal == 7 { FUTURE } else { OBSERVED };
        let mut record = json!({"workload":workload,"occurrence":ordinal,"observed_ns":ns(observed_at),"valid_from_ns":ns(OBSERVED)});
        if !later && ordinal == 4 {
            record["valid_to_ns"] = json!(ns(EARLIER));
        }
        record
    }).collect();
    if !later {
        declarations.push(json!({"workload":5,"occurrence":5,"observed_ns":ns(OBSERVED),"valid_from_ns":ns(FUTURE)}));
    }
    let lineage = accepted(pipe(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    ));
    accepted(pipe(&[&["put-lineage"][..], &scope].concat(), &lineage));
    accepted(pipe(
        &[
            &["capture-format-impact"][..],
            &scope,
            &[
                LABEL,
                "--as-of",
                if later { LATER } else { EARLIER },
                "--snapshot",
            ],
        ]
        .concat(),
        b"",
    ))
}

#[test]
fn compares_explicit_workloads_with_temporal_and_observation_gaps() {
    let fixture = Fixture::new();
    let key = fixture.keys();
    let (catalog, first, second) = (
        fixture.0.join("catalog"),
        fixture.0.join("first"),
        fixture.0.join("second"),
    );
    for path in [&catalog, &first, &second] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (catalog, key) = (catalog.to_str().unwrap(), key.to_str().unwrap());
    let first = archive([catalog, key, "domain.synthetic", "before"], &first, false);
    let second = archive([catalog, key, "domain.synthetic", "after"], &second, true);
    let pairs = |rows: &[(u16, u16)]| {
        json!({"workloads":rows.iter().map(|(earlier, later)|
        json!({"earlier":earlier,"later":later})).collect::<Vec<_>>()})
    };
    let aligned = &[(6, 16), (5, 15), (4, 14), (3, 13), (2, 12), (1, 11)];
    let alignment = serde_json::to_vec(&pairs(aligned)).unwrap();
    let records = [first.as_slice(), second.as_slice(), alignment.as_slice()].concat();
    let command = "compare-capture-format-impact";
    let replay = "from-capture-format-impact-comparison";
    let direct = accepted(pipe(&[command], &records));
    let response: Value = serde_json::from_slice(&direct).unwrap();
    let report = &response["result"];
    let changes = report["workloads"].as_array().unwrap();
    let outcomes: Vec<_> = changes
        .iter()
        .map(|change| change["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(
        outcomes,
        [
            "recorded_at_both",
            "recorded_earlier_only",
            "inconclusive",
            "inconclusive",
            "recorded_later_only",
            "no_match_recorded",
            "unpaired_earlier",
            "unpaired_earlier",
            "unpaired_later"
        ]
    );
    assert_eq!(report["earlier"]["through"], 8);
    assert_eq!(report["later"]["through"], 15);
    assert_eq!(report["earlier"]["references_through"], 1);
    assert_eq!(report["later"]["references_through"], 2);
    assert_eq!(
        changes[1]["later"]["active"][0]["status"],
        "no_match_recorded"
    );
    assert_eq!(changes[2]["later"]["active"][0]["status"], "unobserved");
    assert_eq!(
        changes[3]["later"]["active"][0]["status"],
        "observed_after_known_at"
    );
    assert!(changes[3]["later"]["active"][0]["observation"].is_null());
    assert_eq!(changes[4]["earlier"]["ended"], 1);
    assert_eq!(changes[4]["earlier"]["not_yet_effective"], 1);
    assert_eq!(changes[6]["earlier"]["workload"], 7);
    assert_eq!(changes[8]["later"]["workload"], 7);

    let portable = accepted(pipe(&[command, "--snapshot"], &records));
    assert_eq!(accepted(pipe(&[replay], &portable)), direct);

    let local = [command, "--catalog", catalog, key, "domain.synthetic"];
    let mut request = json!({
        "schema_version":1,
        "label":LABEL,
        "earlier":{"run":"before","as_of":EARLIER},
        "later":{"run":"after","as_of":LATER},
        "alignment":pairs(aligned),
    });
    let compare = |query: &Value, flags: &[&str]| {
        pipe(
            &[local.as_slice(), flags].concat(),
            &serde_json::to_vec(query).unwrap(),
        )
    };
    let shared = accepted(compare(&request, &["--snapshot"]));
    let result: Value = serde_json::from_slice(&accepted(pipe(&[replay], &shared))).unwrap();
    let mut expected = response.clone();
    expected["result"]["earlier"]["through"] = json!(15);
    expected["result"]["earlier"]["references_through"] = json!(2);
    assert_eq!(result, expected);
    assert_eq!(
        serde_json::from_slice::<Value>(&accepted(compare(&request, &[]))).unwrap(),
        expected
    );

    let saved = [catalog, key, "domain.synthetic", "review-1"];
    let put = |bytes: &[u8]| {
        pipe(
            &[&["put-capture-format-impact-comparison"][..], &saved].concat(),
            bytes,
        )
    };
    let get = || {
        accepted(pipe(
            &[&["get-capture-format-impact-comparison"][..], &saved].concat(),
            b"",
        ))
    };
    let canonical = Comparison::decode(&shared).unwrap();
    assert_eq!(accepted(put(&shared)), b"{\"stored\":true}\n");
    assert_eq!(
        accepted(put(&canonical.encode().unwrap())),
        b"{\"stored\":true}\n"
    );
    let conflict = put(&portable);
    assert!(!conflict.status.success() && conflict.stdout.is_empty());
    let list: Value = serde_json::from_slice(&accepted(pipe(
        &[
            "list-capture-format-impact-comparisons",
            catalog,
            key,
            "domain.synthetic",
        ],
        b"",
    )))
    .unwrap();
    assert_eq!(list["runs"][0]["run"], "review-1");
    assert_eq!(list["runs"][0]["earlier"]["through"], 15);
    assert_eq!(list["runs"][0]["later"]["references_through"], 2);
    assert_eq!(list["runs"][0]["aligned_workloads"], 6);
    assert!(list["next_after"].is_null());

    let source = fixture.0.join("first/00-CANARY");
    accepted(pipe(
        &[
            "observe-occurrence-formats",
            catalog,
            key,
            "domain.synthetic",
            "before",
            LATER,
            "--",
            "occ.00000",
            "follow-up",
            source.to_str().unwrap(),
        ],
        b"",
    ));
    let current: Value = serde_json::from_slice(&accepted(compare(&request, &[]))).unwrap();
    assert_eq!(current["result"]["earlier"]["through"], 16);
    assert_eq!(current["result"]["later"]["through"], 16);
    assert_eq!(current["result"]["workloads"][0]["outcome"], "inconclusive");
    let archived = get();
    assert_eq!(Comparison::decode(&archived).unwrap(), canonical);
    assert_eq!(
        serde_json::from_slice::<Value>(&accepted(pipe(&[replay], &archived))).unwrap(),
        expected
    );
    request["through"] = json!(15);
    request["references_through"] = json!(2);
    assert_eq!(accepted(compare(&request, &["--snapshot"])), shared);
    request["references_through"] = json!(1);
    refused(compare(&request, &[]));

    let mut corrupted: Value = serde_json::from_slice(&portable).unwrap();
    corrupted["later"]["targets"][0]["path"] = json!("CANARY");
    let corrupted = serde_json::to_vec(&corrupted).unwrap();
    refused(pipe(&[replay], &corrupted));
    let bad_write = put(&corrupted);
    assert!(!bad_write.status.success() && bad_write.stdout.is_empty());
    let mut corrupted: Value = serde_json::from_slice(&portable).unwrap();
    corrupted["later"]["query"]["label"] = json!("json-object");
    refused(pipe(&[replay], &serde_json::to_vec(&corrupted).unwrap()));
    for invalid in [
        pairs(&[(1, 11), (1, 12)]),
        pairs(&[(1, 11), (2, 11)]),
        pairs(&[(8, 18)]),
        pairs(&[(0, 7)]),
    ] {
        let invalid = serde_json::to_vec(&invalid).unwrap();
        refused(pipe(
            &[command],
            &[&first[..], &second[..], &invalid].concat(),
        ));
    }
    refused(pipe(
        &[command],
        &[&second[..], &first[..], &alignment].concat(),
    ));
    let mut oversized = records;
    oversized.resize(MAX_BYTES + 1, b' ');
    assert!(Comparison::from_records(&oversized).is_none());
}
