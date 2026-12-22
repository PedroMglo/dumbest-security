use super::{cli, Fixture};
use ds_domain::formats::lineage::FormatLineage;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

const AT: &str = "2099-06-03T00:00:00Z";
const MANIFEST: &str = r#"
[package]
name = "manifest-canary"
version = "1.0.0"

[dependencies]
dependency-canary = { version = "1", registry = "literal-canary" }
without-registry = "1"
missing = { version = "1", registry = "missing-canary" }

[dev-dependencies.repeated]
version = "1"
registry = "literal-canary"

[target.'cfg(unix)'.build-dependencies]
conditional = { version = "1", registry = "empty-canary" }

[workspace.dependencies]
duplicate = { version = "1", registry = "ambiguous-canary" }
extra = { version = "1", registry = "second-canary" }
"#;

const FIRST: &str = r#"
[registry]
token = "default-token-canary"
[registries]
literal-canary = { token = "value-canary" }
empty-canary = { token = "" }
ambiguous-canary = { token = "same-token-canary" }
"#;

const SECOND: &str = r#"
[registries."ambiguous-canary"]
token = "same-token-canary"
[registries."second-canary"]
token = "second-token-canary"
"#;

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
        "{output:?}"
    );
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("canary"), "{text}");
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("canary"));
}

#[test]
fn sealed_cargo_manifest_links_only_unique_named_registry_tokens() {
    let fixture = Fixture::new();
    let paths = [
        "manifest-file-canary",
        "first-file-canary",
        "second-file-canary",
    ]
    .map(|name| fixture.0.join(name));
    for (path, body) in paths.iter().zip([MANIFEST, FIRST, SECOND]) {
        fs::write(path, body).unwrap();
    }
    let [manifest, first, second] = paths.each_ref().map(|path| path.to_str().unwrap());
    let args = [
        "synthetic-cargo-registry-lineage",
        AT,
        manifest,
        "--",
        first,
        second,
    ];
    let exported = accepted(cli(&args));
    let coverage: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "cargo-registry-coverage"],
        &exported,
    )))
    .unwrap();
    assert_eq!(coverage["result"]["matched_references"], 2);
    assert_eq!(
        coverage["result"]["cargo_registry"],
        json!({
            "unmatched":1, "ambiguous":1, "files":[
                {"position":1,"empty_tokens":1,"literal_tokens":1},
                {"position":2,"empty_tokens":0,"literal_tokens":1},
            ],
        })
    );
    let lineage = FormatLineage::decode(&exported).unwrap();
    let graph = lineage.graph().unwrap();
    for (edge, target) in graph
        .graph()
        .relationships
        .iter()
        .zip(["sample.01", "sample.02"])
    {
        assert_eq!(edge.from_id, "workload.1");
        assert_eq!(edge.to_id, target);
        assert!(edge
            .observation_ids
            .iter()
            .any(|id| id == "observation.cargo-manifest-source.workload.1"));
    }
    let impact: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "impact", "sample.01"],
        &exported,
    )))
    .unwrap();
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "workload.1"));

    let wire: Value = serde_json::from_slice(&exported).unwrap();
    assert_eq!(wire["schema_version"], 27);
    for (field, invalid) in [
        ("/schema_version", json!(25)),
        ("/cargo_registry/unmatched", json!(65535)),
        ("/cargo_registry/files/0/position", json!(0)),
        ("/cargo_registry/files/1/position", json!(1)),
        ("/cargo_registry/files/1/empty_tokens", json!(1)),
        ("/references", json!([])),
    ] {
        let mut tampered = wire.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        refused(replay(
            &["from-format-lineage", "cargo-registry-coverage"],
            &serde_json::to_vec(&tampered).unwrap(),
        ));
    }
    let unmatched = accepted(cli(&args[..4]));
    let unmatched: Value = serde_json::from_slice(&unmatched).unwrap();
    assert_eq!(
        unmatched["cargo_registry"],
        json!({"unmatched":5,"ambiguous":0,"files":[]})
    );
    assert_eq!(unmatched["references"], json!([]));

    for body in [
        MANIFEST.replace(
            r#"registry = "literal-canary" }"#,
            r#"registry = "literal-canary", git = "ignored-canary" }"#,
        ),
        MANIFEST.replace(r#"registry = "literal-canary" }"#, "registry = false }"),
    ] {
        fs::write(manifest, body).unwrap();
        refused(cli(&args));
    }
    fs::write(manifest, MANIFEST).unwrap();
    fs::write(first, "[registries.literal-canary]\ntoken=19\n").unwrap();
    refused(cli(&args));
}

#[test]
fn cargo_registry_consumer_review_keeps_each_declaration_on_its_recorded_file() {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                cargo_registry::{CargoRegistrySources, CredentialFile},
                cargo_registry_workloads::{Review, ReviewRequest},
                RecordedFormatSources,
            },
            CredentialValueKind::Literal,
            Format, FormatSnapshot,
        },
        scan_lineage::ReferenceReceipt,
    };
    let completed = "2023-11-14T22:13:21Z";
    let observed = "2023-11-14T22:13:22Z";
    let lineage = FormatLineage::from_cargo_registry(
        FormatSnapshot::with_credential_values(
            observed,
            vec![
                (Format::Toml, Default::default()),
                (Format::CargoRegistryCredentials, Literal.into()),
                (Format::CargoRegistryCredentials, Literal.into()),
            ],
            None,
        )
        .unwrap(),
        CargoRegistrySources {
            unmatched: 1,
            ambiguous: 2,
            files: vec![CredentialFile {
                position: 1,
                empty_tokens: 0,
                literal_tokens: 1,
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: Capture {
            sequence: 17,
            completed_at: completed.into(),
            complete: true,
            profile_registry_version: 5,
            candidates: 3,
        },
        ordinals: vec![2, 0, 1],
    })
    .unwrap();
    let receipt = ReferenceReceipt {
        sequence: 5,
        declarations: serde_json::from_value(json!([
            {"occurrence":0,"workload":8,"observed_ns":1700000001000000000_i64,"valid_from_ns":1700000001000000000_i64},
            {"occurrence":0,"workload":9,"observed_ns":1700000003000000000_i64,"valid_from_ns":1700000001000000000_i64},
            {"occurrence":1,"workload":10,"observed_ns":1700000001000000000_i64,"valid_from_ns":1700000001000000000_i64},
            {"occurrence":2,"workload":7,"observed_ns":1700000001000000000_i64,"valid_from_ns":1700000001000000000_i64},
        ])).unwrap(),
    };
    let request = ReviewRequest::new(None, None, Some(5)).unwrap();
    let review = Review::new(lineage, &request, 5, Some(receipt)).unwrap();
    let portable = review.encode().unwrap();
    let read = "from-cargo-registry-workload-review";
    let report: Value = serde_json::from_slice(&accepted(replay(&[read], &portable))).unwrap();
    assert_eq!(
        report["result"]["reference_coverage"],
        json!({"receipt":5,"declared":4})
    );
    assert_eq!(report["result"]["files"].as_array().unwrap().len(), 2);
    assert_eq!(report["result"]["files"][0]["ordinal"], 2);
    assert_eq!(
        report["result"]["files"][0]["declarations"]["active"][0]["workload"],
        7
    );
    assert_eq!(report["result"]["files"][1]["ordinal"], 0);
    assert_eq!(
        report["result"]["files"][1]["declarations"]["active"][0]["workload"],
        8
    );
    assert_eq!(report["result"]["files"][1]["declared_after_known_at"], 1);
    assert_eq!(report["result"]["cargo_registry"]["ambiguous"], 2);
    let impact: Value =
        serde_json::from_slice(&accepted(replay(&[read, "impact", "sample.01"], &portable)))
            .unwrap();
    let reached = impact["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|node| node["id"] == "workload.consumer.8"));
    assert!(reached
        .iter()
        .all(|node| node["id"] != "workload.consumer.9" && node["id"] != "workload.consumer.10"));

    let saved: Value = serde_json::from_slice(&portable).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(6)),
        ("/references_through", json!(4)),
        ("/references/items/0/occurrence", json!(1)),
        ("/known_ns", json!(1700000001000000000_i64)),
    ] {
        let mut altered = saved.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        refused(replay(&[read], &serde_json::to_vec(&altered).unwrap()));
    }
    refused(replay(&["from-gradle-workload-review"], &portable));
}

#[test]
fn cargo_registry_consumer_comparison_preserves_each_capture_selection() {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                cargo_registry::{CargoRegistrySources, CredentialFile},
                cargo_registry_workloads::{comparison::Comparison, Review, ReviewRequest},
                RecordedFormatSources,
            },
            CredentialValueKind::Literal,
            Format, FormatSnapshot,
        },
        scan_lineage::ReferenceReceipt,
    };

    let timestamp_ns = |value| {
        ds_domain::graph::timestamp(value)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let review = |later, early_effective: bool, linked: bool| {
        let (capture, completed, observed, ordinals, workload, receipt) = if later {
            (
                72,
                "2026-03-03T00:00:00Z",
                "2026-03-04T00:00:00Z",
                [3, 7, 1, 6],
                12,
                9,
            )
        } else {
            (
                41,
                "2026-03-01T00:00:00Z",
                "2026-03-02T00:00:00Z",
                [4, 1, 7, 0],
                7,
                5,
            )
        };
        let captured_ns = timestamp_ns(completed);
        let observed_ns = timestamp_ns(observed);
        let declarations = [
            json!({"occurrence":ordinals[0],"workload":workload,"observed_ns":captured_ns,"valid_from_ns":captured_ns}),
            json!({"occurrence":ordinals[1],"workload":workload,"observed_ns":captured_ns,"valid_from_ns":captured_ns}),
            json!({"occurrence":ordinals[2],"workload":workload,"observed_ns":captured_ns,"valid_from_ns":captured_ns}),
            json!({"occurrence":ordinals[1],"workload":99,"observed_ns":observed_ns + 1,"valid_from_ns":captured_ns}),
            json!({"occurrence":ordinals[0],"workload":77,"observed_ns":captured_ns,"valid_from_ns":captured_ns}),
            json!({"occurrence":ordinals[3],"workload":34,"observed_ns":captured_ns,"valid_from_ns":captured_ns}),
        ];
        let mut declarations = declarations;
        declarations[if later { 1 } else { 2 }]["valid_to_ns"] = json!(observed_ns);
        declarations.sort_by_key(|row| (row["occurrence"].as_u64(), row["workload"].as_u64()));
        let lineage = FormatLineage::from_cargo_registry(
            FormatSnapshot::with_credential_values(
                observed,
                [
                    (Format::Toml, Default::default()),
                    (Format::CargoRegistryCredentials, Literal.into()),
                    (Format::CargoRegistryCredentials, Literal.into()),
                    (Format::CargoRegistryCredentials, Literal.into()),
                ]
                .to_vec(),
                None,
            )
            .unwrap(),
            CargoRegistrySources {
                unmatched: if linked { 1 } else { 3 },
                ambiguous: 1,
                files: (1..=if linked { 2 } else { 0 })
                    .map(|position| CredentialFile {
                        position,
                        empty_tokens: 0,
                        literal_tokens: 1,
                    })
                    .collect(),
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: capture,
                completed_at: completed.into(),
                complete: !later,
                profile_registry_version: 5,
                candidates: 8,
            },
            ordinals: ordinals.to_vec(),
        })
        .unwrap();
        Review::new(
            lineage,
            &ReviewRequest::new(
                early_effective.then(|| completed.into()),
                None,
                Some(receipt),
            )
            .unwrap(),
            receipt,
            Some(ReferenceReceipt {
                sequence: receipt,
                declarations: serde_json::from_value(json!(declarations)).unwrap(),
            }),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let earlier = review(false, false, true);
    let later = review(true, false, true);
    let alignment = json!({"workloads":[{"earlier":7,"later":12}]});
    let records = |earlier: &[u8], later: &[u8], alignment: &Value| {
        [earlier, later, &serde_json::to_vec(alignment).unwrap()].join(&b'\n')
    };
    let compare = "compare-cargo-registry-workload-reviews";
    let reopen = "from-cargo-registry-workload-comparison";
    let input = records(&earlier, &later, &alignment);
    let snapshot = accepted(replay(&[compare, "--snapshot"], &input));
    let direct = accepted(replay(&[compare], &input));
    assert_eq!(direct, accepted(replay(&[reopen], &snapshot)));
    let result: Value = serde_json::from_slice(&direct).unwrap();
    let report = &result["result"];
    assert_eq!(report["absence_is_not_proof"], true);
    assert_eq!(report["runtime_use_unverified"], true);
    for (side, receipt) in [("earlier", 5), ("later", 9)] {
        assert_eq!(report[side]["references_through"], receipt);
        assert_eq!(report[side]["declarations_outside_selection"], 1);
        assert_eq!(report[side]["declarations_after_known_at"], 1);
    }
    let workloads = report["workloads"].as_array().unwrap();
    assert_eq!(workloads.len(), 3);
    assert_eq!(workloads[0]["earlier_workload"], 7);
    assert_eq!(workloads[0]["later_workload"], 12);
    assert_eq!(workloads[1]["earlier_workload"], 77);
    assert!(workloads[1]["later_workload"].is_null());
    assert!(workloads[2]["earlier_workload"].is_null());
    assert_eq!(workloads[2]["later_workload"], 77);
    let manifest = &workloads[0]["manifest"];
    assert_eq!(manifest["change"], "active_in_both");
    assert_eq!(manifest["earlier"]["ordinal"], 4);
    assert_eq!(manifest["later"]["ordinal"], 3);
    let credentials = &workloads[0]["credentials"];
    assert_eq!(credentials["change"], "active_in_both");
    for (side, files) in [
        ("earlier", [(1, "active"), (7, "ended")]),
        ("later", [(7, "ended"), (1, "active")]),
    ] {
        let evidence = credentials[side].as_array().unwrap();
        assert_eq!(evidence.len(), 2);
        for (file, (ordinal, state)) in evidence.iter().zip(files) {
            assert_eq!(file["ordinal"], ordinal);
            assert_eq!(file["state"], state);
        }
    }
    let graph = Comparison::decode(&snapshot).unwrap().graph().unwrap();
    assert!(graph.graph().relationships.iter().all(|edge| {
        edge.from_id.split_once('.').unwrap().0 == edge.to_id.split_once('.').unwrap().0
    }));
    let impact: Value = serde_json::from_slice(&accepted(replay(
        &[reopen, "impact", "later.sample.02"],
        &snapshot,
    )))
    .unwrap();
    let reached = impact["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|entry| entry["id"] == "later.workload.consumer.12"));
    assert!(reached
        .iter()
        .all(|entry| !entry["id"].as_str().unwrap().starts_with("earlier.")));

    for (input, expected) in [
        (
            records(&review(false, true, true), &later, &alignment),
            "setting_observed_later",
        ),
        (
            records(&earlier, &review(true, false, false), &alignment),
            "file_not_selected",
        ),
    ] {
        let report: Value = serde_json::from_slice(&accepted(replay(&[compare], &input))).unwrap();
        assert_eq!(
            report["result"]["workloads"][0]["credentials"]["change"],
            expected
        );
    }
    for alignment in [
        json!({"workloads":[{"earlier":7,"later":12},{"earlier":77,"later":12}]}),
        json!({"workloads":[{"earlier":7,"later":99}]}),
        json!({"workloads":[],"registry_alias":"hidden-canary"}),
    ] {
        refused(replay(&[compare], &records(&earlier, &later, &alignment)));
    }
    refused(replay(&[compare], &records(&later, &earlier, &alignment)));
    refused(replay(&["from-gradle-workload-comparison"], &snapshot));
}
