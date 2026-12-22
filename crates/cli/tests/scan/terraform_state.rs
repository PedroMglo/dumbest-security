use super::{cli, Fixture};
use ds_domain::formats::{
    credential_coverage::{Status, UnassessedReason},
    occurrence_review::{
        capture_coverage::Snapshot as CoverageSnapshot,
        transfer::{Batch, Eligibility, ReadEligibility},
    },
    CredentialValueKind, FormatEvidence, FormatSnapshot, MAX_TERRAFORM_STATE_BYTES,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const RAW: &str = r#"{
    "version":4,"terraform_version":"1.9.4","serial":5,"lineage":"LINEAGE-CANARY",
    "outputs":{
        "first-CANARY":{"value":"VALUE-CANARY","type":"string","sensitive":true},
        "second-CANARY":{"sensitive":true,"value":null,"type":"string"},
        "ordinary-CANARY":{"type":"string","value":"PUBLIC-CANARY"}
    },
    "resources":[{"instances":[{"attributes":{"field-CANARY":"VALUE-CANARY"},
        "sensitive_attributes":[[{"type":"get_attr","value":"field-CANARY"}]]}]}]
}"#;
const EXPORTED: &str = r#"{
    "format_version":"1.0","terraform_version":"1.9.4",
    "values":{"outputs":{"output-CANARY":{"sensitive":true,"value":"VALUE-CANARY","type":"string"}},
        "root_module":{"child_modules":[{"address":"module.CANARY","resources":[{
            "address":"resource.CANARY","values":{"other-CANARY":[0,"VALUE-CANARY"]},
            "sensitive_values":{"other-CANARY":[null,true]}}]}]}}
}"#;
const CLEAR: &str = r#"{
    "format_version":"1.0","terraform_version":"1.9.4",
    "values":{"outputs":{"public-CANARY":{"sensitive":false,"value":"VALUE-CANARY"}},
        "root_module":{"resources":[{"sensitive_values":{"ordinary-CANARY":false}}]}}
}"#;
const RESOURCE_RAW: &str = r#"{
    "version":4,"terraform_version":"1.9.4","serial":5,"lineage":"LINEAGE-CANARY",
    "outputs":{},
    "resources":[{"instances":[{"attributes":{"field-CANARY":{"0":[null,"VALUE-CANARY"]}},
        "sensitive_attributes":[[
            {"type":"get_attr","value":"field-CANARY"},
            {"type":"index","value":"0"},{"type":"index","value":1}
        ]]}]}]
}"#;

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    assert!(!std::str::from_utf8(&output.stdout)
        .unwrap()
        .contains("CANARY"));
    output.stdout
}

#[test]
fn extended_terraform_observation_preserves_the_saved_prefix_and_refuses_unbound_reads() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    let copied = fixture.0.join("copied");
    for folder in [&catalog, &source, &copied] {
        fs::DirBuilder::new().mode(0o700).create(folder).unwrap();
    }
    let [db, keys, base, copy] =
        [&catalog, &keys_path, &source, &copied].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let run = |cmd, args: &[&str]| cli(&[&[cmd, db, keys, domain], args].concat());
    let [state, stale, oversized, invalid] = ["a-CANARY", "b-CANARY", "c-CANARY", "d-CANARY"]
        .map(|name| source.join(name).into_os_string().into_string().unwrap());
    let padding = (0..256)
        .map(|i| format!(r#""field{i}":"{}""#, "x".repeat(240)))
        .collect::<Vec<_>>()
        .join(",");
    let resource = RESOURCE_RAW.replace(
        "\"resources\":[",
        "\"resources\":[{\"instances\":[{\"attributes\":{}}]},",
    );
    let document = format!(r#"{{"ignored":{{{padding}}},{}"#, &resource[1..]);
    let mut at_limit = document.as_bytes().to_vec();
    at_limit.resize(MAX_TERRAFORM_STATE_BYTES, b' ');
    fs::write(&state, at_limit).unwrap();
    fs::write(&stale, &document).unwrap();
    fs::write(&oversized, vec![b' '; MAX_TERRAFORM_STATE_BYTES + 1]).unwrap();
    fs::write(
        &invalid,
        document.replace("\"serial\":5", "\"serial\":5,\"serial\":6"),
    )
    .unwrap();
    accepted(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "state",
        "--",
        base,
    ]));
    let observe = |mode, selection: &[&str]| {
        run(
            "observe-occurrence-formats",
            &[&["state", "2099-03-01T00:00:00Z", mode, "--"], selection].concat(),
        )
    };
    accepted(observe("--with-headers", &["occ.00000", "header", &state]));
    let refused = |out: Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(!std::str::from_utf8(&out.stderr).unwrap().contains("CANARY"));
    };
    fs::write(&stale, document.replace("VALUE-CANARY", "STALE-CANARY")).unwrap();
    refused(observe(
        "--terraform-state",
        &["occ.00001", "stale", &stale],
    ));
    refused(observe(
        "--terraform-state",
        &["occ.00002", "oversized", &oversized],
    ));
    refused(observe(
        "--terraform-state",
        &[
            "occ.00000",
            "whole",
            &state,
            "occ.00003",
            "invalid",
            &invalid,
        ],
    ));
    let history = || {
        serde_json::from_slice::<Value>(&accepted(run(
            "list-occurrence-formats",
            &["state", "occ.00000"],
        )))
        .unwrap()
    };
    assert_eq!(history()["items"].as_array().unwrap().len(), 1);
    let observed = accepted(observe(
        "--terraform-state",
        &["occ.00000", "whole", &state],
    ));
    assert_eq!(
        accepted(observe(
            "--terraform-state",
            &["occ.00000", "whole", &state]
        )),
        observed
    );
    fs::rename(&source, fixture.0.join("moved")).unwrap();
    let history = history();
    assert_eq!(history["items"][0]["sample"]["prefix_only"], true);
    assert_eq!(history["items"][1]["sample"]["prefix_only"], false);
    assert_eq!(
        history["items"][1]["source_verification"],
        "recorded_file_version"
    );
    let coverage = |through| {
        CoverageSnapshot::decode(&accepted(run(
            "capture-format-coverage",
            &["state", "--through", through, "--snapshot"],
        )))
        .unwrap()
    };
    assert_eq!(coverage("1").captures()[0].reads().prefix_observed, 1);
    assert_eq!(coverage("2").captures()[0].reads().prefix_observed, 0);
    let eligibility =
        Eligibility::decode(&accepted(run("export-occurrence-eligibility", &["state"]))).unwrap();
    let states = Eligibility::read_states(eligibility.scan(), eligibility.states_bytes()).unwrap();
    let batch = Batch::decode(&accepted(run(
        "export-occurrence-formats",
        &["state", "--", "occ.00000"],
    )))
    .unwrap();
    assert!(matches!(states[0], ReadEligibility::AboveReadLimit));
    let sample = &batch.observations()[0].sample;
    assert!(sample.extended_state_read);
    assert!(states[0].accepts(sample));
    assert!(sample.observations.contains(&"terraform-state-json"));
    assert!(sample.observations.contains(&"credential-value-literal"));
    let resources = sample.terraform_resources.as_ref().unwrap();
    assert_eq!(resources.resource_count, 2);
    assert_eq!(resources.literal_count, 1);
    assert_eq!(resources.items[0].position, 1);
    accepted(run("verify", &[]));
    accepted(run("copy", &[copy, keys]));
    accepted(cli(&["verify", copy, keys, domain]));
    let replayed = accepted(cli(&[
        "export-occurrence-formats",
        copy,
        keys,
        domain,
        "state",
        "--",
        "occ.00000",
    ]));
    assert_eq!(Batch::decode(&replayed).as_ref(), Some(&batch));
}

#[test]
fn terraform_state_records_sensitive_shapes_and_replays_them_by_occurrence() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for folder in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(folder).unwrap();
    }
    let [db, keys, base] = [&catalog, &keys_path, &source].map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    let detect = |path: &str| {
        accepted(cli(&[
            "synthetic-format-file",
            path,
            "--snapshot",
            "2026-03-01T00:00:00Z",
        ]))
    };
    for (name, contents, labels) in [
        (
            "a-CANARY",
            RAW,
            &["credential-value-literal", "credential-value-empty"][..],
        ),
        ("b-CANARY", EXPORTED, &["credential-value-literal"][..]),
        ("c-CANARY", CLEAR, &[][..]),
    ] {
        let path = source.join(name);
        fs::write(&path, contents).unwrap();
        let wire = detect(path.to_str().unwrap());
        let snapshot = FormatSnapshot::decode(&wire).unwrap();
        let mut old: Value = serde_json::from_slice(&wire).unwrap();
        old["rule_version"] = json!(63);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&old).unwrap()).is_none());
        let evidence = snapshot.sample_evidence(0).unwrap();
        assert_eq!(evidence.observations[0], "terraform-state-json");
        let mut kinds = evidence
            .observations
            .iter()
            .copied()
            .filter(|label| label.starts_with("credential-value-"))
            .collect::<Vec<_>>();
        let mut expected = labels.to_vec();
        kinds.sort_unstable();
        expected.sort_unstable();
        assert_eq!(kinds, expected);
    }

    let negative = fixture.0.join("negative-CANARY");
    for (contents, expected) in [
        (RAW.replace("\"version\":4", "\"version\":3"), "json-object"),
        (
            EXPORTED.replace("\"values\":{\"outputs\"", "\"planned_values\":{\"outputs\""),
            "json-object",
        ),
        (
            RAW.replace(
                "\"sensitive\":true",
                "\"sensitive\":true,\"sensitive\":false",
            ),
            "malformed",
        ),
        (
            EXPORTED.replace("\"format_version\":\"1.0\"", "\"format_version\":\"2.0\""),
            "json-object",
        ),
        (
            EXPORTED.replace("\"other-CANARY\":[null,true]", "\"other-CANARY\":\"true\""),
            "json-object",
        ),
    ] {
        fs::write(&negative, contents).unwrap();
        let wire = detect(negative.to_str().unwrap());
        let snapshot = FormatSnapshot::decode(&wire).unwrap();
        assert_eq!(
            snapshot.sample_evidence(0).unwrap().observations[0],
            expected
        );
    }

    accepted(cli(&[
        &["capture-formats"][..],
        &scope,
        &["state", "format", "--", base],
    ]
    .concat()));
    fs::rename(&source, fixture.0.join("moved")).unwrap();
    let review = accepted(cli(&[
        &["review-occurrence-formats"][..],
        &scope,
        &[
            "state",
            "--profile",
            "unprofiled-file",
            "--evidence",
            "terraform-state-json",
            "--evidence",
            "credential-value-literal",
            "--count-matches",
        ],
    ]
    .concat()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["from-occurrence-format-review", "evidence-matches"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&review).unwrap();
    let result: Value =
        serde_json::from_slice(&accepted(child.wait_with_output().unwrap())).unwrap();
    assert_eq!(result["result"]["evidence_matches"]["occurrences"], 2);
    assert_eq!(result["result"]["items"][0]["position"]["ordinal"], 0);
    assert_eq!(result["result"]["items"][1]["position"]["ordinal"], 1);
}

#[test]
fn terraform_resource_sensitivity_follows_exact_paths_and_mask_positions() {
    let fixture = Fixture::new();
    let path = fixture.0.join("state-CANARY");
    let export = r#"{
        "format_version":"1.0","terraform_version":"1.9.4",
        "values":{"root_module":{"child_modules":[{"address":"module.CANARY","resources":[{
          "values":{"field-CANARY":["VALUE-CANARY","",null]},
          "sensitive_values":{"field-CANARY":[false,true,null]}
        }]}]}}
    }"#;
    for (contents, expected) in [
        (RESOURCE_RAW.into(), CredentialValueKind::Literal),
        (
            RESOURCE_RAW.replace("\"value\":1", "\"value\":0"),
            CredentialValueKind::Empty,
        ),
        (
            RESOURCE_RAW.replace("\"value\":1", "\"value\":2"),
            CredentialValueKind::Unclassified,
        ),
        (
            RESOURCE_RAW.replace("\"value\":\"0\"", "\"value\":0"),
            CredentialValueKind::Unclassified,
        ),
        (
            RESOURCE_RAW.replace("\"type\":\"get_attr\"", "\"type\":\"future_step\""),
            CredentialValueKind::Unclassified,
        ),
        (
            RESOURCE_RAW.replace("\"attributes\"", "\"attributes_flat\""),
            CredentialValueKind::Unclassified,
        ),
        (export.into(), CredentialValueKind::Empty),
        (
            export.replace("[false,true,null]", "[true,false,null]"),
            CredentialValueKind::Literal,
        ),
        (
            export.replace("[false,true,null]", "true"),
            CredentialValueKind::Unclassified,
        ),
        (
            export.replace("[false,true,null]", "{\"1\":true}"),
            CredentialValueKind::Unclassified,
        ),
    ] {
        fs::write(&path, contents).unwrap();
        let report = accepted(cli(&[
            "synthetic-format-file",
            path.to_str().unwrap(),
            "--snapshot",
            "2026-03-01T00:00:00Z",
        ]));
        let evidence = FormatSnapshot::decode(&report)
            .unwrap()
            .sample_evidence(0)
            .unwrap();
        assert_eq!(
            evidence.observations,
            [
                "terraform-state-json",
                "potential-credential-field",
                FormatEvidence::CredentialValue(expected).label()
            ]
        );
        if expected == CredentialValueKind::Unclassified {
            let literal = FormatEvidence::CredentialValue(CredentialValueKind::Literal);
            assert!(matches!(
                evidence.credential_status(literal),
                Some(Status::Unassessed {
                    reason: UnassessedReason::UnclassifiedValue
                })
            ));
        }
    }
}
