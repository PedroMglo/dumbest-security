use super::{cli, Fixture};
use ds_domain::{
    file_objects::history::Capture,
    formats::lineage::{
        apache_auth_workloads::{Review, ReviewRequest},
        transfer::Source,
        FormatLineage, RecordedFormatSources,
    },
    scan_lineage::{ReferenceReceipt, ScanLineage},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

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
    for marker in ["CANARY", "-canary", "$apr1$", "$2y$", "{SHA}"] {
        assert!(!text.contains(marker), "unexpected fixture evidence");
    }
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}

#[test]
fn sealed_apache_auth_user_file_links_only_selected_confirmed_verifiers() {
    let fixture = Fixture::new();
    let config = fixture.0.join("config-CANARY");
    let other = fixture.0.join("ordinary-CANARY");
    let verifier = fixture.0.join("verifiers CANARY");
    fs::write(&other, "synthetic note").unwrap();
    fs::write(
        &verifier,
        include_bytes!("../../../../fixtures/htpasswd-verifiers-v1"),
    )
    .unwrap();
    fs::write(
        fixture.0.join("include-CANARY"),
        "AuthUserFile global-CANARY",
    )
    .unwrap();
    let sample = format!(
        r#"
# AuthUserFile commented-CANARY
Include "include-CANARY"
AuthUserFile /synthetic/absent-CANARY
<Directory "/route-CANARY">
    AuthType Basic
    AuthUserFile "verifiers CANARY"
</Directory>
<IfModule mod_authn_file.c>
    <Location "/conditional-CANARY">
        authuserfile "{}"
    </Location>
</IfModule>
<Location "/wrong-type-CANARY">
    AuthUserFile "ordinary-CANARY"
</Location>
<Files "sensitive-CANARY">
    AuthUserFile "${{AUTH_ROOT_CANARY}}/hidden"
</Files>
AuthUserFile "../verifiers CANARY"
AuthUserFile ""
"#,
        verifier.display(),
    );
    fs::write(&config, &sample).unwrap();
    let args = [
        "synthetic-apache-auth-lineage",
        "2026-03-01T00:00:00Z",
        "--base",
        fixture.0.to_str().unwrap(),
        config.to_str().unwrap(),
        "--",
        other.to_str().unwrap(),
        verifier.to_str().unwrap(),
    ];
    let bytes = accepted(cli(&args));
    let lineage = FormatLineage::decode(&bytes).unwrap();
    let encoded = lineage.encode().unwrap();
    assert_eq!(FormatLineage::decode_stored(&encoded), Some(lineage));
    let report: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "apache-auth-coverage"],
        &bytes,
    )))
    .unwrap();
    assert_eq!(report["result"]["matched_references"], 2);
    assert_eq!(
        report["result"]["apache_auth_files"]["declarations"],
        json!([
            {"scope":"global","file":{"status":"unselected"}},
            {"scope":"directory","file":{"status":"selected","occurrence":2}},
            {"scope":"conditional","file":{"status":"selected","occurrence":2}},
            {"scope":"location","file":{"status":"deferred"}},
            {"scope":"files","file":{"status":"deferred"}},
            {"scope":"global","file":{"status":"deferred"}},
            {"scope":"global","file":{"status":"empty"}},
        ])
    );
    let impact: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "impact", "sample.02"],
        &bytes,
    )))
    .unwrap();
    let reached = impact["result"]["reached"].as_array().unwrap();
    for id in ["workload.2", "workload.3"] {
        assert!(reached.iter().any(|entry| entry["id"] == id));
    }
    assert!(!reached.iter().any(|entry| entry["id"] == "workload.4"));

    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["schema_version"], 29);
    let mut wrong_target = wire.clone();
    wrong_target["apache_auth_files"]["declarations"][1]["file"]["occurrence"] = json!(1);
    wrong_target["references"][0]["occurrence"] = json!(1);
    let mut private_path = wire.clone();
    private_path["apache_auth_files"]["declarations"][1]["path"] = json!("CANARY");
    let mut invalid_version = wire;
    invalid_version["schema_version"] = json!(27);
    for invalid in [wrong_target, private_path, invalid_version] {
        refused(replay(
            &["from-format-lineage", "apache-auth-coverage"],
            &serde_json::to_vec(&invalid).unwrap(),
        ));
    }

    let selected = accepted(cli(&[&args[..6], &args[7..]].concat()));
    let recorded = FormatLineage::decode(&selected)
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
    let fixture_scan =
        ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json")).unwrap();
    let source = Source::new(72, fixture_scan.scan().clone(), recorded).unwrap();
    let frame = source.encode().unwrap();
    assert_eq!(Source::decode(&frame), Some(source));
    let coverage: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage-source", "apache-auth-coverage"],
        &frame,
    )))
    .unwrap();
    assert_eq!(coverage["result"]["source_inventory"]["scan_run"], 72);
    assert_eq!(
        coverage["result"]["recorded_sources"]["ordinals"],
        json!([1, 0])
    );
    let (_, lineage) = Source::decode(&frame).unwrap().into_records();
    let request = ReviewRequest::new(Some("2023-11-14T22:13:23Z".into()), None, Some(1)).unwrap();
    let review = Review::new(
        lineage,
        &request,
        1,
        Some(ReferenceReceipt {
            sequence: 1,
            declarations: fixture_scan.references().to_vec(),
        }),
    )
    .unwrap()
    .encode()
    .unwrap();
    let report: Value = serde_json::from_slice(&accepted(replay(
        &["from-apache-auth-workload-review", "report"],
        &review,
    )))
    .unwrap();
    assert_eq!(report["result"]["declaration_links_effective"], false);
    assert_eq!(report["result"]["files"][1]["ordinal"], 0);
    assert_eq!(
        report["result"]["files"][1]["settings"],
        json!([
            {"declaration":2,"scope":"directory"},
            {"declaration":3,"scope":"conditional"},
        ])
    );
    let impact: Value = serde_json::from_slice(&accepted(replay(
        &[
            "from-apache-auth-workload-review",
            "impact",
            "sample.01",
            "--as-of",
            "2023-11-14T22:13:23Z",
            "--known-at",
            "2026-03-01T00:00:00Z",
        ],
        &review,
    )))
    .unwrap();
    let reached = impact["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|entry| entry["id"] == "workload.consumer.7"));
    assert!(!reached.iter().any(|entry| entry["id"] == "workload.2"));
    refused(replay(&["from-gradle-workload-review", "report"], &review));
    let mut invalid: Value = serde_json::from_slice(&frame).unwrap();
    invalid["lineage"]["recorded_sources"]["ordinals"] = json!([1, 1]);
    refused(replay(
        &["from-format-lineage-source", "apache-auth-coverage"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));

    fs::write(
        &config,
        format!("ServerRoot /synthetic/alternate-CANARY\n{sample}"),
    )
    .unwrap();
    let overridden = FormatLineage::decode(&accepted(cli(&args))).unwrap();
    let report = serde_json::to_value(overridden.apache_auth_files().unwrap()).unwrap();
    assert_eq!(report["declarations"][1]["file"]["status"], "deferred");
    assert_eq!(report["declarations"][2]["file"]["status"], "selected");
    fs::write(
        &config,
        "AuthName fixture \\\nAuthUserFile \"verifiers CANARY\"",
    )
    .unwrap();
    refused(cli(&args));
}
