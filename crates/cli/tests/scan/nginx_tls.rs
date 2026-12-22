use super::{cli, Fixture};
use ds_domain::{
    file_objects::history::Capture,
    formats::lineage::{FormatLineage, RecordedFormatSources},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const AT: &str = "2099-03-01T00:00:00Z";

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
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    output.stdout
}

fn samples(root: &Path) -> [PathBuf; 4] {
    fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    let [config, certificate, key, passphrases] =
        ["a-CANARY", "b certificate CANARY", "c-CANARY", "d-CANARY"].map(|name| root.join(name));
    fs::write(
        &config,
        br#"
        include not-selected-CANARY;
        http {
            server {
                ssl_certificate "b certificate CANARY";
                ssl_certificate_key c-CANARY;
                ssl_trusted_certificate ca-CANARY;
                ssl_client_certificate data:CANARY;
                ssl_crl ${CRL_CANARY}/revocations;
            }
            server {
                ssl_certificate "b certificate CANARY";
                ssl_password_file d-CANARY;
            }
        }
    "#,
    )
    .unwrap();
    let fixture = rcgen::generate_simple_self_signed(vec!["nginx-canary.invalid".into()]).unwrap();
    fs::write(&certificate, fixture.cert.der()).unwrap();
    fs::write(&key, b"-----BEGIN PRIVATE KEY-----\nSYNTHETIC-CANARY\n").unwrap();
    fs::write(&passphrases, b"SYNTHETIC-PASSPHRASE-CANARY\n").unwrap();
    [config, certificate, key, passphrases]
}

#[test]
fn nginx_session_ticket_key_declarations_keep_occurrences_and_block_order() {
    let fixture = Fixture::new();
    let configuration = fixture.0.join("conf-CANARY");
    let key = fixture.0.join("ticket CANARY");
    fs::write(
        &configuration,
        concat!(
            "stream { server { ssl_session_ticket_key 'ticket CANARY'; ",
            "ssl_session_ticket_key 'older-CANARY'; } ",
            "server { ssl_session_ticket_key 'ticket CANARY'; ",
            "ssl_session_ticket_key ${DIR_CANARY}/another; } }",
        ),
    )
    .unwrap();
    fs::write(&key, b"SYNTHETIC TICKET CANARY").unwrap();
    let config = configuration.to_str().unwrap();
    let sample = accepted(cli(&["synthetic-format-file", config, "--snapshot", AT]));
    let detection: Value = serde_json::from_slice(&sample).unwrap();
    assert_eq!(detection["samples"], json!([["nginx_tls_config", true]]));
    let bytes = accepted(pipe(
        &[
            "synthetic-nginx-tls-lineage",
            AT,
            "--base",
            fixture.0.to_str().unwrap(),
            config,
            "--",
            key.to_str().unwrap(),
        ],
        b"",
    ));
    let source: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        source["nginx_tls_files"]["declarations"],
        json!([
            {"scope":"server","block":2,"role":"session_ticket_key","file":{"status":"selected","occurrence":1}},
            {"scope":"server","block":2,"role":"session_ticket_key","file":{"status":"unselected"}},
            {"scope":"server","block":3,"role":"session_ticket_key","file":{"status":"selected","occurrence":1}},
            {"scope":"server","block":3,"role":"session_ticket_key","file":{"status":"deferred"}}
        ])
    );
    let lineage = FormatLineage::decode(&bytes).unwrap();
    assert_eq!(lineage.reference_count(), 2);
    let graph = lineage.graph().unwrap();
    assert!(["workload.3", "workload.4"].iter().all(|consumer| {
        graph
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.from_id == *consumer && edge.to_id == "sample.01")
    }));
    let mut previous = source.clone();
    previous["format"]["rule_version"] = json!(74);
    assert!(FormatLineage::decode(&serde_json::to_vec(&previous).unwrap()).is_none());
    let mut invalid_scope = source;
    for index in 0..2 {
        invalid_scope["nginx_tls_files"]["declarations"][index]["scope"] = json!("location");
    }
    assert!(FormatLineage::decode(&serde_json::to_vec(&invalid_scope).unwrap()).is_none());
}

#[test]
fn nginx_tls_detects_extensionless_configuration_and_exports_only_redacted_file_lineage() {
    let fixture = Fixture::new();
    let base = fixture.0.join("source");
    let paths = samples(&base);
    let [config, certificate, key, passphrases] =
        paths.each_ref().map(|path| path.to_str().unwrap());
    let detection: Value = serde_json::from_slice(&accepted(cli(&[
        "synthetic-format-file",
        config,
        "--snapshot",
        AT,
    ])))
    .unwrap();
    assert_eq!(detection["samples"], json!([["nginx_tls_config", true]]));
    assert_eq!(detection["rule_version"], ds_domain::formats::RULE_VERSION);

    let bytes = accepted(pipe(
        &[
            "synthetic-nginx-tls-lineage",
            AT,
            "--base",
            base.to_str().unwrap(),
            config,
            "--",
            certificate,
            key,
            passphrases,
        ],
        b"",
    ));
    let replay: Value = serde_json::from_slice(&accepted(pipe(
        &["from-format-lineage", "nginx-tls-coverage"],
        &bytes,
    )))
    .unwrap();
    assert_eq!(
        replay["result"]["nginx_tls_files"],
        json!({
            "has_includes":true,
            "declarations":[
                {"scope":"server","block":2,"role":"certificate","file":{"status":"selected","occurrence":1}},
                {"scope":"server","block":2,"role":"private_key","file":{"status":"selected","occurrence":2}},
                {"scope":"server","block":2,"role":"trusted_ca","file":{"status":"unselected"}},
                {"scope":"server","block":2,"role":"client_ca","file":{"status":"deferred"}},
                {"scope":"server","block":2,"role":"revocation_list","file":{"status":"deferred"}},
                {"scope":"server","block":3,"role":"certificate","file":{"status":"selected","occurrence":1}},
                {"scope":"server","block":3,"role":"key_passphrase_file","file":{"status":"selected","occurrence":3}}
            ]
        })
    );
    let lineage = FormatLineage::decode(&bytes).unwrap();
    assert_eq!(lineage.reference_count(), 4);
    for (sample, expected) in [
        ("sample.01", &["workload.3", "workload.4"][..]),
        ("sample.02", &["workload.3"][..]),
        ("sample.03", &["workload.4"][..]),
    ] {
        let impact: Value = serde_json::from_slice(&accepted(pipe(
            &["from-format-lineage", "impact", sample],
            &bytes,
        )))
        .unwrap();
        let workloads: std::collections::BTreeSet<_> = impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| {
                entry["id"]
                    .as_str()
                    .filter(|id| id.starts_with("workload."))
            })
            .collect();
        assert_eq!(workloads, expected.iter().copied().collect());
    }
    let mut old: Value = serde_json::from_slice(&bytes).unwrap();
    old["format"]["rule_version"] = json!(45);
    assert!(FormatLineage::decode(&serde_json::to_vec(&old).unwrap()).is_none());

    let recorded = lineage
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: 17,
                completed_at: AT.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 7,
            },
            ordinals: vec![6, 3, 5, 1],
        })
        .unwrap();
    let encoded = recorded.encode().unwrap();
    assert_eq!(FormatLineage::decode_stored(&encoded), Some(recorded));
    let wire: Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(wire["schema_version"], 44);
    let mut invalid = wire.clone();
    invalid["nginx_tls_files"]["declarations"][0]["file"]["occurrence"] = json!(0);
    assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    let mut misbound = wire;
    misbound["nginx_tls_files"]["declarations"][1]["block"] = json!(3);
    assert!(FormatLineage::decode(&serde_json::to_vec(&misbound).unwrap()).is_none());
}

#[test]
fn nginx_tls_recorded_lineage_replays_without_reopening_the_configuration() {
    let fixture = Fixture::new();
    let base = fixture.0.join("source");
    let paths = samples(&base);
    let [config, certificate, key, passphrases] =
        paths.each_ref().map(|path| path.to_str().unwrap());
    let padding = b"# synthetic padding CANARY\n".repeat(400);
    let proxy = br#"
        server {
            location /backend {
                proxy_ssl_certificate "b certificate CANARY";
                proxy_ssl_certificate_key c-CANARY;
                proxy_ssl_trusted_certificate ca-CANARY;
                proxy_ssl_crl ${CRL_CANARY}/revocations;
                proxy_ssl_password_file d-CANARY;
            }
        }
    "#;
    fs::write(config, [padding.as_slice(), proxy].concat()).unwrap();
    fs::write(base.join("z-unrelated-CANARY"), b"unrelated synthetic file").unwrap();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    let saved = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let base = base.to_str().unwrap();
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &saved,
        &["scan", base],
    ]
    .concat()));
    let observe = [
        &["observe-occurrence-nginx-tls-lineage"][..],
        &saved,
        &[
            "scan",
            AT,
            "--base",
            base,
            "--",
            "occ.00000",
            config,
            "occ.00001",
            certificate,
            "occ.00002",
            key,
            "occ.00003",
            passphrases,
        ],
    ]
    .concat();
    let bytes = accepted(cli(&observe));
    let lineage = FormatLineage::decode_stored(bytes.strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(lineage.recorded_sources().unwrap().ordinals, [0, 1, 2, 3]);
    let typed: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        typed["nginx_tls_files"]["declarations"],
        json!([
            {"scope":"location","block":2,"role":"proxy_certificate","file":{"status":"selected","occurrence":1}},
            {"scope":"location","block":2,"role":"proxy_private_key","file":{"status":"selected","occurrence":2}},
            {"scope":"location","block":2,"role":"proxy_trusted_ca","file":{"status":"unselected"}},
            {"scope":"location","block":2,"role":"proxy_revocation_list","file":{"status":"deferred"}},
            {"scope":"location","block":2,"role":"proxy_key_passphrase_file","file":{"status":"selected","occurrence":3}}
        ])
    );
    let mut previous_rule = typed;
    previous_rule["format"]["rule_version"] = json!(67);
    assert!(FormatLineage::decode(&serde_json::to_vec(&previous_rule).unwrap()).is_none());
    let format = accepted(pipe(&["from-format-lineage", "snapshot"], &bytes));
    accepted(pipe(
        &[&["put-format"][..], &saved, &["report"]].concat(),
        &format,
    ));
    accepted(pipe(
        &[&["put-format-lineage"][..], &saved, &["report"]].concat(),
        &bytes,
    ));
    fs::rename(config, fixture.0.join("moved-config")).unwrap();
    assert_eq!(cli(&observe).status.code(), Some(1));
    let reopened = accepted(pipe(
        &[&["get-format-lineage"][..], &saved, &["report"]].concat(),
        b"",
    ));
    assert_eq!(FormatLineage::decode(&reopened), Some(lineage));
    let impact: Value = serde_json::from_slice(&accepted(pipe(
        &["from-format-lineage", "impact", "sample.01"],
        &reopened,
    )))
    .unwrap();
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "workload.3"));

    let ns = ds_domain::graph::timestamp(AT)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let declarations = json!([
        {"workload":17,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":31,"occurrence":1,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":43,"occurrence":2,"observed_ns":ns+60_000_000_000_i64,"valid_from_ns":ns},
        {"workload":99,"occurrence":4,"observed_ns":ns,"valid_from_ns":ns}
    ]);
    let references = accepted(pipe(
        &[&["lineage-snapshot"][..], &saved, &["scan"]].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    ));
    accepted(pipe(
        &[&["put-lineage-with-receipt"][..], &saved, &["scan"]].concat(),
        &references,
    ));
    let review_args = [
        &["review-nginx-proxy-tls-workloads"][..],
        &saved,
        &["report"],
    ]
    .concat();
    let request = br#"{"schema_version":1}"#;
    let portable = accepted(pipe(
        &[review_args.as_slice(), &["--snapshot"]].concat(),
        request,
    ));
    let direct = accepted(pipe(&review_args, request));
    let replayed = accepted(pipe(&["from-nginx-proxy-tls-workload-review"], &portable));
    let result: Value = serde_json::from_slice(&replayed).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&direct).unwrap(), result);
    let report = &result["result"];
    assert_eq!(
        report["reference_coverage"],
        json!({"receipt":1,"declared":4})
    );
    assert_eq!(
        report["files"][1]["settings"][0]["role"],
        "proxy_certificate"
    );
    assert_eq!(
        report["files"][1]["declarations"]["active"][0]["workload"],
        31
    );
    assert_eq!(report["files"][2]["declared_after_known_at"], 1);
    assert_eq!(report["unresolved"].as_array().unwrap().len(), 2);
    let impact: Value = serde_json::from_slice(&accepted(pipe(
        &[
            "from-nginx-proxy-tls-workload-review",
            "impact",
            "sample.01",
        ],
        &portable,
    )))
    .unwrap();
    for consumer in ["workload.consumer.17", "workload.consumer.31", "workload.3"] {
        assert!(impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == consumer));
    }
    let pinned: Value = serde_json::from_slice(&accepted(pipe(
        &review_args,
        br#"{"schema_version":1,"references_through":0}"#,
    )))
    .unwrap();
    assert_eq!(
        pinned["result"]["reference_coverage"]["receipt"],
        Value::Null
    );
    assert_eq!(
        pinned["result"]["files"][1]["declarations"]["active"],
        json!([])
    );
}
