use super::{cli, Fixture};
use ds_domain::formats::{lineage::FormatLineage, MAX_FORMAT_INPUT_BYTES};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const AT: &str = "2099-03-01T00:00:00Z";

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
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
}

#[test]
fn postgres_tls_fragment_preserves_roles_and_references_without_expanding_includes() {
    let fixture = Fixture::new();
    let config = fixture.0.join("config-CANARY");
    let cert = fixture.0.join("cert # CANARY");
    let unused = fixture.0.join("unselected-CANARY");
    fs::write(&cert, "synthetic canary certificate substitute").unwrap();
    fs::write(&unused, "ssl_ca_file = 'cert # CANARY'").unwrap();
    let source = r#"
# ssl_key_file = 'commented-CANARY'
ssl OFF
ssl = 'on' # local override
ssl_cert_file = 'superseded-CANARY'
SSL_CERT_FILE = 'cert # CANARY' # comment
ssl_key_file 'key''CANARY'
ssl_ca_file = ''
ssl_crl_file = 'unselected-CANARY'
include_if_exists 'unselected-CANARY'
custom.setting = 'value with an escaped quote: \' and a # CANARY'
"#;
    fs::write(&config, source).unwrap();
    let config = config.to_str().unwrap();
    let cert = cert.to_str().unwrap();
    let base = fixture.0.to_str().unwrap();
    let detected: Value = serde_json::from_slice(&accepted(cli(&[
        "synthetic-format-file",
        config,
        "--snapshot",
        AT,
    ])))
    .unwrap();
    assert_eq!(detected["samples"], json!([["postgres_tls_config", true]]));
    let args = [
        "synthetic-postgres-tls-lineage",
        AT,
        "--base",
        base,
        config,
        "--",
        cert,
    ];
    let bytes = accepted(cli(&args));
    let report: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "postgres-tls-coverage"],
        &bytes,
    )))
    .unwrap();
    assert_eq!(report["result"]["matched_references"], 1);
    assert_eq!(
        report["result"]["postgres_tls_files"],
        json!({
            "tls": "enabled",
            "has_includes": true,
            "settings": [
                {"role":"certificate","file":{"status":"selected","occurrence":1}},
                {"role":"private_key","file":{"status":"deferred"}},
                {"role":"client_ca","file":{"status":"empty"}},
                {"role":"revocation_list","file":{"status":"unselected"}}
            ]
        })
    );
    let impact: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "impact", "sample.01"],
        &bytes,
    )))
    .unwrap();
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| { entry["id"] == "workload.1" }));

    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["schema_version"], 31);
    let mut downgraded = wire.clone();
    downgraded["format"]["rule_version"] = json!(38);
    let mut forged = wire.clone();
    forged["postgres_tls_files"]["settings"][0]["file"]["path"] = json!("CANARY");
    let mut wrong_role = wire.clone();
    wrong_role["postgres_tls_files"]["settings"][1]["role"] = json!("certificate");
    let mut rebound = wire;
    rebound["postgres_tls_files"]["settings"][0]["file"]["occurrence"] = json!(0);
    for bad in [downgraded, forged, wrong_role, rebound] {
        refused(replay(
            &["from-format-lineage", "postgres-tls-coverage"],
            &serde_json::to_vec(&bad).unwrap(),
        ));
    }

    let without_base = accepted(cli(&[
        "synthetic-postgres-tls-lineage",
        AT,
        config,
        "--",
        cert,
    ]));
    let unbound: Value = serde_json::from_slice(&without_base).unwrap();
    assert_eq!(
        unbound["postgres_tls_files"]["settings"][0]["file"]["status"],
        "deferred"
    );
    fs::write(
        config,
        format!("unrelated = 'unterminated CANARY\n{source}"),
    )
    .unwrap();
    refused(cli(&args));
}

#[test]
fn recorded_postgres_tls_configuration_accepts_a_full_size_fragment_and_keeps_source_positions() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("fixtures");
    for dir in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let config = source.join("a-CANARY");
    let cert = source.join("b-CANARY");
    let text = format!(
        "{}\nssl = off\nssl_cert_file = 'b-CANARY'\nssl_key_file = 'b-CANARY'\n",
        "# generated template padding\n".repeat(1100)
    );
    assert!(text.len() > MAX_FORMAT_INPUT_BYTES);
    fs::write(&config, text).unwrap();
    fs::write(&cert, "synthetic file").unwrap();

    let saved = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let root = source.to_str().unwrap();
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &saved,
        &["scan", root],
    ]
    .concat()));
    let observe = [
        &["observe-occurrence-postgres-tls-lineage"][..],
        &saved,
        &[
            "scan",
            AT,
            "--base",
            root,
            "--",
            "occ.00000",
            config.to_str().unwrap(),
            "occ.00001",
            cert.to_str().unwrap(),
        ],
    ]
    .concat();
    let bytes = accepted(cli(&observe));
    let lineage = FormatLineage::decode_stored(bytes.strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(lineage.recorded_sources().unwrap().ordinals, [0, 1]);
    assert_eq!(lineage.reference_count(), 1);
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["schema_version"], 32);
    assert_eq!(report["postgres_tls_files"]["tls"], "disabled");
    assert_eq!(
        report["postgres_tls_files"]["settings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let snapshots = accepted(replay(&["from-format-lineage", "snapshot"], &bytes));
    accepted(replay(
        &[&["put-format"][..], &saved, &["report"]].concat(),
        &snapshots,
    ));
    accepted(replay(
        &[&["put-format-lineage"][..], &saved, &["report"]].concat(),
        &bytes,
    ));
    fs::write(&cert, "modified synthetic file").unwrap();
    refused(cli(&observe));
    let reopened = accepted(cli(
        &[&["get-format-lineage"][..], &saved, &["report"]].concat()
    ));
    assert_eq!(FormatLineage::decode(&reopened).unwrap(), lineage);
}
