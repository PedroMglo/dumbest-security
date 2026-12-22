use super::{cli, Fixture};
use ds_domain::formats::{lineage::FormatLineage, MAX_APACHE_TLS_CONFIG_BYTES};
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
    let text = std::str::from_utf8(&output.stdout).unwrap();
    for marker in [
        "CANARY",
        "BEGIN PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "pkcs11:",
    ] {
        assert!(!text.contains(marker));
    }
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
}

#[test]
fn apache_tls_preserves_scoped_file_roles_and_recorded_impact() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for dir in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let config = source.join("a-CANARY");
    let cert = source.join("b certificate CANARY");
    let key = source.join("c-CANARY");
    let include = source.join("d-CANARY");
    let proxy = br#"
<VirtualHost *:443>
    SSLProxyEngine on
    SSLProxyCACertificateFile "b certificate CANARY"
    <Proxy "https://synthetic.invalid/">
        sslproxymachinecertificatefile c-CANARY
        SSLProxyMachineCertificateChainFile missing-chain-CANARY
        SSLProxyCARevocationFile "${SSL_ROOT_CANARY}/proxy-revocations"
    </Proxy>
</VirtualHost>
"#;
    let text = format!(
        r#"
IncludeOptional "d-CANARY"
SSLCACertificateFile ""
<VirtualHost *:443>
    sslcertificatefile "b certificate CANARY"
    SSLCertificateKeyFile "{}"
    SSLCertificateChainFile "b certificate CANARY"
    <IfModule mod_ssl.c>
        SSLCertificateKeyFile "pkcs11:object=TOKEN-CANARY"
        SSLCARevocationFile "${{SSL_ROOT_CANARY}}/unselected"
    </IfModule>
</VirtualHost>
SSLCACertificateFile "missing-CANARY"
"#,
        key.display(),
    );
    fs::write(&config, proxy).unwrap();
    let certificate =
        rcgen::generate_simple_self_signed(vec!["apache-canary.invalid".into()]).unwrap();
    fs::write(&cert, certificate.cert.der()).unwrap();
    fs::write(&key, "-----BEGIN PRIVATE KEY-----\nSYNTHETIC-CANARY\n").unwrap();
    fs::write(&include, "SSLCertificateFile include-CANARY").unwrap();
    let saved = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let [base, config, cert, key] =
        [&source, &config, &cert, &key].map(|path| path.to_str().unwrap());
    let detected: Value = serde_json::from_slice(&accepted(cli(&[
        "synthetic-format-file",
        config,
        "--snapshot",
        AT,
    ])))
    .unwrap();
    assert_eq!(detected["samples"], json!([["apache_tls_config", true]]));
    assert_eq!(detected["rule_version"], ds_domain::formats::RULE_VERSION);

    let mut extended = b"#".to_vec();
    extended.resize(
        MAX_APACHE_TLS_CONFIG_BYTES - text.len() - proxy.len() - 1,
        b' ',
    );
    extended.push(b'\n');
    extended.extend_from_slice(text.as_bytes());
    extended.extend_from_slice(proxy);
    fs::write(config, extended).unwrap();
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &saved,
        &["scan", base],
    ]
    .concat()));
    let observe = [
        &["observe-occurrence-apache-tls-lineage"][..],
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
            cert,
            "occ.00002",
            key,
        ],
    ]
    .concat();
    let bytes = accepted(cli(&observe));
    let lineage = FormatLineage::decode_stored(bytes.strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(lineage.reference_count(), 2);
    assert_eq!(lineage.recorded_sources().unwrap().ordinals, [0, 1, 2]);
    let report: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "apache-tls-coverage"],
        &bytes,
    )))
    .unwrap();
    assert_eq!(
        report["result"]["apache_tls_files"],
        json!({"has_includes":true,"declarations":[
            {"scope":"global","role":"client_ca","file":{"status":"empty"}},
            {"scope":"virtual_host","role":"certificate","file":{"status":"selected","occurrence":1}},
            {"scope":"virtual_host","role":"private_key","file":{"status":"selected","occurrence":2}},
            {"scope":"virtual_host","role":"certificate_chain","file":{"status":"selected","occurrence":1}},
            {"scope":"conditional","role":"private_key","file":{"status":"deferred"}},
            {"scope":"conditional","role":"revocation_list","file":{"status":"deferred"}},
            {"scope":"global","role":"client_ca","file":{"status":"unselected"}},
            {"scope":"virtual_host","role":"proxy_trusted_ca","file":{"status":"selected","occurrence":1}},
            {"scope":"other","role":"proxy_machine_certificate","file":{"status":"selected","occurrence":2}},
            {"scope":"other","role":"proxy_machine_certificate_chain","file":{"status":"unselected"}},
            {"scope":"other","role":"proxy_revocation_list","file":{"status":"deferred"}}
        ]})
    );
    for sample in ["sample.01", "sample.02"] {
        let impact: Value = serde_json::from_slice(&accepted(replay(
            &["from-format-lineage", "impact", sample],
            &bytes,
        )))
        .unwrap();
        assert!(impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == "workload.1"));
    }
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["schema_version"], 40);
    let mut invalid = wire.clone();
    invalid["apache_tls_files"]["declarations"][1]["file"]["path"] = json!("CANARY");
    let mut rebound = wire.clone();
    rebound["apache_tls_files"]["declarations"][1]["file"]["occurrence"] = json!(0);
    let mut previous_rule = wire.clone();
    previous_rule["format"]["rule_version"] = json!(68);
    let mut old = wire;
    old["format"]["rule_version"] = json!(43);
    for invalid in [invalid, rebound, old, previous_rule.clone()] {
        assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }
    previous_rule["apache_tls_files"]["declarations"]
        .as_array_mut()
        .unwrap()
        .truncate(7);
    assert!(FormatLineage::decode(&serde_json::to_vec(&previous_rule).unwrap()).is_some());

    let snapshot = accepted(replay(&["from-format-lineage", "snapshot"], &bytes));
    accepted(replay(
        &[&["put-format"][..], &saved, &["report"]].concat(),
        &snapshot,
    ));
    accepted(replay(
        &[&["put-format-lineage"][..], &saved, &["report"]].concat(),
        &bytes,
    ));
    fs::write(cert, "changed synthetic fixture").unwrap();
    refused(cli(&observe));
    let reopened = accepted(cli(
        &[&["get-format-lineage"][..], &saved, &["report"]].concat()
    ));
    assert_eq!(FormatLineage::decode(&reopened), Some(lineage));
}
