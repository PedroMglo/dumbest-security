#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]

use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PublicKeyData,
    RevocationReason, RevokedCertParams, SanType,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const NAME: &str = "synthetic-server-canary.invalid";
const RECORDED_URI: &str = "spiffe://synthetic-client-canary.invalid/workload/fixture";
const AT: &str = "2026-03-01T00:00:00Z";
const CLI: &str = env!("CARGO_BIN_EXE_dumbest-security");

// PBES2 with PBKDF2 and AES-256-CBC identifiers and dummy ciphertext.
const ENCRYPTED_KEY: &[u8] = b"\x30\x5d\x30\x49\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d\
    \x30\x3c\x30\x1b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c\
    \x30\x0e\x04\x08saltfake\x02\x02\x08\x00\
    \x30\x1d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a\
    \x04\x10synthetic-ivfake\x04\x10encrypted-canary";

fn bundle() -> (Vec<u8>, Vec<u8>) {
    bundle_at([(2026, 2, 28), (2026, 3, 2), (2026, 2, 27)], None)
}

fn bundle_at(
    [issued, next, revoked]: [(i32, u8, u8); 3],
    client_uri: Option<&str>,
) -> (Vec<u8>, Vec<u8>) {
    let mut root = CertificateParams::default();
    root.distinguished_name
        .push(DnType::CommonName, "synthetic-root-canary");
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root_key = KeyPair::generate().unwrap();
    let root_cert = root.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(root, root_key);
    let mut leaf = CertificateParams::new(vec![NAME.into()]).unwrap();
    leaf.serial_number = Some(29u64.into());
    if let Some(uri) = client_uri {
        leaf.subject_alt_names
            .push(SanType::URI(uri.try_into().unwrap()));
        leaf.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
    }
    let leaf_cert = leaf
        .signed_by(&KeyPair::generate().unwrap(), &issuer)
        .unwrap();
    let pem = pem_bundle(&[&leaf_cert, &root_cert]);
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(issued.0, issued.1, issued.2),
        next_update: date_time_ymd(next.0, next.1, next.2),
        crl_number: 1u64.into(),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: 29u64.into(),
            revocation_time: date_time_ymd(revoked.0, revoked.1, revoked.2),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .unwrap()
    .der()
    .to_vec();
    (pem, crl)
}

fn pem_bundle(certificates: &[&rcgen::Certificate]) -> Vec<u8> {
    let mut pem = Vec::new();
    for certificate in certificates {
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        for line in data_encoding::BASE64
            .encode(certificate.der())
            .as_bytes()
            .chunks(64)
        {
            pem.extend_from_slice(line);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    pem
}

fn encode_pem(label: &str, der: &[u8], newline: &str) -> String {
    let mut pem = format!("-----BEGIN {label}-----{newline}");
    let encoded = data_encoding::BASE64.encode(der);
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push_str(newline);
    }
    pem.push_str(&format!("-----END {label}-----{newline}"));
    pem
}

fn format_tree(prefix: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tree = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("{prefix}-{}-{nonce}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&tree).unwrap();
    tree
}

fn run(query: &[&str], header: Value, bundle: &[u8]) -> Output {
    let mut input = serde_json::to_vec(&header).unwrap();
    input.push(b'\n');
    input.extend_from_slice(bundle);
    let mut args = vec!["synthetic-pki-verify", AT];
    args.extend_from_slice(query);
    pipe(&args, &input)
}

fn pipe(args: &[&str], input: &[u8]) -> Output {
    let mut process = Command::new(CLI)
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process.stdin.take().unwrap().write_all(input).unwrap();
    let out = process.wait_with_output().unwrap();
    for bytes in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains("canary"));
    }
    out
}

fn verified_output(output: Output) -> Value {
    assert!(output.status.success() && output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"{\"error\":\"query_failed\"}\n");
}

fn refused_selection(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"{\"error\":\"verified_format_refused\"}\n");
}

#[test]
fn tls_certificate_reviews_bind_the_first_server_certificate_in_the_same_scan() {
    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("ds-pki-postgres-{}", std::process::id()));
    let db = root.join("catalog");
    let keys = root.join("keys");
    let source = root.join("source");
    for path in [&root, &db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (db, keys, base) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        source.to_str().unwrap(),
    );
    let scope = [db, keys, "domain.synthetic"];
    assert!(pipe(&["init-key", keys], b"").status.success());

    let (pem, crl) = bundle_at(
        [(2099, 6, 2), (2099, 6, 4), (2099, 6, 1)],
        Some(RECORDED_URI),
    );
    let (leaf, ca) = std::str::from_utf8(&pem)
        .unwrap()
        .split_once("-----END CERTIFICATE-----\n")
        .unwrap();
    let reversed = format!("{ca}{leaf}-----END CERTIFICATE-----\n");
    let annotated = format!(
        "# synthetic-leaf-canary\r\n{leaf}-----END CERTIFICATE-----\n# synthetic-root-canary\n{ca}"
    );
    let paths = [
        ("a-canary", b"ssl = on\nssl_cert_file = 'b-canary'" as &[u8]),
        ("b-canary", annotated.as_bytes()),
        ("c-canary", &pem),
        ("d-canary", reversed.as_bytes()),
        ("e-canary", b"ssl = on\nssl_cert_file = 'd-canary'"),
        (
            "f-canary",
            b"[first-canary]\nsslcert=b-canary\n[copy-canary]\nsslcert=c-canary\n[reversed-canary]\nsslcert=d-canary\n[second-canary]\nsslcert=b-canary\n",
        ),
        ("g-canary", &crl),
        (
            "h-canary",
            b"<VirtualHost *:443>\nSSLCertificateFile b-canary\nSSLCertificateKeyFile c-canary\n</VirtualHost>\n<IfModule mod_ssl.c>\nSSLCertificateFile c-canary\nSSLCertificateFile d-canary\n</IfModule>\n",
        ),
    ]
    .map(|(name, bytes)| {
        let path = source.join(name);
        fs::write(&path, bytes).unwrap();
        path.into_os_string().into_string().unwrap()
    });
    for run in ["capture", "independent"] {
        verified_output(pipe(
            &[
                &["scan", "--summary", "--record-move-evidence", "--save"][..],
                &scope,
                &[run, base],
            ]
            .concat(),
            b"",
        ));
    }
    let at = "2099-06-03T00:00:00Z";
    let config_at = "2099-06-02T00:00:00Z";
    for (name, config, cert) in [
        (
            "configuration",
            ["occ.00000", paths[0].as_str()],
            ["occ.00001", paths[1].as_str()],
        ),
        (
            "reversed-config",
            ["occ.00004", paths[4].as_str()],
            ["occ.00003", paths[3].as_str()],
        ),
    ] {
        let output = pipe(
            &[
                &["observe-occurrence-postgres-tls-lineage"][..],
                &scope,
                &["capture", config_at, "--base", base, "--"],
                &config,
                &cert,
            ]
            .concat(),
            b"",
        );
        assert!(output.status.success());
        let format = pipe(&["from-format-lineage", "snapshot"], &output.stdout);
        assert!(format.status.success());
        verified_output(pipe(
            &[&["put-format"][..], &scope, &[name]].concat(),
            &format.stdout,
        ));
        verified_output(pipe(
            &[&["put-format-lineage"][..], &scope, &[name]].concat(),
            &output.stdout,
        ));
    }
    let services = pipe(
        &[
            &["observe-occurrence-postgres-service-lineage"][..],
            &scope,
            &[
                "capture",
                config_at,
                "--base",
                base,
                "--",
                "occ.00005",
                &paths[5],
                "occ.00001",
                &paths[1],
                "occ.00002",
                &paths[2],
                "occ.00003",
                &paths[3],
            ],
        ]
        .concat(),
        b"",
    );
    assert!(services.status.success(), "{services:?}");
    let format = pipe(&["from-format-lineage", "snapshot"], &services.stdout);
    verified_output(pipe(
        &[&["put-format"][..], &scope, &["client-services"]].concat(),
        &format.stdout,
    ));
    verified_output(pipe(
        &[&["put-format-lineage"][..], &scope, &["client-services"]].concat(),
        &services.stdout,
    ));
    let apache = pipe(
        &[
            &["observe-occurrence-apache-tls-lineage"][..],
            &scope,
            &[
                "capture",
                config_at,
                "--base",
                base,
                "--",
                "occ.00007",
                &paths[7],
                "occ.00001",
                &paths[1],
                "occ.00002",
                &paths[2],
                "occ.00003",
                &paths[3],
            ],
        ]
        .concat(),
        b"",
    );
    assert!(apache.status.success(), "{apache:?}");
    let format = pipe(&["from-format-lineage", "snapshot"], &apache.stdout);
    verified_output(pipe(
        &[&["put-format"][..], &scope, &["apache"]].concat(),
        &format.stdout,
    ));
    verified_output(pipe(
        &[&["put-format-lineage"][..], &scope, &["apache"]].concat(),
        &apache.stdout,
    ));

    let server = format!(
        "{}\n",
        json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME})
    );
    let client = format!(
        "{}\n",
        json!({"schema_version":3,"leaf":0,"anchors":[1],"client_uri":RECORDED_URI})
    );
    for (report, run, first, inputs, policy) in [
        (
            "server-proof",
            "capture",
            "occ.00001",
            paths[1].as_str(),
            server.as_str(),
        ),
        (
            "copied-leaf",
            "capture",
            "occ.00002",
            paths[2].as_str(),
            server.as_str(),
        ),
        (
            "wrong-capture",
            "independent",
            "occ.00001",
            paths[1].as_str(),
            server.as_str(),
        ),
        (
            "client-proof",
            "capture",
            "occ.00001",
            paths[1].as_str(),
            client.as_str(),
        ),
        (
            "client-copy",
            "capture",
            "occ.00002",
            paths[2].as_str(),
            client.as_str(),
        ),
        (
            "client-wrong-capture",
            "independent",
            "occ.00001",
            paths[1].as_str(),
            client.as_str(),
        ),
    ] {
        let output = pipe(
            &[
                &["verify-occurrence-certificates"][..],
                &scope,
                &[
                    run,
                    at,
                    "snapshot",
                    "--",
                    first,
                    inputs,
                    "occ.00003",
                    &paths[3],
                ],
            ]
            .concat(),
            policy.as_bytes(),
        );
        assert!(output.status.success(), "{output:?}");
        verified_output(pipe(
            &[&["put-x509"][..], &scope, &[report]].concat(),
            &output.stdout,
        ));
    }
    for (name, policy, selected) in [
        (
            "server-reversed",
            json!({"schema_version":1,"leaf":1,"anchors":[0],"server_name":NAME}),
            vec!["occ.00003", paths[3].as_str()],
        ),
        (
            "client-reversed",
            json!({"schema_version":3,"leaf":1,"anchors":[0],"client_uri":RECORDED_URI}),
            vec!["occ.00003", paths[3].as_str()],
        ),
        (
            "client-revoked",
            json!({"schema_version":6,"leaf":0,"anchors":[1],"client_uri":RECORDED_URI}),
            vec![
                "occ.00001",
                paths[1].as_str(),
                "--",
                "occ.00006",
                paths[6].as_str(),
            ],
        ),
        (
            "client-both-files",
            json!({"schema_version":3,"leaf":0,"anchors":[1],"client_uri":RECORDED_URI}),
            vec![
                "occ.00001",
                paths[1].as_str(),
                "occ.00002",
                paths[2].as_str(),
            ],
        ),
    ] {
        let output = pipe(
            &[
                &["verify-occurrence-certificates"][..],
                &scope,
                &["capture", at, "snapshot", "--"],
                &selected,
            ]
            .concat(),
            format!("{policy}\n").as_bytes(),
        );
        assert!(output.status.success(), "{output:?}");
        verified_output(pipe(
            &[&["put-x509"][..], &scope, &[name]].concat(),
            &output.stdout,
        ));
    }

    let review = |configuration, proof, mode| {
        pipe(
            &[
                &["review-postgres-tls-certificates"][..],
                &scope,
                &[configuration, proof, mode],
            ]
            .concat(),
            b"",
        )
    };
    let direct = verified_output(review("configuration", "server-proof", "report"));
    let snapshot = review("configuration", "server-proof", "snapshot");
    assert!(snapshot.status.success());
    let replay = "from-postgres-tls-certificate-review";
    assert_eq!(verified_output(pipe(&[replay], &snapshot.stdout)), direct);
    assert_eq!(direct["result"]["configuration_ordinal"], 0);
    assert_eq!(direct["result"]["certificate_ordinal"], 1);
    assert_eq!(direct["result"]["leaf_version"], "version.0");
    assert_eq!(direct["result"]["verified_path"]["path"], json!([0, 1]));
    for (time, reached) in [(config_at, false), (at, true)] {
        let impact = verified_output(pipe(
            &[
                replay,
                "impact",
                "version.0",
                "--as-of",
                time,
                "--known-at",
                at,
            ],
            &snapshot.stdout,
        ));
        let nodes = impact["result"]["reached"].as_array().unwrap();
        assert_eq!(
            nodes.iter().any(|entry| entry["id"] == "workload.postgres"),
            reached
        );
        assert!(!nodes.iter().any(|entry| entry["id"] == "file.1.occ.00003"));
    }
    for (configuration, proof) in [
        ("configuration", "copied-leaf"),
        ("configuration", "client-proof"),
        ("configuration", "wrong-capture"),
        ("reversed-config", "server-proof"),
        ("client-services", "server-proof"),
        ("client-services", "client-wrong-capture"),
        ("client-services", "client-reversed"),
    ] {
        refused_selection(review(configuration, proof, "snapshot"));
    }
    let review_apache = |proof, declaration, mode| {
        pipe(
            &[
                &["review-apache-tls-certificate"][..],
                &scope,
                &["apache", proof, declaration, mode],
            ]
            .concat(),
            b"",
        )
    };
    let apache_replay = "from-apache-tls-certificate-review";
    for (proof, declaration, ordinal, scope_label) in [
        ("server-proof", "1", 1, "virtual_host"),
        ("copied-leaf", "3", 2, "conditional"),
    ] {
        let apache = review_apache(proof, declaration, "snapshot");
        let direct = verified_output(review_apache(proof, declaration, "report"));
        assert_eq!(
            verified_output(pipe(&[apache_replay], &apache.stdout)),
            direct
        );
        assert_eq!(
            direct["result"]["declaration"],
            declaration.parse::<u16>().unwrap()
        );
        assert_eq!(direct["result"]["scope"], scope_label);
        assert_eq!(direct["result"]["configuration_ordinal"], 7);
        assert_eq!(direct["result"]["certificate_ordinal"], ordinal);
        assert_eq!(direct["result"]["leaf_version"], "version.0");
        for (time, reached) in [(config_at, false), (at, true)] {
            let impact = verified_output(pipe(
                &[
                    apache_replay,
                    "impact",
                    "version.0",
                    "--as-of",
                    time,
                    "--known-at",
                    at,
                ],
                &apache.stdout,
            ));
            assert_eq!(
                impact["result"]["reached"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["id"] == "workload.apache"),
                reached
            );
        }
        let mut wrong_declaration = verified_output(apache);
        wrong_declaration["declaration"] = json!(2);
        refused(pipe(
            &[apache_replay],
            &serde_json::to_vec(&wrong_declaration).unwrap(),
        ));
    }
    for (proof, declaration) in [
        ("copied-leaf", "1"),
        ("server-proof", "2"),
        ("server-reversed", "4"),
        ("client-proof", "1"),
        ("wrong-capture", "1"),
        ("server-proof", "0"),
        ("server-proof", "129"),
    ] {
        refused_selection(review_apache(proof, declaration, "snapshot"));
    }
    for (proof, expected_profiles, target) in [
        ("client-proof", &[1, 4][..], "version.0"),
        ("client-copy", &[2][..], "version.0"),
        ("client-both-files", &[1, 2, 4][..], "version.0"),
        ("client-revoked", &[1, 4][..], "file.1.occ.00006"),
    ] {
        let snapshot = review("client-services", proof, "snapshot");
        let document = verified_output(snapshot.clone());
        assert_eq!(document["schema_version"], 2);
        let direct = verified_output(review("client-services", proof, "report"));
        assert_eq!(verified_output(pipe(&[replay], &snapshot.stdout)), direct);
        assert_eq!(direct["result"]["configuration_ordinal"], 5);
        assert_eq!(
            direct["result"]["profiles"]
                .as_array()
                .unwrap()
                .iter()
                .map(|profile| profile["profile"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            expected_profiles
        );
        if proof == "client-revoked" {
            assert!(direct["result"].get("verified_path").is_none());
            assert_eq!(direct["result"]["recorded_crl_files"], json!([6]));
            assert_eq!(
                direct["result"]["revocation_evidence"]["usage"],
                "tls_client_uri"
            );
        } else {
            assert_eq!(direct["result"]["verified_path"]["usage"], "tls_client_uri");
        }
        let impact = verified_output(pipe(&[replay, "impact", target], &snapshot.stdout));
        let workloads = impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str())
            .filter_map(|id| id.strip_prefix("workload."))
            .map(|id| id.parse::<u64>().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(workloads, expected_profiles);
        let before = verified_output(pipe(
            &[
                replay,
                "impact",
                "version.0",
                "--as-of",
                config_at,
                "--known-at",
                at,
            ],
            &snapshot.stdout,
        ));
        assert!(before["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| !row["id"].as_str().unwrap().starts_with("workload.")));
        let mut bad = document;
        bad["schema_version"] = json!(1);
        refused(pipe(&[replay], &serde_json::to_vec(&bad).unwrap()));
    }
    let mut invalid = verified_output(snapshot.clone());
    invalid["schema_version"] = json!(2);
    refused(pipe(&[replay], &serde_json::to_vec(&invalid).unwrap()));
    let mut invalid = verified_output(snapshot.clone());
    invalid["proof"]["recorded_sources"]["capture"]["sequence"] = json!(3);
    refused(pipe(&[replay], &serde_json::to_vec(&invalid).unwrap()));
    let mut invalid = verified_output(snapshot);
    invalid["configuration"]["path"] = json!("private-canary");
    refused(pipe(&[replay], &serde_json::to_vec(&invalid).unwrap()));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn nginx_key_file_history_checks_exact_declarations_in_the_archived_blocks() {
    use std::time::{Duration, UNIX_EPOCH};

    let root = format_tree("tls-key-file-history");
    let db = root.join("catalog");
    let keys = root.join("keys");
    let files = root.join("sources");
    for path in [&db, &keys, &files] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let scope = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let command =
        |name, args: &[&str], input: &[u8]| pipe(&[&[name][..], &scope, args].concat(), input);
    assert!(pipe(&["init-key", scope[1]], b"").status.success());

    let [configuration, certificate, key, passphrase, ticket_key] = [
        "a-config-canary",
        "b-certificate-canary",
        "c-key-canary",
        "d-passphrase-canary",
        "e-ticket-key-canary",
    ]
    .map(|name| files.join(name).into_os_string().into_string().unwrap());
    fs::write(
        &configuration,
        concat!(
            "server { ssl_certificate b-certificate-canary; ssl_certificate_key c-key-canary; ",
            "ssl_password_file d-passphrase-canary; ssl_session_ticket_key e-ticket-key-canary; }\n",
            "server { ssl_certificate_key c-key-canary; ssl_session_ticket_key e-ticket-key-canary; }\n",
        ),
    )
    .unwrap();
    fs::write(&certificate, bundle().0).unwrap();
    let key_pem = encode_pem(
        "PRIVATE KEY",
        KeyPair::generate().unwrap().serialized_der(),
        "\n",
    );
    fs::write(&key, &key_pem).unwrap();
    fs::write(&passphrase, b"synthetic-passphrase-canary\n").unwrap();
    let ticket_fixture = b"synthetic-session-ticket-key-canary";
    fs::write(&ticket_key, ticket_fixture).unwrap();

    let base = files.to_str().unwrap();
    let capture = |name, at| {
        verified_output(pipe(
            &[
                &["scan", "--summary", "--record-move-evidence", "--save"][..],
                &scope,
                &[name, base],
            ]
            .concat(),
            b"",
        ));
        let config = command(
            "observe-occurrence-nginx-tls-lineage",
            &[
                name,
                at,
                "--base",
                base,
                "--",
                "occ.00000",
                &configuration,
                "occ.00001",
                &certificate,
                "occ.00002",
                &key,
                "occ.00003",
                &passphrase,
                "occ.00004",
                &ticket_key,
            ],
            b"",
        );
        assert!(config.status.success(), "{config:?}");
        let config_id = format!("{name}-config");
        let format = pipe(&["from-format-lineage", "snapshot"], &config.stdout);
        verified_output(command("put-format", &[&config_id], &format.stdout));
        verified_output(command("put-format-lineage", &[&config_id], &config.stdout));
        let policy = json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME});
        let proof = command(
            "verify-occurrence-certificates",
            &[name, at, "snapshot", "--", "occ.00001", &certificate],
            format!("{policy}\n").as_bytes(),
        );
        assert!(proof.status.success(), "{proof:?}");
        verified_output(command(
            "put-x509",
            &[&format!("{name}-proof")],
            &proof.stdout,
        ));
    };
    let [earlier_at, edited_at, replaced_at] = [
        "2099-06-03T00:00:00Z",
        "2099-06-04T00:00:00Z",
        "2099-06-05T00:00:00Z",
    ];
    capture("earlier", earlier_at);
    fs::OpenOptions::new()
        .write(true)
        .open(&key)
        .unwrap()
        .set_times(
            fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_120)),
        )
        .unwrap();
    capture("edited", edited_at);
    let replacement = root.join("replacement-canary");
    fs::write(&replacement, &key_pem).unwrap();
    fs::rename(replacement, &key).unwrap();
    let replacement = root.join("ticket-replacement-canary");
    fs::write(&replacement, ticket_fixture).unwrap();
    fs::rename(replacement, &ticket_key).unwrap();
    capture("replaced", replaced_at);
    for (source, name) in [
        (&configuration, "moved-config"),
        (&key, "moved-key"),
        (&passphrase, "moved-passphrase"),
        (&ticket_key, "moved-ticket-key"),
    ] {
        fs::rename(source, root.join(name)).unwrap();
    }

    for (name, at, evidence) in [
        (
            "edited",
            edited_at,
            json!({
                "status":"matching_tag","metadata_changed":false,"modified_time_changed":true
            }),
        ),
        (
            "replaced",
            replaced_at,
            json!({"status":"different_tag_at_same_path"}),
        ),
    ] {
        let pair = command(
            "compare-occurrence-certificates",
            &[
                "earlier",
                earlier_at,
                name,
                at,
                "snapshot",
                "--",
                "occ.00001",
                &certificate,
                "--",
                "occ.00001",
                &certificate,
            ],
            b"",
        );
        assert!(pair.status.success(), "{pair:?}");
        let pair_id = format!("{name}-pair");
        verified_output(command("put-x509-comparison", &[&pair_id], &pair.stdout));
        let request = json!({
            "schema_version":1,"certificates":pair_id,
            "earlier":{"configuration":"earlier-config","review":{"schema_version":1,"certificate_report":"earlier-proof"}},
            "later":{"configuration":format!("{name}-config"),"review":{"schema_version":1,"certificate_report":format!("{name}-proof")}},
            "pairing":{"earlier":1,"later":1,"alignment":{"workloads":[]}}
        });
        verified_output(command(
            "put-nginx-tls-certificate-comparison",
            &[name],
            &serde_json::to_vec(&request).unwrap(),
        ));
        let review = |earlier, later| {
            command(
                "review-tls-key-file-history",
                &[name, "nginx", earlier, later],
                b"",
            )
        };
        let output = review("2", "2");
        let result = &verified_output(output.clone())["result"];
        assert_eq!(result["role"], "private_key");
        assert_eq!(result["earlier"]["capture"]["sequence"], 1);
        assert_eq!(
            result["later"]["capture"]["sequence"],
            if name == "edited" { 2 } else { 3 }
        );
        assert_eq!(result["later"]["ordinal"], 2);
        assert_eq!(result["same_recorded_location"], true);
        let object = &result["object"];
        if object["reason"] != "origin_untagged"
            || std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_some()
        {
            assert_eq!(object, &evidence);
        }
        let output = std::str::from_utf8(&output.stdout).unwrap();
        for forbidden in [
            "canary",
            "location_tag",
            "object_tag",
            "modification_tag",
            "boot_id",
        ] {
            assert!(!output.contains(forbidden));
        }
        assert_eq!(
            verified_output(review("3", "3"))["result"]["role"],
            "key_passphrase_file"
        );
        let tickets = verified_output(review("4", "4"));
        let ticket = &tickets["result"];
        assert_eq!(ticket["role"], "session_ticket_key");
        assert_eq!(ticket["earlier"]["ordinal"], 4);
        assert_eq!(ticket["later"]["ordinal"], 4);
        assert_eq!(ticket["same_recorded_location"], true);
        if ticket["object"]["reason"] != "origin_untagged"
            || std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_some()
        {
            assert_eq!(
                ticket["object"]["status"],
                if name == "edited" {
                    "matching_tag"
                } else {
                    "different_tag_at_same_path"
                }
            );
        }
        let portable = command(
            "review-tls-key-file-history",
            &[name, "nginx", "4", "4", "--snapshot"],
            b"",
        );
        assert!(portable.status.success(), "{portable:?}");
        assert_eq!(
            verified_output(pipe(&["from-tls-key-file-history"], &portable.stdout)),
            tickets
        );
        refused(review("1", "2"));
        refused(review("2", "3"));
        refused(review("4", "2"));
        refused(review("6", "4"));
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn tls_certificate_comparisons_preserve_explicit_capture_alignment() {
    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("ds-pki-postgres-pair-{}", std::process::id()));
    let db = root.join("catalog");
    let keys = root.join("keys");
    for path in [&root, &db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let scope = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    assert!(pipe(&["init-key", scope[1]], b"").status.success());

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate().unwrap();
    let root_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let first_key = KeyPair::generate().unwrap();
    let rotated_key = KeyPair::generate().unwrap();
    let issue = |key: &KeyPair, serial: u64| {
        let mut leaf = CertificateParams::new(vec![NAME.into()]).unwrap();
        leaf.serial_number = Some(serial.into());
        leaf.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        leaf.subject_alt_names
            .push(SanType::URI(RECORDED_URI.try_into().unwrap()));
        leaf.signed_by(key, &issuer).unwrap()
    };
    let original = issue(&first_key, 31);
    let renewed = issue(&first_key, 32);
    let rotated = issue(&rotated_key, 33);
    let mut captures = Vec::new();
    for (name, at, leaf) in [
        ("initial", "2099-06-03T00:00:00Z", &original),
        ("renewed", "2099-06-04T00:00:00Z", &renewed),
        ("unchanged", "2099-06-05T00:00:00Z", &original),
        ("rotated", "2099-06-06T00:00:00Z", &rotated),
    ] {
        let files = root.join(name);
        fs::DirBuilder::new().mode(0o700).create(&files).unwrap();
        let [configuration, certificate, anchor, apache, server_key] =
            ["a-canary", "b-canary", "c-canary", "d-canary", "e-canary"]
                .map(|file| files.join(file));
        let configuration_text = if name == "initial" {
            "[first-canary]\nsslcert=b-canary\n[second-canary]\nsslcert=b-canary\n"
        } else {
            "[other-canary]\nsslcert=\n[first-canary]\nsslcert=b-canary\n[third-canary]\nsslcert=b-canary\n"
        };
        fs::write(&configuration, configuration_text).unwrap();
        fs::write(&certificate, leaf.der()).unwrap();
        fs::write(&anchor, root_cert.der()).unwrap();
        fs::write(
            &server_key,
            encode_pem("PRIVATE KEY", first_key.serialized_der(), "\n"),
        )
        .unwrap();
        let (apache_text, declaration) = if name == "initial" {
            (
                "<VirtualHost *:443>\nSSLCertificateFile b-canary\nSSLCertificateKeyFile e-canary\n</VirtualHost>",
                "1",
            )
        } else {
            (
                "SSLCertificateKeyFile unselected-canary\n<VirtualHost *:443>\nSSLCertificateFile b-canary\nSSLCertificateKeyFile e-canary\n</VirtualHost>",
                "2",
            )
        };
        fs::write(&apache, apache_text).unwrap();
        let [configuration, certificate, anchor, apache, server_key] =
            [configuration, certificate, anchor, apache, server_key]
                .map(|path| path.into_os_string().into_string().unwrap());
        let base = files.to_str().unwrap();
        verified_output(pipe(
            &[
                &["scan", "--summary", "--record-move-evidence", "--save"][..],
                &scope,
                &[name, base],
            ]
            .concat(),
            b"",
        ));
        let recorded = pipe(
            &[
                &["observe-occurrence-postgres-service-lineage"][..],
                &scope,
                &[
                    name,
                    at,
                    "--base",
                    base,
                    "--",
                    "occ.00000",
                    &configuration,
                    "occ.00001",
                    &certificate,
                ],
            ]
            .concat(),
            b"",
        );
        assert!(recorded.status.success(), "{recorded:?}");
        let format = pipe(&["from-format-lineage", "snapshot"], &recorded.stdout);
        let config_id = format!("{name}-config");
        verified_output(pipe(
            &[&["put-format"][..], &scope, &[&config_id]].concat(),
            &format.stdout,
        ));
        verified_output(pipe(
            &[&["put-format-lineage"][..], &scope, &[&config_id]].concat(),
            &recorded.stdout,
        ));
        let proof = pipe(
            &[
                &["verify-occurrence-certificates"][..],
                &scope,
                &[name, at, "snapshot", "--", "occ.00001", &certificate, "occ.00002", &anchor],
            ].concat(),
            format!("{{\"schema_version\":3,\"leaf\":0,\"anchors\":[1],\"client_uri\":\"{RECORDED_URI}\"}}\n").as_bytes(),
        );
        let proof_id = format!("{name}-proof");
        verified_output(pipe(
            &[&["put-x509"][..], &scope, &[&proof_id]].concat(),
            &proof.stdout,
        ));
        let review = pipe(
            &[
                &["review-postgres-tls-certificates"][..],
                &scope,
                &[&config_id, &proof_id, "snapshot"],
            ]
            .concat(),
            b"",
        );
        assert!(review.status.success(), "{review:?}");
        let apache_config_id = format!("{name}-apache");
        let apache_proof_id = format!("{name}-server");
        let recorded = pipe(
            &[
                &["observe-occurrence-apache-tls-lineage"][..],
                &scope,
                &[
                    name,
                    at,
                    "--base",
                    base,
                    "--",
                    "occ.00003",
                    &apache,
                    "occ.00001",
                    &certificate,
                    "occ.00004",
                    &server_key,
                ],
            ]
            .concat(),
            b"",
        );
        assert!(recorded.status.success(), "{recorded:?}");
        let format = pipe(&["from-format-lineage", "snapshot"], &recorded.stdout);
        verified_output(pipe(
            &[&["put-format"][..], &scope, &[&apache_config_id]].concat(),
            &format.stdout,
        ));
        verified_output(pipe(
            &[&["put-format-lineage"][..], &scope, &[&apache_config_id]].concat(),
            &recorded.stdout,
        ));
        let proof = pipe(
            &[
                &["verify-occurrence-certificates"][..],
                &scope,
                &[
                    name,
                    at,
                    "snapshot",
                    "--",
                    "occ.00001",
                    &certificate,
                    "occ.00002",
                    &anchor,
                ],
            ]
            .concat(),
            format!(
                "{}\n",
                json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME})
            )
            .as_bytes(),
        );
        assert!(proof.status.success(), "{proof:?}");
        verified_output(pipe(
            &[&["put-x509"][..], &scope, &[&apache_proof_id]].concat(),
            &proof.stdout,
        ));
        let apache_review = pipe(
            &[
                &["review-apache-tls-certificate"][..],
                &scope,
                &[&apache_config_id, &apache_proof_id, declaration, "snapshot"],
            ]
            .concat(),
            b"",
        );
        assert!(apache_review.status.success(), "{apache_review:?}");
        captures.push((
            name,
            at,
            certificate,
            anchor,
            review.stdout,
            apache_review.stdout,
        ));
    }

    let [first, renewed, unchanged, rotated] = captures.as_slice() else {
        unreachable!()
    };
    let compare = "compare-postgres-client-certificate-reviews";
    let replay = "from-postgres-client-certificate-comparison";
    let alignment = br#"{"workloads":[{"earlier":1,"later":2}]}"#;
    for (second, relation) in [
        (renewed, "same_public_key"),
        (unchanged, "identical_certificate"),
        (rotated, "different_public_keys"),
    ] {
        let comparison = pipe(
            &[
                &["compare-occurrence-certificates"][..],
                &scope,
                &[
                    first.0,
                    first.1,
                    second.0,
                    second.1,
                    "snapshot",
                    "--",
                    "occ.00001",
                    &first.2,
                    "occ.00002",
                    &first.3,
                    "--",
                    "occ.00001",
                    &second.2,
                    "occ.00002",
                    &second.3,
                ],
            ]
            .concat(),
            b"",
        );
        assert!(comparison.status.success(), "{comparison:?}");
        let apache_compare = "compare-apache-tls-certificate-reviews";
        let apache_replay = "from-apache-tls-certificate-comparison";
        let apache_records = [&comparison.stdout[..], &first.5, &second.5].concat();
        let apache_snapshot = pipe(&[apache_compare, "--snapshot"], &apache_records);
        assert!(apache_snapshot.status.success(), "{apache_snapshot:?}");
        let apache_report = verified_output(pipe(&[apache_replay], &apache_snapshot.stdout));
        assert_eq!(
            apache_report,
            verified_output(pipe(&[apache_compare], &apache_records))
        );
        assert_eq!(apache_report["result"]["leaf_match"], relation);
        assert_eq!(apache_report["result"]["earlier"]["declaration"], 1);
        assert_eq!(apache_report["result"]["later"]["declaration"], 2);
        assert_eq!(apache_report["result"]["later"]["certificate_ordinal"], 1);
        let change = &apache_report["result"]["key_declaration_changes"][0];
        assert_eq!(change["role"], "private_key");
        assert_eq!(change["earlier"]["in_separate_files"], 1);
        assert_eq!(change["later"]["unselected"], 1);
        refused_selection(pipe(
            &[apache_compare],
            &[&comparison.stdout[..], &second.5, &first.5].concat(),
        ));
        let records = [&comparison.stdout[..], &first.4, &second.4, alignment].concat();
        let snapshot = pipe(&[compare, "--snapshot"], &records);
        assert!(snapshot.status.success(), "{snapshot:?}");
        let report = verified_output(pipe(&[replay], &snapshot.stdout));
        assert_eq!(report, verified_output(pipe(&[compare], &records)));
        assert_eq!(report["result"]["leaf_match"], relation);
        assert_eq!(
            report["result"]["profile_pairs"],
            json!([{"earlier":1,"later":2}])
        );
        assert_eq!(report["result"]["unpaired_earlier"], json!([2]));
        assert_eq!(report["result"]["unpaired_later"], json!([3]));
        assert_eq!(
            report["result"]["later"]["profiles"][0]["certificate_ordinal"],
            1
        );
        if second.0 == "renewed" {
            let put = [
                &["put-postgres-client-certificate-comparison"][..],
                &scope,
                &["bound"],
            ]
            .concat();
            let get = [
                &["get-postgres-client-certificate-comparison"][..],
                &scope,
                &["bound"],
            ]
            .concat();
            let request = json!({
                "schema_version":1,
                "certificates":"pair",
                "earlier":{"configuration":"initial-config","proof":"initial-proof"},
                "later":{"configuration":"renewed-config","proof":"renewed-proof"},
                "workloads":[{"earlier":1,"later":2}]
            });
            verified_output(pipe(
                &[&["put-x509-comparison"][..], &scope, &["pair"]].concat(),
                &comparison.stdout,
            ));
            let apache_request = json!({
                "schema_version":1,
                "certificates":"pair",
                "earlier":{"configuration":"initial-apache","proof":"initial-server","declaration":1},
                "later":{"configuration":"renewed-apache","proof":"renewed-server","declaration":2}
            });
            let apache_catalog =
                [&["compare-catalog-apache-tls-certificates"][..], &scope].concat();
            assert_eq!(
                apache_report,
                verified_output(pipe(
                    &apache_catalog,
                    &serde_json::to_vec(&apache_request).unwrap()
                ))
            );
            let apache_put = [
                &["put-apache-tls-certificate-comparison"][..],
                &scope,
                &["bound"],
            ]
            .concat();
            let apache_get = [
                &["get-apache-tls-certificate-comparison"][..],
                &scope,
                &["bound"],
            ]
            .concat();
            refused(pipe(&apache_get, b""));
            let mut wrong_proof = apache_request.clone();
            wrong_proof["later"]["proof"] = json!("rotated-server");
            let invalid_apache = serde_json::to_vec(&wrong_proof).unwrap();
            refused_selection(pipe(&apache_catalog, &invalid_apache));
            refused(pipe(&apache_put, &invalid_apache));
            let valid_apache = serde_json::to_vec(&apache_request).unwrap();
            for _ in 0..2 {
                assert_eq!(
                    verified_output(pipe(&apache_put, &valid_apache)),
                    json!({"stored":true})
                );
            }
            assert_eq!(
                verified_output(pipe(&apache_get, b"")),
                serde_json::from_slice::<Value>(&apache_snapshot.stdout).unwrap(),
            );
            let key_history = |later| {
                pipe(
                    &[
                        &["review-tls-key-file-history"][..],
                        &scope,
                        &["bound", "apache", "2", later],
                    ]
                    .concat(),
                    b"",
                )
            };
            refused(key_history("1"));
            let result = &verified_output(key_history("3"))["result"];
            assert_eq!(result["same_recorded_location"], Value::Null);
            assert_eq!(result["object"]["status"], "different_scan_scope");
            let portable_history = pipe(
                &[
                    &["review-tls-key-file-history"][..],
                    &scope,
                    &["bound", "apache", "2", "3", "--snapshot"],
                ]
                .concat(),
                b"",
            );
            let history_wire = verified_output(portable_history.clone());
            assert_eq!(history_wire["comparison"]["kind"], "apache");
            assert_eq!(history_wire["history"], *result);
            assert_eq!(
                verified_output(pipe(
                    &["from-tls-key-file-history"],
                    &portable_history.stdout
                ))["result"],
                *result
            );
            let mut wrong_declaration = apache_request;
            wrong_declaration["later"]["declaration"] = json!(1);
            refused_selection(pipe(
                &apache_catalog,
                &serde_json::to_vec(&wrong_declaration).unwrap(),
            ));
            let mut wrong_scan = request.clone();
            wrong_scan["later"]["proof"] = json!("rotated-proof");
            refused(pipe(&put, &serde_json::to_vec(&wrong_scan).unwrap()));
            refused(pipe(&get, b""));
            let bytes = serde_json::to_vec(&request).unwrap();
            for _ in 0..2 {
                assert_eq!(verified_output(pipe(&put, &bytes)), json!({"stored":true}));
            }
            let mut different = request;
            different["workloads"] = json!([{"earlier":2,"later":3}]);
            refused(pipe(&put, &serde_json::to_vec(&different).unwrap()));
            assert_eq!(
                verified_output(pipe(&get, b"")),
                serde_json::from_slice::<Value>(&snapshot.stdout).unwrap()
            );
        }
        refused_selection(pipe(
            &[compare],
            &[&comparison.stdout[..], &second.4, &first.4, alignment].concat(),
        ));
        for invalid in [
            br#"{"workloads":[{"earlier":1,"later":1}]}"#.as_slice(),
            br#"{"workloads":[{"earlier":1,"later":2},{"earlier":2,"later":2}]}"#,
        ] {
            refused_selection(pipe(
                &[compare],
                &[&comparison.stdout[..], &first.4, &second.4, invalid].concat(),
            ));
        }
        let mut modified = verified_output(snapshot);
        modified["later"]["proof"]["observed_at"] = json!(4_200_000_000i64);
        refused_selection(pipe(&[replay], &serde_json::to_vec(&modified).unwrap()));
    }
    for (name, ..) in &captures {
        fs::remove_dir_all(root.join(name)).unwrap();
    }
    let copy_dir = root.join("copy");
    let copy_keys = root.join("copy-keys");
    for path in [&copy_dir, &copy_keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let copy_scope = [
        copy_dir.to_str().unwrap(),
        copy_keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    assert!(pipe(&["init-key", copy_scope[1]], b"").status.success());
    verified_output(pipe(
        &[&["copy"][..], &scope, &copy_scope[..2]].concat(),
        b"",
    ));
    verified_output(pipe(&[&["verify"][..], &copy_scope].concat(), b""));
    let saved = |scope: &[&str]| {
        verified_output(pipe(
            &[
                &["get-postgres-client-certificate-comparison"][..],
                scope,
                &["bound"],
            ]
            .concat(),
            b"",
        ))
    };
    assert_eq!(saved(&copy_scope), saved(&scope));
    let apache_saved = |scope: &[&str]| {
        verified_output(pipe(
            &[
                &["get-apache-tls-certificate-comparison"][..],
                scope,
                &["bound"],
            ]
            .concat(),
            b"",
        ))
    };
    assert_eq!(apache_saved(&copy_scope), apache_saved(&scope));
    let apache_replay_request = serde_json::to_vec(&json!({
        "schema_version":1,
        "certificates":"pair",
        "earlier":{"configuration":"initial-apache","proof":"initial-server","declaration":1},
        "later":{"configuration":"renewed-apache","proof":"renewed-server","declaration":2}
    }))
    .unwrap();
    for catalog in [scope, copy_scope] {
        let report = verified_output(pipe(
            &[&["compare-catalog-apache-tls-certificates"][..], &catalog].concat(),
            &apache_replay_request,
        ));
        assert_eq!(report["result"]["leaf_match"], "same_public_key");
        let archive = apache_saved(&catalog);
        assert_eq!(
            verified_output(pipe(
                &["from-apache-tls-certificate-comparison"],
                &serde_json::to_vec(&archive).unwrap()
            )),
            report,
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn recorded_jks_certificates_keep_their_positions_and_compare_with_pem() {
    let truststore = include_bytes!("../../../fixtures/synthetic-jks-trust-v1.bin");
    let public = verified_output(pipe(&["synthetic-pki", AT, "snapshot"], truststore));
    assert_eq!(public["certificates"].as_array().unwrap().len(), 1);
    assert!(public.get("verified_path").is_none());

    let (pem, _) = bundle();
    let der = std::str::from_utf8(&pem)
        .unwrap()
        .split("-----BEGIN CERTIFICATE-----\n")
        .skip(1)
        .map(|body| {
            let base64: String = body
                .lines()
                .take_while(|line| *line != "-----END CERTIFICATE-----")
                .collect();
            data_encoding::BASE64.decode(base64.as_bytes()).unwrap()
        })
        .collect::<Vec<_>>();
    let cert_record = |der: &[u8]| {
        let mut record = b"\x00\x05X.509".to_vec();
        record.extend_from_slice(&(der.len() as u32).to_be_bytes());
        record.extend_from_slice(der);
        record
    };
    let mut jks = b"\xfe\xed\xfe\xed\x00\x00\x00\x02\x00\x00\x00\x02".to_vec();
    jks.extend_from_slice(b"\x00\x00\x00\x01\x00\x06canary");
    jks.extend_from_slice(&[0; 8]);
    jks.extend_from_slice(&(ENCRYPTED_KEY.len() as u32).to_be_bytes());
    jks.extend_from_slice(ENCRYPTED_KEY);
    jks.extend_from_slice(&2u32.to_be_bytes());
    jks.extend(der.iter().flat_map(|cert| cert_record(cert)));
    let mut distinct = jks.clone();
    distinct[8..12].copy_from_slice(&1u32.to_be_bytes());
    distinct.extend_from_slice(&[0; 20]);
    jks.extend_from_slice(b"\x00\x00\x00\x02\x00\x07canary2");
    jks.extend_from_slice(&[0; 8]);
    jks.extend(cert_record(&der[1]));
    jks.extend_from_slice(&[0; 20]);

    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("ds-pki-jks-{}", std::process::id()));
    let db = root.join("catalog");
    let keys = root.join("keys");
    let jks_path = root.join("source-canary");
    let pem_path = root.join("pem-canary");
    for path in [&root, &db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, jks_path, pem_path] =
        [&db, &keys, &jks_path, &pem_path].map(|path| path.to_str().unwrap());
    let init = pipe(&["init-key", keys], b"");
    assert!(init.status.success() && init.stdout.is_empty() && init.stderr.is_empty());
    fs::write(jks_path, &jks).unwrap();
    fs::write(pem_path, pem).unwrap();
    let domain = "domain.synthetic";
    for (run, path) in [("keystore", jks_path), ("bundle", pem_path)] {
        verified_output(pipe(
            &[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--save",
                db,
                keys,
                domain,
                run,
                "--",
                path,
            ],
            b"",
        ));
    }
    let before = "2099-06-03T00:00:00Z";
    let after = "2099-06-04T00:00:00Z";
    let selection = [db, keys, domain, "keystore", before];
    let observe = || {
        pipe(
            &[
                &["observe-occurrence-certificates"],
                &selection[..],
                &["snapshot", "--", "occ.00000", jks_path],
            ]
            .concat(),
            b"",
        )
    };
    let observed = observe();
    let report = verified_output(observed.clone());
    assert_eq!(
        report["recorded_sources"]["files"],
        json!([{"ordinal":0,"certificates":[0,1,1]}])
    );
    assert_eq!(report["certificates"].as_array().unwrap().len(), 2);
    assert_eq!(report["certificates"][0]["matching_signers"], json!([1]));
    assert!(report.get("verified_path").is_none());
    let lineage = pipe(
        &["from-x509-snapshot", "lineage", "occurrence.00000.2"],
        &observed.stdout,
    );
    verified_output(lineage);
    let graph = ds_domain::x509::X509Snapshot::decode(&observed.stdout)
        .unwrap()
        .graph()
        .unwrap();
    assert!(graph.graph().nodes.iter().any(|node| matches!(
        node,
        ds_domain::graph::Node::Occurrence { locator_id, version_id: Some(version), .. }
        if locator_id == "capture.1.occ.00000.certificate.2" && version == "version.1"
    )));
    let policy =
        format!("{{\"schema_version\":1,\"leaf\":0,\"anchors\":[1],\"server_name\":\"{NAME}\"}}\n");
    let public = verified_output(pipe(&["synthetic-pki", before, "snapshot"], &distinct));
    assert_eq!(public["certificates"], report["certificates"]);
    refused(pipe(
        &["synthetic-pki-verify", before, "report"],
        &[policy.as_bytes(), &distinct].concat(),
    ));
    refused_selection(pipe(
        &[
            &["verify-occurrence-certificates"],
            &selection[..],
            &["report", "--", "occ.00000", jks_path],
        ]
        .concat(),
        policy.as_bytes(),
    ));
    let verified = verified_output(pipe(
        &[
            "verify-occurrence-certificates",
            db,
            keys,
            domain,
            "bundle",
            after,
            "report",
            "--",
            "occ.00000",
            pem_path,
        ],
        policy.as_bytes(),
    ));
    assert_eq!(verified["result"]["status"], "verified");
    assert_eq!(verified["result"]["path"], json!([0, 1]));

    let compared = pipe(
        &[
            "compare-occurrence-certificates",
            db,
            keys,
            domain,
            "keystore",
            before,
            "bundle",
            after,
            "snapshot",
            "--",
            "occ.00000",
            jks_path,
            "--",
            "occ.00000",
            pem_path,
        ],
        b"",
    );
    let pair = verified_output(compared.clone());
    assert_eq!(pair["identical_certificates"], json!([[0, 0], [1, 1]]));
    assert_eq!(
        pair["earlier"]["recorded_sources"]["files"],
        report["recorded_sources"]["files"]
    );
    assert_eq!(
        pair["later"]["recorded_sources"]["files"],
        json!([{"ordinal":0,"certificates":[0,1]}])
    );
    verified_output(pipe(
        &["put-x509-comparison", db, keys, domain, "mixed"],
        &compared.stdout,
    ));
    fs::write(jks_path, b"canary replacement").unwrap();
    refused_selection(observe());
    assert_eq!(
        verified_output(pipe(
            &["get-x509-comparison", db, keys, domain, "mixed"],
            b""
        )),
        pair
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn recorded_certificate_inventory_and_verification_keep_every_file_position() {
    use ds_domain::{graph::Node, x509::X509Snapshot};

    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("ds-pki-recorded-{}", std::process::id()));
    let db = root.join("catalog");
    let keys = root.join("keys");
    let source = root.join("source");
    for path in [&root, &db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (db, keys) = (db.to_str().unwrap(), keys.to_str().unwrap());
    assert!(Command::new(CLI)
        .env_clear()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());

    let (pem, crl) = bundle_at(
        [(2099, 6, 2), (2099, 6, 4), (2099, 6, 1)],
        Some(RECORDED_URI),
    );
    let (first, root_pem) = std::str::from_utf8(&pem)
        .unwrap()
        .split_once("-----END CERTIFICATE-----")
        .unwrap();
    let leaf = data_encoding::BASE64
        .decode(first.lines().skip(1).collect::<String>().as_bytes())
        .unwrap();
    let root_pem = root_pem.trim_start().as_bytes();
    let mut padded_leaf = pem.clone();
    let mut padded_root = root_pem.to_vec();
    for padded in [&mut padded_leaf, &mut padded_root] {
        padded.resize(ds_pki::MAX_BUNDLE / 2 + 1, b'\n');
    }
    let repeated_root = root_pem.repeat(8);
    let mut crl_pem = Vec::from(b"-----BEGIN X509 CRL-----\n".as_slice());
    for line in data_encoding::BASE64.encode(&crl).as_bytes().chunks(64) {
        crl_pem.extend_from_slice(line);
        crl_pem.push(b'\n');
    }
    crl_pem.extend_from_slice(b"-----END X509 CRL-----\n");
    let repeated_crl = crl_pem.repeat(2);
    let full_bundle = crl_pem.repeat(ds_domain::x509::MAX_ITEMS);
    let overfull_bundle = crl_pem.repeat(ds_domain::x509::MAX_ITEMS + 1);
    let crl_with_trailing_bytes = [&crl_pem[..], b"unexpected-canary\n"].concat();
    for (bytes, format) in [
        (&crl, "x509_crl_der"),
        (&crl_pem, "x509_crl_pem"),
        (&repeated_crl, "x509_crl_bundle_pem"),
        (&full_bundle, "x509_crl_bundle_pem"),
    ] {
        let reply = verified_output(pipe(&["synthetic-format"], bytes));
        assert_eq!(reply["hint"]["format"], format);
        assert_eq!(reply["hint"]["potential_credential_field"], false);
    }
    let truncated_crl = &crl[..crl.len() - 1];
    let mistyped_pem = b"-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n";
    for invalid in [
        truncated_crl,
        mistyped_pem.as_slice(),
        &overfull_bundle,
        &repeated_crl[..repeated_crl.len() - 3],
        &[&crl_pem[..], &pem[..]].concat(),
        &crl_with_trailing_bytes,
    ] {
        let reply = verified_output(pipe(&["synthetic-format"], invalid));
        assert!(!reply["hint"]["format"]
            .as_str()
            .unwrap()
            .starts_with("x509_crl"));
    }
    let mut other_issuer = CertificateParams::default();
    other_issuer
        .distinguished_name
        .push(DnType::CommonName, "other-crl-canary");
    other_issuer.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    other_issuer.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let other_issuer = Issuer::new(other_issuer, KeyPair::generate().unwrap());
    let other_crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2099, 6, 2),
        next_update: date_time_ymd(2099, 6, 4),
        crl_number: 1u64.into(),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&other_issuer)
    .unwrap();
    let mixed_issuers = [
        encode_pem("X509 CRL", other_crl.der().as_ref(), "\n").as_bytes(),
        &crl_pem,
    ]
    .concat();
    let paths = [
        &leaf[..],
        &pem,
        root_pem,
        b"unrecognized synthetic payload",
        &padded_leaf,
        &padded_root,
        &repeated_root,
        root_pem,
        &crl,
        &crl_pem,
        &repeated_crl,
        &crl_with_trailing_bytes,
        &mixed_issuers,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, contents)| {
        let path = source.join(format!("{index:02}-canary"));
        fs::write(&path, contents).unwrap();
        path.into_os_string().into_string().unwrap()
    })
    .collect::<Vec<_>>();
    let domain = "domain.synthetic";
    let crl_snapshot = pipe(
        &[
            "synthetic-format-file",
            &paths[10],
            "--snapshot",
            "2099-06-03T00:00:00Z",
        ],
        b"",
    );
    let crl_report = verified_output(crl_snapshot.clone());
    assert_eq!(
        crl_report["samples"],
        json!([["x509_crl_bundle_pem", false]])
    );
    verified_output(pipe(
        &["put-format", db, keys, domain, "crl-bundle"],
        &crl_snapshot.stdout,
    ));
    assert_eq!(
        verified_output(pipe(&["get-format", db, keys, domain, "crl-bundle"], b"")),
        crl_report
    );
    verified_output(pipe(
        &[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            "captured",
            source.to_str().unwrap(),
        ],
        b"",
    ));
    let base = [
        "observe-occurrence-certificates",
        db,
        keys,
        domain,
        "captured",
        "2099-06-03T00:00:00Z",
    ];
    let view =
        |query, selected: &[&str]| pipe(&[&base[..], &[query, "--"], selected].concat(), b"");
    let selected = [
        "occ.00000",
        &paths[0],
        "occ.00001",
        &paths[1],
        "occ.00002",
        &paths[2],
    ];
    let direct = verified_output(view("inventory", &selected));
    let portable = view("snapshot", &selected);
    let json = verified_output(portable.clone());
    assert_eq!(json["schema_version"], 5);
    assert_eq!(json["recorded_sources"]["capture"]["sequence"], 1);
    assert_eq!(json["recorded_sources"]["capture"]["candidates"], 13);
    assert_eq!(
        json["recorded_sources"]["files"],
        json!([
            {"ordinal":0,"certificates":[0]},
            {"ordinal":1,"certificates":[0,1]},
            {"ordinal":2,"certificates":[1]},
        ])
    );
    assert_eq!(json["certificates"].as_array().unwrap().len(), 2);
    assert_eq!(json["certificates"][0]["matching_signers"], json!([1]));
    assert_eq!(
        verified_output(pipe(&["from-x509-snapshot", "inventory"], &portable.stdout)),
        direct
    );
    let snapshot = X509Snapshot::decode(&portable.stdout).unwrap();
    let graph = snapshot.graph().unwrap();
    let positions: Vec<_> = graph
        .graph()
        .nodes
        .iter()
        .filter_map(|node| match node {
            Node::Occurrence {
                locator_id,
                version_id,
                ..
            } => Some((locator_id.as_str(), version_id.as_deref().unwrap())),
            _ => None,
        })
        .collect();
    assert_eq!(
        positions,
        [
            ("capture.1.occ.00000.certificate.0", "version.0"),
            ("capture.1.occ.00001.certificate.0", "version.0"),
            ("capture.1.occ.00001.certificate.1", "version.1"),
            ("capture.1.occ.00002.certificate.0", "version.1"),
        ]
    );
    assert_eq!(graph.graph().relationships.len(), 1);
    assert_eq!(
        graph.graph().relationships[0].confidence,
        ds_domain::graph::Confidence::Inferred
    );

    verified_output(pipe(
        &["put-x509", db, keys, domain, "recorded"],
        &portable.stdout,
    ));
    assert_eq!(
        verified_output(pipe(&["get-x509", db, keys, domain, "recorded"], b"")),
        json
    );
    let verify = |query, policy: &Value, tail: &[u8], selection: &[&str]| {
        let mut input = serde_json::to_vec(policy).unwrap();
        input.push(b'\n');
        input.extend_from_slice(tail);
        pipe(
            &[
                &["verify-occurrence-certificates"],
                &base[1..],
                &[query, "--"],
                selection,
            ]
            .concat(),
            &input,
        )
    };
    let server = json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME});
    let checked = verified_output(verify("report", &server, b"", &selected));
    assert_eq!(checked["result"]["status"], "verified");
    assert_eq!(checked["result"]["path"], json!([0, 1]));
    assert_eq!(
        checked["result"]["recorded_sources"],
        json["recorded_sources"]
    );
    let archived = verify("snapshot", &server, b"", &selected);
    let archive = verified_output(archived.clone());
    assert_eq!(archive["schema_version"], 6);
    assert_eq!(archive["recorded_sources"], json["recorded_sources"]);
    let checked = X509Snapshot::decode(&archived.stdout)
        .unwrap()
        .graph()
        .unwrap();
    assert_eq!(checked.graph().relationships.len(), 1);
    assert_eq!(
        checked.graph().relationships[0].confidence,
        ds_domain::graph::Confidence::Confirmed
    );
    verified_output(pipe(
        &["put-x509", db, keys, domain, "recorded-verified"],
        &archived.stdout,
    ));
    assert_eq!(
        verified_output(pipe(
            &["get-x509", db, keys, domain, "recorded-verified"],
            b""
        )),
        archive
    );

    let client = json!({"schema_version":3,"leaf":0,"anchors":[1],"client_uri":RECORDED_URI});
    let client = verified_output(verify("snapshot", &client, b"", &selected));
    assert_eq!(client["verified_path"]["usage"], "tls_client_uri");
    assert_eq!(client["recorded_sources"], json["recorded_sources"]);

    let revoking = json!({"schema_version":5,"leaf":0,"anchors":[1],"server_name":NAME,
        "crl_sizes":[crl.len()],"references":{"stores":[[7,0]],"deployments":[[8,0],[9,1]]}});
    let revoked = verified_output(verify("report", &revoking, &crl, &selected));
    assert_eq!(revoked["result"]["status"], "revoked");
    assert_eq!(
        revoked["result"]["recorded_sources"],
        json["recorded_sources"]
    );
    let revoked = verify("snapshot", &revoking, &crl, &selected);
    let rejected = verified_output(revoked.clone());
    assert_eq!(rejected["schema_version"], 6);
    assert!(rejected.get("verified_path").is_none());
    let attribution = verified_output(pipe(&["from-x509-snapshot", "revocation"], &revoked.stdout));
    assert_eq!(
        attribution["result"]["recorded_sources"],
        json["recorded_sources"]
    );
    assert_eq!(
        attribution["result"]["revoked"][0]["deployments"],
        json!([[8, 0]])
    );
    assert_eq!(
        attribution["result"]["revoked"][0]["stores"],
        json!([[7, 0]])
    );
    verified_output(pipe(
        &["put-x509", db, keys, domain, "recorded-revoked"],
        &revoked.stdout,
    ));
    let mut recorded_policy = revoking.clone();
    recorded_policy["schema_version"] = json!(6);
    recorded_policy.as_object_mut().unwrap().remove("crl_sizes");
    let with_crl = [&selected[..], &["--", "occ.00008", &paths[8]]].concat();
    let recorded_crl = verify("snapshot", &recorded_policy, b"", &with_crl);
    let mut expected = rejected.clone();
    expected["schema_version"] = json!(7);
    expected["recorded_crl_files"] = json!([8]);
    assert_eq!(verified_output(recorded_crl.clone()), expected);
    let mut expected_report = attribution.clone();
    expected_report["result"]["recorded_crl_files"] = json!([8]);
    assert_eq!(
        verified_output(pipe(
            &["from-x509-snapshot", "revocation"],
            &recorded_crl.stdout
        )),
        expected_report
    );
    let report = verified_output(verify("report", &recorded_policy, b"", &with_crl));
    assert_eq!(report["result"]["status"], "revoked");
    assert_eq!(report["result"]["recorded_crl_files"], json!([8]));
    let with_pem = [&selected[..], &["--", "occ.00009", &paths[9]]].concat();
    let pem_proof = verify("snapshot", &recorded_policy, b"", &with_pem);
    let mut expected_pem = expected.clone();
    expected_pem["recorded_crl_files"] = json!([9]);
    assert_eq!(verified_output(pem_proof.clone()), expected_pem);
    let with_bundle = [&selected[..], &["--", "occ.00012", &paths[12]]].concat();
    let bundle_proof = verify("snapshot", &recorded_policy, b"", &with_bundle);
    let mut expected_bundle = expected.clone();
    expected_bundle["schema_version"] = json!(10);
    expected_bundle["recorded_crl_files"] = json!([12, 12]);
    expected_bundle["revocation_evidence"]["checks"][0]["list"] = json!(1);
    assert_eq!(verified_output(bundle_proof.clone()), expected_bundle);
    let snapshot = X509Snapshot::decode(&bundle_proof.stdout).unwrap();
    assert_eq!(
        snapshot.recorded_file_ordinals().collect::<Vec<_>>(),
        [0, 1, 2, 12]
    );
    assert_eq!(
        snapshot
            .revocation_report()
            .unwrap()
            .recorded_crl_position(1),
        Some((12, 1))
    );
    let mut malformed = expected_bundle.clone();
    malformed["recorded_crl_files"] = json!([12, 8, 12]);
    assert!(X509Snapshot::decode(&serde_json::to_vec(&malformed).unwrap()).is_none());
    verified_output(pipe(
        &["put-x509", db, keys, domain, "recorded-crl-bundle"],
        &bundle_proof.stdout,
    ));
    assert_eq!(
        verified_output(pipe(
            &["get-x509", db, keys, domain, "recorded-crl-bundle"],
            b""
        )),
        expected_bundle
    );
    let impact = verified_output(pipe(
        &[
            "from-x509-snapshot",
            "impact",
            "file.1.occ.00009",
            "--as-of",
            base[5],
        ],
        &pem_proof.stdout,
    ));
    let reached = impact["result"]["reached"].as_array().unwrap();
    assert!(reached.iter().any(|node| node["id"] == "version.0"));
    assert!(reached.iter().any(|node| node["id"] == "deployment.8"));
    assert!(reached.iter().all(|node| node["id"] != "version.1"));
    refused_selection(verify("report", &recorded_policy, &crl, &with_crl));
    refused_selection(verify("report", &revoking, b"", &with_crl));
    refused_selection(verify("report", &recorded_policy, &crl, &selected));
    for extension in [
        vec!["--"],
        vec!["--", "occ.00007", &paths[8]],
        vec!["--", "occ.00003", &paths[3]],
        vec!["--", "occ.00004", &paths[4]],
        vec!["--", "occ.00010", &paths[10]],
        vec!["--", "occ.00011", &paths[11]],
        vec!["--", "occ.00008", &paths[8], "occ.00008", &paths[8]],
    ] {
        let selection = [&selected[..], &extension].concat();
        refused_selection(verify("report", &recorded_policy, b"", &selection));
    }
    for (field, invalid) in [
        ("/schema_version", json!(6)),
        ("/recorded_crl_files", Value::Null),
        ("/recorded_crl_files", json!([])),
        ("/recorded_crl_files", json!([8, 8])),
        ("/recorded_crl_files", json!([2])),
        ("/recorded_crl_files", json!([13])),
        ("/revocation_evidence/checks/0/list", json!(1)),
    ] {
        let mut malformed = expected.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        assert!(X509Snapshot::decode(&serde_json::to_vec(&malformed).unwrap()).is_none());
    }
    verified_output(pipe(
        &["put-x509", db, keys, domain, "recorded-crl"],
        &recorded_crl.stdout,
    ));
    fs::write(&paths[8], &crl).unwrap();
    refused_selection(verify("report", &recorded_policy, b"", &with_crl));
    fs::write(&paths[9], &crl).unwrap();
    refused_selection(verify("report", &recorded_policy, b"", &with_pem));
    assert_eq!(
        verified_output(pipe(&["get-x509", db, keys, domain, "recorded-crl"], b"")),
        expected
    );

    let mut mismatch = server.clone();
    mismatch["server_name"] = json!("mismatch-canary.invalid");
    let result = verified_output(verify("report", &mismatch, b"", &selected));
    assert_eq!(result["result"]["status"], "name_mismatch");
    assert_eq!(
        result["result"]["recorded_sources"],
        json["recorded_sources"]
    );
    refused_selection(verify("snapshot", &mismatch, b"", &selected));
    refused_selection(verify(
        "report",
        &revoking,
        &crl[..crl.len() - 1],
        &selected,
    ));
    refused_selection(verify("report", &server, &crl, &selected));
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        (
            "/recorded_sources/capture/completed_at",
            json!("2099-06-03T00:00:00.1Z"),
        ),
        ("/recorded_sources/capture/sequence", json!(0)),
        ("/recorded_sources/files/2/ordinal", json!(1)),
        ("/recorded_sources/files/0/certificates/0", json!(1)),
        ("/recorded_sources/files/2/certificates", json!([])),
    ] {
        let mut malformed = json.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        refused(pipe(
            &["from-x509-snapshot", "inventory"],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }
    verified_output(view("inventory", &["occ.00004", &paths[4]]));
    verified_output(view("inventory", &["occ.00005", &paths[5]]));
    let mut full = selected.to_vec();
    full.extend(["occ.00006", &paths[6]]);
    let bounded = view("snapshot", &full);
    assert!(bounded.status.success());
    assert!(bounded.stdout.len() <= ds_domain::x509::MAX_SNAPSHOT_BYTES);
    let bounded = X509Snapshot::decode(&bounded.stdout).unwrap();
    assert_eq!(bounded.certificates().len(), 2);
    assert_eq!(
        bounded.recorded_sources().unwrap().positions().count(),
        ds_domain::x509::MAX_ITEMS
    );
    let denied = |selected: &[&str]| refused_selection(view("snapshot", selected));
    denied(&["occ.00000", &paths[1]]);
    denied(&["occ.00000", &paths[0], "occ.00000", &paths[1]]);
    denied(&["occ.00003", &paths[3]]);
    denied(&["occ.00004", &paths[4], "occ.00005", &paths[5]]);
    full.extend(["occ.00007", &paths[7]]);
    denied(&full);
    fs::write(&paths[0], leaf).unwrap();
    denied(&selected);
    refused_selection(verify("report", &server, b"", &selected));
    assert_eq!(
        verified_output(pipe(&["get-x509", db, keys, domain, "recorded"], b"")),
        json
    );
    check_recorded_workloads(db, keys, &archive);
    let copy = root.join("copy");
    fs::DirBuilder::new().mode(0o700).create(&copy).unwrap();
    let copy = copy.to_str().unwrap();
    verified_output(pipe(&["copy", db, keys, domain, copy, keys], b""));
    assert_eq!(
        verified_output(pipe(&["get-x509", copy, keys, domain, "recorded"], b"")),
        json
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn compares_recorded_crl_checks_for_an_identical_certificate_and_issuer() {
    let root = format_tree("x509-revocation-comparison");
    let [db, keys, earlier, later] =
        ["catalog", "keys", "earlier", "later"].map(|component| root.join(component));
    for path in [&db, &keys, &earlier, &later] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (db, keys) = (db.to_str().unwrap(), keys.to_str().unwrap());
    assert!(pipe(&["init-key", keys], b"").status.success());

    let issuer = |name| {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        (params, key)
    };
    let (params, key) = issuer("comparison-root-canary");
    let anchor = params.self_signed(&key).unwrap();
    let ca = Issuer::new(params, key);
    let mut params = CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    params.serial_number = Some(29u64.into());
    let leaf = params
        .signed_by(&KeyPair::generate().unwrap(), &ca)
        .unwrap();
    let bundle = pem_bundle(&[&leaf, &anchor]);
    let crl = |ca, issued, entries| {
        let list = CertificateRevocationListParams {
            this_update: date_time_ymd(2099, 6, issued),
            next_update: date_time_ymd(2099, 6, 8),
            crl_number: u64::from(issued).into(),
            issuing_distribution_point: None,
            revoked_certs: entries,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(ca)
        .unwrap();
        encode_pem("X509 CRL", list.der().as_ref(), "\n")
    };
    let first_crl = crl(&ca, 1, Vec::new());
    let revoked = vec![RevokedCertParams {
        serial_number: 29u64.into(),
        revocation_time: date_time_ymd(2099, 6, 4),
        reason_code: Some(RevocationReason::KeyCompromise),
        invalidity_date: None,
    }];
    let (params, key) = issuer("comparison-unrelated-ca-canary");
    let unrelated = Issuer::new(params, key);
    let second_crl = crl(&unrelated, 4, Vec::new()) + &crl(&ca, 4, revoked);
    let domain = "domain.synthetic";
    let first_at = "2099-06-03T00:00:00Z";
    let second_at = "2099-06-05T00:00:00Z";
    let first_selection = [
        "occ.00000",
        earlier.join("00-chain-canary").to_str().unwrap(),
    ]
    .map(str::to_owned);
    let second_selection =
        ["occ.00001", later.join("01-chain-canary").to_str().unwrap()].map(str::to_owned);
    for (directory, run, at, selection, crl_ordinal, list, expected) in [
        (
            &earlier,
            "earlier",
            first_at,
            &first_selection,
            "occ.00001",
            &first_crl,
            7,
        ),
        (
            &later,
            "later",
            second_at,
            &second_selection,
            "occ.00000",
            &second_crl,
            10,
        ),
    ] {
        let list_path = directory.join(if run == "earlier" {
            "01-list-canary"
        } else {
            "00-list-canary"
        });
        fs::write(&selection[1], &bundle).unwrap();
        fs::write(&list_path, list).unwrap();
        verified_output(pipe(
            &[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--save",
                db,
                keys,
                domain,
                run,
                directory.to_str().unwrap(),
            ],
            b"",
        ));
        let policy = json!({"schema_version":6,"leaf":0,"anchors":[1],"server_name":NAME});
        let proof = pipe(
            &[
                "verify-occurrence-certificates",
                db,
                keys,
                domain,
                run,
                at,
                "snapshot",
                "--",
                &selection[0],
                &selection[1],
                "--",
                crl_ordinal,
                list_path.to_str().unwrap(),
            ],
            format!("{policy}\n").as_bytes(),
        );
        assert_eq!(verified_output(proof.clone())["schema_version"], expected);
        verified_output(pipe(&["put-x509", db, keys, domain, run], &proof.stdout));
    }
    let pair = pipe(
        &[
            "compare-occurrence-certificates",
            db,
            keys,
            domain,
            "earlier",
            first_at,
            "later",
            second_at,
            "snapshot",
            "--",
            &first_selection[0],
            &first_selection[1],
            "--",
            &second_selection[0],
            &second_selection[1],
        ],
        b"",
    );
    assert_eq!(
        verified_output(pair.clone())["identical_certificates"],
        json!([[0, 0], [1, 1]])
    );
    verified_output(pipe(
        &["put-x509-comparison", db, keys, domain, "pair"],
        &pair.stdout,
    ));
    fs::rename(&earlier, root.join("earlier-moved")).unwrap();
    fs::rename(&later, root.join("later-moved")).unwrap();
    let pair = pipe(&["get-x509-comparison", db, keys, domain, "pair"], b"");
    let first = pipe(&["get-x509", db, keys, domain, "earlier"], b"");
    let second = pipe(&["get-x509", db, keys, domain, "later"], b"");
    let inputs = [&pair.stdout[..], &first.stdout, &second.stdout].concat();
    let report = verified_output(pipe(&["compare-x509-revocations"], &inputs));
    let rows = report["result"]["checks"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["change"], "listed_in_later");
    assert_eq!(rows[0]["earlier"]["crl_ordinal"], 1);
    assert_eq!(rows[0]["later"]["crl_ordinal"], 0);
    assert_eq!(rows[0]["later"]["crl_in_file"], 1);
    assert_eq!(rows[0]["later"]["certificate"]["ordinal"], 1);
    assert_eq!(rows[0]["later"]["issuer"]["in_file"], 1);
    let portable = pipe(&["compare-x509-revocations", "--snapshot"], &inputs);
    assert_eq!(
        verified_output(pipe(&["from-x509-revocation-comparison"], &portable.stdout)),
        report
    );

    refused_selection(pipe(
        &["compare-x509-revocations"],
        &[&pair.stdout[..], &second.stdout, &first.stdout].concat(),
    ));
    let mut invalid_portable = verified_output(portable);
    invalid_portable["later"]["recorded_crl_files"] = Value::Null;
    refused_selection(pipe(
        &["from-x509-revocation-comparison"],
        &serde_json::to_vec(&invalid_portable).unwrap(),
    ));
    let mut different_issuer = verified_output(pair);
    different_issuer["identical_certificates"] = json!([[0, 0]]);
    let comparison = verified_output(pipe(
        &["compare-x509-revocations"],
        &[
            format!("{different_issuer}\n").as_bytes(),
            &first.stdout,
            &second.stdout,
        ]
        .concat(),
    ));
    assert_eq!(comparison["result"]["checks"][0]["change"], "earlier_only");
    assert_eq!(comparison["result"]["checks"][1]["change"], "later_only");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn tls_crl_reviews_link_only_the_checked_occurrence_and_peer_direction() {
    let root = format_tree("nginx-crl-review");
    let [db, keys, source] = ["catalog", "keys", "source"].map(|name| root.join(name));
    for path in [&db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let domain = "domain.synthetic";
    let (db, keys, base) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        source.to_str().unwrap(),
    );
    assert!(pipe(&["init-key", keys], b"").status.success());
    let (pem, crl) = bundle_at(
        [(2099, 6, 2), (2099, 6, 5), (2099, 6, 1)],
        Some(RECORDED_URI),
    );
    let [config, chain, used, other, unselected] = [
        "00-config-canary",
        "01-chain-canary",
        "02-crl-canary",
        "03-other-canary",
        "04-unselected-canary",
    ]
    .map(|name| source.join(name).into_os_string().into_string().unwrap());
    fs::write(&chain, pem).unwrap();
    for file in [&used, &other, &unselected] {
        fs::write(file, &crl).unwrap();
    }
    fs::write(
        &config,
        format!("http {{ server {{ ssl_crl {used}; proxy_ssl_crl {other}; location /fixture {{ proxy_ssl_crl {used}; }} }} server {{ ssl_crl {other}; }} }}"),
    )
    .unwrap();
    let apache = source.join("05-apache-canary");
    fs::write(
        &apache,
        format!(
            "<VirtualHost *:443>\nSSLCARevocationFile {used}\nSSLCARevocationFile ${{CRL_CANARY}}/deferred\n</VirtualHost>\n<IfModule mod_ssl.c>\nSSLCARevocationFile {other}\nSSLProxyCARevocationFile {used}\n</IfModule>\nIncludeOptional missing-canary\n"
        ),
    )
    .unwrap();
    verified_output(pipe(
        &[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            "capture",
            base,
        ],
        b"",
    ));
    let declared_at = "2099-06-02T00:00:00Z";
    let verified_at = "2099-06-03T00:00:00Z";
    let configuration = pipe(
        &[
            "observe-occurrence-nginx-tls-lineage",
            db,
            keys,
            domain,
            "capture",
            declared_at,
            "--base",
            base,
            "--",
            "occ.00000",
            &config,
            "occ.00002",
            &used,
            "occ.00003",
            &other,
        ],
        b"",
    );
    let format = pipe(&["from-format-lineage", "snapshot"], &configuration.stdout);
    verified_output(pipe(
        &["put-format", db, keys, domain, "nginx"],
        &format.stdout,
    ));
    verified_output(pipe(
        &["put-format-lineage", db, keys, domain, "nginx"],
        &configuration.stdout,
    ));
    let apache_lineage = pipe(
        &[
            "observe-occurrence-apache-tls-lineage",
            db,
            keys,
            domain,
            "capture",
            declared_at,
            "--base",
            base,
            "--",
            "occ.00005",
            apache.to_str().unwrap(),
            "occ.00002",
            &used,
            "occ.00003",
            &other,
        ],
        b"",
    );
    let apache_format = pipe(&["from-format-lineage", "snapshot"], &apache_lineage.stdout);
    verified_output(pipe(
        &["put-format", db, keys, domain, "apache"],
        &apache_format.stdout,
    ));
    verified_output(pipe(
        &["put-format-lineage", db, keys, domain, "apache"],
        &apache_lineage.stdout,
    ));
    let at = chrono::DateTime::parse_from_rfc3339(declared_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let declarations: Vec<_> = [(91, 5), (92, 2), (93, 3)].into_iter().map(|(workload, occurrence)| {
        json!({"workload":workload,"occurrence":occurrence,"observed_ns":at,"valid_from_ns":at})
    }).collect();
    let receipt = pipe(
        &["lineage-snapshot", db, keys, domain, "capture"],
        &serde_json::to_vec(&declarations).unwrap(),
    );
    verified_output(pipe(
        &["put-lineage", db, keys, domain, "capture"],
        &receipt.stdout,
    ));
    for (run, name, value, ordinal, list) in [
        ("client", "client_uri", RECORDED_URI, "occ.00002", &used),
        ("upstream", "server_name", NAME, "occ.00002", &used),
        ("unselected", "server_name", NAME, "occ.00004", &unselected),
    ] {
        let policy = json!({"schema_version":6,"leaf":0,"anchors":[1],(name):value});
        let proof = pipe(
            &[
                "verify-occurrence-certificates",
                db,
                keys,
                domain,
                "capture",
                verified_at,
                "snapshot",
                "--",
                "occ.00001",
                &chain,
                "--",
                ordinal,
                list,
            ],
            format!("{policy}\n").as_bytes(),
        );
        verified_output(proof.clone());
        verified_output(pipe(&["put-x509", db, keys, domain, run], &proof.stdout));
    }
    fs::rename(&source, root.join("moved")).unwrap();
    let review = |certificate, effective_at| {
        let input = json!({"schema_version":1,"certificate_report":certificate,"effective_at":effective_at});
        pipe(
            &["review-nginx-crls", db, keys, domain, "nginx", "--snapshot"],
            input.to_string().as_bytes(),
        )
    };
    for (peer, reached, excluded) in [
        ("client", "workload.3", ["workload.4", "workload.5"]),
        ("upstream", "workload.4", ["workload.3", "workload.5"]),
    ] {
        let snapshot = review(peer, verified_at);
        let value = verified_output(pipe(&["from-nginx-crl-review"], &snapshot.stdout));
        let report = &value["result"];
        assert_eq!(report["peer"], peer);
        assert_eq!(report["path_verified"], false);
        assert_eq!(report["bindings"].as_array().unwrap().len(), 1);
        assert_eq!(report["bindings"][0]["file"], "file.1.occ.00002");
        assert_eq!(report["bindings"][0]["in_file"], 0);
        assert!(report["bindings"][0]["check"]["revoked_at"].is_i64());
        let impact = verified_output(pipe(
            &[
                "from-nginx-crl-review",
                "impact",
                "file.1.occ.00002",
                "--as-of",
                verified_at,
            ],
            &snapshot.stdout,
        ));
        let records = impact["result"]["reached"].as_array().unwrap();
        assert!(records.iter().any(|entry| entry["id"] == reached));
        assert!(records.iter().any(|entry| entry["id"] == "version.0"));
        assert!(excluded
            .iter()
            .all(|id| records.iter().all(|entry| entry["id"] != *id)));
    }
    let no_match = review("unselected", verified_at);
    let report = verified_output(pipe(&["from-nginx-crl-review"], &no_match.stdout));
    assert_eq!(report["result"]["bindings"], json!([]));
    let early = review("upstream", declared_at);
    let report = verified_output(pipe(&["from-nginx-crl-review"], &early.stdout));
    assert_eq!(report["result"]["crl_links_effective"], false);

    let mut invalid = verified_output(review("client", verified_at));
    invalid["proof"] = verified_output(pipe(&["get-x509", db, keys, domain, "upstream"], b""));
    refused(pipe(
        &["from-nginx-crl-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let review_apache = |certificate, effective_at, through| {
        let input = json!({
            "schema_version":1,"certificate_report":certificate,
            "effective_at":effective_at,"references_through":through,
        });
        pipe(
            &[
                "review-apache-crls",
                db,
                keys,
                domain,
                "apache",
                "--snapshot",
            ],
            input.to_string().as_bytes(),
        )
    };
    for (peer, directive, entry, scope) in [
        ("client", "SSLCARevocationFile", 1, "virtual_host"),
        ("upstream", "SSLProxyCARevocationFile", 4, "conditional"),
    ] {
        let snapshot = review_apache(peer, verified_at, 1);
        assert!(snapshot.status.success());
        let report = verified_output(pipe(&["from-apache-crl-review"], &snapshot.stdout));
        let report = &report["result"];
        assert!(!report.to_string().to_ascii_lowercase().contains("canary"));
        assert_eq!(report["peer"], peer);
        assert_eq!(report["directive"], directive);
        assert_eq!(report["apache"]["has_includes"], true);
        assert_eq!(report["apache"]["declarations"][0]["declaration"], entry);
        assert_eq!(report["apache"]["declarations"][0]["scope"], scope);
        if peer == "client" {
            assert_eq!(
                report["apache"]["declarations"][1]["target"]["status"],
                "deferred"
            );
        }
        assert_eq!(report["bindings"].as_array().unwrap().len(), 1);
        assert_eq!(report["bindings"][0]["file"], "file.1.occ.00002");
        assert_eq!(report["bindings"][0]["in_file"], 0);
        let impact = |bytes| {
            verified_output(pipe(
                &[
                    "from-apache-crl-review",
                    "impact",
                    "file.1.occ.00002",
                    "--as-of",
                    verified_at,
                ],
                bytes,
            ))
        };
        let value = impact(&snapshot.stdout);
        let reached = value["result"]["reached"].as_array().unwrap();
        for id in [
            "version.0",
            "workload.1",
            "workload.consumer.91",
            "workload.consumer.92",
        ] {
            assert!(reached.iter().any(|entry| entry["id"] == id), "{id}");
        }
        assert!(reached
            .iter()
            .all(|entry| entry["id"] != "workload.consumer.93"));
        let without_receipt = impact(&review_apache(peer, verified_at, 0).stdout);
        assert!(without_receipt["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| !entry["id"]
                .as_str()
                .unwrap()
                .starts_with("workload.consumer.")));
    }
    let early = review_apache("upstream", declared_at, 1);
    let report = verified_output(pipe(&["from-apache-crl-review"], &early.stdout));
    assert_eq!(report["result"]["crl_links_effective"], false);
    let unmatched = review_apache("unselected", verified_at, 1);
    let report = verified_output(pipe(&["from-apache-crl-review"], &unmatched.stdout));
    assert_eq!(report["result"]["bindings"], json!([]));
    let mut invalid = verified_output(review_apache("client", verified_at, 1));
    invalid["proof"] = verified_output(pipe(&["get-x509", db, keys, domain, "upstream"], b""));
    refused(pipe(
        &["from-apache-crl-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    fs::remove_dir_all(root).unwrap();
}

fn check_recorded_workloads(db: &str, keys: &str, verified: &Value) {
    use ds_domain::x509::workloads::{transfer::ProofSource, Review, MAX_BYTES};

    let domain = "domain.synthetic";
    let review = |run, query, flags: &[&str]| {
        pipe(
            &[
                &["review-x509-workloads", db, keys, domain, run, query],
                flags,
            ]
            .concat(),
            b"",
        )
    };
    let before = review("recorded-verified", "snapshot", &[]);
    let report = verified_output(pipe(
        &["from-x509-workload-review", "report"],
        &before.stdout,
    ));
    assert_eq!(report["result"]["references_through"], 0);
    assert_eq!(report["result"]["workloads"], json!([]));
    let at = ds_domain::graph::timestamp("2099-06-03T00:00:00Z")
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let mut declarations = vec![
        json!({"workload":7,"occurrence":0,"observed_ns":at-1,"valid_from_ns":at}),
        json!({"workload":7,"occurrence":1,"observed_ns":at-1,"valid_from_ns":at-1}),
        json!({"workload":8,"occurrence":2,"observed_ns":at-1,"valid_from_ns":at-1}),
        json!({"workload":9,"occurrence":0,"observed_ns":at-2,"valid_from_ns":at-1,"valid_to_ns":at}),
        json!({"workload":10,"occurrence":1,"observed_ns":at-1,"valid_from_ns":at+1}),
        json!({"workload":11,"occurrence":1,"observed_ns":at+1,"valid_from_ns":at-1}),
        json!({"workload":99,"occurrence":8,"observed_ns":at-1,"valid_from_ns":at-1}),
    ];
    declarations.extend((100..221).map(|workload| {
        json!({"workload":workload,"occurrence":3,"observed_ns":at-1,"valid_from_ns":at-1})
    }));
    let declarations = pipe(
        &["lineage-snapshot", db, keys, domain, "captured"],
        &serde_json::to_vec(&declarations).unwrap(),
    );
    assert!(declarations.status.success());
    verified_output(pipe(
        &["put-lineage", db, keys, domain, "captured"],
        &declarations.stdout,
    ));
    let export = |report| pipe(&["export-x509-source", db, keys, domain, report, "41"], b"");
    let source = export("recorded-verified");
    let exported = verified_output(source.clone());
    assert_eq!(exported["scan_run"], 41);
    assert_eq!(&exported["proof"], verified);
    assert_eq!(exported["scan"], verified_output(declarations)["scan"]);
    assert!(ProofSource::decode(&source.stdout).is_some());
    let crl_source = export("recorded-crl");
    let crl_source = ProofSource::decode(&crl_source.stdout).unwrap();
    assert_eq!(crl_source.proof().recorded_crl_files(), Some(&[8][..]));
    let crl_review = review("recorded-crl", "snapshot", &[]);
    let crl_report = verified_output(pipe(
        &["from-x509-workload-review", "report"],
        &crl_review.stdout,
    ));
    assert_eq!(
        crl_report,
        verified_output(review("recorded-crl", "report", &[]))
    );
    assert_eq!(crl_report["result"]["recorded_crl_files"], json!([8]));
    assert_eq!(crl_report["result"]["workloads"], json!([7]));
    let checks = crl_report["result"]["recorded_crl_checks"]
        .as_array()
        .unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0]["ordinal"], 8);
    assert_eq!(checks[0]["file"], "file.1.occ.00008");
    assert_eq!(checks[0]["check"]["certificate"], 0);
    assert!(checks[0]["check"]["revoked_at"].as_i64().is_some());
    let impact = verified_output(pipe(
        &["from-x509-workload-review", "impact", "file.1.occ.00008"],
        &crl_review.stdout,
    ));
    let workloads = impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|node| node["id"].as_str())
        .filter(|id| id.starts_with("workload."))
        .collect::<Vec<_>>();
    assert_eq!(workloads, ["workload.1.7"]);

    let preserved = review(
        "recorded-verified",
        "snapshot",
        &["--references-through", "0"],
    );
    assert!(preserved.status.success());
    assert_eq!(preserved.stdout, before.stdout);
    let archived = review("recorded-verified", "snapshot", &[]);
    assert!(archived.status.success() && archived.stdout.len() <= MAX_BYTES);
    let direct = verified_output(review("recorded-verified", "report", &[]));
    assert_eq!(
        direct,
        verified_output(pipe(
            &["from-x509-workload-review", "report"],
            &archived.stdout
        ))
    );
    let result = &direct["result"];
    assert_eq!(result["outcome"], "verified");
    assert_eq!(result["workloads"], json!([7, 8]));
    assert_eq!(
        result["reference_coverage"],
        json!({"receipt":1,"declared":128})
    );
    assert_eq!(result["files"][0]["declarations"]["ended"], 1);
    assert_eq!(result["files"][1]["declarations"]["not_yet_effective"], 1);
    assert_eq!(result["files"][1]["observed_after_known_at"], 1);
    assert_eq!(
        result["files"][1]["path_members"].as_array().unwrap().len(),
        2
    );
    let retrospective = verified_output(review(
        "recorded-verified",
        "report",
        &["--known-at", "2099-06-04T00:00:00Z"],
    ));
    assert_eq!(retrospective["result"]["workloads"], json!([7, 8, 11]));
    assert_eq!(
        retrospective["result"]["files"][1]["observed_after_known_at"],
        0
    );
    let graph = Review::decode(&archived.stdout).unwrap().graph().unwrap();
    let supported: Vec<_> = graph
        .graph()
        .relationships
        .iter()
        .filter(|edge| edge.from_id == "workload.1.7")
        .map(|edge| (edge.to_id.as_str(), edge.confidence))
        .collect();
    use ds_domain::graph::Confidence::Declared;
    assert_eq!(
        supported,
        [
            ("file.1.occ.00000", Declared),
            ("file.1.occ.00001", Declared)
        ]
    );
    let impact = verified_output(pipe(
        &["from-x509-workload-review", "impact", "version.1"],
        &archived.stdout,
    ));
    let reached = impact["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|entry| entry["id"] == "workload.1.7" && entry["confirmed_path_found"] == false));
    assert!(reached.iter().any(|entry| entry["id"] == "workload.1.8"));
    assert!(!reached.iter().any(|entry| entry["id"] == "workload.1.100"));

    let revoked = verified_output(review("recorded-revoked", "report", &[]));
    let result = &revoked["result"];
    assert_eq!(result["outcome"], "revoked");
    assert_eq!(result["path"], json!([0, 1]));
    assert_eq!(result["reviewed_members"], json!([0]));
    assert_eq!(result["workloads"], json!([7]));
    assert_eq!(result["files"][2]["path_members"], json!([]));
    let revoked = review("recorded-revoked", "snapshot", &[]);
    let graph = Review::decode(&revoked.stdout).unwrap().graph().unwrap();
    assert!(graph.node("workload.1.7").is_some());
    assert!(graph.node("workload.1.8").is_none());
    assert!(graph.node("deployment.8").is_none());
    assert!(graph
        .graph()
        .relationships
        .iter()
        .all(|edge| edge.relation != ds_domain::graph::Relation::SignedBy));
    check_workload_expiry(&archived, &before, &revoked, verified);

    for (field, invalid) in [
        ("/known_ns", json!(at - 1)),
        ("/references_through", json!(0)),
        ("/references/items/0/occurrence", json!(3)),
        ("/references/items/0/observed_ns", json!(0)),
    ] {
        let mut malformed = verified_output(archived.clone());
        *malformed.pointer_mut(field).unwrap() = invalid;
        refused(pipe(
            &["from-x509-workload-review", "report"],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }
    let inventory = verified_output(review("recorded", "report", &[]));
    assert_eq!(inventory["result"]["outcome"], "inventory");
    assert_eq!(inventory["result"]["path"], json!([]));
    assert_eq!(inventory["result"]["workloads"], json!([7, 8]));
    let inventory_source = export("recorded");
    assert_eq!(
        verified_output(inventory_source.clone())["schema_version"],
        3
    );
    assert!(ProofSource::decode(&inventory_source.stdout).is_some());
    refused_selection(review(
        "recorded-verified",
        "report",
        &["--references-through", "2"],
    ));
    let mut foreign = verified.clone();
    let candidates = &mut foreign["recorded_sources"]["capture"]["candidates"];
    *candidates = json!(candidates.as_u64().unwrap() + 1);
    verified_output(pipe(
        &["put-x509", db, keys, domain, "foreign-capture"],
        &serde_json::to_vec(&foreign).unwrap(),
    ));
    refused_selection(review("foreign-capture", "report", &[]));
    refused_selection(export("foreign-capture"));
}

fn check_workload_expiry(
    archived: &Output,
    no_receipt: &Output,
    revoked: &Output,
    verified: &Value,
) {
    use ds_domain::x509::instant;

    let leaf = &verified["certificates"][0];
    let last = leaf["not_after"].as_i64().unwrap();
    let first = leaf["not_before"].as_i64().unwrap();
    let evaluate = |snapshot: &Output, at, days| {
        verified_output(pipe(
            &[
                "from-x509-workload-review",
                "expiry",
                &instant(at).unwrap(),
                "--within-days",
                days,
            ],
            &snapshot.stdout,
        ))["result"]
            .clone()
    };
    let leaf_row = |report: &Value| {
        report["certificates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["version"] == "version.0")
            .unwrap()
            .clone()
    };
    for (at, days, expected) in [
        (first - 1, "30", "not_yet_valid"),
        (last + 1 - 86_400 - 1, "1", "valid"),
        (last + 1 - 86_400, "1", "expiring"),
        (last, "0", "valid"),
        (last, "1", "expiring"),
        (last + 1, "30", "expired"),
    ] {
        let report = evaluate(archived, at, days);
        assert_eq!(report["evaluated_at"], instant(at).unwrap());
        assert_eq!(report["declarations_as_of"], "2099-06-03T00:00:00Z");
        assert_eq!(report["references_through"], 1);
        let row = leaf_row(&report);
        assert_eq!(row["status"], expected);
        assert_eq!(row["expires_at"], instant(last + 1).unwrap());
        assert_eq!(row["valid_through"], instant(last).unwrap());
        assert_eq!(row["locations"].as_array().unwrap().len(), 2);
        assert_eq!(row["locations"][0]["ordinal"], 0);
        assert_eq!(row["locations"][1]["ordinal"], 1);
        assert_eq!(row["locations"][0]["workloads"], json!([7]));
        assert_eq!(row["locations"][1]["workloads"], json!([7]));
    }

    let report = evaluate(no_receipt, last + 1, "30");
    assert_eq!(report["references_through"], 0);
    assert_eq!(leaf_row(&report)["locations"][0]["workloads"], json!([]));
    let report = evaluate(revoked, last + 1, "30");
    assert_eq!(report["outcome"], "revoked");
    assert_eq!(report["counts"]["expired"], 1);
    assert_eq!(report["certificates"].as_array().unwrap().len(), 1);
    for args in [
        vec!["2099-06-03T00:00:00.1Z"],
        vec!["9999-12-31T23:59:59Z"],
        vec!["2099-06-03T00:00:00Z", "--within-days", "-1"],
        vec!["2099-06-03T00:00:00Z", "--within-days"],
    ] {
        refused(pipe(
            &[&["from-x509-workload-review", "expiry"][..], &args].concat(),
            &archived.stdout,
        ));
    }
}

#[test]
fn sealed_pair_compares_der_identity_and_public_key_reuse() {
    let reused_key = KeyPair::generate().unwrap();
    let mut root = CertificateParams::default();
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root_key = KeyPair::generate().unwrap();
    let common = root.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(root, root_key);
    let issue = |key: &KeyPair, serial| {
        let mut params = CertificateParams::new(vec![NAME.into()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        params.signed_by(key, &issuer).unwrap()
    };
    let earlier = issue(&reused_key, 1u64);
    let later = issue(&reused_key, 2u64);
    let unrelated = issue(&KeyPair::generate().unwrap(), 4u64);
    let dir = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("pki-pair-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let first = dir.join("earlier-canary");
    let second = dir.join("later-canary");
    fs::write(&first, pem_bundle(&[&earlier, &common])).unwrap();
    fs::write(&second, pem_bundle(&[&common, &later, &unrelated])).unwrap();
    let run = |first: &Path, second: &Path, later_at: &str, query: &str| {
        Command::new(CLI)
            .env_clear()
            .args(["synthetic-pki-between", AT])
            .arg(first)
            .arg(later_at)
            .arg(second)
            .arg(query)
            .output()
            .unwrap()
    };
    let next_day = "2026-03-02T00:00:00Z";
    let projection = run(&first, &second, next_day, "snapshot");
    assert!(projection.status.success() && projection.stderr.is_empty());
    let view = verified_output(pipe(
        &["from-x509-comparison", "comparison"],
        &projection.stdout,
    ));
    assert_eq!(
        view,
        verified_output(run(&first, &second, next_day, "comparison"))
    );
    let groups = view["result"]["key_groups"].as_array().unwrap();
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0]["earlier_only"], json!([0]));
    assert_eq!(groups[0]["later_only"], json!([1]));
    assert_eq!(groups[1]["identical_certificates"], json!([[1, 0]]));
    assert_eq!(groups[2]["later_only"], json!([2]));
    let lineage = pipe(
        &["from-x509-comparison", "lineage", "key-version.0"],
        &projection.stdout,
    );
    assert!(lineage.status.success() && lineage.stderr.is_empty());
    let lineage = String::from_utf8(lineage.stdout).unwrap();
    assert!(lineage.contains("version.earlier.0") && lineage.contains("version.later.1"));
    let keys = dir.join("keys");
    let catalog = dir.join("db");
    let copied = dir.join("copy");
    for path in [&keys, &catalog, &copied] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let local =
        |args: &[&str]| verified_output(Command::new(CLI).env_clear().args(args).output().unwrap());
    let keys = keys.to_str().unwrap();
    let db = catalog.to_str().unwrap();
    let copied = copied.to_str().unwrap();
    let domain = "domain.synthetic";
    let init = Command::new(CLI)
        .env_clear()
        .args(["init-key", keys])
        .output()
        .unwrap();
    assert!(init.status.success() && init.stdout.is_empty() && init.stderr.is_empty());
    let put = ["put-x509-comparison", db, keys, domain, "certificate-pair"];
    for _ in 0..2 {
        assert_eq!(
            verified_output(pipe(&put, &projection.stdout)),
            json!({"stored":true})
        );
    }
    let list = local(&["list-x509-comparisons", db, keys, domain]);
    assert_eq!(list["runs"][0]["shared_public_keys"], 2);
    assert_eq!(list["runs"][0]["identical_certificates"], 1);
    let common_path = dir.join("00-common-canary");
    fs::write(&common_path, common.der()).unwrap();
    let recorded = check_recorded_certificate_pair(db, keys, [&first, &second, &common_path]);
    local(&["copy", db, keys, domain, copied, keys]);
    local(&["verify", copied, keys, domain]);
    let reopened = local(&[
        "get-x509-comparison",
        copied,
        keys,
        domain,
        "certificate-pair",
    ]);
    assert_eq!(
        reopened,
        serde_json::from_slice::<Value>(&projection.stdout).unwrap()
    );
    assert_eq!(
        local(&["get-x509-comparison", copied, keys, domain, "recorded-pair"]),
        recorded
    );
    refused(run(&first, &second, AT, "comparison"));
    refused(run(&first, &first, next_day, "comparison"));
    fs::write(&second, pem_bundle(&[&later, &later])).unwrap();
    refused(run(&first, &second, next_day, "comparison"));
    fs::remove_dir_all(&dir).unwrap();
}

fn check_recorded_certificate_pair(db: &str, keys: &str, paths: [&Path; 3]) -> Value {
    use ds_domain::{graph::Node, x509::comparison::Comparison};

    let [first, second, common] = paths.map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    for (run, path) in [("earlier", first), ("later", second)] {
        verified_output(pipe(
            &[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--save",
                db,
                keys,
                domain,
                run,
                path,
                common,
            ],
            b"",
        ));
    }
    let first_selection = ["occ.00001", first, "occ.00000", common];
    let second_selection = ["occ.00001", second, "occ.00000", common];
    let at = ["2099-06-03T00:00:00Z", "2099-06-04T00:00:00Z"];
    let compare = |query, runs: [&str; 2], a: &[&str], b: &[&str]| {
        pipe(
            &[
                &[
                    "compare-occurrence-certificates",
                    db,
                    keys,
                    domain,
                    runs[0],
                    at[0],
                    runs[1],
                    at[1],
                    query,
                    "--",
                ],
                a,
                &["--"],
                b,
            ]
            .concat(),
            b"",
        )
    };
    let runs = ["earlier", "later"];
    let portable = compare("snapshot", runs, &first_selection, &second_selection);
    let recorded = verified_output(portable.clone());
    assert_eq!(recorded["schema_version"], 2);
    assert_eq!(
        recorded["earlier"]["recorded_sources"]["files"],
        json!([
            {"ordinal":1,"certificates":[0,1]}, {"ordinal":0,"certificates":[1]},
        ])
    );
    assert_eq!(
        recorded["later"]["recorded_sources"]["files"],
        json!([
            {"ordinal":1,"certificates":[0,1,2]}, {"ordinal":0,"certificates":[0]},
        ])
    );
    assert_eq!(recorded["matching_keys"], json!([[0, 1], [1, 0]]));
    assert_eq!(recorded["identical_certificates"], json!([[1, 0]]));
    let direct = verified_output(compare(
        "comparison",
        runs,
        &first_selection,
        &second_selection,
    ));
    assert_eq!(
        direct,
        verified_output(pipe(
            &["from-x509-comparison", "comparison"],
            &portable.stdout
        ))
    );
    assert_eq!(direct["result"]["incomplete_source_coverage"], true);
    let graph = Comparison::decode(&portable.stdout)
        .unwrap()
        .graph()
        .unwrap();
    let shared_locations = graph
        .graph()
        .nodes
        .iter()
        .filter_map(|node| match node {
            Node::Occurrence {
                locator_id,
                version_id: Some(version),
                ..
            } if version == "version.earlier.1" => Some(locator_id.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        shared_locations,
        [
            "capture.1.occ.00000.certificate.0",
            "capture.1.occ.00001.certificate.1",
            "capture.2.occ.00000.certificate.0",
            "capture.2.occ.00001.certificate.0",
        ]
    );
    let loc = "capture.2.occ.00000.certificate.0";
    let lineage = pipe(&["from-x509-comparison", "lineage", loc], &portable.stdout);
    assert!(lineage.status.success());
    assert!(String::from_utf8_lossy(&lineage.stdout).contains("version.earlier.1"));
    let put = ["put-x509-comparison", db, keys, domain, "recorded-pair"];
    assert_eq!(
        verified_output(pipe(&put, &portable.stdout)),
        json!({"stored":true})
    );
    check_certificate_workload_comparison(
        db,
        keys,
        &portable.stdout,
        at,
        [&first_selection, &second_selection],
    );

    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/later/recorded_sources/capture/sequence", json!(1)),
        (
            "/later/recorded_sources/capture/completed_at",
            json!("2000-01-01T00:00:00Z"),
        ),
        ("/later/recorded_sources/files/1/certificates/0", json!(3)),
        ("/identical_certificates", json!([[0, 2], [1, 0]])),
    ] {
        let mut malformed = recorded.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        refused(pipe(
            &["from-x509-comparison", "comparison"],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }
    refused_selection(compare(
        "snapshot",
        ["later", "earlier"],
        &second_selection,
        &first_selection,
    ));
    refused_selection(compare(
        "snapshot",
        runs,
        &first_selection,
        &["occ.00000", second],
    ));
    fs::write(common, fs::read(common).unwrap()).unwrap();
    refused_selection(compare(
        "snapshot",
        runs,
        &first_selection,
        &second_selection,
    ));
    assert_eq!(
        verified_output(pipe(
            &["get-x509-comparison", db, keys, domain, "recorded-pair"],
            b""
        )),
        recorded
    );
    recorded
}

fn check_certificate_workload_comparison(
    db: &str,
    keys: &str,
    certificates: &[u8],
    at: [&str; 2],
    selections: [&[&str]; 2],
) {
    let domain = "domain.synthetic";
    let review = |side: usize, run, archive, workload, secondary| {
        let scope = [db, keys, domain, run];
        let mut policy = serde_json::to_vec(
            &json!({"schema_version":1,"leaf":side,"anchors":[1-side],"server_name":NAME}),
        )
        .unwrap();
        policy.push(b'\n');
        let proof = pipe(
            &[
                &["verify-occurrence-certificates"],
                &scope[..],
                &[at[side], "snapshot", "--"],
                selections[side],
            ]
            .concat(),
            &policy,
        );
        assert!(proof.status.success());
        verified_output(pipe(
            &["put-x509", db, keys, domain, archive],
            &proof.stdout,
        ));
        let observed = ds_domain::graph::timestamp(at[side])
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let mut secondary_declaration = json!({"workload":secondary,"occurrence":1,"observed_ns":observed-2,"valid_from_ns":observed-1});
        if side == 1 {
            secondary_declaration["valid_to_ns"] = json!(observed);
        }
        let records = serde_json::to_vec(&json!([
            {"workload":workload,"occurrence":1,"observed_ns":observed,"valid_from_ns":observed},
            secondary_declaration,
            {"workload":41,"occurrence":0,"observed_ns":observed,"valid_from_ns":observed},
        ]))
        .unwrap();
        let lineage = pipe(&[&["lineage-snapshot"], &scope[..]].concat(), &records);
        assert!(lineage.status.success());
        verified_output(pipe(
            &[&["put-lineage"], &scope[..]].concat(),
            &lineage.stdout,
        ));
        let review = pipe(
            &[
                "review-x509-workloads",
                db,
                keys,
                domain,
                archive,
                "snapshot",
            ],
            b"",
        );
        assert!(review.status.success());
        review.stdout
    };
    let first = review(0, "earlier", "earlier-proof", 7, 9);
    let second = review(1, "later", "later-proof", 19, 32);
    let frame = |earlier: &[u8], later: &[u8], alignment: Value| {
        let mut input = Vec::new();
        for line in [certificates, earlier, later] {
            input.extend_from_slice(line.strip_suffix(b"\n").unwrap_or(line));
            input.push(b'\n');
        }
        input.extend_from_slice(&serde_json::to_vec(&alignment).unwrap());
        input
    };
    let alignment = json!({"workloads":[{"earlier":9,"later":32},{"earlier":7,"later":19}]});
    let input = frame(&first, &second, alignment.clone());
    let portable = pipe(&["compare-x509-workload-reviews", "--snapshot"], &input);
    assert!(portable.status.success());
    let direct = verified_output(pipe(&["compare-x509-workload-reviews"], &input));
    let replay = verified_output(pipe(&["from-x509-workload-comparison"], &portable.stdout));
    assert_eq!(direct, replay);
    let result = &replay["result"];
    assert_eq!(result["comparable_path_evidence"], true);
    let changes = result["workloads"].as_array().unwrap();
    assert_eq!(changes.len(), 4);
    let matched = &changes[0];
    assert_eq!(matched["outcome"], "compared");
    assert_eq!(matched["earlier"]["workload"], 7);
    assert_eq!(matched["later"]["workload"], 19);
    assert_eq!(matched["earlier"]["active_files"], json!([1]));
    assert_eq!(
        matched["certificates"],
        json!({
            "identical":[[1,0]], "earlier_only":[0], "later_only":[1],
            "differing_certificates_with_shared_keys":[{"key_group":0,"earlier":[0],"later":[1]}],
        })
    );
    assert_eq!(changes[1]["outcome"], "inconclusive");
    assert_eq!(changes[1]["later"]["ended"], 1);
    assert!(changes[1]["certificates"].is_null());
    assert_eq!(changes[2]["earlier"]["workload"], 41);
    assert_eq!(changes[2]["outcome"], "unpaired_earlier");
    assert_eq!(changes[3]["later"]["workload"], 41);
    assert_eq!(changes[3]["outcome"], "unpaired_later");
    refused_selection(pipe(
        &["compare-x509-workload-reviews"],
        &frame(&second, &first, alignment.clone()),
    ));
    refused_selection(pipe(
        &["compare-x509-workload-reviews"],
        &frame(
            &first,
            &second,
            json!({"workloads":[{"earlier":7,"later":19},{"earlier":9,"later":19}]}),
        ),
    ));
    let mut incompatible: Value = serde_json::from_slice(&second).unwrap();
    incompatible["proof"]["verified_path"]["revocation_checked"] = json!(true);
    let checked = verified_output(pipe(
        &["compare-x509-workload-reviews"],
        &frame(
            &first,
            &serde_json::to_vec(&incompatible).unwrap(),
            alignment.clone(),
        ),
    ));
    assert_eq!(checked["result"]["comparable_path_evidence"], false);
    assert_eq!(checked["result"]["workloads"][0]["outcome"], "inconclusive");
    assert!(checked["result"]["workloads"][0]["certificates"].is_null());
    let mut different: Value = serde_json::from_slice(&second).unwrap();
    different["proof"]["certificates"][1]["alternative_names"] = json!(2);
    refused_selection(pipe(
        &["compare-x509-workload-reviews"],
        &frame(&first, &serde_json::to_vec(&different).unwrap(), alignment),
    ));
}

#[test]
fn der_formats_survive_tree_detection_and_catalog_replay() {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec![NAME.into()]).unwrap();
    let request = params.serialize_request(&key).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let spki = key.subject_public_key_info();
    let der: &[u8] = certificate.der();
    let directory = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("der-synthetic-{}", std::process::id()));
    let tree = directory.join("tree");
    let keys = directory.join("keys");
    let catalog = directory.join("catalog");
    for path in [&directory, &tree, &keys, &catalog] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let mut trailing = der.to_vec();
    trailing.push(0);
    let mut oversized = der.to_vec();
    oversized.resize(ds_discovery::formats::MAX_INPUT + 1, 0);
    let mut oversized_key = ENCRYPTED_KEY.to_vec();
    oversized_key.resize(ds_discovery::formats::MAX_INPUT + 1, 0);
    for (name, bytes) in [
        ("0-cert-canary", der),
        ("1-request-canary", request.der().as_ref()),
        ("2-spki-canary.kdbx", &spki),
        ("3-key-canary", key.serialized_der()),
        ("4-truncated-canary", &der[..der.len() - 1]),
        ("5-trailing-canary", &trailing),
        ("6-oversized-canary", &oversized),
        ("7-encrypted-canary", ENCRYPTED_KEY),
        ("8-encrypted-prefix-canary", &oversized_key),
    ] {
        fs::write(tree.join(name), bytes).unwrap();
    }
    let direct = |args: &[&str]| {
        let out = Command::new(CLI).env_clear().args(args).output().unwrap();
        assert!(out.stderr.is_empty() || !String::from_utf8_lossy(&out.stderr).contains("canary"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("canary"));
        out
    };
    let reply = verified_output(pipe(&["synthetic-format"], key.serialized_der()));
    assert_eq!(
        reply["hint"],
        json!({
            "format":"pkcs8_private_key_der", "potential_credential_field":false, "credential_value_kinds":[]
        })
    );
    let reply = verified_output(pipe(&["synthetic-format"], ENCRYPTED_KEY));
    assert_eq!(
        reply["hint"],
        json!({
            "format":"encrypted_pkcs8_der", "potential_credential_field":false, "credential_value_kinds":[]
        })
    );
    let mut unknown_algorithm = ENCRYPTED_KEY.to_vec();
    unknown_algorithm[14] = 0x0c;
    let mut bad_parameters = ENCRYPTED_KEY.to_vec();
    bad_parameters[15] = 0x04;
    let mut empty_ciphertext = ENCRYPTED_KEY[..ENCRYPTED_KEY.len() - 16].to_vec();
    empty_ciphertext[1] -= 16;
    *empty_ciphertext.last_mut().unwrap() = 0;
    let mut trailing_ciphertext = ENCRYPTED_KEY.to_vec();
    trailing_ciphertext.push(0);
    for rejected in [
        unknown_algorithm.as_slice(),
        &bad_parameters,
        &empty_ciphertext,
        &trailing_ciphertext,
        &ENCRYPTED_KEY[..ENCRYPTED_KEY.len() - 1],
    ] {
        let reply = verified_output(pipe(&["synthetic-format"], rejected));
        assert_eq!(reply["hint"]["format"], "opaque");
    }
    let snapshot = direct(&[
        "synthetic-format-tree",
        AT,
        "--with-headers",
        "--with-profiles",
        "--after-sample",
        "0",
        "--",
        tree.to_str().unwrap(),
    ]);
    let view = verified_output(snapshot.clone());
    assert_eq!(view["rule_version"], ds_domain::formats::RULE_VERSION);
    assert_eq!(
        view["samples"],
        json!([
            "certificate_der",
            "certificate_request_der",
            "spki_public_key_der",
            "pkcs8_private_key_der",
            "opaque",
            "opaque",
            "unrecognized_header",
            "encrypted_pkcs8_der",
            "unrecognized_header"
        ])
    );
    assert_eq!(view["credential_value_kinds"], "000000000");
    assert_eq!(view["prefix_mask"], "0000000000000140");
    assert_eq!(view["filename"]["profiles"][2], "keepass");
    assert_eq!(view["filename"]["profiles"][0], Value::Null);

    let keys = keys.to_str().unwrap();
    let catalog = catalog.to_str().unwrap();
    let init = direct(&["init-key", keys]);
    assert!(init.status.success() && init.stdout.is_empty());
    let domain = "domain.synthetic";
    let run = "binary";
    assert_eq!(
        verified_output(pipe(
            &["put-format", catalog, keys, domain, run],
            &snapshot.stdout
        )),
        json!({"stored":true})
    );
    let recovered = direct(&["get-format", catalog, keys, domain, run]);
    assert!(recovered.status.success());
    assert_eq!(recovered.stdout, snapshot.stdout);
    let summary = verified_output(pipe(
        &["from-format-snapshot", "overview"],
        &recovered.stdout,
    ));
    let formats = &summary["result"]["synthetic_format_observations"]["by_format"];
    for label in [
        "certificate-der",
        "certificate-request-der",
        "spki-public-key-der",
        "pkcs8-private-key-der",
        "encrypted-pkcs8-der",
    ] {
        assert_eq!(formats[label], 1, "{label}");
    }
    let cert_path = tree.join("0-cert-canary");
    let inventory = direct(&[
        "synthetic-pki-file",
        AT,
        cert_path.to_str().unwrap(),
        "snapshot",
    ]);
    assert!(inventory.status.success());
    assert!(ds_domain::x509::X509Snapshot::decode(&inventory.stdout).is_some());
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn sealed_format_distinguishes_complete_pem_certificates_and_pkcs8_from_armor() {
    let params = CertificateParams::new(vec![NAME.into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let second = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
    let cert = encode_pem("CERTIFICATE", certificate.der(), "\n");
    let second_pem = encode_pem("CERTIFICATE", second.der(), "\r\n");
    let bundle = format!("{cert}\n{second_pem}");
    let annotated = format!(
        "# synthetic-prologue-canary\r\n\r\n{cert}# synthetic-label-canary\r\n{second_pem}# synthetic-epilogue-canary\n"
    );
    let comment_inside = annotated.replace(
        "-----END CERTIFICATE-----",
        "# synthetic-comment-inside\n-----END CERTIFICATE-----",
    );
    let private = encode_pem("PRIVATE KEY", key.serialized_der(), "\r\n");
    let protected = encode_pem("ENCRYPTED PRIVATE KEY", ENCRYPTED_KEY, "\n");
    let combined_plain = format!("{private}{bundle}");
    let combined_protected = format!("{cert}{protected}{second_pem}");
    let mut wrong_parameters = ENCRYPTED_KEY.to_vec();
    wrong_parameters[15] = 0x04;
    for (input, format) in [
        (cert.clone(), "certificate_pem"),
        (bundle.clone(), "certificate_pem"),
        (annotated.clone(), "certificate_pem"),
        (comment_inside.clone(), "certificate_armor"),
        (format!("{annotated}{private}"), "certificate_armor"),
        (
            format!("{annotated}unclassified trailing data\n"),
            "certificate_armor",
        ),
        (cert.repeat(ds_pki::MAX_ITEMS), "certificate_pem"),
        (private.clone(), "pkcs8_private_key_pem"),
        (protected.clone(), "encrypted_pkcs8_pem"),
        (combined_plain.clone(), "certificate_with_pkcs8_key_pem"),
        (
            combined_protected.clone(),
            "certificate_with_encrypted_pkcs8_key_pem",
        ),
        (
            format!("{}{private}", cert.repeat(ds_pki::MAX_ITEMS)),
            "certificate_with_pkcs8_key_pem",
        ),
        (format!("{cert}{protected}{private}"), "certificate_armor"),
        (format!("{private}{bundle}{private}"), "private_key_armor"),
        (
            format!(
                "{cert}{}",
                encode_pem("ENCRYPTED PRIVATE KEY", &wrong_parameters, "\n")
            ),
            "certificate_armor",
        ),
        (cert.repeat(ds_pki::MAX_ITEMS + 1), "certificate_armor"),
        (
            cert.replace("END CERTIFICATE", "END PRIVATE KEY"),
            "certificate_armor",
        ),
        (
            encode_pem("CERTIFICATE", key.serialized_der(), "\n"),
            "certificate_armor",
        ),
        (
            format!(
                "{cert}{}",
                encode_pem("CERTIFICATE", key.serialized_der(), "\n")
            ),
            "certificate_armor",
        ),
        (
            "-----BEGIN CERTIFICATE-----\n????\n-----END CERTIFICATE-----\n".into(),
            "certificate_armor",
        ),
        (
            format!("{cert}synthetic trailing canary"),
            "certificate_armor",
        ),
        (private.repeat(2), "private_key_armor"),
        (
            private.replace("END PRIVATE KEY", "END ENCRYPTED PRIVATE KEY"),
            "private_key_armor",
        ),
        (
            encode_pem("PRIVATE KEY", certificate.der(), "\n"),
            "private_key_armor",
        ),
        (
            encode_pem(
                "PRIVATE KEY",
                &key.serialized_der()[..key.serialized_der().len() - 1],
                "\n",
            ),
            "private_key_armor",
        ),
        (
            encode_pem("ENCRYPTED PRIVATE KEY", &wrong_parameters, "\n"),
            "private_key_armor",
        ),
        (
            encode_pem("ENCRYPTED PRIVATE KEY", key.serialized_der(), "\n"),
            "private_key_armor",
        ),
        ("-----BEGIN PRIVATE KEY-----\n".into(), "private_key_armor"),
    ] {
        assert!(input.len() <= ds_discovery::formats::MAX_INPUT);
        let reply = verified_output(pipe(&["synthetic-format"], input.as_bytes()));
        assert_eq!(
            reply["hint"],
            json!({
                "format":format,"potential_credential_field":false,"credential_value_kinds":[]
            })
        );
    }

    let inventory = |input: &str| pipe(&["synthetic-pki", AT, "snapshot"], input.as_bytes());
    let expected = verified_output(inventory(&bundle));
    for input in [&annotated, &combined_plain, &combined_protected] {
        assert_eq!(verified_output(inventory(input)), expected);
    }
    for input in [
        comment_inside,
        format!("{annotated}{private}"),
        format!("{annotated}unclassified trailing data\n"),
        private.clone(),
        protected.clone(),
        format!("{cert}{protected}{private}"),
        format!("{private}{bundle}{private}"),
        format!(
            "{cert}{}",
            encode_pem("ENCRYPTED PRIVATE KEY", &wrong_parameters, "\n")
        ),
        format!(
            "{cert}{}",
            encode_pem("CERTIFICATE", key.serialized_der(), "\n")
        ),
        format!("{combined_plain}synthetic trailing canary"),
        format!("{combined_plain}{cert}"),
        format!("{}{protected}", cert.repeat(ds_pki::MAX_ITEMS + 1)),
    ] {
        refused(inventory(&input));
    }

    let tree = format_tree("tls-pem-formats");
    for (position, pem) in [
        annotated.clone(),
        private,
        protected,
        combined_plain,
        combined_protected.clone(),
        annotated,
        format!(
            "#{}\n{cert}",
            "a".repeat(ds_discovery::formats::MAX_INPUT - 5)
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut pem = pem.into_bytes();
        if position == 5 {
            pem.resize(ds_discovery::formats::MAX_INPUT + 1, b'\n');
        }
        fs::write(tree.join(format!("{position}-canary")), pem).unwrap();
    }
    let snapshot = Command::new(CLI)
        .env_clear()
        .args(["synthetic-format-tree", AT, "--with-headers", "--"])
        .arg(&tree)
        .output()
        .unwrap();
    fs::remove_dir_all(tree).unwrap();
    let body = verified_output(snapshot.clone());
    assert_eq!(
        body["samples"],
        json!([
            ["certificate_pem", false],
            ["pkcs8_private_key_pem", false],
            ["encrypted_pkcs8_pem", false],
            ["certificate_with_pkcs8_key_pem", false],
            ["certificate_with_encrypted_pkcs8_key_pem", false],
            ["certificate_armor", false],
            ["unrecognized_header", false]
        ])
    );
    assert_eq!(body["prefix_mask"], "0000000000000060");
    let row = verified_output(pipe(
        &[
            "from-format-snapshot",
            "find-evidence",
            "encrypted-pkcs8-pem",
        ],
        &snapshot.stdout,
    ));
    let rows = row["result"]["page"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["id"], "sample.02");
    assert_eq!(rows[1]["id"], "sample.04");
    let paired = verified_output(pipe(
        &[
            "from-format-snapshot",
            "find-evidence",
            "certificate-pem",
            "encrypted-pkcs8-pem",
        ],
        &snapshot.stdout,
    ));
    let rows = paired["result"]["page"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "sample.04");
    let observations = paired["result"]["observations"].as_array().unwrap();
    assert_eq!(observations.len(), 3);
    assert_eq!(
        observations
            .iter()
            .map(|observation| observation["rule_id"].as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>(),
        [
            "certificate-with-encrypted-pkcs8-key-pem",
            "certificate-pem",
            "encrypted-pkcs8-pem",
        ]
        .map(|label| format!("format.v{}.{label}", ds_domain::formats::RULE_VERSION))
        .into_iter()
        .collect()
    );
}

#[test]
fn mixed_pem_certificate_inventory_replays_native_recorded_positions() {
    let (public, _) = bundle();
    let key = KeyPair::generate().unwrap();
    let key = encode_pem("PRIVATE KEY", key.serialized_der(), "\n");
    let mixed = [key.as_bytes(), public.as_slice()].concat();
    let policy = json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME});
    let valid = verified_output(run(&["report"], policy.clone(), &public));
    assert_eq!(valid["result"]["status"], "verified");
    refused(run(&["report"], policy, &mixed));

    let root = format_tree("tls-pem-public-inventory");
    let db = root.join("catalog");
    let keys = root.join("keys");
    let source = root.join("source");
    for dir in [&db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let combined = source.join("a-canary");
    let bundle_file = source.join("b-canary");
    fs::write(&combined, mixed).unwrap();
    fs::write(&bundle_file, public).unwrap();
    let [db, keys, source, combined, bundle_file] =
        [&db, &keys, &source, &combined, &bundle_file].map(|path| path.to_str().unwrap());
    let init = pipe(&["init-key", keys], b"");
    assert!(init.status.success() && init.stderr.is_empty());
    let capture = [db, keys, "domain.synthetic", "pem-capture"];
    let scan = |capture: &[&str]| {
        verified_output(pipe(
            &[
                &["scan", "--summary", "--record-move-evidence", "--save"][..],
                capture,
                &["--", source],
            ]
            .concat(),
            b"",
        ))
    };
    scan(&capture);
    let first_at = "2099-06-03T00:00:00Z";
    let second_at = "2099-06-04T00:00:00Z";
    let snapshot = pipe(
        &[
            &["observe-occurrence-certificates"][..],
            &capture,
            &[
                first_at,
                "snapshot",
                "--",
                "occ.00000",
                combined,
                "occ.00001",
                bundle_file,
            ],
        ]
        .concat(),
        b"",
    );
    assert!(snapshot.status.success() && snapshot.stderr.is_empty());
    let captured = ds_domain::x509::X509Snapshot::decode(&snapshot.stdout).unwrap();
    assert_eq!(captured.certificates().len(), 2);
    let sources = captured.recorded_sources().unwrap();
    assert_eq!(
        sources
            .files
            .iter()
            .map(|file| file.ordinal)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(sources.files.iter().all(|file| file.certificates == [0, 1]));
    let archived = [db, keys, "domain.synthetic", "pem-inventory"];
    verified_output(pipe(
        &[&["put-x509"][..], &archived].concat(),
        &snapshot.stdout,
    ));
    let reopened = pipe(&[&["get-x509"][..], &archived].concat(), b"");
    assert!(reopened.status.success() && reopened.stderr.is_empty());
    assert_eq!(
        ds_domain::x509::X509Snapshot::decode(&reopened.stdout).unwrap(),
        captured
    );
    let comparison = verified_output(pipe(
        &[
            "synthetic-pki-between",
            first_at,
            combined,
            second_at,
            bundle_file,
            "snapshot",
        ],
        b"",
    ));
    assert_eq!(
        comparison["identical_certificates"],
        json!([[0, 0], [1, 1]])
    );
    scan(&[db, keys, "domain.synthetic", "pem-later"]);
    let recorded = verified_output(pipe(
        &[
            "compare-occurrence-certificates",
            db,
            keys,
            "domain.synthetic",
            "pem-capture",
            first_at,
            "pem-later",
            second_at,
            "snapshot",
            "--",
            "occ.00000",
            combined,
            "--",
            "occ.00001",
            bundle_file,
        ],
        b"",
    ));
    assert_eq!(
        recorded["identical_certificates"],
        comparison["identical_certificates"]
    );
    assert_eq!(
        recorded["earlier"]["recorded_sources"]["files"][0]["ordinal"],
        0
    );
    assert_eq!(
        recorded["later"]["recorded_sources"]["files"][0]["ordinal"],
        1
    );
    let comparison =
        ds_domain::x509::comparison::Comparison::decode(&serde_json::to_vec(&recorded).unwrap())
            .unwrap();
    let graph = comparison.graph().unwrap();
    for locator in [
        "capture.1.occ.00000.certificate.0",
        "capture.2.occ.00001.certificate.0",
    ] {
        assert!(graph.graph().nodes.iter().any(|node| {
            matches!(node, ds_domain::graph::Node::Occurrence { locator_id, .. } if locator_id == locator)
        }));
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn recorded_nginx_client_proof_reaches_only_proxy_certificate_declarations() {
    let root = format_tree("nginx-proxy-client");
    let db = root.join("catalog");
    let keys = root.join("keys");
    let source = root.join("source");
    for path in [&db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (bundle, _) = bundle_at(
        [(2099, 6, 2), (2099, 6, 4), (2099, 6, 1)],
        Some(RECORDED_URI),
    );
    let [config, certificate, key, passphrases, unrelated] = [
        (
            "a-canary",
            b"server { ssl_certificate b-canary; ssl_certificate_key e-canary; location /proxy-canary { proxy_ssl_certificate b-canary; proxy_ssl_certificate_key c-canary; proxy_ssl_password_file d-canary; } location /other-canary { proxy_ssl_certificate_key e-canary; } }" as &[u8],
        ),
        ("b-canary", &bundle),
        ("c-canary", b"fixture-proxy-key-canary"),
        ("d-canary", b"fixture-passphrase-canary"),
        ("e-canary", b"fixture-unrelated-key-canary"),
    ]
    .map(|(name, contents)| {
        let path = source.join(name);
        fs::write(&path, contents).unwrap();
        path
    });
    let updated = source.join("f-canary");
    let (replacement, _) = bundle_at(
        [(2099, 6, 3), (2099, 6, 5), (2099, 6, 2)],
        Some(RECORDED_URI),
    );
    fs::write(&updated, replacement).unwrap();
    let [db, keys, base] = [&db, &keys, &source].map(|path| path.to_str().unwrap());
    let selection = [db, keys, "domain.synthetic"];
    let capture = [db, keys, "domain.synthetic", "capture"];
    let later = [db, keys, "domain.synthetic", "later"];
    let init = pipe(&["init-key", keys], b"");
    assert!(init.status.success() && init.stderr.is_empty());
    verified_output(pipe(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &capture,
            &["--", base],
        ]
        .concat(),
        b"",
    ));
    let line = pipe(
        &[
            &["observe-occurrence-nginx-tls-lineage"][..],
            &capture,
            &[
                "2099-06-02T00:00:00Z",
                "--base",
                base,
                "--",
                "occ.00000",
                config.to_str().unwrap(),
                "occ.00001",
                certificate.to_str().unwrap(),
                "occ.00002",
                key.to_str().unwrap(),
                "occ.00003",
                passphrases.to_str().unwrap(),
                "occ.00004",
                unrelated.to_str().unwrap(),
            ],
        ]
        .concat(),
        b"",
    );
    assert!(line.status.success() && line.stderr.is_empty());
    let format = pipe(&["from-format-lineage", "snapshot"], &line.stdout);
    assert!(format.status.success());
    for (command, bytes) in [
        ("put-format", &format.stdout),
        ("put-format-lineage", &line.stdout),
    ] {
        verified_output(pipe(
            &[&[command][..], &selection, &["nginx"]].concat(),
            bytes,
        ));
    }
    let observed = "2099-06-03T00:00:00Z";
    for (run, policy) in [
        (
            "proxy",
            json!({"schema_version":3,"leaf":0,"anchors":[1],"client_uri":RECORDED_URI}),
        ),
        (
            "server",
            json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME}),
        ),
    ] {
        let input = format!("{policy}\n");
        let proof = pipe(
            &[
                &["verify-occurrence-certificates"][..],
                &capture,
                &[
                    observed,
                    "snapshot",
                    "--",
                    "occ.00001",
                    certificate.to_str().unwrap(),
                ],
            ]
            .concat(),
            input.as_bytes(),
        );
        verified_output(proof.clone());
        verified_output(pipe(
            &[&["put-x509"][..], &selection, &[run]].concat(),
            &proof.stdout,
        ));
    }
    let ns = ds_domain::graph::timestamp(observed)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let references = serde_json::to_vec(&json!([
        {"workload":17,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":31,"occurrence":1,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":99,"occurrence":4,"observed_ns":ns,"valid_from_ns":ns},
    ]))
    .unwrap();
    let declarations = pipe(&[&["lineage-snapshot"][..], &capture].concat(), &references);
    assert!(declarations.status.success() && declarations.stderr.is_empty());
    verified_output(pipe(
        &[&["put-lineage-with-receipt"][..], &capture].concat(),
        &declarations.stdout,
    ));

    fs::write(
        &config,
        b"server { location /proxy-canary { proxy_ssl_certificate f-canary; proxy_ssl_certificate_key c-canary; proxy_ssl_password_file ${PASSWORD_CANARY}; } }",
    )
    .unwrap();
    fs::write(&key, b"fixture-proxy-key-with-changed-metadata-canary").unwrap();
    verified_output(pipe(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &later,
            &["--", base],
        ]
        .concat(),
        b"",
    ));
    let later_at = "2099-06-04T00:00:00Z";
    let later_path = updated.to_str().unwrap();
    let later_line = pipe(
        &[
            &["observe-occurrence-nginx-tls-lineage"][..],
            &later,
            &[
                later_at,
                "--base",
                base,
                "--",
                "occ.00000",
                config.to_str().unwrap(),
                "occ.00005",
                later_path,
                "occ.00002",
                key.to_str().unwrap(),
            ],
        ]
        .concat(),
        b"",
    );
    assert!(later_line.status.success() && later_line.stderr.is_empty());
    let later_format = pipe(&["from-format-lineage", "snapshot"], &later_line.stdout);
    assert!(later_format.status.success() && later_format.stderr.is_empty());
    for (command, bytes) in [
        ("put-format", &later_format.stdout),
        ("put-format-lineage", &later_line.stdout),
    ] {
        verified_output(pipe(
            &[&[command][..], &selection, &["nginx-later"]].concat(),
            bytes,
        ));
    }
    let later_policy = format!(
        "{}\n",
        json!({
            "schema_version":3,"leaf":0,"anchors":[1],"client_uri":RECORDED_URI,
        })
    );
    let later_proof = pipe(
        &[
            &["verify-occurrence-certificates"][..],
            &later,
            &[later_at, "snapshot", "--", "occ.00005", later_path],
        ]
        .concat(),
        later_policy.as_bytes(),
    );
    verified_output(later_proof.clone());
    verified_output(pipe(
        &[&["put-x509"][..], &selection, &["proxy-later"]].concat(),
        &later_proof.stdout,
    ));
    let comparison = pipe(
        &[
            &["compare-occurrence-certificates"][..],
            &selection,
            &[
                "capture",
                observed,
                "later",
                later_at,
                "snapshot",
                "--",
                "occ.00001",
                certificate.to_str().unwrap(),
                "--",
                "occ.00005",
                later_path,
            ],
        ]
        .concat(),
        b"",
    );
    verified_output(comparison.clone());
    verified_output(pipe(
        &[&["put-x509-comparison"][..], &selection, &["proxy-pair"]].concat(),
        &comparison.stdout,
    ));
    let later_ns = ds_domain::graph::timestamp(later_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let later_refs = serde_json::to_vec(&json!([
        {"workload":18,"occurrence":0,"observed_ns":later_ns,"valid_from_ns":later_ns}
    ]))
    .unwrap();
    let later_declarations = pipe(&[&["lineage-snapshot"][..], &later].concat(), &later_refs);
    assert!(later_declarations.status.success() && later_declarations.stderr.is_empty());
    verified_output(pipe(
        &[&["put-lineage-with-receipt"][..], &later].concat(),
        &later_declarations.stdout,
    ));
    fs::rename(&source, root.join("moved")).unwrap();
    let review = |certificate_report| {
        let input = format!(
            "{}",
            json!({"schema_version":1,"certificate_report":certificate_report,"references_through":1})
        );
        let output = pipe(
            &[
                &["review-nginx-tls-certificates"][..],
                &selection,
                &["nginx", "--snapshot"],
            ]
            .concat(),
            input.as_bytes(),
        );
        verified_output(output)
    };
    let proxy = review("proxy");
    assert_eq!(proxy["schema_version"], 2);
    let portable = serde_json::to_vec(&proxy).unwrap();
    let report = verified_output(pipe(
        &["from-nginx-tls-certificate-review", "report"],
        &portable,
    ));
    assert_eq!(report["result"]["verified_path"]["usage"], "tls_client_uri");
    assert_eq!(
        report["result"]["bindings"][0]["locator"],
        "capture.1.occ.00001.certificate.0"
    );
    assert_eq!(
        report["result"]["nginx"]["files"][1]["settings"],
        json!([
            {"declaration":3,"block":2,"scope":"location","block_workload":"workload.3"}
        ])
    );
    let declared_keys = report["result"]["declared_key_files"].as_array().unwrap();
    assert_eq!(declared_keys.len(), 2);
    assert_eq!(declared_keys[0]["role"], "proxy_private_key");
    assert_eq!(declared_keys[1]["role"], "proxy_key_passphrase_file");
    let impact = verified_output(pipe(
        &["from-nginx-tls-certificate-review", "impact", "version.0"],
        &portable,
    ));
    let reached = impact["result"]["reached"].as_array().unwrap();
    for workload in ["workload.3", "workload.consumer.17", "workload.consumer.31"] {
        assert!(
            reached.iter().any(|entry| entry["id"] == workload),
            "{workload}"
        );
    }
    for workload in ["workload.2", "workload.4", "workload.consumer.99"] {
        assert!(
            !reached.iter().any(|entry| entry["id"] == workload),
            "{workload}"
        );
    }
    let server = review("server");
    assert_eq!(server["schema_version"], 1);
    let mut switched = proxy;
    switched["proof"] = server["proof"].clone();
    refused(pipe(
        &["from-nginx-tls-certificate-review", "report"],
        &serde_json::to_vec(&switched).unwrap(),
    ));
    let request = json!({
        "schema_version":1,
        "certificates":"proxy-pair",
        "earlier":{"configuration":"nginx","review":{"schema_version":1,"certificate_report":"proxy","references_through":1}},
        "later":{"configuration":"nginx-later","review":{"schema_version":1,"certificate_report":"proxy-later","references_through":2}},
        "pairing":{"earlier":3,"later":1,"alignment":{"workloads":[{"earlier":17,"later":18}]}}
    });
    let archived = [
        &["put-nginx-tls-certificate-comparison"][..],
        &selection,
        &["comparison"],
    ]
    .concat();
    verified_output(pipe(&archived, &serde_json::to_vec(&request).unwrap()));
    let reopened = pipe(
        &[
            &["get-nginx-tls-certificate-comparison"][..],
            &selection,
            &["comparison"],
        ]
        .concat(),
        b"",
    );
    assert_eq!(verified_output(reopened.clone())["schema_version"], 2);
    let response = verified_output(pipe(
        &["from-nginx-tls-certificate-comparison"],
        &reopened.stdout,
    ));
    let report = &response["result"];
    assert_eq!(report["verified_usage"], "tls_client_uri");
    assert_eq!(report["leaf_match"], "different_public_keys");
    assert_eq!(report["earlier"]["certificate_ordinal"], 1);
    assert_eq!(report["later"]["certificate_ordinal"], 5);
    assert_eq!(report["aligned_workloads"][0]["later"]["workload"], 18);
    let delta = &report["key_declaration_changes"][0];
    assert_eq!(delta["role"], "proxy_key_passphrase_file");
    assert_eq!(delta["earlier"]["in_separate_files"], 1);
    assert_eq!(delta["later"]["deferred"], 1);
    let history_args = [
        &["review-tls-key-file-history"][..],
        &selection,
        &["comparison", "nginx", "4", "2"],
    ]
    .concat();
    let history = verified_output(pipe(&history_args, b""));
    assert_eq!(history["result"]["role"], "proxy_private_key");
    assert_eq!(history["result"]["same_recorded_location"], true);
    assert_eq!(history["result"]["object"]["status"], "matching_tag");
    assert_eq!(history["result"]["object"]["metadata_changed"], true);
    let snapshot_args = [&history_args[..], &["--snapshot"]].concat();
    let catalog_file = Path::new(db).join("catalog.sqlite");
    let catalog_before = fs::read(&catalog_file).unwrap();
    let snapshot = pipe(&snapshot_args, b"");
    let portable_history = verified_output(snapshot.clone());
    assert_eq!(portable_history["history"], history["result"]);
    assert_eq!(portable_history["comparison"]["kind"], "nginx");
    assert_eq!(
        portable_history["comparison"]["certificate_comparison"],
        verified_output(reopened)
    );
    assert_eq!(
        verified_output(pipe(&["from-tls-key-file-history"], &snapshot.stdout)),
        history
    );
    for (field, invalid) in [
        ("role", json!("proxy_key_passphrase_file")),
        (
            "later",
            json!({
                "capture": history["result"]["later"]["capture"], "declaration":2,"ordinal":5
            }),
        ),
        ("object", json!({"status":"different_scan_scope"})),
        (
            "object",
            json!({"status":"matching_tag","metadata_changed":true,
                         "modified_time_changed":false,"object_tag":"CANARY"}),
        ),
    ] {
        let mut tampered = portable_history.clone();
        tampered["history"][field] = invalid;
        refused(pipe(
            &["from-tls-key-file-history"],
            &serde_json::to_vec(&tampered).unwrap(),
        ));
    }
    let regular = root.join("redirected");
    let redirected = Command::new(CLI)
        .env_clear()
        .args(snapshot_args)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&regular).unwrap())
        .output()
        .unwrap();
    refused(redirected);
    assert_eq!(fs::metadata(&regular).unwrap().len(), 0);
    fs::write(&regular, snapshot.stdout).unwrap();
    refused(
        Command::new(CLI)
            .env_clear()
            .arg("from-tls-key-file-history")
            .stdin(fs::File::open(regular).unwrap())
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read(catalog_file).unwrap(), catalog_before);
    let mut mixed = request;
    mixed["earlier"]["review"]["certificate_report"] = json!("server");
    mixed["pairing"]["earlier"] = json!(1);
    refused_selection(pipe(
        &[
            &["compare-catalog-nginx-tls-certificates"][..],
            &selection,
            &["--snapshot"],
        ]
        .concat(),
        &serde_json::to_vec(&mixed).unwrap(),
    ));
    assert_eq!(
        verified_output(pipe(&[&["verify"][..], &selection].concat(), b""))["verified"],
        true
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn recorded_mixed_pem_proof_reaches_the_declaring_web_server() {
    let root = format_tree("tls-mixed-pem-proof");
    let db = root.join("catalog");
    let keys = root.join("keys");
    let base = root.join("source");
    for dir in [&db, &keys, &base] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let key = KeyPair::generate().unwrap();
    let key = encode_pem("PRIVATE KEY", key.serialized_der(), "\n");
    let (certificates, crl) = bundle_at([(2099, 6, 2), (2099, 6, 4), (2099, 6, 1)], None);
    let combined = [key.as_bytes(), certificates.as_slice()].concat();
    let duplicate_key = [combined.as_slice(), key.as_bytes()].concat();
    let [nginx, apache, pem, crl, invalid, private_key, passphrase, unrelated_key] = [
        ("a-canary", b"server { ssl_certificate c-canary; ssl_certificate_key f-canary; ssl_password_file g-canary; } server { ssl_certificate outside-canary; ssl_certificate_key h-canary; }" as &[u8]),
        ("b-canary", b"<VirtualHost *:443>\nSSLCertificateFile c-canary\nSSLCertificateKeyFile f-canary\n</VirtualHost>\n"),
        ("c-canary", &combined),
        ("d-canary", &crl),
        ("e-canary", &duplicate_key),
        ("f-canary", key.as_bytes()),
        ("g-canary", b"synthetic-passphrase-canary\n"),
        ("h-canary", key.as_bytes()),
    ].map(|(name, contents)| {
        let path = base.join(name);
        fs::write(&path, contents).unwrap();
        path.into_os_string().into_string().unwrap()
    });
    let [db, keys, base] = [&db, &keys, &base].map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    let capture = [db, keys, "domain.synthetic", "capture"];
    let init = pipe(&["init-key", keys], b"");
    assert!(init.status.success() && init.stderr.is_empty());
    verified_output(pipe(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &capture,
            &["--", base],
        ]
        .concat(),
        b"",
    ));
    for (command, run, selection, key_files) in [
        (
            "observe-occurrence-nginx-tls-lineage",
            "nginx",
            ["occ.00000", nginx.as_str()],
            &[
                "occ.00005",
                private_key.as_str(),
                "occ.00006",
                passphrase.as_str(),
                "occ.00007",
                unrelated_key.as_str(),
            ][..],
        ),
        (
            "observe-occurrence-apache-tls-lineage",
            "apache",
            ["occ.00001", apache.as_str()],
            &["occ.00005", private_key.as_str()][..],
        ),
    ] {
        let output = pipe(
            &[
                &[command][..],
                &capture,
                &["2099-06-02T00:00:00Z", "--base", base, "--"],
                &selection,
                &["occ.00002", &pem],
                key_files,
            ]
            .concat(),
            b"",
        );
        assert!(output.status.success() && output.stderr.is_empty());
        let format = pipe(&["from-format-lineage", "snapshot"], &output.stdout);
        assert!(format.status.success() && format.stderr.is_empty());
        verified_output(pipe(
            &[&["put-format"][..], &scope, &[run]].concat(),
            &format.stdout,
        ));
        verified_output(pipe(
            &[&["put-format-lineage"][..], &scope, &[run]].concat(),
            &output.stdout,
        ));
    }
    let verify = |mode: &str, options: &[&str], selection: &[&str], policy: Value| {
        let mut policy = serde_json::to_vec(&policy).unwrap();
        policy.push(b'\n');
        pipe(
            &[
                &["verify-occurrence-certificates"][..],
                &capture,
                &["2099-06-03T00:00:00Z", mode],
                options,
                &["--"],
                selection,
            ]
            .concat(),
            &policy,
        )
    };
    let allow = ["--allow-pkcs8-envelope"];
    let selection = ["occ.00002", pem.as_str()];
    let policy = json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME});
    refused_selection(verify("report", &[], &selection, policy.clone()));
    refused_selection(verify(
        "report",
        &allow,
        &["occ.00004", &invalid],
        policy.clone(),
    ));
    let mut wrong_name = policy.clone();
    wrong_name["server_name"] = json!("unrelated.synthetic.invalid");
    let mismatch = verified_output(verify("report", &allow, &selection, wrong_name));
    assert_eq!(mismatch["result"]["status"], "name_mismatch");
    let proof = verify("snapshot", &allow, &selection, policy.clone());
    let stored = verified_output(proof.clone());
    assert_eq!(stored["verified_path"]["path"], json!([0, 1]));
    assert_eq!(
        stored["recorded_sources"]["files"],
        json!([{"ordinal":2,"certificates":[0,1]}])
    );
    verified_output(pipe(
        &[&["put-x509"][..], &scope, &["combined-proof"]].concat(),
        &proof.stdout,
    ));

    let mut crl_policy = policy;
    crl_policy["schema_version"] = json!(6);
    let revoked = verified_output(verify(
        "report",
        &allow,
        &["occ.00002", &pem, "--", "occ.00003", &crl],
        crl_policy,
    ));
    assert_eq!(revoked["result"]["status"], "revoked");
    assert_eq!(revoked["result"]["recorded_crl_files"], json!([3]));
    fs::rename(&pem, root.join("moved-canary")).unwrap();
    fs::rename(&private_key, root.join("moved-key-canary")).unwrap();
    let nginx_request = br#"{"schema_version":1,"certificate_report":"combined-proof"}"#;
    let nginx = pipe(
        &[
            &["review-nginx-tls-certificates"][..],
            &scope,
            &["nginx", "--snapshot"],
        ]
        .concat(),
        nginx_request,
    );
    assert!(nginx.status.success() && nginx.stderr.is_empty());
    let nginx_report = verified_output(pipe(
        &["from-nginx-tls-certificate-review", "report"],
        &nginx.stdout,
    ));
    assert_eq!(
        nginx_report["result"]["bindings"][0]["locator"],
        "capture.1.occ.00002.certificate.0"
    );
    assert_eq!(
        nginx_report["result"]["declared_key_files"],
        json!([
            {"declaration":2,"scope":"server","block":1,"role":"private_key",
                "target":{"status":"selected","ordinal":5,"node_id":"sample.02"}},
            {"declaration":3,"scope":"server","block":1,"role":"key_passphrase_file",
                "target":{"status":"selected","ordinal":6,"node_id":"sample.03"}}
        ])
    );
    let apache = pipe(
        &[
            &["review-apache-tls-certificate"][..],
            &scope,
            &["apache", "combined-proof", "1", "snapshot"],
        ]
        .concat(),
        b"",
    );
    assert!(apache.status.success() && apache.stderr.is_empty());
    let apache_report = verified_output(pipe(
        &["from-apache-tls-certificate-review"],
        &apache.stdout,
    ));
    assert_eq!(apache_report["result"]["certificate_ordinal"], 2);
    assert_eq!(
        apache_report["result"]["declared_key_files"],
        json!([
            {"declaration":2,"scope":"virtual_host","role":"private_key",
                "target":{"status":"selected","ordinal":5,"node_id":"file.1.occ.00005"}}
        ])
    );
    for (command, server, review, key_nodes) in [
        (
            "from-nginx-tls-certificate-review",
            "workload.2",
            nginx,
            &["sample.02", "sample.03"][..],
        ),
        (
            "from-apache-tls-certificate-review",
            "workload.apache",
            apache,
            &["file.1.occ.00005"][..],
        ),
    ] {
        for (as_of, reaches_server) in [
            ("2099-06-02T00:00:00Z", false),
            ("2099-06-03T00:00:00Z", true),
        ] {
            let impact = verified_output(pipe(
                &[
                    command,
                    "impact",
                    "version.0",
                    "--as-of",
                    as_of,
                    "--known-at",
                    "2099-06-03T00:00:00Z",
                ],
                &review.stdout,
            ));
            assert_eq!(
                impact["result"]["reached"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| {
                        entry["id"] == server && entry["confirmed_path_found"] == false
                    }),
                reaches_server,
                "{command}: {impact}"
            );
        }
        for &key_node in key_nodes {
            let impact = verified_output(pipe(
                &[
                    command,
                    "impact",
                    key_node,
                    "--as-of",
                    "2099-06-02T00:00:00Z",
                    "--known-at",
                    "2099-06-03T00:00:00Z",
                ],
                &review.stdout,
            ));
            let reached = impact["result"]["reached"].as_array().unwrap();
            assert!(reached
                .iter()
                .any(|entry| entry["id"] == server && entry["confirmed_path_found"] == false));
            assert!(reached
                .iter()
                .all(|entry| entry["id"] != "workload.3" && entry["id"] != "version.0"));
        }
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn sealed_format_recognizes_pem_requests_and_labels_an_oversized_prefix() {
    let params = CertificateParams::new(vec![NAME.into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let request = params.serialize_request(&key).unwrap();
    let standard = "CERTIFICATE REQUEST";
    let pem = encode_pem(standard, request.der(), "\n");
    let legacy = encode_pem("NEW CERTIFICATE REQUEST", request.der(), "\r\n");
    for text in [&pem, &legacy] {
        let reply = verified_output(pipe(&["synthetic-format"], text.as_bytes()));
        assert_eq!(
            reply["hint"],
            json!({"format":"certificate_request_pem", "potential_credential_field":false,
                "credential_value_kinds":[]})
        );
    }
    let certificate = params.self_signed(&key).unwrap();
    let trailing_der = [request.der().as_ref(), b"\x00"].concat();
    for text in [
        pem.replace("END CERTIFICATE REQUEST", "END NEW CERTIFICATE REQUEST"),
        pem.repeat(2),
        format!("{pem}trailing bytes\n"),
        encode_pem(standard, &trailing_der, "\n"),
        encode_pem(
            standard,
            &request.der().as_ref()[..request.der().len() - 1],
            "\n",
        ),
        encode_pem(standard, certificate.der(), "\n"),
        format!("-----BEGIN {standard}-----\n"),
    ] {
        let reply = verified_output(pipe(&["synthetic-format"], text.as_bytes()));
        assert!(!reply["hint"]["format"]
            .as_str()
            .unwrap()
            .starts_with("certificate_request"));
    }

    let tree = format_tree("tls-request-formats");
    fs::write(tree.join("a-canary"), &pem).unwrap();
    let mut large = legacy.into_bytes();
    large.resize(ds_domain::formats::MAX_FORMAT_INPUT_BYTES + 1, b'\n');
    fs::write(tree.join("b-canary"), &large).unwrap();
    let batch = Command::new(CLI)
        .env_clear()
        .args(["synthetic-format-tree", AT, "--with-headers", "--"])
        .arg(&tree)
        .output()
        .unwrap();
    fs::remove_dir_all(tree).unwrap();
    let result = verified_output(batch.clone());
    assert_eq!(
        result["samples"],
        json!([
            ["certificate_request_pem", false],
            ["certificate_request_armor", false]
        ])
    );
    assert_eq!(result["prefix_mask"], "0000000000000002");
    let report = verified_output(pipe(&["from-format-snapshot", "overview"], &batch.stdout));
    let counts = &report["result"]["synthetic_format_observations"];
    assert_eq!(counts["by_format"]["certificate-request-pem"], 1);
    assert_eq!(counts["by_format"]["certificate-request-armor"], 1);
    assert_eq!(counts["prefix_samples"], 1);
}

#[test]
fn proved_request_and_certificate_share_only_the_observed_public_key() {
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let params = CertificateParams::new(vec![NAME.into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let request = params.serialize_request(&key).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let unrelated = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("pki-request-{}-{nonce}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let fixture = Fixture(dir);
    let csr = fixture.0.join("request-canary");
    let cert = fixture.0.join("certificate-canary");
    fs::write(&csr, request.der()).unwrap();
    fs::write(&cert, certificate.der()).unwrap();
    let run = |query: &str| {
        let output = Command::new(CLI)
            .env_clear()
            .args(["synthetic-pki-request", AT])
            .arg(&csr)
            .arg(&cert)
            .arg(query)
            .output()
            .unwrap();
        for bytes in [&output.stdout, &output.stderr] {
            let text = std::str::from_utf8(bytes).unwrap();
            assert!(!text.contains("canary") && !text.contains("-----BEGIN"));
        }
        output
    };
    let expected = verified_output(run("report"));
    assert_eq!(
        expected["result"],
        json!({
            "schema_version": 1,
            "observed_at": ds_domain::graph::timestamp(AT).unwrap().timestamp(),
            "request_key_algorithm": "ec",
            "certificate_key_algorithm": "ec",
            "same_encoded_public_key": true,
        })
    );

    let mut pem = Vec::from(b"-----BEGIN CERTIFICATE REQUEST-----\r\n".as_slice());
    for line in data_encoding::BASE64
        .encode(request.der())
        .as_bytes()
        .chunks(64)
    {
        pem.extend_from_slice(line);
        pem.extend_from_slice(b"\r\n");
    }
    pem.extend_from_slice(b"-----END CERTIFICATE REQUEST-----\r\n");
    fs::write(&csr, &pem).unwrap();
    fs::write(&cert, pem_bundle(&[&certificate])).unwrap();
    assert_eq!(verified_output(run("report")), expected);
    let snapshot = run("snapshot");
    assert!(snapshot.status.success() && snapshot.stderr.is_empty());

    fs::write(&cert, unrelated.der()).unwrap();
    let different = run("snapshot");
    assert!(different.status.success() && different.stderr.is_empty());
    assert_eq!(
        verified_output(pipe(
            &["from-x509-request-comparison", "report"],
            &different.stdout
        ))["result"]["same_encoded_public_key"],
        false
    );
    let key_lineage = |snapshot: &Output| {
        verified_output(pipe(
            &["from-x509-request-comparison", "lineage", "key-version.0"],
            &snapshot.stdout,
        ))
    };
    let shared = key_lineage(&snapshot);
    let separate = key_lineage(&different);
    let reaches = |report: &Value, id: &str| {
        report["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == id)
    };
    assert!(reaches(&shared, "version.request") && reaches(&shared, "version.certificate"));
    assert!(reaches(&separate, "version.request") && !reaches(&separate, "version.certificate"));
    let links = shared["result"]["links"].to_string();
    assert!(!links.contains("SIGNED_BY") && !links.contains("ISSUED_BY"));
    let impact = verified_output(pipe(
        &["from-x509-request-comparison", "impact", "version.request"],
        &snapshot.stdout,
    ));
    assert!(!reaches(&impact, "version.certificate"));

    let mut report: Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    report["certificate_key_algorithm"] = json!("rsa");
    refused(pipe(
        &["from-x509-request-comparison", "report"],
        &serde_json::to_vec(&report).unwrap(),
    ));

    let mut invalid = request.der().to_vec();
    *invalid.last_mut().unwrap() ^= 1;
    fs::write(&csr, invalid).unwrap();
    fs::write(&cert, certificate.der()).unwrap();
    refused(run("report"));
    fs::write(&csr, &pem).unwrap();
    fs::write(&cert, pem_bundle(&[&certificate, &unrelated])).unwrap();
    refused(run("report"));
    fs::write(&cert, vec![b'x'; ds_pki::MAX_DER + 1]).unwrap();
    refused(run("report"));
    drop(fixture);
    assert!(!csr.exists() && !cert.exists());
    assert_eq!(
        verified_output(pipe(
            &["from-x509-request-comparison", "report"],
            &snapshot.stdout
        )),
        expected
    );
}

#[test]
fn request_comparison_binds_approved_scan_positions_and_replays_after_move() {
    const OBSERVED: &str = "2099-03-01T00:00:00Z";
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("pki-recorded-request-{nonce}"));
    let catalog = root.join("catalog");
    let keys = root.join("key");
    let input = root.join("source");
    for path in [&root, &catalog, &keys, &input] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let params = CertificateParams::new(vec![NAME.into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = input.join("a-canary");
    let csr = input.join("c-canary");
    fs::write(&cert, params.self_signed(&key).unwrap().der()).unwrap();
    fs::write(input.join("b-canary"), b"unrelated synthetic file").unwrap();
    fs::write(&csr, params.serialize_request(&key).unwrap().der()).unwrap();
    let [catalog, keys, input, csr, cert] =
        [&catalog, &keys, &input, &csr, &cert].map(|path| path.to_str().unwrap());
    assert!(pipe(&["init-key", keys], b"").status.success());
    let domain = "domain.synthetic";
    verified_output(pipe(
        &[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            catalog,
            keys,
            domain,
            "capture",
            input,
        ],
        b"",
    ));
    let compare = |request_ordinal, certificate_ordinal| {
        pipe(
            &[
                "compare-occurrence-x509-request",
                catalog,
                keys,
                domain,
                "capture",
                OBSERVED,
                "snapshot",
                "--",
                request_ordinal,
                csr,
                certificate_ordinal,
                cert,
            ],
            b"",
        )
    };
    refused_selection(compare("occ.00000", "occ.00002"));
    refused_selection(compare("occ.00002", "occ.00002"));
    let snapshot = compare("occ.00002", "occ.00000");
    let body = verified_output(snapshot.clone());
    assert_eq!(body["schema_version"], 2);
    assert_eq!(body["recorded_sources"]["request_ordinal"], 2);
    assert_eq!(body["recorded_sources"]["certificate_ordinal"], 0);
    assert_eq!(body["same_encoded_public_key"], true);
    let archive = |observed| {
        pipe(
            &[
                "compare-occurrence-x509-request",
                catalog,
                keys,
                domain,
                "capture",
                observed,
                "archive",
                "request-comparison",
                "--",
                "occ.00002",
                csr,
                "occ.00000",
                cert,
            ],
            b"",
        )
    };
    for _ in 0..2 {
        assert_eq!(verified_output(archive(OBSERVED)), json!({"stored":true}));
    }
    refused_selection(archive("2099-03-02T00:00:00Z"));
    fs::rename(input, root.join("moved")).unwrap();
    refused_selection(compare("occ.00002", "occ.00000"));
    let reopened = verified_output(pipe(
        &["from-x509-request-comparison", "report"],
        &snapshot.stdout,
    ));
    assert_eq!(reopened["result"], body);
    let get = |db| {
        pipe(
            &[
                "get-x509-request-comparison",
                db,
                keys,
                domain,
                "request-comparison",
            ],
            b"",
        )
    };
    assert_eq!(verified_output(get(catalog)), body);
    let export = |db, destination| {
        pipe(
            &[
                "export-x509-request-comparison-source",
                db,
                keys,
                domain,
                "request-comparison",
                destination,
            ],
            b"",
        )
    };
    let scan = verified_output(pipe(&["snapshot", catalog, keys, domain, "capture"], b""));
    let source = json!({"schema_version":1,"scan_run":71,"scan":scan,"comparison":body});
    assert_eq!(verified_output(export(catalog, "71")), source);
    refused(export(catalog, "0"));
    let copy = root.join("copy");
    fs::DirBuilder::new().mode(0o700).create(&copy).unwrap();
    let copy = copy.to_str().unwrap();
    verified_output(pipe(&["copy", catalog, keys, domain, copy, keys], b""));
    verified_output(pipe(&["verify", copy, keys, domain], b""));
    assert_eq!(verified_output(get(copy)), body);
    assert_eq!(verified_output(export(copy, "71")), source);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn sealed_server_verification_reports_the_path_and_confirms_its_edges() {
    let (pem, _) = bundle();
    let mut header = json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME});
    let report = verified_output(run(&["report"], header.clone(), &pem));
    assert_eq!(
        report,
        json!({"schema_version":1,"synthetic":true,"result":{
            "observed_at":AT,"leaf":0,"revocation_checked":false,"status":"verified","path":[0,1]
        }})
    );
    let lineage = verified_output(run(&["lineage", "version.0"], header.clone(), &pem));
    assert!(lineage["result"]["links"]
        .as_array()
        .unwrap()
        .iter()
        .any(|link| link["kind"] == "assertion" && link["relationship_id"] == "verified.0.1"));
    assert!(lineage["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|node| { node["id"] == "version.1" && node["confirmed_path_found"] == true }));
    header["server_name"] = json!("mismatch-canary.invalid");
    let rejected = verified_output(run(&["report"], header.clone(), &pem));
    assert_eq!(rejected["result"]["status"], "name_mismatch");
    assert!(rejected["result"].get("path").is_none());
    refused(run(&["snapshot"], header.clone(), &pem));
    refused(run(&["lineage", "version.0"], header.clone(), &pem));
    refused(run(&["report", "unexpected"], header.clone(), &pem));
    header["private_input"] = json!("canary");
    refused(run(&["report"], header, &pem));

    let output = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["synthetic-pki-verify", AT, "report"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    refused(output);
}

#[test]
fn sealed_server_verification_refuses_a_revoked_chain() {
    let (mut pem, crl) = bundle();
    let header = json!({"schema_version":2,"leaf":0,"anchors":[1],"server_name":NAME,"crl_sizes":[crl.len()]});
    refused(run(&["report"], header.clone(), &pem));
    pem.extend_from_slice(&crl);
    let report = verified_output(run(&["report"], header.clone(), &pem));
    assert_eq!(
        report,
        json!({"schema_version":1,"synthetic":true,"result":{
            "observed_at":AT,"leaf":0,"revocation_checked":true,"status":"revoked"
        }})
    );
    refused(run(&["lineage", "version.0"], header, &pem));
}

#[test]
fn sealed_crl_attribution_replays_affected_declarations_without_confirming_a_path() {
    let (mut pem, crl) = bundle();
    let policy = json!({"schema_version":5,"leaf":0,"anchors":[1],"server_name":NAME,
        "crl_sizes":[crl.len()],"references":{"stores":[[7,1]],"deployments":[[3,0],[4,1]]}});
    pem.extend_from_slice(&crl);
    let report = verified_output(run(&["report"], policy.clone(), &pem));
    assert_eq!(report["result"]["status"], "revoked");
    assert_eq!(
        report["result"]["revocation_evidence"]["path"],
        json!([0, 1])
    );
    let portable = run(&["snapshot"], policy.clone(), &pem);
    assert!(portable.status.success());
    let document: Value = serde_json::from_slice(&portable.stdout).unwrap();
    assert_eq!(document["schema_version"], 4);
    assert!(document.get("verified_path").is_none());
    assert!(!String::from_utf8_lossy(&portable.stdout).contains("canary"));
    let direct = verified_output(run(&["revocation"], policy.clone(), &pem));
    assert_eq!(
        direct,
        verified_output(pipe(
            &["from-x509-snapshot", "revocation"],
            &portable.stdout
        ))
    );
    assert_eq!(direct["result"]["verified"], false);
    assert_eq!(
        direct["result"]["revoked"][0]["deployments"],
        json!([[3, 0]])
    );
    assert_eq!(direct["result"]["revoked"][0]["stores"], json!([]));
    assert_eq!(direct["result"]["revoked"][0]["check"]["certificate"], 0);
    refused(run(&["impact", "version.1"], policy.clone(), &pem));
    for (field, invalid) in [
        ("/revocation_evidence/checks/0/certificate", json!(1)),
        ("/revocation_evidence/checks/0/issuer", json!(0)),
        ("/revocation_evidence/checks/0/list", json!(12)),
        ("/revocation_evidence/checks/0/next_update", json!(0)),
        ("/revocation_evidence/checks/0/revoked_at", json!(null)),
    ] {
        let mut corrupt = document.clone();
        *corrupt.pointer_mut(field).unwrap() = invalid;
        refused(pipe(
            &["from-x509-snapshot", "revocation"],
            &serde_json::to_vec(&corrupt).unwrap(),
        ));
    }
    let mut corrupt = document.clone();
    corrupt["verified_path"] = json!({"path":[0,1],"revocation_checked":true});
    refused(pipe(
        &["from-x509-snapshot", "revocation"],
        &serde_json::to_vec(&corrupt).unwrap(),
    ));
    let mut corrupt = document;
    corrupt["revocation_evidence"]["checks"][0]["path"] = json!("CANARY");
    refused(pipe(
        &["from-x509-snapshot", "revocation"],
        &serde_json::to_vec(&corrupt).unwrap(),
    ));
    let mut mismatched = policy;
    mismatched["server_name"] = json!("mismatch-canary.invalid");
    let report = verified_output(run(&["report"], mismatched.clone(), &pem));
    assert_eq!(report["result"]["status"], "revoked");
    assert!(report["result"].get("revocation_evidence").is_none());
    refused(run(&["snapshot"], mismatched, &pem));
}

#[test]
fn sealed_client_verification_binds_one_workload_uri_and_checks_supplied_crls() {
    const URI: &str = "spiffe://client-canary.invalid/workload/fixture";
    const OTHER: &str = "spiffe://client-canary.invalid/workload/fixture-other";
    let mut root = CertificateParams::default();
    root.distinguished_name
        .push(DnType::CommonName, "synthetic-client-root-canary");
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut constrained_root = root.clone();
    let root_key = KeyPair::generate().unwrap();
    let root_cert = root.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(root, root_key);
    let mut leaf = CertificateParams::new(vec![NAME.into()]).unwrap();
    leaf.distinguished_name.push(DnType::CommonName, URI);
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    leaf.serial_number = Some(51u64.into());
    leaf.subject_alt_names
        .push(SanType::URI(URI.try_into().unwrap()));
    let issue = |parameters: &CertificateParams| {
        let certificate = parameters
            .signed_by(&KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        pem_bundle(&[&certificate, &root_cert])
    };
    let pem = issue(&leaf);
    let header = json!({"schema_version":3,"leaf":0,"anchors":[1],"client_uri":URI});
    let report = verified_output(run(&["report"], header.clone(), &pem));
    assert_eq!(
        report["result"],
        json!({
            "observed_at":AT, "leaf":0, "usage":"tls_client_uri", "revocation_checked":false,
            "status":"verified", "path":[0,1]
        })
    );
    let snapshot = run(&["snapshot"], header.clone(), &pem);
    let value = verified_output(snapshot.clone());
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["verified_path"]["usage"], "tls_client_uri");
    let graph = verified_output(pipe(&["from-x509-snapshot", "catalog"], &snapshot.stdout));
    assert!(graph["result"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["rule_id"] == "x509.client-uri-path.v1"));
    let mut mismatch = header.clone();
    mismatch["client_uri"] = json!(OTHER);
    assert_eq!(
        verified_output(run(&["report"], mismatch.clone(), &pem))["result"]["status"],
        "name_mismatch"
    );
    refused(run(&["snapshot"], mismatch, &pem));

    for (field, invalid) in [
        (
            "client_uri",
            json!("spiffe://client-canary.invalid/workload/*"),
        ),
        (
            "client_uri",
            json!("spiffe://client-canary.invalid/workload/../fixture"),
        ),
        (
            "client_uri",
            json!("spiffe://client-canary.invalid:443/workload/fixture"),
        ),
        (
            "client_uri",
            json!("spiffe://client-canary.invalid/workload/%66ixture"),
        ),
        (
            "client_uri",
            json!("spiffe://client-canary.invalid/workload/fixture?mode=1"),
        ),
        ("client_uri", Value::Null),
        ("server_name", json!(NAME)),
        ("schema_version", json!(1)),
        ("crl_sizes", Value::Null),
    ] {
        let mut invalid_policy = header.clone();
        invalid_policy[field] = invalid;
        refused(run(&["report"], invalid_policy, &pem));
    }
    let check = |params: &CertificateParams, status| {
        let pem = issue(params);
        let report = verified_output(run(&["report"], header.clone(), &pem));
        assert_eq!(report["result"]["status"], status);
        refused(run(&["snapshot"], header.clone(), &pem));
    };
    let mut wrong_usage = leaf.clone();
    wrong_usage.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    check(&wrong_usage, "path_rejected");
    wrong_usage.extended_key_usages.clear();
    check(&wrong_usage, "path_rejected");
    let mut unsuitable_key = leaf.clone();
    unsuitable_key.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
    check(&unsuitable_key, "path_rejected");
    let mut ambiguous = leaf.clone();
    ambiguous
        .subject_alt_names
        .push(SanType::URI(OTHER.try_into().unwrap()));
    check(&ambiguous, "name_mismatch");
    ambiguous
        .subject_alt_names
        .retain(|name| !matches!(name, SanType::URI(_)));
    check(&ambiguous, "name_mismatch");

    // The local path verifier fails closed on URI name constraints even when
    // this fixture's trust domain is the permitted subtree.
    let domain = b"client-canary.invalid";
    let len = u8::try_from(domain.len()).unwrap();
    let mut contents = vec![0x30, len + 6, 0xa0, len + 4, 0x30, len + 2, 0x86, len];
    contents.extend_from_slice(domain);
    let mut extension = rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 30], contents);
    extension.set_criticality(true);
    constrained_root.custom_extensions.push(extension);
    let key = KeyPair::generate().unwrap();
    let anchor = constrained_root.self_signed(&key).unwrap();
    let constrained = Issuer::new(constrained_root, key);
    let issued = leaf
        .signed_by(&KeyPair::generate().unwrap(), &constrained)
        .unwrap();
    let constrained = pem_bundle(&[&issued, &anchor]);
    let report = verified_output(run(&["report"], header.clone(), &constrained));
    assert_eq!(report["result"]["status"], "path_rejected");
    refused(run(&["snapshot"], header.clone(), &constrained));

    for (revoked, expected) in [(false, "verified"), (true, "revoked")] {
        let revoked_certs = if revoked {
            vec![RevokedCertParams {
                serial_number: 51u64.into(),
                revocation_time: date_time_ymd(2026, 2, 27),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            }]
        } else {
            Vec::new()
        };
        let crl = CertificateRevocationListParams {
            this_update: date_time_ymd(2026, 2, 28),
            next_update: date_time_ymd(2026, 3, 2),
            crl_number: 1u64.into(),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();
        let mut policy = header.clone();
        policy["crl_sizes"] = json!([crl.der().len()]);
        refused(run(&["report"], policy.clone(), &pem));
        let mut framed = pem.clone();
        framed.extend_from_slice(crl.der());
        let result = verified_output(run(&["report"], policy.clone(), &framed));
        assert_eq!(result["result"]["status"], expected);
        assert_eq!(result["result"]["revocation_checked"], true);
        let mut with_references = policy.clone();
        with_references["schema_version"] = json!(4);
        with_references["references"] = json!({"stores":[[7,1]],"deployments":[[7,0]]});
        let combined = run(&["snapshot"], with_references, &framed);
        if revoked {
            refused(combined);
        } else {
            let report = verified_output(combined);
            assert_eq!(report["schema_version"], 3);
            assert_eq!(
                report["verified_path"],
                json!({"path":[0,1],"revocation_checked":true,"usage":"tls_client_uri"})
            );
            assert_eq!(report["references"]["deployments"], json!([[7, 0]]));
        }
        let snapshot = run(&["snapshot"], policy, &framed);
        if revoked {
            refused(snapshot);
        } else {
            let graph = verified_output(pipe(&["from-x509-snapshot", "catalog"], &snapshot.stdout));
            assert!(graph["result"]["observations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["rule_id"] == "x509.client-uri-path.crl.v1"));
        }
    }
}

#[test]
fn verified_path_reaches_declared_consumers_without_transferring_impact_by_key() {
    let mut root = CertificateParams::default();
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = KeyPair::generate().unwrap();
    let anchor = root.self_signed(&key).unwrap();
    let issuer = Issuer::new(root, key);
    let shared = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec![NAME.into()]).unwrap();
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.serial_number = Some(1u64.into());
    let earlier = leaf.signed_by(&shared, &issuer).unwrap();
    leaf.serial_number = Some(2u64.into());
    let other = leaf.signed_by(&shared, &issuer).unwrap();
    let bundle = pem_bundle(&[&earlier, &anchor, &other]);
    let header = json!({
        "schema_version":4,"leaf":0,"anchors":[1],"server_name":NAME,
        "references":{"stores":[[7,1]],"deployments":[[7,0],[8,2]]}
    });
    let report = verified_output(run(&["report"], header.clone(), &bundle));
    assert_eq!(report["result"]["declared_references"], 3);
    assert_eq!(report["result"]["path"], json!([0, 1]));
    let snapshot = run(&["snapshot"], header.clone(), &bundle);
    let value = verified_output(snapshot.clone());
    assert_eq!(value["schema_version"], 3);
    assert_eq!(value["certificates"][0]["identical_spki"], json!([2]));
    assert_eq!(value["certificates"][2]["matching_signers"], json!([1]));
    let read = |args: &[&str]| verified_output(pipe(args, &snapshot.stdout));
    let inventory = read(&["from-x509-snapshot", "inventory"]);
    assert_eq!(inventory["result"]["references"], header["references"]);
    let direct = verified_output(run(
        &["impact", "version.1", "--as-of", AT],
        header.clone(),
        &bundle,
    ));
    assert_eq!(
        read(&["from-x509-snapshot", "impact", "version.1", "--as-of", AT]),
        direct
    );
    let reached = direct["result"]["reached"].as_array().unwrap();
    for (id, confirmed, hops) in [
        ("version.0", true, 1),
        ("store.7", false, 1),
        ("deployment.7", false, 2),
    ] {
        let node = reached.iter().find(|node| node["id"] == id).unwrap();
        assert_eq!(node["confirmed_path_found"], confirmed, "{id}");
        assert_eq!(node["min_hops"], hops, "{id}");
    }
    assert!(!reached
        .iter()
        .any(|node| node["id"] == "deployment.8" || node["id"] == "version.2"));
    let before = read(&[
        "from-x509-snapshot",
        "impact",
        "version.1",
        "--as-of",
        "2026-02-28T23:59:59Z",
    ]);
    assert!(!before["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|node| node["id"] == "deployment.7"));

    for refs in [
        Value::Null,
        json!([[[7, 1]], [[7, 0]]]),
        json!({"stores":[],"deployments":[]}),
        json!({"stores":[[7,3]],"deployments":[]}),
        json!({"stores":[[0,1]],"deployments":[]}),
        json!({"stores":[],"deployments":[[7,0],[7,0]]}),
        json!({"stores":[],"deployments":[[7,0]],"name":"synthetic-canary"}),
    ] {
        let mut bad = header.clone();
        bad["references"] = refs;
        refused(run(&["snapshot"], bad, &bundle));
    }
    let mut bad = header.clone();
    bad["schema_version"] = json!(1);
    refused(run(&["snapshot"], bad, &bundle));
    let mut bad = header.clone();
    bad.as_object_mut().unwrap().remove("references");
    refused(run(&["snapshot"], bad, &bundle));
    let mut bad = header.clone();
    bad["client_uri"] = json!("spiffe://synthetic-canary.invalid/app");
    refused(run(&["snapshot"], bad, &bundle));
    let mut mismatch = header;
    mismatch["server_name"] = json!("other-canary.invalid");
    let failed = verified_output(run(&["report"], mismatch.clone(), &bundle));
    assert_eq!(failed["result"]["status"], "name_mismatch");
    assert!(failed["result"].get("declared_references").is_none());
    refused(run(&["snapshot"], mismatch, &bundle));
}

#[test]
fn nginx_trust_bundle_review_joins_the_paged_inventory_to_exact_authority_declarations() {
    use ds_domain::formats::lineage::FormatLineage;

    let root = format_tree("ds-nginx-trust-bundle");
    let db = root.join("db");
    let keys = root.join("keys");
    let sources = root.join("sources");
    for path in [&db, &keys, &sources] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [base, ca, other] = ["a-CANARY", "b-CANARY", "c-CANARY"].map(|name| sources.join(name));
    fs::write(
        &base,
        concat!(
            "server { ssl_client_certificate b-CANARY; ssl_trusted_certificate b-CANARY; }\n",
            "server { ssl_certificate b-CANARY; ssl_trusted_certificate c-CANARY; }\n",
            "server { location /x { proxy_ssl_trusted_certificate b-CANARY; } }\n",
        ),
    )
    .unwrap();
    let (pem, _) = bundle();
    let large = pem.repeat(120);
    fs::write(&ca, &large).unwrap();
    fs::write(&other, &pem).unwrap();
    let [db, keys, sources, config, ca, other] =
        [&db, &keys, &sources, &base, &ca, &other].map(|path| path.to_str().unwrap());
    let configured = "2099-06-02T00:00:00Z";
    let observed = "2099-06-03T00:00:00Z";
    let domain = "domain.synthetic";
    let storage = |command, run, body| pipe(&[command, db, keys, domain, run], body);
    assert!(pipe(&["init-key", keys], b"").status.success());
    verified_output(pipe(
        &[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            "capture",
            "--",
            sources,
        ],
        b"",
    ));
    let observe_config = |flags: &[&str]| {
        pipe(
            &[
                &[
                    "observe-occurrence-nginx-tls-lineage",
                    db,
                    keys,
                    domain,
                    "capture",
                    configured,
                ][..],
                flags,
                &[
                    "--base",
                    sources,
                    "--",
                    "occ.00000",
                    config,
                    "occ.00001",
                    ca,
                    "occ.00002",
                    other,
                ],
            ]
            .concat(),
            b"",
        )
    };
    refused_selection(observe_config(&[]));
    let lineage = observe_config(&["--with-headers"]);
    assert!(lineage.status.success(), "{lineage:?}");
    let doc = verified_output(lineage.clone());
    assert_eq!(doc["schema_version"], 56);
    assert_eq!(doc["format"]["prefix_mask"], "0000000000000002");
    let mut downgraded = doc;
    downgraded["schema_version"] = json!(44);
    assert!(FormatLineage::decode(&serde_json::to_vec(&downgraded).unwrap()).is_none());
    let format = pipe(&["from-format-lineage", "snapshot"], &lineage.stdout);
    verified_output(storage("put-format", "nginx", &format.stdout));
    verified_output(storage("put-format-lineage", "nginx", &lineage.stdout));

    let inventory = pipe(
        &[
            "observe-occurrence-certificates",
            db,
            keys,
            domain,
            "capture",
            observed,
            "snapshot",
            "--bundle-page",
            "228",
            "--",
            "occ.00001",
            ca,
        ],
        b"",
    );
    assert!(inventory.status.success(), "{inventory:?}");
    verified_output(storage("put-x509", "page", &inventory.stdout));
    let request = json!({"schema_version":1,"certificate_report":"page"});
    let review = |request: &Value| {
        pipe(
            &[
                "review-nginx-trust-bundle",
                db,
                keys,
                domain,
                "nginx",
                "--snapshot",
            ],
            &serde_json::to_vec(request).unwrap(),
        )
    };
    fs::rename(sources, root.join("moved")).unwrap();
    let snapshot = review(&request);
    assert!(snapshot.status.success(), "{snapshot:?}");
    assert!(!String::from_utf8_lossy(&snapshot.stdout).contains("CANARY"));
    let report = verified_output(pipe(
        &["from-nginx-trust-bundle-review", "report"],
        &snapshot.stdout,
    ));
    assert_eq!(
        report["result"]["bundle_page"],
        json!({"start":228,"total":240})
    );
    assert_eq!(report["result"]["members"][0]["in_file"], 228);
    assert_eq!(report["result"]["members"].as_array().unwrap().len(), 12);
    assert_eq!(
        report["result"]["nginx"]["files"][1]["settings"][0]["authority_role"],
        "client_ca"
    );
    let workloads = |snapshot: &Output| {
        let report = verified_output(pipe(
            &["from-nginx-trust-bundle-review", "impact", "version.0"],
            &snapshot.stdout,
        ));
        report["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str())
            .filter(|id| id.starts_with("workload."))
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        workloads(&snapshot),
        ["workload.2", "workload.5"].map(str::to_owned).into()
    );
    let earlier = review(&json!({
        "schema_version":1,"certificate_report":"page","effective_at":configured,"known_at":observed
    }));
    assert!(earlier.status.success());
    assert!(workloads(&earlier).is_empty());
}

#[test]
fn large_pem_bundle_pages_retain_absolute_positions_and_validate_the_entire_file() {
    use ds_domain::x509::X509Snapshot;

    let (pem, _) = bundle();
    let mut large = pem.repeat(120);
    let first_end = std::str::from_utf8(&pem)
        .unwrap()
        .find("-----END CERTIFICATE-----\n")
        .unwrap()
        + "-----END CERTIFICATE-----\n".len();
    large.extend_from_slice(&pem[..first_end]);
    assert!(large.len() > ds_domain::x509::MAX_BUNDLE_BYTES);
    let root = format_tree("ds-pki-bundle-page");
    let db = root.join("db");
    let keys = root.join("keys");
    let source = root.join("source-CANARY");
    let malformed = root.join("malformed-CANARY");
    for path in [&db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, source, malformed] =
        [&db, &keys, &source, &malformed].map(|path| path.to_str().unwrap());
    assert!(pipe(&["init-key", keys], b"").status.success());
    fs::write(source, &large).unwrap();
    large.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    fs::write(malformed, large).unwrap();
    let domain = "domain.synthetic";
    let at = "2099-06-03T00:00:00Z";
    for (run, path) in [("capture", source), ("broken", malformed)] {
        verified_output(pipe(
            &[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--save",
                db,
                keys,
                domain,
                run,
                "--",
                path,
            ],
            b"",
        ));
    }
    let observe = |run, file, flags: &[&str]| {
        pipe(
            &[
                &[
                    "observe-occurrence-certificates",
                    db,
                    keys,
                    domain,
                    run,
                    at,
                    "snapshot",
                ][..],
                flags,
                &["--", "occ.00000", file],
            ]
            .concat(),
            b"",
        )
    };
    for (run, file, flags) in [
        ("capture", source, &[][..]),
        ("capture", source, &["--bundle-page", "1"]),
        ("capture", source, &["--bundle-page", "252"]),
        ("broken", malformed, &["--bundle-page", "0"]),
    ] {
        refused_selection(observe(run, file, flags));
    }
    let earlier = observe("capture", source, &["--bundle-page", "12"]);
    let later = observe("capture", source, &["--bundle-page", "240"]);
    let first = verified_output(earlier.clone());
    let last = verified_output(later.clone());
    assert_eq!(last["schema_version"], 11);
    assert_eq!(
        first["recorded_sources"]["bundle_page"],
        json!({"start":12,"total":241})
    );
    assert_eq!(
        last["recorded_sources"]["bundle_page"],
        json!({"start":240,"total":241})
    );
    assert_eq!(
        first["recorded_sources"]["files"][0]["certificates"],
        json!([0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1])
    );
    assert_eq!(
        last["recorded_sources"]["files"][0]["certificates"],
        json!([0])
    );
    let snapshot = X509Snapshot::decode(&later.stdout).unwrap();
    assert!(snapshot
        .graph()
        .unwrap()
        .node("occurrence.00000.240")
        .is_some());
    for value in [
        json!({"start":241,"total":242}),
        json!({"start":240,"total":242}),
    ] {
        let mut modified = last.clone();
        modified["recorded_sources"]["bundle_page"] = value;
        assert!(X509Snapshot::decode(&serde_json::to_vec(&modified).unwrap()).is_none());
    }
    assert!(!String::from_utf8_lossy(&later.stdout).contains("CANARY"));
    verified_output(pipe(&["put-x509", db, keys, domain, "page"], &later.stdout));
    fs::rename(source, root.join("moved")).unwrap();
    assert_eq!(
        verified_output(pipe(&["get-x509", db, keys, domain, "page"], b"")),
        last
    );
    let review = verified_output(pipe(
        &["review-x509-workloads", db, keys, domain, "page", "report"],
        b"",
    ));
    assert_eq!(
        review["result"]["bundle_page"],
        last["recorded_sources"]["bundle_page"]
    );
    assert_eq!(
        review["result"]["files"][0]["inventory_members"][0]["locator"],
        "capture.1.occ.00000.certificate.240"
    );
}

#[test]
fn bundle_expiry_counts_recorded_positions_and_preserves_page_gaps() {
    let root = format_tree("ds-pki-bundle-expiry");
    let db = root.join("db");
    let keys = root.join("keys");
    let sources = root.join("sources");
    for path in [&db, &keys, &sources] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let source = sources.join("00-bundle-CANARY");
    let other = sources.join("01-other-CANARY");
    let (pem, _) = bundle();
    for path in [&source, &other] {
        fs::write(path, pem.repeat(13)).unwrap();
    }
    let [db, keys, sources, source, other] =
        [&db, &keys, &sources, &source, &other].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let at = "2099-06-03T00:00:00Z";
    assert!(pipe(&["init-key", keys], b"").status.success());
    for capture in ["capture", "other"] {
        verified_output(pipe(
            &[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--save",
                db,
                keys,
                domain,
                capture,
                "--",
                sources,
            ],
            b"",
        ));
    }
    let observed_ns = ds_domain::graph::timestamp(at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap()
        - 1;
    let declarations = pipe(
        &["lineage-snapshot", db, keys, domain, "capture"],
        &serde_json::to_vec(&json!([
            {"workload":81,"occurrence":0,"observed_ns":observed_ns,"valid_from_ns":observed_ns}
        ]))
        .unwrap(),
    );
    assert!(declarations.status.success(), "{declarations:?}");
    verified_output(pipe(
        &["put-lineage", db, keys, domain, "capture"],
        &declarations.stdout,
    ));
    let save = |capture, name, ordinal, file, start| {
        let inventory = pipe(
            &[
                "observe-occurrence-certificates",
                db,
                keys,
                domain,
                capture,
                at,
                "snapshot",
                "--bundle-page",
                start,
                "--",
                ordinal,
                file,
            ],
            b"",
        );
        verified_output(pipe(
            &["put-x509", db, keys, domain, name],
            &inventory.stdout,
        ));
    };
    for start in ["0", "12", "24"] {
        save("capture", start, "occ.00000", source, start);
    }
    save("capture", "wrong-file", "occ.00001", other, "12");
    save("other", "wrong-capture", "occ.00000", source, "12");
    fs::rename(sources, root.join("moved")).unwrap();
    let archive = |name, flags: &[&str]| {
        let result = pipe(
            &[
                &["review-x509-workloads", db, keys, domain, name, "snapshot"][..],
                flags,
            ]
            .concat(),
            b"",
        );
        assert!(result.status.success(), "{result:?}");
        result.stdout
    };
    let query = |pages: &[&[u8]]| {
        pipe(
            &["from-x509-bundle-expiry", at, "--within-days", "0"],
            &pages.concat(),
        )
    };
    let first = archive("0", &[]);
    let middle = archive("12", &[]);
    let last = archive("24", &[]);
    let complete = verified_output(query(&[&last, &first, &middle]));
    assert_eq!(complete, verified_output(query(&[&first, &middle, &last])),);
    let view = &complete["result"];
    assert_eq!(view["total_positions"], 26);
    assert_eq!(view["missing_positions"], 0);
    assert_eq!(view["missing_page_starts"], json!([]));
    assert_eq!(view["workloads"], json!([81]));
    assert_eq!(view["counts"]["valid"], 26);
    for (index, row) in view["positions"].as_array().unwrap().iter().enumerate() {
        assert_eq!(row["in_file"], index);
        assert_eq!(row["page_start"], index / 12 * 12);
        assert_eq!(row["version"], format!("version.{}", index % 2));
    }
    let partial = verified_output(query(&[&last, &first]));
    assert_eq!(partial["result"]["missing_page_starts"], json!([12]));
    assert_eq!(partial["result"]["missing_positions"], 12);
    assert_eq!(partial["result"]["counts"]["valid"], 14);
    let tail_only = verified_output(query(&[&last]));
    assert_eq!(tail_only["result"]["missing_page_starts"], json!([0, 12]));
    assert_eq!(tail_only["result"]["missing_positions"], 24);
    assert_eq!(tail_only["result"]["positions"][0]["in_file"], 24);

    for incompatible in [
        first.clone(),
        archive("wrong-file", &[]),
        archive("wrong-capture", &[]),
        archive("12", &["--references-through", "0"]),
        archive("12", &["--known-at", "2099-06-04T00:00:00Z"]),
        b"\n".to_vec(),
    ] {
        refused(query(&[&first, &incompatible]));
    }
    let mut different_receipt: Value = serde_json::from_slice(&middle).unwrap();
    different_receipt["references"]["items"][0]["workload"] = json!(82);
    let mut different_receipt = serde_json::to_vec(&different_receipt).unwrap();
    different_receipt.push(b'\n');
    assert!(ds_sdk::x509_workloads::Review::decode(&different_receipt).is_some());
    refused(query(&[&first, &different_receipt]));
    refused(query(&[]));
    assert!(!complete.to_string().contains("CANARY"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn recorded_pem_comparison_keeps_positions_across_pages_and_captures() {
    use ds_domain::{graph::Node, x509::comparison::Comparison};

    let issue = |key: &KeyPair, serial: u64| {
        let mut params = CertificateParams::new(vec![NAME.into()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        params.self_signed(key).unwrap()
    };
    let reused_key = KeyPair::generate().unwrap();
    let prior = issue(&reused_key, 1);
    let renewal = issue(&reused_key, 2);
    let moved = issue(&KeyPair::generate().unwrap(), 3);
    let filler = issue(&KeyPair::generate().unwrap(), 4);
    let mut earlier = vec![&moved, &prior];
    earlier.extend(std::iter::repeat_n(&filler, 239));
    let mut later = vec![&filler; 240];
    later.extend([&moved, &renewal]);
    let later_pem = pem_bundle(&later);
    assert!(later_pem.len() > ds_domain::x509::MAX_BUNDLE_BYTES);

    let root = format_tree("ds-pki-compare-pages");
    let db = root.join("db");
    let keys = root.join("keys");
    let first = root.join("first-CANARY");
    let second = root.join("second-CANARY");
    let broken = root.join("broken-CANARY");
    for path in [&db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    fs::write(&first, pem_bundle(&earlier)).unwrap();
    fs::write(&second, &later_pem).unwrap();
    fs::write(
        &broken,
        [later_pem.as_slice(), b"-----BEGIN CERTIFICATE-----\n"].concat(),
    )
    .unwrap();
    let [db, keys, first, second, broken] =
        [&db, &keys, &first, &second, &broken].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    assert!(pipe(&["init-key", keys], b"").status.success());
    for (run, path) in [
        ("first", first),
        ("second", second),
        ("broken", broken),
        ("unchanged", first),
    ] {
        verified_output(pipe(
            &[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--save",
                db,
                keys,
                domain,
                run,
                "--",
                path,
            ],
            b"",
        ));
    }
    let compare = |mode, flags: &[&str], run, inputs: &[&str]| {
        pipe(
            &[
                &[
                    "compare-occurrence-certificates",
                    db,
                    keys,
                    domain,
                    "first",
                    "2099-06-03T00:00:00Z",
                    run,
                    "2099-06-04T00:00:00Z",
                    mode,
                ][..],
                flags,
                &["--", "occ.00000", first, "--"],
                inputs,
            ]
            .concat(),
            b"",
        )
    };
    let pages = ["--bundle-pages", "0", "240"];
    let second_input = ["occ.00000", second];
    let snapshot = compare("snapshot", &pages, "second", &second_input);
    let raw = verified_output(snapshot.clone());
    assert_eq!(raw["schema_version"], 3);
    assert_eq!(
        raw["earlier"]["recorded_sources"]["bundle_page"],
        json!({"start":0,"total":241})
    );
    assert_eq!(
        raw["later"]["recorded_sources"]["bundle_page"],
        json!({"start":240,"total":242})
    );
    assert_eq!(raw["identical_certificates"], json!([[0, 0]]));
    assert_eq!(raw["matching_keys"], json!([[0, 0], [1, 1]]));
    assert_eq!(
        verified_output(compare("comparison", &pages, "second", &second_input)),
        verified_output(pipe(
            &["from-x509-comparison", "comparison"],
            &snapshot.stdout
        ))
    );
    let unchanged = verified_output(compare(
        "snapshot",
        &pages,
        "unchanged",
        &["occ.00000", first],
    ));
    assert_eq!(unchanged["identical_certificates"], json!([[2, 0]]));

    let graph = Comparison::decode(&snapshot.stdout)
        .unwrap()
        .graph()
        .unwrap();
    for (locator, version) in [
        ("capture.1.occ.00000.certificate.0", "version.earlier.0"),
        ("capture.2.occ.00000.certificate.240", "version.earlier.0"),
        ("capture.2.occ.00000.certificate.241", "version.later.1"),
    ] {
        assert!(matches!(graph.node(locator), Some(Node::Occurrence {
            version_id: Some(id), ..
        }) if id == version));
    }
    assert!(graph.node("capture.2.occ.00000.certificate.0").is_none());
    assert!(!String::from_utf8_lossy(&snapshot.stdout).contains("CANARY"));
    for (pointer, value) in [
        ("/schema_version", json!(2)),
        (
            "/later/recorded_sources/bundle_page",
            json!({"start":240,"total":241}),
        ),
    ] {
        let mut modified = raw.clone();
        *modified.pointer_mut(pointer).unwrap() = value;
        assert!(Comparison::decode(&serde_json::to_vec(&modified).unwrap()).is_none());
    }
    for (flags, run, files) in [
        (&[][..], "second", &second_input[..]),
        (&["--bundle-pages", "1", "240"], "second", &second_input),
        (&["--bundle-pages", "0", "252"], "second", &second_input),
        (&pages, "second", &["occ.00000", second, "occ.00001", first]),
        (&pages, "second", &["occ.00000", first]),
        (
            &["--bundle-pages", "0", "0"],
            "broken",
            &["occ.00000", broken],
        ),
    ] {
        refused_selection(compare("snapshot", flags, run, files));
    }
    verified_output(pipe(
        &["put-x509-comparison", db, keys, domain, "pages"],
        &snapshot.stdout,
    ));
    fs::rename(second, root.join("relocated")).unwrap();
    let archived = pipe(&["get-x509-comparison", db, keys, domain, "pages"], b"");
    assert_eq!(verified_output(archived), raw);
}

#[test]
fn openssl_trusted_pem_preserves_certificate_positions_without_auxiliary_data() {
    use ds_domain::formats::{FormatSnapshot, RULE_VERSION};

    let (plain, _) = bundle();
    let armored = std::str::from_utf8(&plain).unwrap();
    let (leaf, issuer) = armored
        .split_once("-----BEGIN CERTIFICATE-----\n")
        .unwrap()
        .1
        .split_once("-----BEGIN CERTIFICATE-----\n")
        .unwrap();
    let encoded = issuer
        .strip_suffix("-----END CERTIFICATE-----\n")
        .unwrap()
        .replace('\n', "");
    let mut trusted = data_encoding::BASE64.decode(encoded.as_bytes()).unwrap();
    trusted.extend_from_slice(
        b"\x30\x27\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\
        \xa0\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x0c\x09CANARY-CA\x04\x02\x13\x37",
    );
    let trusted_pem = encode_pem("TRUSTED CERTIFICATE", &trusted, "\r\n");
    let mixed = format!("# synthetic bundle\n-----BEGIN CERTIFICATE-----\n{leaf}{trusted_pem}");
    let root = format_tree("ds-pki-openssl-trusted");
    let catalog = root.join("catalog");
    let keys = root.join("keys");
    for path in [&catalog, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [base, wrapped, malformed] =
        ["base-CANARY", "wrapped-CANARY", "invalid-CANARY"].map(|name| root.join(name));
    fs::write(&base, &plain).unwrap();
    fs::write(&wrapped, mixed).unwrap();
    let [db, keys, base, wrapped, malformed] =
        [&catalog, &keys, &base, &wrapped, &malformed].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    assert!(pipe(&["init-key", keys], b"").status.success());

    let observe_format = |path| {
        verified_output(pipe(
            &["synthetic-format-file", path, "--snapshot", AT],
            b"",
        ))
    };
    let mut format = observe_format(wrapped);
    assert_eq!(
        format["samples"],
        json!([["openssl_trusted_certificate_pem", false]])
    );
    assert_eq!(format["rule_version"], RULE_VERSION);
    format["rule_version"] = json!(79);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&format).unwrap()).is_none());
    trusted.push(0);
    fs::write(malformed, encode_pem("TRUSTED CERTIFICATE", &trusted, "\n")).unwrap();
    assert_eq!(
        observe_format(malformed)["samples"],
        json!([["openssl_trusted_certificate_armor", false]])
    );
    refused(pipe(
        &["synthetic-pki-file", AT, malformed, "snapshot"],
        b"",
    ));

    let before = "2099-06-03T00:00:00Z";
    let later = "2099-06-04T00:00:00Z";
    let scan = |run, file| {
        verified_output(pipe(
            &[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--save",
                db,
                keys,
                domain,
                run,
                "--",
                file,
            ],
            b"",
        ))
    };
    scan("plain", base);
    scan("wrapped", wrapped);
    let observed = pipe(
        &[
            "observe-occurrence-certificates",
            db,
            keys,
            domain,
            "wrapped",
            later,
            "snapshot",
            "--",
            "occ.00000",
            wrapped,
        ],
        b"",
    );
    let snapshot = verified_output(observed.clone());
    assert_eq!(
        snapshot["recorded_sources"]["files"],
        json!([{"ordinal":0,"certificates":[0,1]}])
    );
    assert!(snapshot.get("verified_path").is_none());
    assert!(!std::str::from_utf8(&observed.stdout)
        .unwrap()
        .contains("CANARY"));
    verified_output(pipe(
        &["put-x509", db, keys, domain, "wrapped"],
        &observed.stdout,
    ));

    let policy = json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME});
    let mut policy = serde_json::to_vec(&policy).unwrap();
    policy.push(b'\n');
    let mut verification = vec![
        "verify-occurrence-certificates",
        db,
        keys,
        domain,
        "wrapped",
        later,
        "snapshot",
        "--allow-pkcs8-envelope",
        "--",
        "occ.00000",
        wrapped,
    ];
    refused_selection(pipe(&verification, &policy));
    verification[4] = "plain";
    *verification.last_mut().unwrap() = base;
    assert!(verified_output(pipe(&verification, &policy))
        .get("verified_path")
        .is_some());

    let comparison = verified_output(pipe(
        &[
            "compare-occurrence-certificates",
            db,
            keys,
            domain,
            "plain",
            before,
            "wrapped",
            later,
            "snapshot",
            "--",
            "occ.00000",
            base,
            "--",
            "occ.00000",
            wrapped,
        ],
        b"",
    ));
    assert_eq!(
        comparison["identical_certificates"],
        json!([[0, 0], [1, 1]])
    );
    fs::rename(wrapped, root.join("moved")).unwrap();
    assert_eq!(
        verified_output(pipe(&["get-x509", db, keys, domain, "wrapped"], b"")),
        snapshot
    );
}

#[test]
fn pkcs7_labels_and_recorded_inventory_match_the_same_certificates_in_both_encodings() {
    use ds_domain::formats::FormatSnapshot;

    let der = include_bytes!("../../../fixtures/synthetic-pkcs7-certificates-v1.bin");
    let pem = encode_pem("PKCS7", der, "\n");
    let cms = encode_pem("CMS", der, "\r\n");
    let root = format_tree("ds-pki-pkcs7");
    let catalog = root.join("catalog");
    let key_dir = root.join("keys");
    let [der_path, pem_path, cms_path] =
        ["berlin-CANARY", "export-CANARY.txt", "cms-CANARY"].map(|name| root.join(name));
    for path in [&catalog, &key_dir] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, der_path, pem_path, cms_path] =
        [&catalog, &key_dir, &der_path, &pem_path, &cms_path].map(|path| path.to_str().unwrap());
    assert!(pipe(&["init-key", keys], b"").status.success());
    fs::write(der_path, der).unwrap();
    fs::write(pem_path, pem).unwrap();
    fs::write(cms_path, cms).unwrap();
    let at = "2099-06-03T00:00:00Z";
    let later = "2099-06-04T00:00:00Z";
    for (path, label) in [
        (der_path, "pkcs7_certificate_bundle_der"),
        (pem_path, "pkcs7_certificate_bundle_pem"),
        (cms_path, "pkcs7_certificate_bundle_pem"),
    ] {
        let mut projection = verified_output(pipe(
            &["synthetic-format-file", path, "--snapshot", at],
            b"",
        ));
        assert_eq!(projection["samples"], json!([[label, false]]));
        assert_eq!(projection["rule_version"], ds_domain::formats::RULE_VERSION);
        projection["rule_version"] = json!(78);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&projection).unwrap()).is_none());
    }
    let domain = "domain.synthetic";
    let mut reports = Vec::new();
    for (run, path, time) in [("binary", der_path, at), ("armored", pem_path, later)] {
        verified_output(pipe(
            &[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--save",
                db,
                keys,
                domain,
                run,
                "--",
                path,
            ],
            b"",
        ));
        let observation = pipe(
            &[
                "observe-occurrence-certificates",
                db,
                keys,
                domain,
                run,
                time,
                "snapshot",
                "--",
                "occ.00000",
                path,
            ],
            b"",
        );
        let report = verified_output(observation.clone());
        assert_eq!(
            report["recorded_sources"]["files"],
            json!([{"ordinal":0,"certificates":[0,1]}])
        );
        assert_eq!(report["certificates"].as_array().unwrap().len(), 2);
        assert!(report.get("verified_path").is_none());
        assert!(report.get("pkcs12_coverage").is_none());
        assert!(!std::str::from_utf8(&observation.stdout)
            .unwrap()
            .contains("CANARY"));
        verified_output(pipe(
            &["put-x509", db, keys, domain, run],
            &observation.stdout,
        ));
        reports.push(report);
    }
    let compared = verified_output(pipe(
        &[
            "compare-occurrence-certificates",
            db,
            keys,
            domain,
            "binary",
            at,
            "armored",
            later,
            "snapshot",
            "--",
            "occ.00000",
            der_path,
            "--",
            "occ.00000",
            pem_path,
        ],
        b"",
    ));
    assert_eq!(compared["identical_certificates"], json!([[0, 0], [1, 1]]));
    fs::rename(der_path, root.join("binary-moved")).unwrap();
    fs::rename(pem_path, root.join("armored-moved")).unwrap();
    for (run, original) in ["binary", "armored"].into_iter().zip(reports) {
        assert_eq!(
            verified_output(pipe(&["get-x509", db, keys, domain, run], b"")),
            original
        );
    }
    check_pkcs7_workload_review(db, keys, at, later);
}

fn check_pkcs7_workload_review(db: &str, keys: &str, observed: &str, later: &str) {
    use ds_domain::x509::workloads::{transfer::ProofSource, Review};

    let domain = "domain.synthetic";
    let to_ns = |time| {
        ds_domain::graph::timestamp(time)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    for (run, declarations) in [
        ("binary", vec![(7, observed), (12, later)]),
        ("armored", vec![(99, observed)]),
    ] {
        let payload: Vec<_> = declarations
            .into_iter()
            .map(|(workload, known)| {
                json!({
                    "occurrence":0, "workload":workload,
                    "observed_ns":to_ns(known), "valid_from_ns":to_ns(observed),
                })
            })
            .collect();
        let input = pipe(
            &["lineage-snapshot", db, keys, domain, run],
            &serde_json::to_vec(&payload).unwrap(),
        );
        assert!(
            input.status.success() && input.stderr.is_empty(),
            "{input:?}"
        );
        let receipt = verified_output(pipe(
            &["put-lineage-with-receipt", db, keys, domain, run],
            &input.stdout,
        ));
        assert_eq!(receipt["stored"], true);
    }
    let review = |known, through| {
        let output = pipe(
            &[
                "review-x509-workloads",
                db,
                keys,
                domain,
                "binary",
                "snapshot",
                "--known-at",
                known,
                "--references-through",
                through,
            ],
            b"",
        );
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        output.stdout
    };
    let current = review(observed, "2");
    let report = verified_output(pipe(&["from-x509-workload-review", "report"], &current));
    let report = &report["result"];
    assert_eq!(report["outcome"], "inventory");
    assert_eq!(report["path"], json!([]));
    assert_eq!(report["revocation_checked"], false);
    assert_eq!(report["workloads"], json!([7]));
    assert_eq!(
        report["files"][0]["inventory_members"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(report["files"][0]["observed_after_known_at"], 1);
    for (known, through, expected) in [
        (observed, "0", vec![]),
        (observed, "2", vec![7]),
        (later, "2", vec![7, 12]),
    ] {
        let impact = verified_output(pipe(
            &["from-x509-workload-review", "impact", "version.0"],
            &review(known, through),
        ));
        let mut workloads = impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| {
                row["id"]
                    .as_str()?
                    .strip_prefix("workload.1.")?
                    .parse::<u16>()
                    .ok()
            })
            .collect::<Vec<_>>();
        workloads.sort_unstable();
        assert_eq!(workloads, expected);
    }
    let mut snapshot: Value = serde_json::from_slice(&current).unwrap();
    assert_eq!(snapshot["schema_version"], 2);
    snapshot["schema_version"] = json!(1);
    assert!(Review::decode(&serde_json::to_vec(&snapshot).unwrap()).is_none());
    let mut transfer = verified_output(pipe(
        &["export-x509-source", db, keys, domain, "binary", "71"],
        b"",
    ));
    assert_eq!(transfer["schema_version"], 3);
    assert_eq!(transfer["scan_run"], 71);
    transfer["schema_version"] = json!(1);
    assert!(ProofSource::decode(&serde_json::to_vec(&transfer).unwrap()).is_none());
}

#[test]
fn pkcs12_inventory_preserves_encrypted_coverage_without_inferring_absence() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let clear = fixtures.join("synthetic-pkcs12-plain-v1.bin");
    let opaque = fixtures.join("synthetic-pkcs12-der-v1.bin");
    let clear_path = clear.canonicalize().unwrap();
    let opaque_path = opaque.canonicalize().unwrap();
    let jks = fixtures
        .join("synthetic-jks-trust-v1.bin")
        .canonicalize()
        .unwrap();
    let clear = clear_path.to_str().unwrap();
    let opaque = opaque_path.to_str().unwrap();
    let cli = |args: &[&str]| Command::new(CLI).env_clear().args(args).output().unwrap();
    let readable = verified_output(cli(&["synthetic-pki-file", AT, clear, "inventory"]));
    assert_eq!(
        readable["result"]["certificates"].as_array().unwrap().len(),
        1
    );
    assert!(readable["result"].get("pkcs12_coverage").is_none());
    let clear_report = pipe(
        &["synthetic-pki", AT, "snapshot"],
        &fs::read(clear).unwrap(),
    );
    assert!(clear_report.status.success() && clear_report.stderr.is_empty());
    assert_eq!(
        readable,
        verified_output(pipe(
            &["from-x509-snapshot", "inventory"],
            &clear_report.stdout
        ))
    );
    let output = cli(&["synthetic-pki-file", AT, opaque, "snapshot"]);
    assert!(output.status.success() && output.stderr.is_empty());
    let snapshot = ds_domain::x509::X509Snapshot::decode(&output.stdout).unwrap();
    assert!(snapshot.certificates().is_empty());
    assert!(snapshot.graph().is_some());
    let inventory = verified_output(pipe(&["from-x509-snapshot", "inventory"], &output.stdout));
    assert_eq!(
        inventory["result"],
        json!({
            "certificates": [],
            "verified_path": null,
            "pkcs12_coverage": {"source":"standalone", "unread_encrypted_safes":1}
        })
    );
    assert_eq!(
        inventory,
        verified_output(pipe(
            &["synthetic-pki", AT, "inventory"],
            &fs::read(opaque).unwrap()
        ))
    );
    let next = "2026-03-02T00:00:00Z";
    for (first, second) in [(opaque, clear), (clear, opaque)] {
        refused(cli(&[
            "synthetic-pki-between",
            AT,
            first,
            next,
            second,
            "comparison",
        ]));
    }

    let mut comparison = verified_output(cli(&[
        "synthetic-pki-between",
        AT,
        clear,
        next,
        jks.to_str().unwrap(),
        "snapshot",
    ]));
    comparison["earlier"]["schema_version"] = json!(9);
    comparison["earlier"]["pkcs12_coverage"] =
        json!({"source":"standalone","unread_encrypted_safes":1});
    assert!(ds_domain::x509::X509Snapshot::decode(
        &serde_json::to_vec(&comparison["earlier"]).unwrap()
    )
    .is_some());
    refused(pipe(
        &["from-x509-comparison", "comparison"],
        &serde_json::to_vec(&comparison).unwrap(),
    ));
}

#[test]
fn pkcs12_java_lineage_replays_unread_store_at_its_capture_position() {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                java_tls_files::JavaTlsFiles, FileReference, FormatLineage, RecordedFormatSources,
            },
            Format, FormatSnapshot,
        },
        x509::{
            java_tls::workloads::{Review, ReviewRequest},
            X509Snapshot,
        },
    };

    let capture = Capture {
        sequence: 17,
        completed_at: AT.into(),
        complete: true,
        profile_registry_version: 4,
        candidates: 6,
    };
    let configuration = FormatLineage::from_java_tls_files(
        FormatSnapshot::with_credential_values(
            AT,
            vec![
                (Format::JavaTlsProperties, Default::default()),
                (Format::Opaque, Default::default()),
            ],
            None,
        )
        .unwrap(),
        JavaTlsFiles {
            key_store: None,
            trust_store: Some(FileReference::Selected { occurrence: 1 }),
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: capture.clone(),
        ordinals: vec![0, 5],
    })
    .unwrap();
    let opaque = include_bytes!("../../../fixtures/synthetic-pkcs12-der-v1.bin");
    let later = "2026-03-02T00:00:00Z";
    let mut inventory = verified_output(pipe(&["synthetic-pki", later, "snapshot"], opaque));
    let unread = inventory["pkcs12_coverage"]["unread_encrypted_safes"].clone();
    inventory["pkcs12_coverage"] =
        json!({"source":"recorded","files":[{"ordinal":5,"unread_encrypted_safes":unread}]});
    inventory["recorded_sources"] =
        json!({"capture":capture,"files":[{"ordinal":5,"certificates":[]}]});
    let certificate_inventory =
        X509Snapshot::decode(&serde_json::to_vec(&inventory).unwrap()).unwrap();
    let expiry_review =
        ds_domain::x509::workloads::Review::new(certificate_inventory, None, 0, None).unwrap();
    let expiry = verified_output(pipe(
        &["from-x509-workload-review", "expiry", later],
        &expiry_review.encode().unwrap(),
    ));
    assert_eq!(expiry["result"]["certificates"], json!([]));
    assert_eq!(
        expiry["result"]["files_with_unread_safes"],
        json!([{"ordinal":5,"file":"file.17.occ.00005","encrypted_safes":1}])
    );
    let wire = [
        configuration.encode().unwrap(),
        serde_json::to_vec(&inventory).unwrap(),
    ]
    .join(&b'\n');
    let bound = pipe(&["bind-java-tls-certificates", "snapshot"], &wire);
    assert!(bound.status.success() && bound.stderr.is_empty());
    let view = verified_output(pipe(&["from-x509-snapshot", "inventory"], &bound.stdout));
    let store = &view["result"]["java_tls_stores"]["roles"]["trust_store"];
    assert_eq!(store["target"]["ordinal"], 5);
    assert_eq!(store["certificates"], json!([]));
    assert_eq!(store["unread_encrypted_safes"], 1);
    let impact = verified_output(pipe(
        &["from-x509-snapshot", "impact", "file.17.occ.00005"],
        &bound.stdout,
    ));
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| { entry["id"] == "workload.java" && entry["confirmed_path_found"] == false }));

    for (time, effective) in [(AT, false), (later, true)] {
        let request = ReviewRequest::new(Some(time.into()), Some(later.into()), None).unwrap();
        let snapshot = X509Snapshot::decode(&bound.stdout).unwrap();
        let review = Review::new(snapshot, &request, 0, None).unwrap();
        let replay = verified_output(pipe(
            &["from-java-tls-workload-review", "report"],
            &review.encode().unwrap(),
        ));
        let file = &replay["result"]["files"][1];
        assert_eq!(file["ordinal"], 5);
        assert_eq!(
            file.get("unread_encrypted_safes"),
            effective.then_some(&json!(1))
        );
        assert_eq!(file["certificates"], json!([]));
    }
}

#[test]
fn portable_x509_preserves_evidence_across_cli_and_encrypted_catalog() {
    let (pem, crl) = bundle();
    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("x509-synthetic-{}", std::process::id()));
    let db = root.join("database");
    let keys = root.join("keys");
    let copy = root.join("copy");
    for dir in [&root, &db, &keys, &copy] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let source = root.join("synthetic-path-canary");
    fs::write(&source, &pem).unwrap();
    let direct = |args: &[&str]| Command::new(CLI).env_clear().args(args).output().unwrap();
    let db = db.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    let copy = copy.to_str().unwrap();
    let init = direct(&["init-key", keys]);
    assert!(init.status.success() && init.stderr.is_empty());
    let files = direct(&[
        "synthetic-pki-file",
        AT,
        source.to_str().unwrap(),
        "snapshot",
    ]);
    assert_eq!(
        verified_output(files),
        verified_output(pipe(&["synthetic-pki", AT, "snapshot"], &pem))
    );

    let mut framed =
        b"{\"schema_version\":1,\"stores\":[[7,1]],\"deployments\":[[3,0]]}\n".to_vec();
    framed.extend_from_slice(&pem);
    let declared = pipe(&["synthetic-pki-context", AT, "snapshot"], &framed);
    let declared_direct = verified_output(pipe(
        &["synthetic-pki-context", AT, "lineage", "version.0"],
        &framed,
    ));
    let policy = json!({"schema_version":1,"leaf":0,"anchors":[1],"server_name":NAME});
    let verified = run(&["snapshot"], policy.clone(), &pem);
    let verified_direct = verified_output(run(&["lineage", "version.0"], policy, &pem));
    let revoked_policy = json!({"schema_version":5,"leaf":0,"anchors":[1],"server_name":NAME,
        "crl_sizes":[crl.len()],"references":{"stores":[],"deployments":[[3,0]]}});
    let revoked_input = [&pem[..], &crl[..]].concat();
    let revoked = run(&["snapshot"], revoked_policy.clone(), &revoked_input);
    let revoked_direct = verified_output(run(&["revocation"], revoked_policy, &revoked_input));
    assert_ne!(declared_direct, verified_direct);
    const DOMAIN: &str = "domain.synthetic";
    refused(pipe(&["put-x509", db, keys, DOMAIN, "raw"], &pem));
    assert!(fs::read_dir(db).unwrap().next().is_none());
    for (run, report) in [
        ("declared", &declared),
        ("verified", &verified),
        ("z-revoked", &revoked),
    ] {
        assert!(report.status.success() && report.stderr.is_empty());
        for _ in 0..2 {
            assert_eq!(
                verified_output(pipe(&["put-x509", db, keys, DOMAIN, run], &report.stdout)),
                json!({"stored":true})
            );
        }
    }
    let copied = direct(&["copy", db, keys, DOMAIN, copy, keys]);
    assert!(copied.status.success() && copied.stderr.is_empty());
    for directory in [db, copy] {
        let listing = verified_output(direct(&["list-x509", directory, keys, DOMAIN]));
        assert_eq!(listing["runs"][0]["declared_references"], 2);
        assert_eq!(listing["runs"][1]["verified_path_length"], 2);
        assert_eq!(listing["runs"][2]["revoked_certificates"], 1);
        let rejected = direct(&["get-x509", directory, keys, DOMAIN, "z-revoked"]);
        assert_eq!(rejected.stdout, revoked.stdout);
        assert_eq!(
            verified_output(pipe(
                &["from-x509-snapshot", "revocation"],
                &rejected.stdout
            )),
            revoked_direct
        );
        for (run, snapshot, expected) in [
            ("declared", &declared, &declared_direct),
            ("verified", &verified, &verified_direct),
        ] {
            let saved = direct(&["get-x509", directory, keys, DOMAIN, run]);
            assert!(saved.status.success() && saved.stderr.is_empty());
            assert_eq!(saved.stdout, snapshot.stdout);
            assert_eq!(
                &verified_output(pipe(
                    &["from-x509-snapshot", "lineage", "version.0"],
                    &saved.stdout
                )),
                expected
            );
        }
    }
    fs::remove_dir_all(&root).unwrap();
}
