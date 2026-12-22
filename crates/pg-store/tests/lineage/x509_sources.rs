use super::{broker_command, invoke, refused, result, Cluster, Value, FIXTURE};
use ds_domain::{
    file_objects::history::Capture,
    scan_lineage::{ReferenceReceipt, ScanLineage},
    x509::{
        workloads::{transfer::ProofSource, Review},
        CertificateFile, CrlCheck, RecordedCertificateSources, RevocationEvidence, X509Snapshot,
    },
};
use serde_json::json;
use std::{
    fs,
    io::Write,
    process::{Output, Stdio},
};

#[test]
fn x509_request_archive_revalidates_exact_scan_and_role_ordinals() {
    use ds_domain::{
        graph::timestamp,
        x509::{
            request::{transfer::Source, Comparison, RecordedSources},
            Algorithm,
        },
    };

    let scan = ScanLineage::decode(FIXTURE).unwrap().scan().clone();
    let completed_at = scan.capture_run().completed_at.unwrap();
    let observed_at = timestamp(&completed_at).unwrap().timestamp() + 60;
    let report = |key_matches| {
        Comparison::new(observed_at, Algorithm::Ec, Algorithm::Ec, key_matches)
            .unwrap()
            .with_recorded_sources(RecordedSources {
                capture: Capture {
                    sequence: 17,
                    completed_at: completed_at.clone(),
                    complete: true,
                    profile_registry_version: 2,
                    candidates: 2,
                },
                request_ordinal: 1,
                certificate_ordinal: 0,
            })
            .unwrap()
    };
    let source = |run, key_matches| {
        Source::new(run, scan.clone(), report(key_matches))
            .unwrap()
            .encode()
            .unwrap()
    };

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let put = "put-x509-request-comparison";
    let get = "get-x509-request-comparison";
    let canonical = source(71, true);
    let projection = serde_json::to_vec(&scan).unwrap();
    for run in ["71", "72"] {
        assert_eq!(
            result(invoke(&pg, "put-scan", run, &projection)),
            json!({"stored":true})
        );
    }
    let mut reordered = serde_json::from_slice::<Value>(&projection).unwrap();
    reordered["profiles"] = json!(["ssh-public", "dotenv"]);
    assert_eq!(
        result(invoke(
            &pg,
            "put-scan",
            "73",
            &serde_json::to_vec(&reordered).unwrap()
        )),
        json!({"stored":true})
    );
    refused(invoke(&pg, put, "80", &canonical));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0051_x509_request_comparison.sql"
    )));
    refused(invoke(&pg, put, "80", &source(73, true)));
    refused(invoke(&pg, put, "80", &source(74, true)));
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, put, "80", &canonical)),
            json!({"stored":true})
        );
    }
    refused(invoke(&pg, put, "80", &source(72, true)));
    refused(invoke(&pg, put, "80", &source(71, false)));
    let expected = serde_json::to_value(report(true)).unwrap();
    assert_eq!(result(invoke(&pg, get, "80", b"")), expected);

    assert!(pg.sql("UPDATE ds_private.x509_request_comparison_v1 SET request_ordinal=0,certificate_ordinal=1 WHERE run_id=80"));
    refused(invoke(&pg, get, "80", b""));
    assert!(pg.sql("UPDATE ds_private.x509_request_comparison_v1 SET request_ordinal=1,certificate_ordinal=0 WHERE run_id=80"));
    assert!(pg.sql(
        "GRANT UPDATE(request_ordinal) ON ds_private.x509_request_comparison_v1 TO ds_coverage"
    ));
    refused(invoke(&pg, get, "80", b""));
    assert!(pg.sql(
        "REVOKE UPDATE(request_ordinal) ON ds_private.x509_request_comparison_v1 FROM ds_coverage"
    ));
    assert_eq!(result(invoke(&pg, get, "80", b"")), expected);
    assert!(pg.sql("ALTER TABLE ds_private.x509_request_comparison_v1 DROP CONSTRAINT x509_request_comparison_v1_scan_run_id_fkey"));
    refused(invoke(&pg, get, "80", b""));
}

#[test]
fn apache_certificate_archive_revalidates_both_destination_scan_bindings() {
    use ds_domain::{
        formats::{
            lineage::{
                apache_auth_files::Scope,
                apache_tls_files::{ApacheTlsFiles, Declaration, Role},
                nginx_tls_files::{self, NginxTlsFiles},
                transfer::Source,
                FileReference, FormatLineage, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        snapshot::Snapshot,
        x509::{comparison::Comparison, instant},
    };

    let pair = Comparison::decode(include_bytes!(
        "../../../../fixtures/x509-comparison-v1.json"
    ))
    .unwrap();
    let mut sources = Vec::new();
    let mut proxy_sources = Vec::new();
    let mut proxy_inventories = Vec::new();
    let mut transfers = Vec::new();
    let mut later_receipt = None;
    let endpoints = [
        (71, 501, 511, [1, 2], vec![1, 2], vec![0, 1]),
        (72, 502, 512, [2, 1], vec![1, 2, 3], vec![1, 0]),
    ];
    for (snapshot, (scan_id, configuration_id, proof_id, [first, second], other_certs, path)) in
        pair.captures().into_iter().zip(endpoints)
    {
        let captured = snapshot.observed_at() - 60;
        let mut scan = serde_json::from_slice::<Value>(FIXTURE).unwrap()["scan"].clone();
        scan["started_ns"] = json!((captured - 1) * 1_000_000_000);
        scan["completed_ns"] = json!(captured * 1_000_000_000);
        for field in ["visited", "regular_file_visits", "unique_candidates"] {
            scan["summary"][field] = json!(3);
        }
        scan["profiles"] = json!(["dotenv", "ssh-public", "ssh-public"]);
        let bytes = serde_json::to_vec(&scan).unwrap();
        let scan = Snapshot::decode(&bytes).unwrap();
        if scan_id == 72 {
            transfers.push(("put-scan", 73, bytes.clone()));
        }
        transfers.push(("put-scan", scan_id, bytes));
        let capture = Capture {
            sequence: i64::from(scan_id),
            completed_at: instant(captured).unwrap(),
            complete: true,
            profile_registry_version: 2,
            candidates: 3,
        };
        let source = RecordedCertificateSources {
            bundle_page: None,
            capture: capture.clone(),
            files: vec![
                CertificateFile {
                    ordinal: first,
                    certificates: vec![0],
                },
                CertificateFile {
                    ordinal: second,
                    certificates: other_certs,
                },
            ],
        };
        let leaf_file = if path[0] == 0 { first } else { second };
        let key_file = if leaf_file == first { second } else { first };
        let proxy_source = RecordedCertificateSources {
            bundle_page: None,
            capture: capture.clone(),
            files: vec![
                CertificateFile {
                    ordinal: leaf_file,
                    certificates: vec![0],
                },
                CertificateFile {
                    ordinal: key_file,
                    certificates: vec![1],
                },
            ],
        };
        let mut proxy_fixture: Value = serde_json::from_slice(include_bytes!(
            "../../../../fixtures/x509-client-uri-snapshot-v2.json"
        ))
        .unwrap();
        proxy_fixture["observed_at"] = json!(snapshot.observed_at());
        let proxy = X509Snapshot::decode(&serde_json::to_vec(&proxy_fixture).unwrap())
            .unwrap()
            .with_recorded_sources(proxy_source.clone())
            .unwrap();
        let proxy = ProofSource::new(scan_id, scan.clone(), proxy)
            .unwrap()
            .encode()
            .unwrap();
        transfers.push(("put-x509-source", proof_id + 2, proxy));
        proxy_fixture
            .as_object_mut()
            .unwrap()
            .remove("verified_path");
        proxy_fixture["schema_version"] = json!(1);
        proxy_inventories
            .push(X509Snapshot::decode(&serde_json::to_vec(&proxy_fixture).unwrap()).unwrap());
        proxy_sources.push(proxy_source);
        let proof = X509Snapshot::decode(&snapshot.encode().unwrap())
            .unwrap()
            .with_verified_path(path, false)
            .unwrap()
            .with_recorded_sources(source.clone())
            .unwrap();
        let proof = ProofSource::new(scan_id, scan.clone(), proof)
            .unwrap()
            .encode()
            .unwrap();
        transfers.push(("put-x509-source", proof_id, proof));
        sources.push(source);

        let at = instant(snapshot.observed_at()).unwrap();
        {
            let (configuration, block_offset, workload) = if scan_id == 71 {
                (503, 0, 17)
            } else {
                (504, 4, 27)
            };
            let format = FormatSnapshot::with_credential_values(
                &at,
                vec![
                    (
                        Format::NginxTlsConfig,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::CertificateDer, Default::default()),
                    (Format::Pkcs8PrivateKeyPem, Default::default()),
                ],
                None,
            )
            .unwrap();
            let lineage = FormatLineage::from_nginx_tls_files(
                format,
                NginxTlsFiles {
                    has_includes: false,
                    declarations: [
                        (
                            2,
                            nginx_tls_files::Role::Certificate,
                            FileReference::Selected { occurrence: 1 },
                        ),
                        (
                            4,
                            nginx_tls_files::Role::Certificate,
                            FileReference::Selected { occurrence: 1 },
                        ),
                        (
                            if scan_id == 71 { 4 } else { 2 },
                            nginx_tls_files::Role::PrivateKey,
                            FileReference::Selected {
                                occurrence: if scan_id == 71 { 1 } else { 2 },
                            },
                        ),
                        (
                            2,
                            nginx_tls_files::Role::KeyPassphraseFile,
                            FileReference::Deferred {},
                        ),
                        (
                            3,
                            nginx_tls_files::Role::ProxyCertificate,
                            FileReference::Selected { occurrence: 1 },
                        ),
                        (
                            2,
                            nginx_tls_files::Role::ProxyPrivateKey,
                            FileReference::Selected { occurrence: 2 },
                        ),
                        (
                            3,
                            nginx_tls_files::Role::ProxyPrivateKey,
                            FileReference::Selected {
                                occurrence: if scan_id == 71 { 2 } else { 1 },
                            },
                        ),
                    ]
                    .map(|(block, role, file)| nginx_tls_files::Declaration {
                        scope: nginx_tls_files::Scope::Server,
                        role,
                        block: Some(block + block_offset),
                        file,
                    })
                    .into(),
                },
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: capture.clone(),
                ordinals: vec![0, leaf_file, key_file],
            })
            .unwrap();
            let source = Source::new(scan_id, scan.clone(), lineage)
                .unwrap()
                .encode()
                .unwrap();
            transfers.push(("put-format-lineage-source", configuration, source));
            let ns = captured * 1_000_000_000;
            let references = serde_json::to_vec(&json!([
                {"workload":workload,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns},
                {"workload":workload+1,"occurrence":leaf_file,"observed_ns":ns,"valid_from_ns":ns}
            ]))
            .unwrap();
            let receipt = ScanLineage::from_reference_bytes(scan.clone(), &references).unwrap();
            if scan_id == 72 {
                later_receipt = Some(serde_json::to_vec(&receipt).unwrap());
            }
            transfers.push((
                "put-lineage",
                scan_id,
                serde_json::to_vec(&receipt).unwrap(),
            ));
        }
        let format = FormatSnapshot::with_credential_values(
            &at,
            vec![
                (
                    Format::ApacheTlsConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::CertificateDer, Default::default()),
                (Format::Pkcs8PrivateKeyPem, Default::default()),
            ],
            None,
        )
        .unwrap();
        let lineage = FormatLineage::from_apache_tls_files(
            format,
            ApacheTlsFiles {
                has_includes: false,
                declarations: [
                    (Scope::VirtualHost, Role::Certificate, 1),
                    (Scope::Global, Role::Certificate, 1),
                    (
                        Scope::VirtualHost,
                        Role::PrivateKey,
                        if scan_id == 71 { 2 } else { 1 },
                    ),
                ]
                .into_iter()
                .map(|(scope, role, occurrence)| Declaration {
                    scope,
                    role,
                    file: FileReference::Selected { occurrence },
                })
                .collect(),
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture,
            ordinals: vec![0, 1, 2],
        })
        .unwrap();
        let source = Source::new(scan_id, scan, lineage)
            .unwrap()
            .encode()
            .unwrap();
        transfers.push(("put-format-lineage-source", configuration_id, source));
    }
    let pair = pair
        .with_recorded_sources(sources.try_into().unwrap())
        .unwrap()
        .encode()
        .unwrap();
    transfers.push(("put-x509-comparison", 520, pair));
    let [proxy_earlier, proxy_later] = proxy_inventories.try_into().unwrap();
    let identical = vec![[0, 0], [1, 1]];
    let proxy_pair = Comparison::new(proxy_earlier, proxy_later, identical.clone(), identical)
        .unwrap()
        .with_recorded_sources(proxy_sources.try_into().unwrap())
        .unwrap();
    transfers.push(("put-x509-comparison", 524, proxy_pair.encode().unwrap()));

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../../migrations/postgres/0010_x509.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
        include_str!("../../../../migrations/postgres/0020_x509_comparison.sql"),
        include_str!("../../../../migrations/postgres/0021_format_lineage.sql"),
        include_str!("../../../../migrations/postgres/0026_x509_source.sql"),
        include_str!("../../../../migrations/postgres/0032_format_lineage_source.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let stored = json!({"stored":true});
    for (command, run, body) in transfers {
        assert_eq!(
            result(invoke(&pg, command, &run.to_string(), &body)),
            stored
        );
    }
    for (run, sequence) in [("71", 1), ("72", 2)] {
        assert_eq!(
            result(invoke(&pg, "attach-workload-references", run, b"")),
            json!({"sequence":sequence})
        );
    }

    let proxy_report = |request: &[u8]| {
        let output = invoke(&pg, "review-nginx-proxy-tls-workloads", "503", request);
        assert!(output.status.success(), "{output:?}");
        let review =
            ds_domain::formats::lineage::nginx_proxy_tls_workloads::Review::decode(&output.stdout)
                .unwrap();
        review.graph().unwrap();
        serde_json::to_value(review.report().unwrap()).unwrap()
    };
    let proxy = proxy_report(br#"{"schema_version":1,"references_through":1}"#);
    assert_eq!(
        proxy["files"][1]["settings"][0]["role"],
        "proxy_certificate"
    );
    assert_eq!(proxy["files"][1]["settings"][0]["block"], 3);
    assert_eq!(proxy["files"][1]["settings"].as_array().unwrap().len(), 1);
    assert_eq!(
        proxy["files"][1]["declarations"]["active"][0]["workload"],
        18
    );
    assert_eq!(
        proxy_report(br#"{"schema_version":1,"references_through":0}"#)["files"][1]["declarations"]
            ["active"],
        json!([])
    );

    let response = invoke(
        &pg,
        "review-nginx-tls-certificates",
        "503",
        br#"{"schema_version":1,"certificate_report":"511","references_through":1}"#,
    );
    let review =
        ds_domain::x509::nginx_tls::Review::decode(&serde_json::to_vec(&result(response)).unwrap())
            .unwrap();
    let report = review.report().unwrap();
    assert_eq!(report.bindings[0].ordinal, 1);
    assert_eq!(report.nginx.files[0].declarations.active[0].workload(), 17);
    assert_eq!(report.nginx.files[1].declarations.active[0].workload(), 18);
    assert_eq!(
        report.nginx.files[1]
            .settings
            .iter()
            .map(|setting| setting.block)
            .collect::<Vec<_>>(),
        [2, 4]
    );
    assert_eq!(
        serde_json::to_value(&report.declared_key_files).unwrap(),
        json!([
            {"declaration":3,"scope":"server","block":4,"role":"private_key",
               "target":{"status":"selected","ordinal":1,"node_id":"sample.01"}},
            {"declaration":4,"scope":"server","block":2,"role":"key_passphrase_file",
               "target":{"status":"deferred"}}
        ])
    );
    refused(invoke(
        &pg,
        "review-nginx-tls-certificates",
        "503",
        br#"{"schema_version":1,"certificate_report":"512","references_through":1}"#,
    ));
    let proxy_leaf = result(invoke(
        &pg,
        "review-nginx-tls-certificates",
        "503",
        br#"{"schema_version":1,"certificate_report":"513","references_through":1}"#,
    ));
    assert_eq!(proxy_leaf["schema_version"], 2);
    let proxy_leaf =
        ds_domain::x509::nginx_tls::Review::decode(&serde_json::to_vec(&proxy_leaf).unwrap())
            .unwrap();
    let report = proxy_leaf.report().unwrap();
    assert_eq!(report.bindings[0].ordinal, 1);
    assert_eq!(report.nginx.files[1].settings.len(), 1);
    assert_eq!(report.nginx.files[1].settings[0].block, 3);
    assert_eq!(report.declared_key_files.len(), 1);
    assert_eq!(report.declared_key_files[0].block, Some(3));
    assert_eq!(
        report.declared_key_files[0].role.label(),
        "Proxy client private key"
    );
    refused(invoke(
        &pg,
        "review-nginx-tls-certificates",
        "504",
        br#"{"schema_version":1,"certificate_report":"513","references_through":2}"#,
    ));
    let nginx_request = |cutoff: Option<i64>| {
        let mut request = json!({
            "schema_version":1,"certificates":"520",
            "earlier":{"configuration":"503","review":{"schema_version":1,"certificate_report":"511","references_through":1}},
            "later":{"configuration":"504","review":{"schema_version":1,"certificate_report":"512"}},
            "pairing":{"earlier":2,"later":1,"alignment":{"workloads":[{"earlier":17,"later":28}]}}
        });
        if let Some(cutoff) = cutoff {
            request["later"]["review"]["references_through"] = json!(cutoff);
        }
        serde_json::to_vec(&request).unwrap()
    };
    let compare_nginx = |cutoff| {
        invoke(
            &pg,
            "compare-nginx-tls-certificates",
            "",
            &nginx_request(cutoff),
        )
    };
    refused(compare_nginx(Some(1)));
    let expected_nginx = result(compare_nginx(Some(2)));
    let comparison = ds_domain::x509::nginx_tls::comparison::Comparison::decode(
        &serde_json::to_vec(&expected_nginx).unwrap(),
    )
    .unwrap();
    let report = comparison.report().unwrap();
    assert_eq!((report.earlier.block, report.later.block), (4, 6));
    assert!(report.aligned_workloads[0].earlier.configuration);
    assert!(report.aligned_workloads[0].later.certificate_file);
    assert_eq!(report.earlier.declared_key_files.len(), 1);
    assert_eq!(report.later.declared_key_files.len(), 2);
    let changes = serde_json::to_value(report.key_declaration_changes).unwrap();
    assert_eq!(changes[0]["earlier"]["in_certificate_file"], 1);
    assert_eq!(changes[0]["later"]["in_separate_files"], 1);
    assert_eq!(changes[1]["later"]["deferred"], 1);
    let save_nginx = |cutoff| {
        invoke(
            &pg,
            "put-nginx-tls-certificate-comparison",
            "522",
            &nginx_request(cutoff),
        )
    };
    let read_nginx = || invoke(&pg, "get-nginx-tls-certificate-comparison", "522", b"");
    refused(save_nginx(None));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0052_nginx_tls_certificate_comparison.sql"
    )));
    let proxy_request = serde_json::to_vec(&json!({
        "schema_version":1,
        "certificates":"524",
        "earlier":{"configuration":"503","review":{"schema_version":1,"certificate_report":"513","references_through":1}},
        "later":{"configuration":"504","review":{"schema_version":1,"certificate_report":"514","references_through":2}},
        "pairing":{"earlier":5,"later":5,"alignment":{"workloads":[{"earlier":17,"later":28}]}}
    })).unwrap();
    let proxy = result(invoke(
        &pg,
        "compare-nginx-tls-certificates",
        "",
        &proxy_request,
    ));
    assert_eq!(proxy["schema_version"], 2);
    let pair = ds_domain::x509::nginx_tls::comparison::Comparison::decode(
        &serde_json::to_vec(&proxy).unwrap(),
    )
    .unwrap();
    let report = serde_json::to_value(pair.report().unwrap()).unwrap();
    assert_eq!(report["verified_usage"], "tls_client_uri");
    assert_eq!(report["leaf_match"], "identical_certificate");
    assert_eq!(
        (
            report["earlier"]["block"].as_u64(),
            report["later"]["block"].as_u64()
        ),
        (Some(3), Some(7))
    );
    assert_eq!(
        report["key_declaration_changes"][0]["role"],
        "proxy_private_key"
    );
    assert_eq!(
        report["key_declaration_changes"][0]["earlier"]["in_separate_files"],
        1
    );
    assert_eq!(
        report["key_declaration_changes"][0]["later"]["in_certificate_file"],
        1
    );
    assert_eq!(
        result(invoke(
            &pg,
            "put-nginx-tls-certificate-comparison",
            "523",
            &proxy_request
        )),
        stored
    );
    assert_eq!(
        result(invoke(
            &pg,
            "get-nginx-tls-certificate-comparison",
            "523",
            b""
        )),
        proxy
    );
    refused(read_nginx());
    assert_eq!(result(save_nginx(None)), stored);
    assert_eq!(
        result(invoke(
            &pg,
            "put-lineage-with-receipt",
            "73",
            &later_receipt.unwrap(),
        )),
        json!({"stored":true,"sequence":3})
    );
    assert_ne!(result(compare_nginx(None)), expected_nginx);
    assert_eq!(result(save_nginx(None)), stored);
    assert_eq!(result(save_nginx(Some(2))), stored);
    refused(save_nginx(Some(3)));
    assert_eq!(result(read_nginx()), expected_nginx);
    assert!(pg.sql(
        r#"UPDATE ds_private.nginx_tls_certificate_comparison_v1
           SET snapshot=convert_to(replace(convert_from(snapshot,'UTF8'),
                 '"scans":["71","72"]', '"scans":["72","71"]'),'UTF8')
           WHERE run_id=522"#
    ));
    refused(read_nginx());
    refused(save_nginx(None));

    let request = |declaration| {
        serde_json::to_vec(&json!({
            "schema_version":1,
            "certificates":"520",
            "earlier":{"configuration":"501","proof":"511","declaration":1},
            "later":{"configuration":"502","proof":"512","declaration":declaration}
        }))
        .unwrap()
    };
    let compare = || {
        result(invoke(
            &pg,
            "compare-apache-tls-certificates",
            "",
            &request(2),
        ))
    };
    let save = |declaration| {
        invoke(
            &pg,
            "put-apache-tls-certificate-comparison",
            "521",
            &request(declaration),
        )
    };
    let read = || invoke(&pg, "get-apache-tls-certificate-comparison", "521", b"");
    let response = invoke(
        &pg,
        "review-apache-tls-certificate",
        "501",
        br#"{"schema_version":1,"certificate_report":511,"declaration":1}"#,
    );
    let apache_review = ds_domain::x509::apache_tls::Review::decode(
        &serde_json::to_vec(&result(response)).unwrap(),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&apache_review.report().unwrap().declared_key_files).unwrap(),
        json!([{"declaration":3,"scope":"virtual_host","role":"private_key",
               "target":{"status":"selected","ordinal":2,"node_id":"file.71.occ.00002"}}])
    );
    let expected = compare();
    refused(save(2));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0050_apache_tls_certificate_comparison.sql"
    )));
    refused(read());
    assert_eq!(result(save(2)), stored);
    assert_eq!(result(save(2)), stored);
    refused(save(1));
    assert_eq!(result(read()), expected);
    let comparison = ds_domain::x509::apache_tls::comparison::Comparison::decode(
        &serde_json::to_vec(&expected).unwrap(),
    )
    .unwrap();
    let report = comparison.report().unwrap();
    let changes = serde_json::to_value(report.key_declaration_changes).unwrap();
    assert_eq!(changes[0]["earlier"]["in_separate_files"], 1);
    assert_eq!(changes[0]["later"]["in_certificate_file"], 1);

    assert!(pg.sql(
        "GRANT UPDATE(snapshot) ON ds_private.apache_tls_certificate_comparison_v1 TO ds_coverage"
    ));
    refused(read());
    assert!(pg.sql("REVOKE UPDATE(snapshot) ON ds_private.apache_tls_certificate_comparison_v1 FROM ds_coverage"));
    assert_eq!(result(read()), expected);

    // Both source reports still agree on the portable capture after this change.
    assert!(pg.sql(
        "UPDATE ds_private.format_lineage_source_v1 SET scan_run_id=73 WHERE run_id=502;
                    UPDATE ds_private.x509_source_v1 SET scan_run_id=73 WHERE run_id=512;"
    ));
    assert_eq!(compare(), expected);
    refused(read());
    refused(save(2));
}

#[test]
fn x509_workload_review_replays_explicit_scan_bindings() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0010_x509.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let (scan, proof, revoked) = fixture();
    let expected_workloads = ScanLineage::decode(&scan).unwrap();
    let export = |number, proof: &[u8]| {
        ProofSource::new(
            number,
            expected_workloads.scan().clone(),
            X509Snapshot::decode(proof).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let source = export(71, &proof);
    let put = |run, frame: &[u8]| invoke(&pg, "put-x509-source", run, frame);
    let query = |run, request: Value| {
        invoke(
            &pg,
            "review-x509-workloads",
            run,
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let reopen = |out: Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        Review::decode(&out.stdout).unwrap()
    };
    let current = json!({"schema_version":1});
    let get = |run| invoke(&pg, "get-x509", run, b"");
    let stored = json!({"stored":true});

    assert_eq!(result(invoke(&pg, "put-lineage", "71", &scan)), stored);
    refused(put("501", &source));
    refused(get("501"));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0026_x509_source.sql"
    )));
    let mut different: Value = serde_json::from_slice(&scan).unwrap();
    different["scan"]["profiles"][0] = json!("ssh-public");
    assert_eq!(
        result(invoke(
            &pg,
            "put-lineage",
            "72",
            &serde_json::to_vec(&different).unwrap()
        )),
        stored
    );
    refused(put("501", &export(72, &proof)));
    refused(get("501"));
    assert!(pg.sql("ALTER TABLE ds_private.x509_source_v1 ADD CONSTRAINT fixture_limit CHECK(scan_run_id <> 71)"));
    refused(put("501", &source));
    refused(get("501"));
    assert!(pg.sql("ALTER TABLE ds_private.x509_source_v1 DROP CONSTRAINT fixture_limit"));

    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| put("501", &source));
        let b = scope.spawn(|| put("501", &source));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(result(a), stored);
    assert_eq!(result(b), stored);
    assert_eq!(
        result(get("501")),
        serde_json::from_slice::<Value>(&proof).unwrap()
    );
    assert_eq!(result(invoke(&pg, "put-lineage", "73", &scan)), stored);
    refused(put("501", &export(73, &proof)));
    assert_eq!(result(put("502", &export(71, &revoked))), stored);
    assert_eq!(result(invoke(&pg, "put-x509", "503", &proof)), stored);
    refused(query("503", current.clone()));

    let before = reopen(query("501", current.clone()));
    assert!(before.report().unwrap().workloads.is_empty());
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "71", b"")),
        json!({"sequence":1})
    );
    let replay = reopen(query("501", current.clone()));
    let expected = Review::new(
        X509Snapshot::decode(&proof).unwrap(),
        None,
        1,
        Some(ReferenceReceipt {
            sequence: 1,
            declarations: expected_workloads.into_references(),
        }),
    )
    .unwrap();
    assert_eq!(replay, expected);
    assert_eq!(
        replay.graph().unwrap().graph(),
        expected.graph().unwrap().graph()
    );
    let report = replay.report().unwrap();
    assert_eq!(report.workloads, [7, 8]);
    assert_eq!(report.capture.sequence, 17);
    assert_eq!(
        reopen(query(
            "501",
            json!({"schema_version":1,"references_through":0})
        )),
        before
    );
    let late = reopen(query(
        "501",
        json!({"schema_version":1,"known_at":"2026-03-02T00:00:00Z"}),
    ));
    assert_eq!(late.report().unwrap().workloads, [7, 8, 11]);
    let rejected = reopen(query("502", current.clone()));
    assert_eq!(rejected.report().unwrap().workloads, [7]);
    assert_eq!(rejected.report().unwrap().reviewed_members, [0]);
    refused(query(
        "501",
        json!({"schema_version":1,"references_through":2}),
    ));
    refused(query(
        "501",
        json!({"schema_version":1,"known_at":"2026-02-28T00:00:00Z"}),
    ));
    refused(query(
        "501",
        json!({"schema_version":1,"path":"synthetic-only"}),
    ));

    let regular_path = pg.root.join("regular-x509-review-output");
    let regular = fs::File::create_new(&regular_path).unwrap();
    let mut regular = broker_command(&pg, "review-x509-workloads", "501")
        .stdin(Stdio::piped())
        .stdout(regular)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = regular
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"schema_version":1}"#);
    refused(regular.wait_with_output().unwrap());
    assert_eq!(fs::metadata(&regular_path).unwrap().len(), 0);
    for (break_contract, restore) in [
        ("GRANT UPDATE(scan_run_id) ON ds_private.x509_source_v1 TO ds_coverage", "REVOKE UPDATE(scan_run_id) ON ds_private.x509_source_v1 FROM ds_coverage"),
        ("ALTER TABLE ds_private.x509_source_v1 DROP CONSTRAINT x509_source_v1_scan_run_id_fkey", "ALTER TABLE ds_private.x509_source_v1 ADD FOREIGN KEY (scan_run_id) REFERENCES ds_private.scan_v1(run_id)"),
    ] {
        assert!(pg.sql(break_contract));
        refused(query("501", current.clone()));
        assert!(pg.sql(restore));
        assert_eq!(reopen(query("501", current.clone())), replay);
    }
    assert!(pg.sql("UPDATE ds_private.x509_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=501"));
    refused(query("501", current));
}

fn fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let lineage = ScanLineage::decode(FIXTURE).unwrap();
    let scan = lineage.scan().clone();
    let base = || X509Snapshot::decode(super::x509::BUNDLE).unwrap();
    let at = base().observed_at();
    let nanos = at * 1_000_000_000;
    let declarations = serde_json::to_vec(&json!([
        {"workload":7,"occurrence":0,"observed_ns":nanos,"valid_from_ns":nanos},
        {"workload":8,"occurrence":1,"observed_ns":nanos,"valid_from_ns":nanos},
        {"workload":11,"occurrence":0,"observed_ns":nanos+1,"valid_from_ns":nanos},
    ]))
    .unwrap();
    let lineage = ScanLineage::from_reference_bytes(scan, &declarations).unwrap();
    let sources = RecordedCertificateSources {
        bundle_page: None,
        capture: Capture {
            sequence: 17,
            completed_at: lineage.scan().capture_run().completed_at.unwrap(),
            complete: true,
            profile_registry_version: 2,
            candidates: 2,
        },
        files: vec![
            CertificateFile {
                ordinal: 0,
                certificates: vec![0],
            },
            CertificateFile {
                ordinal: 1,
                certificates: vec![1],
            },
        ],
    };
    let verified = base()
        .with_verified_path(vec![0, 1], false)
        .unwrap()
        .with_recorded_sources(sources.clone())
        .unwrap()
        .encode()
        .unwrap();
    let revoked = base()
        .with_revocation_evidence(RevocationEvidence {
            path: vec![0, 1],
            usage: None,
            checks: vec![CrlCheck {
                certificate: 0,
                issuer: 1,
                list: 0,
                this_update: at - 5,
                next_update: at + 5,
                revoked_at: Some(at - 10),
            }],
        })
        .unwrap()
        .with_recorded_sources(sources)
        .unwrap()
        .encode()
        .unwrap();
    (serde_json::to_vec(&lineage).unwrap(), verified, revoked)
}
