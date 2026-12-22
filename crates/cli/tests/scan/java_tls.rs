use super::{cli, Fixture};
use ds_domain::formats::lineage::{transfer::Source, FormatLineage};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

fn invoke(args: &[&str], input: &[u8]) -> Output {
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
    let text = std::str::from_utf8(&output.stdout)
        .unwrap()
        .to_ascii_lowercase();
    assert!(!text.contains("canary") && !text.contains("path_hex"));
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr)
        .to_ascii_lowercase()
        .contains("canary"));
}

#[test]
fn extensionless_java_tls_properties_replay_the_selected_jks_role() {
    let fixture = Fixture::new();
    let configuration = fixture.0.join("source-CANARY");
    let store = fixture.0.join("test CANARY");
    fs::write(
        &configuration,
        concat!(
            "javax.net.ssl.keyStore=test\\u0020CANARY\n",
            "javax.net.ssl.trustStore=unselected-CANARY\n",
            "javax.net.ssl.keyStorePassword=PASSWORD-CANARY\n",
        ),
    )
    .unwrap();
    fs::write(
        &store,
        include_bytes!("../../../../fixtures/synthetic-jks-trust-v1.bin"),
    )
    .unwrap();
    let at = "2099-06-03T00:00:00Z";
    let snapshot = accepted(invoke(
        &[
            "synthetic-java-tls-lineage",
            at,
            "--base",
            fixture.0.to_str().unwrap(),
            configuration.to_str().unwrap(),
            "--",
            store.to_str().unwrap(),
        ],
        b"",
    ));
    let report = FormatLineage::decode(&snapshot).unwrap();
    assert_eq!(report.reference_count(), 1);
    let wire: Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(
        wire["format"]["samples"],
        json!([["java_tls_properties", true], ["jks_keystore", false]])
    );
    let output = accepted(invoke(
        &["from-format-lineage", "java-tls-coverage"],
        &snapshot,
    ));
    let coverage: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        coverage["result"]["java_tls_files"],
        json!({
            "key_store":{"status":"selected","occurrence":1},
            "trust_store":{"status":"unselected"}
        })
    );
}

#[test]
fn java_tls_lineage_pins_its_recorded_store_paths_and_replays_both_roles() {
    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    let keys = fixture.keys();
    let source = fixture.0.join("source");
    for path in [&db, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let args = source.join("a-CANARY");
    let key = source.join("b-CANARY");
    let trust = source.join("c CANARY");
    let decoy = source.join("d-CANARY");
    let store = include_bytes!("../../../../fixtures/synthetic-jks-trust-v1.bin");
    for file in [&key, &trust, &decoy] {
        fs::write(file, store).unwrap();
    }
    fs::write(
        &args,
        concat!(
            "# -Djavax.net.ssl.trustStore=d-CANARY\n",
            "-Xms16m -cp \"build classes\"\n",
            "-Djavax.net.ssl.keyStore=d-CANARY -Djavax.net.ssl.keyStore=b-CANARY\n",
            "-Djavax.net.ssl.trustStore=\"c CANARY\" -Djavax.net.ssl.trustStoreType=JKS\n",
            "-Djavax.net.ssl.keyStorePassword=PASSWORD-CANARY\n",
            "-jar launcher-CANARY.jar -Djavax.net.ssl.trustStore=d-CANARY\n",
        ),
    )
    .unwrap();
    let [db, keys, source, args, key, trust, decoy] =
        [&db, &keys, &source, &args, &key, &trust, &decoy].map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let capture = [db, keys, "domain.synthetic", "java-capture"];
    let archive = [db, keys, "domain.synthetic", "java-report"];
    let at = "2099-06-03T00:00:00Z";
    let snapshot = accepted(cli(&["synthetic-format-file", args, "--snapshot", at]));
    let classified: Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(
        classified["samples"],
        json!([["java_tls_arguments", false]])
    );

    let loose = accepted(cli(&[
        "synthetic-java-tls-lineage",
        at,
        args,
        "--",
        trust,
        key,
        decoy,
    ]));
    let loose: Value = serde_json::from_slice(&loose).unwrap();
    assert_eq!(
        loose["java_tls_files"],
        json!({"key_store":{"status":"deferred"},"trust_store":{"status":"deferred"}})
    );
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &capture,
        &["--", source],
    ]
    .concat()));
    let observe = |picked: &[&str]| {
        invoke(
            &[
                &["observe-occurrence-java-tls-lineage"][..],
                &capture,
                &[at, "--base", source, "--"],
                picked,
            ]
            .concat(),
            b"",
        )
    };
    let selection = [
        "occ.00000",
        args,
        "occ.00002",
        trust,
        "occ.00001",
        key,
        "occ.00003",
        decoy,
    ];
    let report = accepted(observe(&selection));
    let wire: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(wire["schema_version"], 18);
    assert_eq!(wire["recorded_sources"]["ordinals"], json!([0, 2, 1, 3]));
    assert_eq!(
        wire["java_tls_files"],
        json!({"key_store":{"status":"selected","occurrence":2},"trust_store":{"status":"selected","occurrence":1}})
    );
    let lineage = FormatLineage::decode(&report).unwrap();
    assert_eq!(lineage.reference_count(), 2);
    let graph = lineage.graph().unwrap();
    for rule in [
        "synthetic.java-key-store-file.v1",
        "synthetic.java-trust-store-file.v1",
    ] {
        assert!(graph
            .graph()
            .observations
            .iter()
            .any(|evidence| evidence.rule_id == rule));
    }
    let mut wrong_selection = selection;
    wrong_selection[3] = key;
    refused(observe(&wrong_selection));

    for (field, value) in [
        ("/format/rule_version", json!(29)),
        ("/java_tls_files/trust_store/occurrence", json!(3)),
    ] {
        let mut invalid = wire.clone();
        *invalid.pointer_mut(field).unwrap() = value;
        assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }
    let stored =
        |command, input: &[u8]| accepted(invoke(&[&[command][..], &archive].concat(), input));
    let base = accepted(invoke(&["from-format-lineage", "snapshot"], &report));
    stored("put-format", &base);
    stored("put-format-lineage", &report);
    let certificates = |run| {
        accepted(invoke(
            &[
                "observe-occurrence-certificates",
                db,
                keys,
                "domain.synthetic",
                run,
                "2099-06-04T00:00:00Z",
                "snapshot",
                "--",
                "occ.00003",
                decoy,
                "occ.00001",
                key,
            ],
            b"",
        ))
    };
    let one = certificates("java-capture");
    let review = |inventory| {
        invoke(
            &[
                "review-java-tls-certificates",
                db,
                keys,
                "domain.synthetic",
                "java-report",
                inventory,
                "snapshot",
            ],
            b"",
        )
    };
    let put_x509 = |name, bytes: &[u8]| {
        accepted(invoke(
            &["put-x509", db, keys, "domain.synthetic", name],
            bytes,
        ))
    };
    put_x509("inventory", &one);
    let joined = accepted(review("inventory"));
    let portable = invoke(
        &["bind-java-tls-certificates", "snapshot"],
        &[report.as_slice(), &one].concat(),
    );
    assert_eq!(accepted(portable), joined);
    let java = ds_domain::x509::X509Snapshot::decode(&joined).unwrap();
    let view = accepted(invoke(&["from-x509-snapshot", "inventory"], &joined));
    let view: Value = serde_json::from_slice(&view).unwrap();
    let java_view = &view["result"]["java_tls_stores"];
    assert_eq!(java_view["configuration_observed_at"], at);
    assert_eq!(java_view["inventory_observed_at"], "2099-06-04T00:00:00Z");
    let roles = &java_view["roles"];
    assert_eq!(
        roles["key_store"],
        json!({
            "target":{"status":"selected","ordinal":1,"jks_observed":true},
            "certificates":[{"certificate":0,"locator":"capture.1.occ.00001.certificate.0"}]
        })
    );
    assert_eq!(
        roles["trust_store"],
        json!({
            "target":{"status":"selected","ordinal":2,"jks_observed":true}, "certificates":[]
        })
    );
    let graph = java.graph().unwrap();
    let path: Vec<_> = graph
        .graph()
        .relationships
        .iter()
        .filter(|edge| edge.relation == ds_domain::graph::Relation::DependsOn)
        .map(|edge| (edge.from_id.as_str(), edge.to_id.as_str()))
        .collect();
    assert_eq!(path, [("file.1.occ.00001", "occurrence.00001.0")]);
    let impact = |effective| {
        let output = accepted(invoke(
            &[
                "from-x509-snapshot",
                "impact",
                "version.0",
                "--as-of",
                effective,
                "--known-at",
                "2099-06-04T00:00:00Z",
            ],
            &joined,
        ));
        serde_json::from_slice::<Value>(&output).unwrap()
    };
    let reaches_java = |report: &Value| {
        report["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reach| reach["id"] == "workload.java" && reach["confirmed_path_found"] == false)
    };
    assert!(reaches_java(&impact("2099-06-04T00:00:00Z")));
    assert!(!reaches_java(&impact(at)));
    let mut invalid: Value = serde_json::from_slice(&joined).unwrap();
    invalid["java_tls_stores"]["key_store"]["ordinal"] = json!(0);
    assert!(
        ds_domain::x509::X509Snapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none()
    );

    accepted(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        "domain.synthetic",
        "other-capture",
        "--",
        source,
    ]));
    let alien = certificates("other-capture");
    put_x509("other-inventory", &alien);
    refused(review("other-inventory"));
    refused(invoke(
        &["bind-java-tls-certificates", "snapshot"],
        &[report.as_slice(), &alien].concat(),
    ));
    put_x509("java-inventory", &joined);
    fs::write(trust, "replacement CANARY").unwrap();
    refused(observe(&selection));
    assert_eq!(accepted(review("inventory")), joined);
    let reopened = accepted(invoke(
        &["get-x509", db, keys, "domain.synthetic", "java-inventory"],
        b"",
    ));
    assert_eq!(ds_domain::x509::X509Snapshot::decode(&reopened), Some(java));
    assert_eq!(
        FormatLineage::decode(&stored("get-format-lineage", b"")),
        Some(lineage)
    );
    let export = accepted(invoke(
        &[
            &["export-format-lineage-source"][..],
            &domain,
            &["java-report", "98"],
        ]
        .concat(),
        b"",
    ));
    assert_eq!(
        Source::decode(&export).unwrap().lineage().reference_count(),
        2
    );
    let view = accepted(invoke(
        &["from-format-lineage-source", "java-tls-coverage"],
        &export,
    ));
    let view: Value = serde_json::from_slice(&view).unwrap();
    assert_eq!(view["result"]["matched_references"], 2);
    assert_eq!(view["result"]["source_inventory"]["scan_run"], 98);
    assert_eq!(
        view["result"]["source_inventory"]["profiles"],
        json!(vec!["unprofiled-file"; 4])
    );
    assert_eq!(view["result"]["java_tls_files"], wire["java_tls_files"]);
    review_declared_workloads(&capture, &joined);
}

fn review_declared_workloads(capture: &[&str; 4], inventory: &[u8]) {
    use ds_domain::x509::{java_tls::workloads::Review, workloads::transfer::ProofSource};

    let [db, keys, domain, _] = *capture;
    let saved = [db, keys, domain, "java-inventory"];
    let request = |body: Value| {
        invoke(
            &[&["review-java-tls-workloads"][..], &saved, &["--snapshot"]].concat(),
            body.to_string().as_bytes(),
        )
    };
    let [java_at, inventory_at, future] = [
        "2099-06-03T00:00:00Z",
        "2099-06-04T00:00:00Z",
        "2099-06-05T00:00:00Z",
    ];
    let ns = |time| {
        ds_domain::graph::timestamp(time)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let declaration = |workload, ordinal, known| json!({"workload":workload,"occurrence":ordinal,"observed_ns":ns(known),"valid_from_ns":ns(java_at)});
    let declarations = json!([
        declaration(11, 0, java_at),
        declaration(22, 1, java_at),
        declaration(44, 1, future),
        declaration(33, 2, java_at),
        declaration(99, 3, java_at)
    ]);
    let attach = |scan: &[&str; 4]| {
        let lineage = accepted(invoke(
            &[&["lineage-snapshot"][..], scan].concat(),
            declarations.to_string().as_bytes(),
        ));
        accepted(invoke(&[&["put-lineage"][..], scan].concat(), &lineage));
    };
    attach(capture);
    let latest = accepted(request(json!({"schema_version":1})));
    let typed = Review::decode(&latest).unwrap();
    assert_eq!(
        Some(typed.inventory()),
        ds_domain::x509::X509Snapshot::decode(inventory).as_ref()
    );
    let replay = "from-java-tls-workload-review";
    let report = |bytes| {
        let output = accepted(invoke(&[replay, "report"], bytes));
        serde_json::from_slice::<Value>(&output).unwrap()["result"].clone()
    };
    let view = report(&latest);
    let files = view["files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(
        view["reference_coverage"],
        json!({"receipt":1,"declared":5})
    );
    assert_eq!(files[1]["roles"], json!(["Key store"]));
    assert_eq!(files[1]["workloads_via_configuration"], json!([11]));
    assert_eq!(files[1]["declared_after_known_at"], 1);
    assert_eq!(files[2]["workloads_via_configuration"], json!([11]));
    assert_eq!(files[2]["certificates"], json!([]));

    let reached = |bytes| {
        let output = accepted(invoke(&[replay, "impact", "version.0"], bytes));
        let response: Value = serde_json::from_slice(&output).unwrap();
        response["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| {
                item["id"]
                    .as_str()
                    .unwrap()
                    .starts_with("workload.consumer.")
            })
            .map(|item| {
                assert_eq!(item["confirmed_path_found"], false);
                item["id"].as_str().unwrap().to_owned()
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        reached(&latest),
        ["workload.consumer.11", "workload.consumer.22"]
            .map(String::from)
            .into()
    );
    let earlier = accepted(request(json!({"schema_version":1,"effective_at":java_at})));
    assert_eq!(report(&earlier)["inventory_effective"], false);
    assert!(reached(&earlier).is_empty());
    let later_knowledge = accepted(request(json!({"schema_version":1,"known_at":future})));
    assert!(reached(&later_knowledge).contains("workload.consumer.44"));
    let before_receipt = accepted(request(json!({"schema_version":1,"references_through":0})));
    assert!(reached(&before_receipt).is_empty());
    refused(request(json!({"schema_version":1,"known_at":java_at})));
    refused(invoke(
        &[replay, "impact", "version.0", "--as-of", inventory_at],
        &latest,
    ));
    refused(invoke(
        &[
            "review-x509-workloads",
            db,
            keys,
            domain,
            "java-inventory",
            "report",
        ],
        b"",
    ));

    attach(&[db, keys, domain, "other-capture"]);
    assert_eq!(
        report(&accepted(request(json!({"schema_version":1}))))["references_through"],
        2
    );
    assert_eq!(
        accepted(request(json!({"schema_version":1,"references_through":1}))),
        latest
    );

    let mut invalid: Value = serde_json::from_slice(&latest).unwrap();
    invalid["references"]["items"][0]["occurrence"] = json!(3);
    assert!(Review::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    let source = accepted(invoke(
        &[
            "export-x509-source",
            db,
            keys,
            domain,
            "java-inventory",
            "91",
        ],
        b"",
    ));
    let wire: Value = serde_json::from_slice(&source).unwrap();
    assert_eq!(wire["schema_version"], 2);
    assert!(ProofSource::decode(&source).is_some());
}

#[test]
fn java_tls_comparison_replays_selected_files_certificates_and_workloads() {
    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    let keys = fixture.keys();
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let scope = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let catalog = |cmd, id, tail: &[&str], input: &[u8]| {
        invoke(&[&[cmd][..], &scope, &[id], tail].concat(), input)
    };
    let run = |cmd, id, tail: &[&str], input: &[u8]| accepted(catalog(cmd, id, tail, input));
    let dates = [
        ["2099-06-03T00:00:00Z", "2099-06-04T00:00:00Z"],
        ["2099-06-05T00:00:00Z", "2099-06-06T00:00:00Z"],
    ];
    let ns = |time| {
        ds_domain::graph::timestamp(time)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let fixture_store = include_bytes!("../../../../fixtures/synthetic-jks-trust-v1.bin");
    let later_key = rcgen::KeyPair::generate().unwrap();
    let changed = [1u64, 2].map(|serial| {
        let mut params =
            rcgen::CertificateParams::new(vec!["synthetic-canary.invalid".into()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        let certificate = params.self_signed(&later_key).unwrap();
        let der = certificate.der();
        let mut jks =
            b"\xfe\xed\xfe\xed\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00\x02\x00\x06canary"
                .to_vec();
        jks.extend_from_slice(&[0; 8]);
        jks.extend_from_slice(b"\x00\x05X.509");
        jks.extend_from_slice(&(der.len() as u32).to_be_bytes());
        jks.extend_from_slice(der);
        jks.extend_from_slice(&[0; 20]);
        jks
    });
    let versions = ["earlier", "later"].map(|name| {
        let paths = fixture.0.join(name);
        fs::DirBuilder::new().mode(0o700).create(&paths).unwrap();
        let later = name == "later";
        let configuration = paths.join("a-CANARY");
        let b = paths.join("b-CANARY");
        let c = paths.join("c-CANARY");
        let [key, trust] = if later { ["c-CANARY", "b-CANARY"] } else { ["b-CANARY", "c-CANARY"] };
        fs::write(&configuration, format!("-Djavax.net.ssl.keyStore={key} -Djavax.net.ssl.trustStore={trust} Main\n")).unwrap();
        let [key_file, trust_file] = if later { [&c, &b] } else { [&b, &c] };
        fs::write(key_file, &changed[usize::from(later)]).unwrap();
        fs::write(trust_file, fixture_store).unwrap();
        let [root, config, b, c] = [&paths, &configuration, &b, &c].map(|p| p.to_str().unwrap());
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &[name, "--", root],
        ].concat()));
        let [observed, inventory_at] = dates[usize::from(later)];
        let lineage = run("observe-occurrence-java-tls-lineage", name, &[observed, "--base", root, "--", "occ.00000", config, "occ.00001", b, "occ.00002", c], b"");
        let inventory = run("observe-occurrence-certificates", name, &[inventory_at, "snapshot", "--", "occ.00001", b, "occ.00002", c], b"");
        let java = accepted(invoke(&["bind-java-tls-certificates", "snapshot"], &[lineage, inventory].concat()));
        run("put-x509", name, &[], &java);
        let references = if later {
            json!([
                {"workload":19,"occurrence":0,"observed_ns":ns(observed),"valid_from_ns":ns(observed),"valid_to_ns":ns(inventory_at)},
                {"workload":19,"occurrence":2,"observed_ns":ns(observed),"valid_from_ns":ns(observed)},
                {"workload":29,"occurrence":2,"observed_ns":ns(observed),"valid_from_ns":ns(observed)}
            ])
        } else {
            json!([
                {"workload":11,"occurrence":0,"observed_ns":ns(observed),"valid_from_ns":ns(observed)},
                {"workload":17,"occurrence":2,"observed_ns":ns(observed),"valid_from_ns":ns(observed)}
            ])
        };
        let lineage = run("lineage-snapshot", name, &[], references.to_string().as_bytes());
        run("put-lineage", name, &[], &lineage);
        [b.to_owned(), c.to_owned()]
    });
    let [a_files, b_files] = versions
        .each_ref()
        .map(|paths| paths.each_ref().map(String::as_str));
    let pair = |selection: &[&str]| {
        run(
            "compare-occurrence-certificates",
            "earlier",
            &[
                &[dates[0][1], "later", dates[1][1], "snapshot"][..],
                selection,
            ]
            .concat(),
            b"",
        )
    };
    let certificates = pair(&[
        "--",
        "occ.00001",
        a_files[0],
        "occ.00002",
        a_files[1],
        "--",
        "occ.00001",
        b_files[0],
        "occ.00002",
        b_files[1],
    ]);
    let earlier = run(
        "review-java-tls-workloads",
        "earlier",
        &["--snapshot"],
        br#"{"schema_version":1,"effective_at":"2099-06-04T00:00:00.000000001Z","references_through":1}"#,
    );
    let later = run(
        "review-java-tls-workloads",
        "later",
        &["--snapshot"],
        br#"{"schema_version":1}"#,
    );
    let alignment = json!({
        "workloads": [{"earlier":11,"later":19}],
        "files":[{"earlier":2,"later":2},{"earlier":1,"later":1}]
    });
    let assemble = |proof: &[u8], later: &[u8], alignment: &Value, flags: &[&str]| {
        invoke(
            &[&["compare-java-tls-workload-reviews"][..], flags].concat(),
            &[
                proof,
                earlier.as_slice(),
                later,
                alignment.to_string().as_bytes(),
            ]
            .concat(),
        )
    };
    let snapshot = accepted(assemble(&certificates, &later, &alignment, &["--snapshot"]));
    let replay = "from-java-tls-workload-comparison";
    let report = accepted(invoke(&[replay], &snapshot));
    for _ in 0..2 {
        run("put-java-tls-workload-comparison", "saved", &[], &snapshot);
    }
    let archived = run("get-java-tls-workload-comparison", "saved", &[], b"");
    assert_eq!(accepted(invoke(&[replay], &archived)), report);
    let verify = "replay-java-tls-workload-comparison";
    let sources =
        br#"{"schema_version":1,"certificates":"pair","earlier":"earlier","later":"later"}"#;
    refused(catalog(verify, "saved", &[], sources));
    run("put-x509-comparison", "pair", &[], &certificates);
    assert_eq!(run(verify, "saved", &[], sources), archived);
    refused(catalog(
        verify,
        "saved",
        &[],
        br#"{"schema_version":1,"certificates":"pair","earlier":"later","later":"earlier"}"#,
    ));
    let mut different: Value = serde_json::from_slice(&certificates).unwrap();
    different["matching_keys"] = json!([]);
    different["identical_certificates"] = json!([]);
    run(
        "put-x509-comparison",
        "other",
        &[],
        different.to_string().as_bytes(),
    );
    refused(catalog(
        verify,
        "saved",
        &[],
        br#"{"schema_version":1,"certificates":"other","earlier":"earlier","later":"later"}"#,
    ));
    let page = accepted(cli(
        &[&["list-java-tls-workload-comparisons"][..], &scope].concat()
    ));
    let page: Value = serde_json::from_slice(&page).unwrap();
    assert_eq!(page["runs"][0]["run"], "saved");
    assert_eq!(page["runs"][0]["aligned_files"], 2);
    assert_eq!(
        report,
        accepted(assemble(&certificates, &later, &alignment, &[]))
    );
    let result: Value = serde_json::from_slice::<Value>(&report).unwrap()["result"].clone();
    let stores = result["stores"].as_array().unwrap();
    for store in stores {
        assert_eq!(store["file_selection"], "different_paired_files");
    }
    let key = &stores[0]["certificates"];
    assert_eq!(key["identical"], json!([]));
    assert_eq!(key["earlier_only"], json!([0]));
    assert_eq!(key["later_only"], json!([1]));
    assert_eq!(
        key["differing_certificates_with_shared_keys"],
        json!([{"key_group":0,"earlier":[0],"later":[1]}])
    );
    assert_eq!(stores[1]["certificates"]["identical"], json!([[1, 0]]));
    let rows = result["workloads"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows[0]["earlier"]["stores"][0],
        json!({"role":"key_store","ordinal":1,"direct":"no_known_declaration","via_configuration":true})
    );
    assert_eq!(rows[0]["later"]["configuration"], "ended");
    assert_eq!(
        rows[0]["later"]["stores"][0],
        json!({"role":"key_store","ordinal":2,"direct":"active","via_configuration":false})
    );
    assert!(rows[1]["later"].is_null() && rows[2]["earlier"].is_null());

    let mut omitted_pairs = alignment.clone();
    omitted_pairs["files"] = json!([]);
    let unaligned: Value = serde_json::from_slice(&accepted(assemble(
        &certificates,
        &later,
        &omitted_pairs,
        &[],
    )))
    .unwrap();
    assert_eq!(
        unaligned["result"]["stores"][0]["file_selection"],
        "unaligned"
    );
    let before_inventory = run(
        "review-java-tls-workloads",
        "later",
        &["--snapshot"],
        br#"{"schema_version":1,"effective_at":"2099-06-05T00:00:00Z"}"#,
    );
    let unavailable: Value = serde_json::from_slice(&accepted(assemble(
        &certificates,
        &before_inventory,
        &alignment,
        &[],
    )))
    .unwrap();
    assert!(unavailable["result"]["stores"][0]["certificates"].is_null());
    assert_eq!(
        unavailable["result"]["stores"][0]["file_selection"],
        "different_paired_files"
    );

    let mut invalid_alignment = alignment.clone();
    invalid_alignment["files"][0]["earlier"] = json!(0);
    refused(assemble(&certificates, &later, &invalid_alignment, &[]));
    invalid_alignment = alignment.clone();
    invalid_alignment["workloads"][0]["later"] = json!(11);
    refused(assemble(&certificates, &later, &invalid_alignment, &[]));
    let incomplete = pair(&["--", "occ.00001", a_files[0], "--", "occ.00001", b_files[0]]);
    refused(assemble(&incomplete, &later, &alignment, &[]));
    let mut invalid: Value = serde_json::from_slice(&snapshot).unwrap();
    invalid["later"]["known_ns"] = invalid["earlier"]["known_ns"].clone();
    refused(invoke(&[replay], &serde_json::to_vec(&invalid).unwrap()));
}
