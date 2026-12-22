use super::{cli, Fixture};
use ds_domain::{
    formats::lineage::{
        pip_tls_workloads::{comparison::Comparison, Review},
        transfer::Source,
        FormatLineage,
    },
    graph::timestamp,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const PUBLISHING: &[u8] = include_bytes!("../../../../fixtures/python-publishing-v1");
const INDEXES: &[u8] = include_bytes!("../../../../fixtures/python-package-indexes-v1");

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("example.invalid"));
    output.stdout
}

fn invoke(args: &[&str], bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(bytes) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn pipe(args: &[&str], bytes: &[u8]) -> Vec<u8> {
    accepted(invoke(args, bytes))
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
}

fn classify(bytes: &[u8]) -> Value {
    let output: Value = serde_json::from_slice(&pipe(&["synthetic-format"], bytes)).unwrap();
    assert_eq!(output["rule_version"], ds_domain::formats::RULE_VERSION);
    output["hint"].clone()
}

#[test]
fn pip_tls_links_only_selected_files_and_keeps_each_section() {
    let fixture = Fixture::new();
    let config = fixture.0.join("CANARY-pip");
    let authority = fixture.0.join("CANARY-ca");
    let client = fixture.0.join("CANARY-client");
    let unselected = fixture.0.join("CANARY-unselected");
    let alias = fixture.0.join("CANARY-alias");
    fs::write(&authority, "synthetic authority bundle").unwrap();
    fs::write(&client, "synthetic client bundle").unwrap();
    fs::write(&unselected, "synthetic unselected bundle").unwrap();
    std::os::unix::fs::symlink(&client, &alias).unwrap();
    let source = format!(
        "[install]\ncert = {client}\nclient-cert = {client}\n\
         [global]\nindex-url = https://CANARY-user:CANARY-pass@packages.example.invalid/simple\n\
         cert = ./CANARY-ca\n--CLIENT_CERT = {client}\n\
         [download]\ncert = future/../CANARY-ca\nclient-cert = \n  one-CANARY\n  two-CANARY\n\
         [wheel]\ncert = {unselected}\nclient-cert =\n\
         [list]\nclient-cert = ${{CANARY}}\n\
         [other]\ncert = {alias}\n",
        client = client.display(),
        unselected = unselected.display(),
        alias = alias.display(),
    );
    fs::write(&config, &source).unwrap();
    let [base, config, authority, client, alias] =
        [&fixture.0, &config, &authority, &client, &alias].map(|path| path.to_str().unwrap());
    let at = "2099-06-03T00:00:00Z";
    let args = [
        "synthetic-pip-tls-lineage",
        at,
        "--base",
        base,
        config,
        "--",
        client,
        authority,
    ];
    let bytes = accepted(cli(&args));
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(document["schema_version"], 15);
    assert_eq!(
        document["pip_tls_files"]["sections"],
        json!([
            {"section":"global", "cert":{"status":"selected","occurrence":2}, "client_cert":{"status":"selected","occurrence":1}},
            {"section":"install", "cert":{"status":"selected","occurrence":1}, "client_cert":{"status":"selected","occurrence":1}},
            {"section":"download", "cert":{"status":"deferred"}, "client_cert":{"status":"deferred"}},
            {"section":"wheel", "cert":{"status":"unselected"}, "client_cert":{"status":"empty"}},
            {"section":"list", "client_cert":{"status":"deferred"}}
        ])
    );
    let lineage = FormatLineage::decode(&bytes).unwrap();
    assert_eq!(lineage.reference_count(), 3);
    let graph = lineage.graph().unwrap();
    for (from, to) in [
        ("workload.1", "sample.01"),
        ("workload.1", "sample.02"),
        ("workload.2", "sample.01"),
    ] {
        assert!(graph
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.from_id == from && edge.to_id == to));
    }
    assert!(graph.graph().observations.iter().any(|observation| {
        observation.rule_id == "synthetic.pip-ca-bundle-and-client-certificate-file.v1"
    }));

    let no_base: Value = serde_json::from_slice(&accepted(cli(&[
        "synthetic-pip-tls-lineage",
        at,
        config,
        "--",
        client,
        authority,
    ])))
    .unwrap();
    assert_eq!(
        no_base["pip_tls_files"]["sections"][0]["cert"]["status"],
        "deferred"
    );
    assert_eq!(
        no_base["pip_tls_files"]["sections"][0]["client_cert"]["status"],
        "selected"
    );
    refused(cli(&[&args[..], &[alias]].concat()));
    refused(cli(&[&args[..], &[client]].concat()));
    fs::write(config, source.replacen("--CLIENT_CERT", "cert", 1)).unwrap();
    refused(cli(&args));
    fs::write(
        config,
        source
            .replacen("--CLIENT_CERT", "Client_Cert", 1)
            .replace("[global]", "[global]\n--client-cert = CANARY"),
    )
    .unwrap();
    refused(cli(&args));
    for (pointer, replacement) in [
        ("/schema_version", json!(13)),
        ("/references", json!([])),
        ("/pip_tls_files/sections/0/section", json!("CANARY")),
        ("/pip_tls_files/sections/1/section", json!("global")),
        ("/pip_tls_files/sections/0/cert", Value::Null),
        (
            "/pip_tls_files/sections/0/cert",
            json!({"status":"selected","occurrence":0}),
        ),
        (
            "/pip_tls_files/sections/0/cert",
            json!({"status":"selected","occurrence":2,"path":"CANARY"}),
        ),
    ] {
        let mut malformed = document.clone();
        *malformed.pointer_mut(pointer).unwrap() = replacement;
        refused(invoke(
            &["from-format-lineage", "pip-tls-coverage"],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }
}

#[test]
fn pip_tls_lineage_archives_the_original_occurrence_bindings() {
    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    let keys = fixture.keys();
    let root = fixture.0.join("source");
    for directory in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let authority = root.join("a-CANARY");
    let client = root.join("b-CANARY");
    let config = root.join("c-CANARY");
    let unrelated = root.join("d-CANARY");
    fs::write(&authority, "synthetic authority bundle").unwrap();
    fs::write(&client, "synthetic client bundle").unwrap();
    fs::write(&unrelated, "synthetic file without a pip reference").unwrap();
    fs::write(
        &config,
        "[global]\nindex-url = https://packages.example.invalid/simple\ncert = a-CANARY\nclient-cert = b-CANARY\n[download]\ncert = b-CANARY\nclient-cert = b-CANARY\n",
    )
    .unwrap();
    let [db, keys, root, authority, client, config, unrelated] =
        [&db, &keys, &root, &authority, &client, &config, &unrelated]
            .map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let capture = [db, keys, "domain.synthetic", "pip-tls-capture"];
    let report = [db, keys, "domain.synthetic", "pip-tls-report"];
    let observed_at = "2099-06-03T00:00:00Z";
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &capture,
        &["--", root],
    ]
    .concat()));
    let observe = |files: &[&str]| {
        invoke(
            &[
                &["observe-occurrence-pip-tls-lineage"][..],
                &capture,
                &[observed_at, "--base", root, "--"],
                files,
            ]
            .concat(),
            b"",
        )
    };
    let selection = [
        "occ.00002",
        config,
        "occ.00001",
        client,
        "occ.00000",
        authority,
        "occ.00003",
        unrelated,
    ];
    let observed = accepted(observe(&selection));
    let value: Value = serde_json::from_slice(&observed).unwrap();
    assert_eq!(value["schema_version"], 16);
    assert_eq!(value["recorded_sources"]["ordinals"], json!([2, 1, 0, 3]));
    let mut swapped = selection;
    swapped.swap(3, 5);
    refused(observe(&swapped));

    let archive = |command, input: &[u8]| pipe(&[&[command][..], &report].concat(), input);
    archive(
        "put-format",
        &pipe(&["from-format-lineage", "snapshot"], &observed),
    );
    archive("put-format-lineage", &observed);
    fs::write(client, "modified synthetic client bundle").unwrap();
    refused(observe(&selection));
    assert_eq!(
        FormatLineage::decode(&archive("get-format-lineage", b"")),
        FormatLineage::decode(&observed)
    );
    let exported = pipe(
        &[
            &["export-format-lineage-source"][..],
            &domain,
            &["pip-tls-report", "81"],
        ]
        .concat(),
        b"",
    );
    let original = FormatLineage::decode(&observed).unwrap();
    assert_eq!(Source::decode(&exported).unwrap().lineage(), &original);
    let replay: Value = serde_json::from_slice(&pipe(
        &["from-format-lineage-source", "pip-tls-coverage"],
        &exported,
    ))
    .unwrap();
    assert_eq!(replay["result"]["source_inventory"]["scan_run"], 81);
    assert_eq!(replay["result"]["pip_tls_files"], value["pip_tls_files"]);
    assert_eq!(replay["result"]["matched_references"], 3);

    let earlier_at = "2099-06-02T00:00:00Z";
    let later_at = "2099-06-04T00:00:00Z";
    let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = json!([
        {"workload":10,"occurrence":2,"observed_ns":ns(earlier_at),"valid_from_ns":ns(earlier_at)},
        {"workload":11,"occurrence":1,"observed_ns":ns(observed_at),"valid_from_ns":ns(earlier_at),"valid_to_ns":ns(later_at)},
        {"workload":12,"occurrence":0,"observed_ns":ns(later_at),"valid_from_ns":ns(earlier_at)},
        {"workload":13,"occurrence":0,"observed_ns":ns(observed_at),"valid_from_ns":ns(later_at)},
        {"workload":99,"occurrence":3,"observed_ns":ns(earlier_at),"valid_from_ns":ns(earlier_at)}
    ]);
    let scan_lineage = pipe(
        &[&["lineage-snapshot"][..], &capture].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    );
    pipe(&[&["put-lineage"][..], &capture].concat(), &scan_lineage);

    let review = |request: Value| {
        pipe(
            &[&["review-pip-tls-workloads"][..], &report, &["--snapshot"]].concat(),
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let portable = review(json!({"schema_version":1}));
    let decoded = Review::decode(&portable).unwrap();
    let initial = decoded.report().unwrap();
    assert_eq!(initial.reference_coverage.declared, 5);
    assert_eq!(initial.reference_coverage.receipt, Some(1));
    assert_eq!(
        initial
            .files
            .iter()
            .map(|file| file.ordinal)
            .collect::<Vec<_>>(),
        [2, 1, 0],
    );
    assert_eq!(initial.files[0].declarations.active[0].workload(), 10);
    assert_eq!(initial.files[1].declarations.active[0].workload(), 11);
    assert_eq!(initial.files[2].declared_after_known_at, 1);
    assert_eq!(initial.files[2].declarations.not_yet_effective, 1);
    assert_eq!(
        serde_json::to_value(&initial.files[1].settings).unwrap(),
        json!([
            {"section":"global","role":"client-cert"},
            {"section":"download","role":"cert"},
            {"section":"download","role":"client-cert"}
        ])
    );
    assert!(initial.pip_tls_links_effective);
    let direct = archive("review-pip-tls-workloads", br#"{"schema_version":1}"#);
    assert_eq!(
        pipe(&["from-pip-tls-workload-review", "report"], &portable),
        direct
    );
    refused(invoke(&["from-maven-workload-review"], &portable));
    assert!(decoded
        .graph()
        .unwrap()
        .graph()
        .nodes
        .iter()
        .all(|node| node.id() != "workload.consumer.99"));

    let early = review(json!({"schema_version":1,"effective_at":earlier_at}));
    let early = Review::decode(&early).unwrap();
    assert!(!early.report().unwrap().pip_tls_links_effective);
    assert!(early
        .graph()
        .unwrap()
        .graph()
        .relationships
        .iter()
        .all(|edge| edge.from_id.starts_with("workload.consumer.")));
    let later = review(json!({"schema_version":1,"effective_at":later_at,"known_at":later_at}));
    let later = Review::decode(&later).unwrap();
    let later = later.report().unwrap();
    assert_eq!(later.files[1].declarations.ended, 1);
    assert_eq!(
        later.files[2]
            .declarations
            .active
            .iter()
            .map(|decl| decl.workload())
            .collect::<Vec<_>>(),
        [12, 13],
    );
    let before_receipt = review(json!({"schema_version":1,"references_through":0}));
    let before_receipt = Review::decode(&before_receipt).unwrap();
    assert_eq!(
        before_receipt.report().unwrap().reference_coverage.receipt,
        None
    );

    let mut invalid: Value = serde_json::from_slice(&portable).unwrap();
    invalid["references"]["items"][0]["occurrence"] = json!(3);
    refused(invoke(
        &["from-pip-tls-workload-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));
}

#[test]
fn pip_tls_comparison_replays_explicit_pairs_and_capture_local_file_roles() {
    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    let keys = fixture.keys();
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let scope = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let before_at = "2099-06-02T00:00:00Z";
    let left_at = "2099-06-03T00:00:00Z";
    let right_at = "2099-06-04T00:00:00Z";
    let later_known = "2099-06-05T00:00:00Z";
    let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let catalog = |command: &str, run: &str, args: &[&str], input: &[u8]| {
        pipe(&[&[command][..], &scope, &[run], args].concat(), input)
    };
    let record = |run: &str, at: &str, tls_settings: &str, declarations: Value| {
        let root = fixture.0.join(run);
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let config = root.join("a-CANARY");
        let b = root.join("b-CANARY");
        let c = root.join("c-CANARY");
        fs::write(&b, "synthetic tls bundle b").unwrap();
        fs::write(&c, "synthetic tls bundle c").unwrap();
        fs::write(
            &config,
            format!("[global]\nindex-url=https://CANARY:CANARY@packages.example.invalid/simple\n{tls_settings}"),
        ).unwrap();
        let [root, config, b, c] = [&root, &config, &b, &c].map(|path| path.to_str().unwrap());
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &[run, "--", root],
        ]
        .concat()));
        let observed = catalog(
            "observe-occurrence-pip-tls-lineage",
            run,
            &[
                at,
                "--base",
                root,
                "--",
                "occ.00000",
                config,
                "occ.00001",
                b,
                "occ.00002",
                c,
            ],
            b"",
        );
        let format = pipe(&["from-format-lineage", "snapshot"], &observed);
        catalog("put-format", run, &[], &format);
        catalog("put-format-lineage", run, &[], &observed);
        let references = catalog(
            "lineage-snapshot",
            run,
            &[],
            &serde_json::to_vec(&declarations).unwrap(),
        );
        catalog("put-lineage", run, &[], &references);
        catalog(
            "review-pip-tls-workloads",
            run,
            &["--snapshot"],
            br#"{"schema_version":1}"#,
        )
    };
    let earlier = record(
        "earlier",
        left_at,
        "cert=b-CANARY\nclient-cert=c-CANARY\n",
        json!([
            {"workload":10,"occurrence":0,"observed_ns":ns(left_at),"valid_from_ns":ns(before_at)},
            {"workload":10,"occurrence":1,"observed_ns":ns(left_at),"valid_from_ns":ns(before_at)},
            {"workload":10,"occurrence":2,"observed_ns":ns(left_at),"valid_from_ns":ns(before_at)},
            {"workload":11,"occurrence":1,"observed_ns":ns(left_at),"valid_from_ns":ns(before_at),"valid_to_ns":ns(left_at)},
            {"workload":99,"occurrence":0,"observed_ns":ns(left_at),"valid_from_ns":ns(before_at)}
        ]),
    );
    let later = record(
        "later",
        right_at,
        "cert=c-CANARY\nclient-cert=~/CANARY-bundle\n",
        json!([
            {"workload":30,"occurrence":0,"observed_ns":ns(right_at),"valid_from_ns":ns(before_at)},
            {"workload":30,"occurrence":2,"observed_ns":ns(right_at),"valid_from_ns":ns(before_at),"valid_to_ns":ns(right_at)},
            {"workload":31,"occurrence":2,"observed_ns":ns(right_at),"valid_from_ns":ns(right_at)},
            {"workload":88,"occurrence":0,"observed_ns":ns(later_known),"valid_from_ns":ns(right_at)},
            {"workload":99,"occurrence":0,"observed_ns":ns(right_at),"valid_from_ns":ns(right_at)}
        ]),
    );
    let records = |a: &[u8], b: &[u8], alignment: &[u8]| {
        [
            a.strip_suffix(b"\n").unwrap(),
            b"\n",
            b.strip_suffix(b"\n").unwrap(),
            b"\n",
            alignment,
        ]
        .concat()
    };
    let alignment = br#"{"workloads":[{"earlier":11,"later":31},{"earlier":10,"later":30}]}"#;
    let input = records(&earlier, &later, alignment);
    let snapshot = pipe(&["compare-pip-tls-workload-reviews", "--snapshot"], &input);
    let comparison = Comparison::decode(&snapshot).unwrap();
    let graph = comparison.graph().unwrap();
    assert!(graph.graph().relationships.iter().all(|edge| {
        let same_scope =
            |prefix| edge.from_id.starts_with(prefix) && edge.to_id.starts_with(prefix);
        same_scope("earlier.") || same_scope("later.")
    }));
    let direct = pipe(&["compare-pip-tls-workload-reviews"], &input);
    assert_eq!(
        pipe(&["from-pip-tls-workload-comparison", "report"], &snapshot),
        direct
    );
    let report: Value = serde_json::from_slice(&direct).unwrap();
    let rows = report["result"]["workloads"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let loss = &rows[0]["files"][1];
    assert_eq!(loss["change"], "active_earlier_only");
    assert_eq!(loss["earlier"]["ordinal"], 1);
    assert_eq!(loss["later"]["ordinal"], 2);
    assert_eq!(loss["later"]["state"], "ended");
    assert_eq!(rows[0]["files"][2]["change"], "file_not_selected");
    assert_eq!(rows[0]["files"][2]["later"]["status"], "deferred");
    assert_eq!(rows[1]["files"][0]["change"], "active_later_only");
    assert_eq!(rows[2]["earlier_workload"], 99);
    assert!(rows[2]["later_workload"].is_null());
    assert_eq!(rows[3]["later_workload"], 99);
    assert!(rows[3]["earlier_workload"].is_null());

    let earlier_impact: Value = serde_json::from_slice(&pipe(
        &[
            "from-pip-tls-workload-comparison",
            "impact",
            "earlier.sample.01",
        ],
        &snapshot,
    ))
    .unwrap();
    let reached = earlier_impact["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|entry| entry["id"] == "earlier.workload.consumer.10"));
    assert!(reached
        .iter()
        .all(|entry| entry["id"].as_str().unwrap().starts_with("earlier.")));

    let before_observation = catalog(
        "review-pip-tls-workloads",
        "earlier",
        &["--snapshot"],
        br#"{"schema_version":1,"effective_at":"2099-06-02T00:00:00Z"}"#,
    );
    let before: Value = serde_json::from_slice(&pipe(
        &["compare-pip-tls-workload-reviews"],
        &records(&before_observation, &later, alignment),
    ))
    .unwrap();
    assert_eq!(
        before["result"]["workloads"][0]["files"][1]["change"],
        "setting_observed_later"
    );
    for invalid in [
        records(&earlier, &earlier, br#"{"workloads":[]}"#),
        records(&later, &earlier, br#"{"workloads":[]}"#),
        records(
            &earlier,
            &later,
            br#"{"workloads":[{"earlier":10,"later":30},{"earlier":11,"later":30}]}"#,
        ),
        records(
            &earlier,
            &later,
            br#"{"workloads":[{"earlier":10,"later":88}]}"#,
        ),
    ] {
        refused(invoke(&["compare-pip-tls-workload-reviews"], &invalid));
    }
    let mut invalid: Value = serde_json::from_slice(&snapshot).unwrap();
    invalid["later"]["lineage"]["pip_tls_files"]["path"] = json!("CANARY");
    refused(invoke(
        &["from-pip-tls-workload-comparison"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));
}

#[test]
fn recognizes_supported_python_package_registry_shapes() {
    let positives: &[(&[u8], &str, &[&str])] = &[
        (PUBLISHING, "pypirc", &["reference"]),
        (INDEXES, "pip_index_config", &["literal"]),
        (b"[pypi]\nusername=CANARY-only-account", "pypirc", &[]),
        (b"[pypi]\npassword: CANARY #literal", "pypirc", &["literal"]),
        (br#"[testpypi]
password = "CANARY""#, "pypirc", &["literal"]),
        (b"[pypi]\npassword:\n", "pypirc", &["empty"]),
        (b"[pypi]\npassword=prefix%(CANARY)s", "pypirc", &["unclassified"]),
        (b"[pypi]\npassword=CANARY-first\n  CANARY-second", "pypirc", &["unclassified"]),
        (b"\xef\xbb\xbf;CANARY\r\n[pypi]\r\nPassword=${CANARY}\r\n", "pypirc", &["reference"]),
        (b"[global]\nindex_url = https://packages.example.invalid/simple", "pip_index_config", &[]),
        (b"[install]\nEXTRA_INDEX_URL =\n  https://CANARY-user:@packages.example.invalid/simple\n  https://CANARY-user:${CANARY}@mirror.example.invalid/simple", "pip_index_config", &["empty", "reference"]),
        (b"[wheel]\nindex-url=https://CANARY-user-only@[2001:db8::1]:443/simple", "pip_index_config", &["unclassified"]),
        (b"[download]\nindex-url=https://${CANARY}@packages.example.invalid/simple", "pip_index_config", &["reference"]),
        (b"[pypi]\nrepository=https://CANARY-account:CANARY-secret@packages.example.invalid/upload", "pypirc", &["literal"]),
    ];
    for (index, (bytes, format, kinds)) in positives.iter().enumerate() {
        let report = classify(bytes);
        assert_eq!(report["format"], *format, "case {index}");
        assert_eq!(
            report["credential_value_kinds"],
            json!(kinds),
            "case {index}"
        );
        assert_eq!(report["potential_credential_field"], !kinds.is_empty());
    }
}

#[test]
fn leaves_ambiguous_malformed_and_over_budget_python_samples_unspecialized() {
    let negatives = [
        "[other]\npassword = CANARY",
        "[app]\nindex-url = https://packages.example.invalid/simple",
        "[global]\ntrusted-host = packages.example.invalid",
        "[distutils]\nindex-servers=missing\n[other]\npassword=CANARY",
        "[distutils]\nindex-servers=pypi pypi\n[pypi]\npassword=CANARY",
        "[pypi]\nPassword=CANARY\npassword=CANARY",
        "[pypi]\npassword=CANARY\n[pypi]\nusername=CANARY",
        "[pypi]\npassword=CANARY\nunexpected trailing line",
        "[DEFAULT]\npassword=CANARY\n[pypi]\nusername=CANARY",
        "[global]\nindex-url=https://packages.example.invalid/simple\nindex_url=https://packages.example.invalid/simple",
        "[global]\nindex-url=https://CANARY:a%zz@packages.example.invalid/simple",
        "[global]\nindex-url=https://CANARY:a@packages.example.invalid:99999/simple",
        "[global]\nindex-url=https://CANARY:a@duplicate@packages.example.invalid/simple",
        "[global]\nindex-url=https://packages.example.invalid/simple https://mirror.example.invalid/simple",
        "[global]\nindex-url=https://packages.example.invalid/simple\n[pypi]\npassword=CANARY",
        "[global]\nindex-url=ftp://CANARY:value@packages.example.invalid/simple",
        "[pypi]\npassword=CANARY\0",
    ];
    let sections = (0..32)
        .map(|id| format!("[section{id}]\n"))
        .collect::<String>();
    let assignments = (0..128)
        .map(|id| format!("setting{id}=1\n"))
        .collect::<String>();
    let continuations = "  https://mirror.invalid/simple\n".repeat(255);
    let large = [
        format!("[pypi]\npassword=CANARY\n{sections}"),
        format!("[pypi]\npassword=CANARY\n{assignments}"),
        format!("[global]\nextra-index-url=\n{continuations}"),
    ];
    for input in &large {
        assert!(input.len() <= ds_domain::formats::MAX_FORMAT_INPUT_BYTES);
    }
    for (index, input) in negatives
        .into_iter()
        .chain(large.iter().map(String::as_str))
        .enumerate()
    {
        let hint = classify(input.as_bytes());
        assert!(
            !matches!(hint["format"].as_str(), Some("pypirc" | "pip_index_config")),
            "case {index}"
        );
    }
}

#[test]
fn recorded_python_registry_evidence_replays_exact_declared_consumers() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for dir in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let upload = source.join("a-CANARY");
    let download = source.join("b-CANARY");
    fs::write(&upload, PUBLISHING).unwrap();
    fs::write(&download, INDEXES).unwrap();
    let [catalog, keys, source, upload, download] =
        [&catalog, &keys, &source, &upload, &download].map(|path| path.to_str().unwrap());
    let scope = [catalog, keys, "domain.synthetic", "python-synthetic"];
    let coverage: Value = serde_json::from_slice(&accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &scope,
        &["--", source],
    ]
    .concat())))
    .unwrap();
    assert_eq!(coverage["unprofiled_candidates"], 2);
    let observed = "2099-06-03T00:00:00Z";
    let selection = [
        observed,
        "--",
        "occ.00000",
        "upload",
        upload,
        "occ.00001",
        "download",
        download,
    ];
    let observe = [&["observe-occurrence-formats"][..], &scope, &selection].concat();
    accepted(cli(&observe));
    let ns = ds_domain::graph::timestamp(observed)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let references = serde_json::to_vec(&json!([
        {"workload":43,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":67,"occurrence":1,"observed_ns":ns,"valid_from_ns":ns}
    ]))
    .unwrap();
    let lineage = pipe(&[&["lineage-snapshot"][..], &scope].concat(), &references);
    pipe(&[&["put-lineage"][..], &scope].concat(), &lineage);
    let impact = |label, flags: &[&str]| {
        accepted(cli(&[
            &["capture-format-impact"][..],
            &scope,
            &[label, "--as-of", "2099-06-04T00:00:00Z"],
            flags,
        ]
        .concat()))
    };
    for (label, workload) in [
        ("pypirc", 43),
        ("pip-index-config", 67),
        ("credential-value-reference", 43),
        ("credential-value-literal", 67),
    ] {
        let report = impact(label, &[]);
        let decoded: Value = serde_json::from_slice(&report).unwrap();
        assert_eq!(decoded["result"]["workloads"], json!([workload]));
        assert_eq!(
            pipe(
                &["from-capture-format-impact"],
                &impact(label, &["--snapshot"])
            ),
            report
        );
    }
    let original = impact("pypirc", &[]);
    fs::write(upload, b"synthetic replacement").unwrap();
    let changed = cli(&observe);
    assert_eq!(changed.status.code(), Some(1));
    assert!(changed.stdout.is_empty());
    assert_eq!(impact("pypirc", &[]), original);
}
