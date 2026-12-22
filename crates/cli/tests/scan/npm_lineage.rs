use super::{cli, Fixture};
use ds_domain::{
    formats::lineage::{npm_workloads::Review, transfer::Source, FormatLineage},
    graph::{timestamp, Confidence, Method},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::{symlink, DirBuilderExt},
    process::{Command, Output, Stdio},
};

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    output.stdout
}

fn invoke(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
}

#[test]
fn npm_lineage_resolves_only_selected_client_files() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for path in [&db, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = source.join("configuration-CANARY");
    let cert = source.join("client certificate-CANARY");
    let key = source.join("client-key-CANARY");
    let reserved = source.join("undefined");
    let outside = source.join("unselected-CANARY");
    fs::write(&cert, b"-----BEGIN CERTIFICATE-----\nCANARY\n").unwrap();
    fs::write(&key, b"-----BEGIN PRIVATE KEY-----\nCANARY\n").unwrap();
    fs::write(&reserved, b"SYNTHETIC-CANARY").unwrap();
    symlink("/proc/self/status", &outside).unwrap();
    fs::write(
        &config,
        format!(
            "//package-CANARY.invalid/team/:certfile=\"client certificate-CANARY\"\n\
             //package-CANARY.invalid/team/:keyfile={}\n\
             //pair-CANARY.invalid/:certfile={}\n\
             //pair-CANARY.invalid/:keyfile={}\n\
             //outside-CANARY.invalid/:certfile={}\n\
             //outside-CANARY.invalid/:keyfile=${{NPM_KEY_CANARY?}}\n\
             //empty-CANARY.invalid/:certfile=../other-CANARY\n\
             //empty-CANARY.invalid/:keyfile=\n\
             //reserved-CANARY.invalid/:keyfile=undefined\n\
             //token-CANARY.invalid/:_authToken=CANARY-token\n",
            key.display(),
            key.display(),
            key.display(),
            outside.display(),
        ),
    )
    .unwrap();
    let [db, keys, root, config, cert, key, reserved, outside] = [
        &db, &keys, &source, &config, &cert, &key, &reserved, &outside,
    ]
    .map(|path| path.to_str().unwrap());
    let at = "2099-06-03T00:00:00Z";
    let project = |options: &[&str], targets: &[&str]| {
        cli(&[
            &["synthetic-npm-lineage", at][..],
            options,
            &[config, "--"],
            targets,
        ]
        .concat())
    };
    let wire = accepted(project(&["--base", root], &[cert, key, reserved]));
    let stored = FormatLineage::decode(&wire).unwrap();
    let value: Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(value["schema_version"], 9);
    assert_eq!(
        value["npm_registry_files"]["registries"],
        json!([
            {"certfile":{"status":"selected","occurrence":1},"keyfile":{"status":"selected","occurrence":2}},
            {"certfile":{"status":"selected","occurrence":2},"keyfile":{"status":"selected","occurrence":2}},
            {"certfile":{"status":"unselected"},"keyfile":{"status":"deferred"}},
            {"certfile":{"status":"deferred"},"keyfile":{"status":"empty"}},
            {"keyfile":{"status":"deferred"}},
        ])
    );
    assert_eq!(stored.reference_count(), 3);
    let graph = stored.graph().unwrap();
    let graph = graph.graph();
    assert_eq!(graph.relationships.len(), 3);
    assert!(graph
        .relationships
        .iter()
        .all(|edge| edge.confidence == Confidence::Declared));
    for rule in [
        "synthetic.npm-client-certificate-file.v1",
        "synthetic.npm-client-key-file.v1",
        "synthetic.npm-client-certificate-and-key-file.v1",
    ] {
        assert!(graph
            .observations
            .iter()
            .any(|entry| { entry.rule_id == rule && entry.method == Method::StaticReference }));
    }
    let bare: Value = serde_json::from_slice(&accepted(project(&[], &[cert, key]))).unwrap();
    assert_eq!(
        bare["npm_registry_files"]["registries"][0]["certfile"]["status"],
        "deferred"
    );
    let unmatched = accepted(project(&[], &[]));
    assert_eq!(
        FormatLineage::decode(&unmatched).unwrap().reference_count(),
        0
    );
    refused(project(&["--base", "relative"], &[cert, key]));
    refused(project(&["--base", root], &[cert, cert]));
    refused(project(&["--base", root], &[outside]));

    let coverage = accepted(invoke(&["from-format-lineage", "npm-coverage"], &wire));
    let coverage: Value = serde_json::from_slice(&coverage).unwrap();
    assert_eq!(coverage["result"]["matched_references"], 3);
    let impact: Value = serde_json::from_slice(&accepted(invoke(
        &[
            "from-format-lineage",
            "impact-evidence",
            "private-key-armor",
            "--as-of",
            at,
        ],
        &wire,
    )))
    .unwrap();
    assert_eq!(impact["result"]["workloads"].as_array().unwrap().len(), 2);

    for (field, invalid) in [
        ("/schema_version", json!(8)),
        (
            "/npm_registry_files/registries/0/certfile",
            json!({"status":"selected","occurrence":0}),
        ),
        (
            "/npm_registry_files/registries/0/keyfile",
            json!({"status":"selected","occurrence":4}),
        ),
        (
            "/npm_registry_files/registries/0/keyfile",
            json!({"status":"empty"}),
        ),
        (
            "/npm_registry_files/registries/2/certfile",
            json!({"status":"unselected","path":"CANARY"}),
        ),
        ("/npm_registry_files/registries/3/certfile", Value::Null),
    ] {
        let mut malformed = value.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        refused(invoke(
            &["from-format-lineage", "npm-coverage"],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }

    let archive = [db, keys, "domain.synthetic", "npm-client-files"];
    let base = accepted(invoke(&["from-format-lineage", "snapshot"], &wire));
    accepted(invoke(&[&["put-format"][..], &archive].concat(), &base));
    accepted(invoke(
        &[&["put-format-lineage"][..], &archive].concat(),
        &wire,
    ));
    fs::write(config, b"changed synthetic settings").unwrap();
    let reopened = accepted(invoke(
        &[&["get-format-lineage"][..], &archive].concat(),
        b"",
    ));
    assert_eq!(FormatLineage::decode(&reopened), Some(stored));
    refused(cli(&[
        "export-format-lineage-source",
        db,
        keys,
        "domain.synthetic",
        "npm-client-files",
        "92",
    ]));
}

#[test]
fn npm_lineage_preserves_exact_recorded_sources() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let key = root.join("a-key-CANARY");
    let config = root.join("b-config-CANARY");
    let other = root.join("c-unselected-CANARY");
    let cert = root.join("d-certificate-CANARY");
    let key_contents = b"-----BEGIN PRIVATE KEY-----\nCANARY\n";
    fs::write(&key, key_contents).unwrap();
    fs::write(&cert, b"-----BEGIN CERTIFICATE-----\nCANARY\n").unwrap();
    fs::write(&other, b"other synthetic file").unwrap();
    fs::write(
        &config,
        format!(
            "//packages-CANARY.invalid/:certfile=d-certificate-CANARY\n\
             //packages-CANARY.invalid/:keyfile={}\n\
             //other-CANARY.invalid/:certfile=c-unselected-CANARY\n",
            key.display()
        ),
    )
    .unwrap();
    let [db, keys, root, config, cert, key] =
        [&db, &keys, &root, &config, &cert, &key].map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    for (run, flags) in [
        ("tracked", &["--record-move-evidence"][..]),
        ("untracked", &[][..]),
    ] {
        accepted(cli(&[
            &["scan", "--summary"][..],
            flags,
            &["--save"],
            &domain,
            &[run, "--", root],
        ]
        .concat()));
    }
    let observe = |run, at, selection: &[&str]| {
        invoke(
            &[
                &["observe-occurrence-npm-lineage"][..],
                &domain,
                &[run, at, "--base", root, "--"],
                selection,
            ]
            .concat(),
            b"",
        )
    };
    let selection = ["occ.00001", config, "occ.00003", cert, "occ.00000", key];
    let at = "2099-06-03T00:00:00Z";
    let wire = accepted(observe("tracked", at, &selection));
    let stored = FormatLineage::decode(&wire).unwrap();
    let value: Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(value["schema_version"], 10);
    assert_eq!(value["recorded_sources"]["capture"]["sequence"], 1);
    assert_eq!(value["recorded_sources"]["capture"]["candidates"], 4);
    assert_eq!(value["recorded_sources"]["ordinals"], json!([1, 3, 0]));
    assert_eq!(
        value["npm_registry_files"]["registries"],
        json!([
            {"certfile":{"status":"selected","occurrence":1},"keyfile":{"status":"selected","occurrence":2}},
            {"certfile":{"status":"unselected"}}
        ])
    );
    assert_eq!(stored.reference_count(), 2);
    let coverage: Value = serde_json::from_slice(&accepted(invoke(
        &["from-format-lineage", "npm-coverage"],
        &wire,
    )))
    .unwrap();
    assert_eq!(
        coverage["result"]["recorded_sources"],
        value["recorded_sources"]
    );
    assert_eq!(coverage["result"]["incomplete_source_coverage"], true);

    refused(observe("untracked", at, &selection));
    refused(observe("tracked", "2000-01-01T00:00:00Z", &selection));
    let mut invalid = selection;
    invalid[2] = "occ.00002";
    refused(observe("tracked", at, &invalid));
    invalid[2] = "occ.00001";
    invalid[3] = config;
    refused(observe("tracked", at, &invalid));
    refused(invoke(
        &["__recorded-npm-lineage-worker", at, "--", config, cert, key],
        b"",
    ));

    for (field, invalid) in [
        ("/schema_version", json!(9)),
        ("/recorded_sources", Value::Null),
        ("/recorded_sources/ordinals", json!([1, 3, 3])),
        ("/recorded_sources/ordinals", json!([1, 3, 4])),
        ("/recorded_sources/ordinals", json!([1, 3])),
        ("/recorded_sources/capture/sequence", json!(0)),
        (
            "/recorded_sources/capture/completed_at",
            json!("2099-06-04T00:00:00Z"),
        ),
    ] {
        let mut malformed = value.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        refused(invoke(
            &["from-format-lineage", "npm-coverage"],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }
    let mut absent = value.clone();
    absent.as_object_mut().unwrap().remove("recorded_sources");
    assert!(FormatLineage::decode(&serde_json::to_vec(&absent).unwrap()).is_none());
    let mut with_path = value;
    with_path["recorded_sources"]["path"] = json!("CANARY");
    assert!(FormatLineage::decode(&serde_json::to_vec(&with_path).unwrap()).is_none());

    let archive = |operation, input: &[u8]| {
        accepted(invoke(
            &[&[operation][..], &domain, &["recorded-npm"]].concat(),
            input,
        ))
    };
    let base = accepted(invoke(&["from-format-lineage", "snapshot"], &wire));
    archive("put-format", &base);
    archive("put-format-lineage", &wire);
    fs::write(key, key_contents).unwrap();
    refused(observe("tracked", at, &selection));
    let reopened = archive("get-format-lineage", b"");
    assert_eq!(FormatLineage::decode(&reopened).as_ref(), Some(&stored));
    let export = |destination| {
        invoke(
            &[
                &["export-format-lineage-source"][..],
                &domain,
                &["recorded-npm", destination],
            ]
            .concat(),
            b"",
        )
    };
    refused(export("0"));
    let wire = accepted(export("92"));
    let source = Source::decode(&wire).unwrap();
    assert_eq!(source.scan_run(), 92);
    assert_eq!(source.lineage(), &stored);
    let original = accepted(cli(&[&["snapshot"][..], &domain, &["tracked"]].concat()));
    assert_eq!(
        ds_domain::snapshot::Snapshot::decode(&original).as_ref(),
        Some(source.scan())
    );
    let reply: Value = serde_json::from_slice(&accepted(invoke(
        &["from-format-lineage-source", "npm-coverage"],
        &wire,
    )))
    .unwrap();
    assert_eq!(reply["result"]["source_inventory"]["scan_run"], 92);
    assert_eq!(
        reply["result"]["source_inventory"]["profiles"],
        json!([1, 3, 0].map(|ordinal| source.scan().profile_at(ordinal).unwrap()))
    );

    let review = |request: Value| {
        invoke(
            &[
                &["review-npm-workloads"][..],
                &domain,
                &["recorded-npm", "--snapshot"],
            ]
            .concat(),
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let earlier = "2099-06-02T00:00:00Z";
    let later = "2099-06-04T00:00:00Z";
    let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let pending = accepted(review(json!({"schema_version":1})));
    let request = json!({"schema_version":1});
    let reference_bytes = serde_json::to_vec(&json!([
        {"workload":8,"occurrence":1,"observed_ns":ns(earlier),"valid_from_ns":ns(earlier)},
        {"workload":1,"occurrence":3,"observed_ns":ns(earlier),"valid_from_ns":ns(earlier),"valid_to_ns":ns(later)},
        {"workload":22,"occurrence":3,"observed_ns":ns(earlier),"valid_from_ns":ns(later)},
        {"workload":31,"occurrence":0,"observed_ns":ns(later),"valid_from_ns":ns(earlier)},
        {"workload":78,"occurrence":2,"observed_ns":ns(earlier),"valid_from_ns":ns(earlier)}
    ]))
    .unwrap();
    let track = |operation, input: &[u8]| {
        accepted(invoke(
            &[&[operation][..], &domain, &["tracked"]].concat(),
            input,
        ))
    };
    let scan_lineage = track("lineage-snapshot", &reference_bytes);
    track("put-lineage", &scan_lineage);
    assert_eq!(
        accepted(review(json!({"schema_version":1,"references_through":0}))),
        pending
    );
    let reviewed = accepted(review(request));
    let workload_review = Review::decode(&reviewed).unwrap();
    let report = workload_review.report().unwrap();
    assert_eq!(report.reference_coverage.declared, 5);
    assert_eq!(report.reference_coverage.receipt, Some(1));
    assert_eq!(
        report
            .files
            .iter()
            .map(|file| file.ordinal)
            .collect::<Vec<_>>(),
        [1, 3, 0]
    );
    assert_eq!(report.files[0].declarations.active[0].workload(), 8);
    assert_eq!(report.files[1].declarations.active[0].workload(), 1);
    assert_eq!(report.files[1].declarations.not_yet_effective, 1);
    assert_eq!(report.files[2].declared_after_known_at, 1);
    assert!(report.files[2].declarations.active.is_empty());
    let graph = workload_review.graph().unwrap();
    let graph = graph.graph();
    assert!(graph.relationships.iter().any(|edge| {
        edge.from_id == "workload.consumer.1"
            && edge.to_id == "sample.01"
            && edge.confidence == Confidence::Declared
    }));
    assert!(graph
        .relationships
        .iter()
        .any(|edge| { edge.from_id == "workload.1" && edge.to_id == "sample.01" }));
    assert!(!graph
        .nodes
        .iter()
        .any(|node| node.id() == "workload.consumer.78"));
    assert!(invoke(
        &["from-npm-workload-review", "lineage", "sample.01"],
        &reviewed
    )
    .status
    .success());

    let reviewed_early = accepted(review(json!({"schema_version":1,"effective_at":earlier})));
    let reviewed_early = Review::decode(&reviewed_early).unwrap();
    assert!(!reviewed_early.report().unwrap().npm_links_effective);
    assert!(reviewed_early
        .graph()
        .unwrap()
        .graph()
        .relationships
        .iter()
        .all(|edge| { edge.from_id.starts_with("workload.consumer.") }));
    let reviewed_late = accepted(review(json!({
        "schema_version":1,"effective_at":later,"known_at":later
    })));
    let reviewed_late = Review::decode(&reviewed_late).unwrap();
    let report = reviewed_late.report().unwrap();
    assert_eq!(report.files[1].declarations.ended, 1);
    assert_eq!(report.files[1].declarations.active[0].workload(), 22);
    assert_eq!(report.files[2].declarations.active[0].workload(), 31);
    refused(review(json!({"schema_version":1,"known_at":earlier})));
    refused(review(json!({"schema_version":1,"references_through":2})));
    let mut invalid: Value = serde_json::from_slice(&reviewed).unwrap();
    invalid["references"]["items"][0]["occurrence"] = json!(2);
    refused(invoke(
        &["from-npm-workload-review", "report"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));
}
