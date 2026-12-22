use super::{cli, Fixture};
use ds_domain::{
    formats::{
        lineage::{kubeconfig_workloads::Review, transfer::Source, FormatLineage},
        occurrence_review::capture_impact::Snapshot,
    },
    graph::{timestamp, Method},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

#[test]
fn kubeconfig_impact_replays_verified_extensionless_files() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let sources = [
        (
            "a-CANARY",
            r"apiVersion: v1
kind: Config
users:
- name: CANARY-account
  user:
    token: CANARY-token
    password: null
    client-key: /CANARY.key
    tokenFile: /CANARY.token
    exec: {command: /CANARY-helper, args: [CANARY-argument]}
",
        ),
        (
            "b-CANARY.json",
            r#"{"apiVersion":"v1","kind":"Config","token":"CANARY-value"}"#,
        ),
        (
            "c-CANARY",
            r"apiVersion: v1
kind: Config
clusters:
- name: CANARY-cluster
  cluster:
    server: https://kube.invalid
    certificate-authority-data: CANARY-certificate
",
        ),
    ]
    .map(|(name, data)| {
        let path = root.join(name);
        fs::write(&path, data).unwrap();
        path
    });
    let [first, generic, public] = sources.each_ref().map(|path| path.to_str().unwrap());
    let [db, keys, root] = [&db, &keys, &root].map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic", "scope"];
    let pipe = |args: &[&str], data: &[u8]| accepted(invoke(args, data));
    let scan = ["scan", "--summary", "--record-move-evidence", "--save"];
    accepted(cli(&[&scan[..], &scope, &["--", root]].concat()));
    let observed = "2099-06-02T00:00:00Z";
    let positions = [
        observed,
        "--",
        "occ.00000",
        "inline",
        first,
        "occ.00001",
        "generic",
        generic,
        "occ.00002",
        "public",
        public,
    ];
    accepted(cli(&[
        &["observe-occurrence-formats"][..],
        &scope,
        &positions,
    ]
    .concat()));
    let observed_ns = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = [(31, 0), (41, 1), (32, 2)].map(|(workload, occurrence)| {
        json!({"workload":workload,"occurrence":occurrence,"observed_ns":observed_ns,"valid_from_ns":observed_ns})
    });
    let lineage = pipe(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    );
    pipe(&[&["put-lineage"][..], &scope].concat(), &lineage);

    let impact = |label, options: &[&str]| {
        accepted(cli(&[
            &["capture-format-impact"][..],
            &scope,
            &[label, "--as-of", "2099-06-03T00:00:00Z"],
            options,
        ]
        .concat()))
    };
    let direct = impact("kubeconfig", &[]);
    let result: Value = serde_json::from_slice(&direct).unwrap();
    assert_eq!(result["result"]["workloads"], json!([31, 32]));
    let positions: Vec<_> = result["result"]["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["position"]["ordinal"].as_u64().unwrap())
        .collect();
    assert_eq!(positions, [0, 2]);
    let reference: Value =
        serde_json::from_slice(&impact("credential-value-reference", &[])).unwrap();
    assert_eq!(reference["result"]["workloads"], json!([31]));

    let snapshot = impact("kubeconfig", &["--snapshot"]);
    assert!(Snapshot::decode(&snapshot).is_some());
    fs::write(first, b"changed synthetic file").unwrap();
    assert_eq!(impact("kubeconfig", &[]), direct);
    assert_eq!(pipe(&["from-capture-format-impact"], &snapshot), direct);
}

fn accepted(output: Output) -> Vec<u8> {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(
        !text.contains("CANARY") && !text.contains("path_hex") && !text.contains("kube.invalid")
    );
    output.stdout
}

fn invoke(args: &[&str], data: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(data) {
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
fn kubeconfig_contexts_join_named_definitions_and_pin_exact_files() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = root.join("b-CANARY");
    let combined = root.join("a-CANARY");
    let token = root.join("c-CANARY");
    let outside = root.join("d-CANARY");
    let unused = root.join("e-CANARY");
    fs::write(&unused, "unused synthetic file").unwrap();
    fs::write(&combined, "-----BEGIN PRIVATE KEY-----\nCANARY\n").unwrap();
    fs::write(&token, "CANARY-value").unwrap();
    std::os::unix::fs::symlink(&token, &outside).unwrap();
    let yaml = r"apiVersion: v1
kind: Config
clusters:
- name: CANARY-second
  cluster: {certificate-authority: d-CANARY}
- name: CANARY-first
  cluster: {certificate-authority: ./a-CANARY}
users:
- name: CANARY-unused
  user: {tokenFile: e-CANARY, client-certificate: null}
- name: CANARY-user
  user:
    client-certificate: a-CANARY
    client-key: a-CANARY
    client-key-data: CANARY-inline
    tokenFile: c-CANARY
    exec: {command: /CANARY-helper}
- name: CANARY-incomplete
  user:
    client-key: ../CANARY
    tokenFile: 7
contexts:
- name: CANARY-all
  context: {cluster: CANARY-first, user: CANARY-user}
- name: CANARY-some
  context: {cluster: CANARY-second, user: CANARY-missing}
- name: CANARY-empty
  context: {cluster: null, user: CANARY-incomplete}
";
    fs::write(&config, yaml).unwrap();
    let [db, keys, root, config, combined, token, outside, unused] = [
        &db, &keys, &root, &config, &combined, &token, &outside, &unused,
    ]
    .map(|path| path.to_str().unwrap());
    let at = "2099-06-03T00:00:00Z";
    let args = [
        "synthetic-kubeconfig-lineage",
        at,
        config,
        "--",
        token,
        combined,
        unused,
    ];
    let direct = accepted(cli(&args));
    let value: Value = serde_json::from_slice(&direct).unwrap();
    assert_eq!(value["schema_version"], 11);
    let selected = |occurrence| json!({"source":"file","binding":{"status":"selected","occurrence":occurrence}});
    let status = |status| json!({"source":"file","binding":{"status":status}});
    assert_eq!(
        value["kubeconfig_files"],
        json!({
            "clusters":[{"authority":status("unselected")},{"authority":selected(2)}],
            "users":[
                {"token_file":selected(3),"certificate":status("empty")},
                {"certificate":selected(2),"key":{"source":"inline"},"token_file":selected(1)},
                {"key":status("deferred"),"token_file":status("deferred")}
            ],
            "contexts":[
                {"cluster":{"status":"linked","entry":1},"user":{"status":"linked","entry":1}},
                {"cluster":{"status":"linked","entry":0},"user":{"status":"missing"}},
                {"cluster":{"status":"unset"},"user":{"status":"linked","entry":2}}
            ]
        })
    );
    let lineage = FormatLineage::decode(&direct).unwrap();
    let graph = lineage.graph().unwrap();
    assert_eq!(lineage.reference_count(), 2);
    let edge = graph
        .graph()
        .relationships
        .iter()
        .find(|edge| edge.id == "reference.1.00002")
        .unwrap();
    let rules = graph
        .graph()
        .observations
        .iter()
        .filter(|observation| edge.observation_ids.contains(&observation.id))
        .filter(|observation| observation.method == Method::StaticReference)
        .map(|observation| observation.rule_id.as_str())
        .collect::<Vec<_>>();
    assert!(rules.contains(&"synthetic.kubeconfig-certificate-authority.v1"));
    assert!(rules.contains(&"synthetic.kubeconfig-client-certificate.v1"));
    assert!(!rules.contains(&"synthetic.kubeconfig-client-key.v1"));
    refused(cli(&[&args[..], &[outside]].concat()));
    fs::remove_file(outside).unwrap();
    for (pointer, replacement) in [
        (
            "/kubeconfig_files/contexts/0/user",
            json!({"status":"linked","entry":0}),
        ),
        (
            "/kubeconfig_files/users/0/token_file",
            json!({"source":"inline"}),
        ),
        (
            "/kubeconfig_files/users/0/certificate",
            json!({"source":"file","binding":{"status":"empty","path":"CANARY"}}),
        ),
        ("/references", json!([])),
    ] {
        let mut malformed = value.clone();
        *malformed.pointer_mut(pointer).unwrap() = replacement;
        refused(invoke(
            &["from-format-lineage", "kubeconfig-coverage"],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }

    let json_config = json!({
        "kind":"Config","apiVersion":"v1",
        "clusters":[
            {"name":"CANARY-second","cluster":{"certificate-authority":"d-CANARY"}},
            {"name":"CANARY-first","cluster":{"certificate-authority":"./a-CANARY"}}
        ],
        "users":[
            {"name":"CANARY-unused","user":{"tokenFile":"e-CANARY","client-certificate":null}},
            {"name":"CANARY-user","user":{"client-certificate":"a-CANARY","client-key":"a-CANARY",
                "client-key-data":"CANARY-inline","tokenFile":"c-CANARY","exec":{"command":"/CANARY-helper"}}},
            {"name":"CANARY-incomplete","user":{"client-key":"../CANARY","tokenFile":7}}
        ],
        "contexts":[
            {"name":"CANARY-all","context":{"cluster":"CANARY-first","user":"CANARY-user"}},
            {"name":"CANARY-some","context":{"cluster":"CANARY-second","user":"CANARY-missing"}},
            {"name":"CANARY-empty","context":{"cluster":null,"user":"CANARY-incomplete"}}
        ]
    });
    fs::write(config, serde_json::to_vec(&json_config).unwrap()).unwrap();
    let json_projection: Value = serde_json::from_slice(&accepted(cli(&args))).unwrap();
    assert_eq!(
        json_projection["kubeconfig_files"],
        value["kubeconfig_files"]
    );
    let mut duplicate = json_config;
    duplicate["users"][2]["name"] = json!("CANARY-user");
    fs::write(config, serde_json::to_vec(&duplicate).unwrap()).unwrap();
    refused(cli(&args));
    fs::write(config, yaml).unwrap();

    let domain = [db, keys, "domain.synthetic"];
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &domain,
        &["tracked", "--", root],
    ]
    .concat()));
    let observe = |selection: &[&str]| {
        invoke(
            &[
                &["observe-occurrence-kubeconfig-lineage"][..],
                &domain,
                &["tracked", at, "--"],
                selection,
            ]
            .concat(),
            b"",
        )
    };
    let selection = [
        "occ.00001",
        config,
        "occ.00002",
        token,
        "occ.00000",
        combined,
        "occ.00003",
        unused,
    ];
    let recorded = accepted(observe(&selection));
    let stored = FormatLineage::decode(&recorded).unwrap();
    let captured: Value = serde_json::from_slice(&recorded).unwrap();
    assert_eq!(captured["schema_version"], 12);
    assert_eq!(captured["kubeconfig_files"], value["kubeconfig_files"]);
    assert_eq!(
        captured["recorded_sources"]["ordinals"],
        json!([1, 2, 0, 3])
    );
    let mut wrong_order = selection;
    wrong_order.swap(1, 3);
    refused(observe(&wrong_order));

    let archive = |operation, input: &[u8]| {
        accepted(invoke(
            &[&[operation][..], &domain, &["kubeconfig-review"]].concat(),
            input,
        ))
    };
    let base = accepted(invoke(&["from-format-lineage", "snapshot"], &recorded));
    archive("put-format", &base);
    archive("put-format-lineage", &recorded);
    fs::write(token, "changed synthetic file").unwrap();
    refused(observe(&selection));
    assert_eq!(
        FormatLineage::decode(&archive("get-format-lineage", b"")).unwrap(),
        stored
    );
    let exported = accepted(invoke(
        &[
            &["export-format-lineage-source"][..],
            &domain,
            &["kubeconfig-review", "88"],
        ]
        .concat(),
        b"",
    ));
    assert_eq!(Source::decode(&exported).unwrap().lineage(), &stored);
    let report: Value = serde_json::from_slice(&accepted(invoke(
        &["from-format-lineage-source", "kubeconfig-coverage"],
        &exported,
    )))
    .unwrap();
    assert_eq!(report["result"]["source_inventory"]["scan_run"], 88);
    assert_eq!(
        report["result"]["kubeconfig_files"],
        value["kubeconfig_files"]
    );
    assert_eq!(report["result"]["matched_references"], 2);

    let review = |request: Value, flags: &[&str]| {
        invoke(
            &[
                &["review-kubeconfig-workloads"][..],
                &domain,
                &["kubeconfig-review"],
                flags,
            ]
            .concat(),
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let snapshot = |request| accepted(review(request, &["--snapshot"]));
    let pending = snapshot(json!({"schema_version":1}));
    let earlier = "2099-06-02T00:00:00Z";
    let later = "2099-06-04T00:00:00Z";
    let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = json!([
        {"workload":8,"occurrence":1,"observed_ns":ns(earlier),"valid_from_ns":ns(earlier)},
        {"workload":1,"occurrence":0,"observed_ns":ns(earlier),"valid_from_ns":ns(earlier),"valid_to_ns":ns(later)},
        {"workload":12,"occurrence":0,"observed_ns":ns(earlier),"valid_from_ns":ns(later)},
        {"workload":31,"occurrence":2,"observed_ns":ns(later),"valid_from_ns":ns(earlier)},
        {"workload":78,"occurrence":3,"observed_ns":ns(earlier),"valid_from_ns":ns(earlier)}
    ]);
    let track = |operation, input: &[u8]| {
        accepted(invoke(
            &[&[operation][..], &domain, &["tracked"]].concat(),
            input,
        ))
    };
    let references = track(
        "lineage-snapshot",
        &serde_json::to_vec(&declarations).unwrap(),
    );
    track("put-lineage", &references);
    assert_eq!(
        snapshot(json!({"schema_version":1,"references_through":0})),
        pending
    );

    let reviewed = snapshot(json!({"schema_version":1}));
    let saved = Review::decode(&reviewed).unwrap();
    let report = saved.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(1));
    assert_eq!(report.reference_coverage.declared, 5);
    assert_eq!(
        report
            .files
            .iter()
            .map(|file| file.ordinal)
            .collect::<Vec<_>>(),
        [1, 2, 0]
    );
    assert!(report.context_links_effective);
    assert_eq!(report.files[0].declarations.active[0].workload(), 8);
    assert_eq!(report.files[1].declared_after_known_at, 1);
    assert!(report.files[1].declarations.active.is_empty());
    assert_eq!(report.files[2].declarations.active[0].workload(), 1);
    assert_eq!(report.files[2].declarations.not_yet_effective, 1);
    assert_eq!(
        report.files[2]
            .settings
            .iter()
            .map(|setting| (setting.context, setting.role))
            .collect::<Vec<_>>(),
        [(1, "certificate-authority"), (1, "client-certificate")]
    );
    let graph = saved.graph().unwrap();
    assert!(graph
        .graph()
        .relationships
        .iter()
        .any(|edge| edge.from_id == "workload.consumer.1" && edge.to_id == "sample.02"));
    assert!(graph
        .graph()
        .relationships
        .iter()
        .any(|edge| edge.from_id == "workload.1" && edge.to_id == "sample.02"));
    assert!(!graph
        .graph()
        .nodes
        .iter()
        .any(|node| node.id() == "workload.consumer.78"));
    let direct = accepted(review(json!({"schema_version":1}), &[]));
    assert_eq!(
        direct,
        accepted(invoke(&["from-kubeconfig-workload-review"], &reviewed))
    );
    accepted(invoke(
        &["from-kubeconfig-workload-review", "lineage", "sample.02"],
        &reviewed,
    ));

    let early = snapshot(json!({"schema_version":1,"effective_at":earlier}));
    let early = Review::decode(&early).unwrap();
    assert!(!early.report().unwrap().context_links_effective);
    assert!(early
        .graph()
        .unwrap()
        .graph()
        .relationships
        .iter()
        .all(|edge| edge.from_id.starts_with("workload.consumer.")));
    let late = snapshot(json!({"schema_version":1,"effective_at":later,"known_at":later}));
    let late = Review::decode(&late).unwrap();
    let report = late.report().unwrap();
    assert_eq!(report.files[1].declarations.active[0].workload(), 31);
    assert_eq!(report.files[2].declarations.active[0].workload(), 12);
    assert_eq!(report.files[2].declarations.ended, 1);
    refused(review(json!({"schema_version":1,"known_at":earlier}), &[]));
    refused(review(
        json!({"schema_version":1,"references_through":2}),
        &[],
    ));
    refused(invoke(&["from-npm-workload-review"], &reviewed));
    let mut invalid: Value = serde_json::from_slice(&reviewed).unwrap();
    invalid["references"]["items"][3]["occurrence"] = json!(3);
    refused(invoke(
        &["from-kubeconfig-workload-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let mut wrong_schema: Value = serde_json::from_slice(&reviewed).unwrap();
    wrong_schema["schema_version"] = json!(1);
    refused(invoke(
        &["from-kubeconfig-workload-review"],
        &serde_json::to_vec(&wrong_schema).unwrap(),
    ));
}
