use super::{cli, Fixture};
use ds_domain::formats::lineage::{compose_comparison::Comparison, FormatLineage};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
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
    assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}

fn stack(root: &Path, later: bool) -> [PathBuf; 4] {
    fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    let [manifest, recipe, environment, secret] =
        ["00-canary", "10-canary", "20-canary", "30-canary"].map(|name| root.join(name));
    let service_secret = if later {
        ""
    } else {
        "    secrets: [source-canary]\n"
    };
    fs::write(
        &manifest,
        format!(
            "services:\n  api-canary:\n    image: localhost/synthetic-canary:local\n{service_secret}    env_file:\n      - path: ./20-canary\n        required: {}\n  builder-canary:\n    build:\n      context: .\n      dockerfile: 10-canary\n      secrets:\n        - source: source-canary\n          target: mount-canary\nsecrets:\n  source-canary:\n    file: ./30-canary\n",
            !later
        ),
    )
    .unwrap();
    let instruction = "RUN --mount=type=secret,id=mount-canary true\n";
    fs::write(
        &recipe,
        format!(
            "FROM scratch\n{}",
            instruction.repeat(if later { 2 } else { 1 })
        ),
    )
    .unwrap();
    fs::write(&environment, b"DB_PASSWORD=environment-canary\n").unwrap();
    fs::write(&secret, b"secret-value-canary\n").unwrap();
    if later {
        fs::write(root.join("05-canary"), b"unrelated-canary\n").unwrap();
    }
    [manifest, recipe, environment, secret]
}

#[test]
fn compose_configs_preserve_service_use_and_recorded_file_positions() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    let scope = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let mut reports = Vec::new();
    for (run, at, requested) in [
        (
            "before",
            "2099-06-01T00:00:00Z",
            r#"[tls, {source: tls, target: /run/config}, missing, unavailable, external, inline, "${CONFIG}"]"#,
        ),
        ("after", "2099-06-02T00:00:00Z", "[]"),
    ] {
        let root = fixture.0.join(run);
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let manifest = root.join("00-compose-canary");
        let target = root.join("01-selected-canary");
        fs::write(&target, b"APP_PASSWORD=synthetic-canary\n").unwrap();
        fs::write(
            &manifest,
            format!("services:\n  app-canary:\n    image: localhost/synthetic-canary\n    configs: {requested}\n    secrets: [shared]\n  inherited-canary:\n    image: localhost/synthetic-canary\n    extends: {{service: donor-canary}}\nconfigs:\n  tls: {{file: ./01-selected-canary}}\n  unavailable: {{file: ./unselected-canary}}\n  external: {{external: true}}\n  inline: {{content: inline-canary}}\nsecrets:\n  shared: {{file: ./01-selected-canary}}\n"),
        ).unwrap();
        let manifest_path = manifest.to_str().unwrap();
        let target_path = target.to_str().unwrap();
        if run == "before" {
            let standalone = accepted(cli(&[
                "synthetic-compose-lineage",
                at,
                "--include-configs",
                manifest_path,
                "--",
                target_path,
            ]));
            let source: Value = serde_json::from_slice(&standalone).unwrap();
            assert_eq!(source["schema_version"], 49);
        }
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"],
            &scope[..],
            &[run, root.to_str().unwrap()],
        ]
        .concat()));
        let capture = accepted(cli(&[
            &["observe-occurrence-compose-lineage"][..],
            &scope,
            &[
                run,
                at,
                "--",
                "occ.00000",
                manifest_path,
                "occ.00001",
                target_path,
            ],
        ]
        .concat()));
        let source: Value = serde_json::from_slice(&capture).unwrap();
        assert_eq!(source["schema_version"], 50);
        let lineage = FormatLineage::decode(&capture).unwrap();
        assert_eq!(lineage.recorded_sources().unwrap().ordinals, [0, 1]);
        let graph = lineage.graph().unwrap();
        let reference = graph
            .graph()
            .relationships
            .iter()
            .find(|row| row.to_id == "sample.01")
            .unwrap();
        let rules: Vec<_> = graph
            .graph()
            .observations
            .iter()
            .filter(|observation| reference.observation_ids.contains(&observation.id))
            .map(|observation| observation.rule_id.as_str())
            .collect();
        assert!(rules.contains(&"synthetic.compose-service-secret-file.v1"));
        assert_eq!(
            rules.contains(&"synthetic.compose-config-file.v1"),
            run == "before"
        );
        if run == "before" {
            assert_eq!(
                source["compose_configs"],
                json!({
                    "services":[
                        {"missing_definition":1,"unselected_file":1,"deferred":3},
                        {"missing_definition":0,"unselected_file":0,"deferred":1}
                    ],
                    "bindings":[{"workload":1,"occurrence":1}]
                })
            );
            let mut invalid = source;
            invalid["compose_configs"]["bindings"][0]["occurrence"] = json!(0);
            assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        let base = accepted(replay(&["from-format-lineage", "snapshot"], &capture));
        accepted(replay(
            &[&["put-format"][..], &scope, &[run]].concat(),
            &base,
        ));
        accepted(replay(
            &[&["put-format-lineage"][..], &scope, &[run]].concat(),
            &capture,
        ));
        fs::rename(root, fixture.0.join(format!("moved-{run}"))).unwrap();
        reports.push(accepted(cli(&[
            &["get-format-lineage"][..],
            &scope,
            &[run],
        ]
        .concat())));
    }

    let alignment =
        br#"{"services":[{"earlier":1,"later":1}],"targets":[{"earlier":1,"later":1}]}"#;
    let comparison = accepted(replay(
        &["compare-compose-lineages", "snapshot"],
        &[&reports[0][..], &reports[1], alignment].concat(),
    ));
    let pair = Comparison::decode(&comparison).unwrap();
    let report = serde_json::to_value(pair.report().unwrap()).unwrap();
    assert_eq!(report["references"][0]["usage_changed"], true);
    assert_eq!(report["references"][0]["earlier"]["config_file"], true);
    assert!(report["references"][0]["later"]
        .get("config_file")
        .is_none());
    assert_eq!(report["references"][0]["later"]["usage"], "service");

    let review = accepted(replay(
        &[&["review-compose-workloads"][..], &scope, &["before"]].concat(),
        br#"{"schema_version":1,"references_through":0}"#,
    ));
    let review: Value = serde_json::from_slice(&review).unwrap();
    assert_eq!(
        review["result"]["files"][1]["settings"],
        json!([
            {"service":1,"role":"service_secret"},
            {"service":1,"role":"config_file"}
        ])
    );
    assert_eq!(
        review["result"]["compose_configs"]["services"][0]["unselected_file"],
        1
    );
    assert_eq!(review["result"]["matched_references"], 1);
}

#[test]
fn compose_references_preserve_the_versions_and_ordinals_of_both_captures() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    let scope = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let earlier_dir = fixture.0.join("earlier");
    let later_dir = fixture.0.join("later");
    let earlier = stack(&earlier_dir, false);
    let later = stack(&later_dir, true);
    for (run, root) in [("early", &earlier_dir), ("late", &later_dir)] {
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"],
            &scope[..],
            &[run, root.to_str().unwrap()],
        ]
        .concat()));
    }
    let first = "2099-06-01T00:00:00Z";
    let second = "2099-06-02T00:00:00Z";
    let [manifest, recipe, environment, secret] =
        earlier.each_ref().map(|path| path.to_str().unwrap());
    let before_args = [
        &["observe-occurrence-compose-lineage"][..],
        &scope,
        &[
            "early",
            first,
            "--",
            "occ.00000",
            manifest,
            "occ.00003",
            secret,
            "occ.00002",
            environment,
            "occ.00001",
            recipe,
        ],
    ]
    .concat();
    let before = accepted(cli(&before_args));
    let [manifest, recipe, environment, secret] =
        later.each_ref().map(|path| path.to_str().unwrap());
    let after = accepted(cli(&[
        &["observe-occurrence-compose-lineage"][..],
        &scope,
        &[
            "late",
            second,
            "--",
            "occ.00000",
            manifest,
            "occ.00002",
            recipe,
            "occ.00004",
            secret,
            "occ.00003",
            environment,
        ],
    ]
    .concat()));
    for (name, snapshot, ordinals) in [
        ("before", &before, [0, 3, 2, 1]),
        ("after", &after, [0, 2, 4, 3]),
    ] {
        let report = FormatLineage::decode_stored(snapshot.strip_suffix(b"\n").unwrap()).unwrap();
        assert_eq!(report.recorded_sources().unwrap().ordinals, ordinals);
        let base = accepted(replay(&["from-format-lineage", "snapshot"], snapshot));
        accepted(replay(
            &[&["put-format"][..], &scope, &[name]].concat(),
            &base,
        ));
        accepted(replay(
            &[&["put-format-lineage"][..], &scope, &[name]].concat(),
            snapshot,
        ));
        let exported = accepted(cli(&[
            &["export-format-lineage-source"][..],
            &scope,
            &[name, "101"],
        ]
        .concat()));
        assert!(ds_domain::formats::lineage::transfer::Source::decode(&exported).is_some());
    }

    fs::rename(&earlier[3], earlier_dir.join("retired-canary")).unwrap();
    fs::write(&earlier[3], b"secret-value-canary\n").unwrap();
    refused(cli(&before_args));
    fs::rename(&later_dir, fixture.0.join("later-moved")).unwrap();
    let read = |name| accepted(cli(&[&["get-format-lineage"][..], &scope, &[name]].concat()));
    let portable_before = read("before");
    let portable_after = read("after");
    let later_knowledge = "2099-06-03T00:00:00Z";
    let timestamp_ns = |value| {
        ds_domain::graph::timestamp(value)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let declarations = json!([
        {"occurrence":0,"workload":7,"observed_ns":timestamp_ns(second),"valid_from_ns":timestamp_ns(first)},
        {"occurrence":0,"workload":12,"observed_ns":timestamp_ns(later_knowledge),"valid_from_ns":timestamp_ns(first)},
        {"occurrence":1,"workload":99,"observed_ns":timestamp_ns(second),"valid_from_ns":timestamp_ns(first)},
        {"occurrence":2,"workload":11,"observed_ns":timestamp_ns(second),"valid_from_ns":timestamp_ns(first)},
        {"occurrence":4,"workload":9,"observed_ns":timestamp_ns(second),"valid_from_ns":timestamp_ns(first)}
    ]);
    let lineage = accepted(replay(
        &[&["lineage-snapshot"][..], &scope, &["late"]].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    ));
    let receipt = accepted(replay(
        &[&["put-lineage-with-receipt"][..], &scope, &["late"]].concat(),
        &lineage,
    ));
    assert_eq!(
        serde_json::from_slice::<Value>(&receipt).unwrap()["sequence"],
        1
    );
    let review = |effective_at, known_at, through| {
        accepted(replay(
            &[
                &["review-compose-workloads"][..],
                &scope,
                &["after", "--snapshot"],
            ]
            .concat(),
            &serde_json::to_vec(&json!({
                "schema_version":1,
                "effective_at":effective_at,
                "known_at":known_at,
                "references_through":through,
            }))
            .unwrap(),
        ))
    };
    let reached = |snapshot: &[u8]| {
        let impact = accepted(replay(
            &["from-compose-workload-review", "impact", "sample.02"],
            snapshot,
        ));
        let impact: Value = serde_json::from_slice(&impact).unwrap();
        impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str())
            .filter(|id| id.starts_with("workload."))
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let current = review(second, second, 1);
    let replayed = accepted(replay(&["from-compose-workload-review"], &current));
    let replayed: Value = serde_json::from_slice(&replayed).unwrap();
    assert_eq!(replayed["result"]["reference_coverage"]["receipt"], 1);
    assert_eq!(replayed["result"]["files"][0]["declared_after_known_at"], 1);
    let files = replayed["result"]["files"].as_array().unwrap();
    assert_eq!(
        files
            .iter()
            .map(|file| file["ordinal"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [0, 2, 4, 3]
    );
    assert_eq!(
        files[1]["settings"],
        json!([{"service":2,"role":"dockerfile"}])
    );
    assert_eq!(
        files[2]["settings"],
        json!([{"service":2,"role":"build_secret"},{"service":2,"role":"dockerfile_secret_mount"}])
    );
    assert_eq!(
        files[3]["settings"],
        json!([{"service":1,"role":"optional_environment_file"}])
    );
    assert_eq!(
        replayed["result"]["compose_mounts"]["bindings"][0]["mounts"],
        2
    );
    let workload_ids = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect();
    assert_eq!(
        reached(&current),
        workload_ids(&["workload.2", "workload.consumer.7", "workload.consumer.9"])
    );
    assert_eq!(
        reached(&review(second, later_knowledge, 1)),
        workload_ids(&[
            "workload.2",
            "workload.consumer.7",
            "workload.consumer.9",
            "workload.consumer.12"
        ])
    );
    assert_eq!(
        reached(&review(first, second, 1)),
        workload_ids(&["workload.consumer.9"])
    );
    assert_eq!(
        reached(&review(second, second, 0)),
        workload_ids(&["workload.2"])
    );
    let mut invalid: Value = serde_json::from_slice(&current).unwrap();
    invalid["references_through"] = json!(0);
    refused(replay(
        &["from-compose-workload-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));

    let alignment = br#"{"services":[{"earlier":1,"later":1},{"earlier":2,"later":2}],"targets":[{"earlier":1,"later":2},{"earlier":2,"later":3},{"earlier":3,"later":1}]}"#;
    let comparison = accepted(replay(
        &["compare-compose-lineages", "snapshot"],
        &[&portable_before[..], &portable_after, alignment].concat(),
    ));
    let decoded = Comparison::decode(&comparison).unwrap();
    let report = serde_json::to_value(decoded.report().unwrap()).unwrap();
    assert_eq!(
        report["earlier"]["recorded_sources"]["capture"]["sequence"],
        1
    );
    assert_eq!(
        report["later"]["recorded_sources"]["capture"]["sequence"],
        2
    );
    let references = report["references"].as_array().unwrap();
    assert!(references
        .iter()
        .any(|row| row["mount_count_changed"] == true
            && row["earlier"]["ordinal"] == 3
            && row["later"]["ordinal"] == 4));
    assert!(references.iter().any(|row| row["usage_changed"] == true
        && row["earlier"]["environment_file"] == "required"
        && row["later"]["environment_file"] == "optional"));
    assert!(references.iter().any(
        |row| row["status"] == "recorded_earlier_only" && row["earlier"]["usage"] == "service"
    ));

    let mut modified: Value = serde_json::from_slice(&comparison).unwrap();
    modified["later"]["recorded_sources"]["capture"]["sequence"] = json!(1);
    assert!(Comparison::decode(&serde_json::to_vec(&modified).unwrap()).is_none());
    modified["later"]
        .as_object_mut()
        .unwrap()
        .remove("recorded_sources");
    modified["later"]["schema_version"] = json!(8);
    assert!(Comparison::decode(&serde_json::to_vec(&modified).unwrap()).is_none());
}
