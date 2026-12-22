#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const FIXTURE: &[u8] = include_bytes!("../../../fixtures/kubernetes-references-v1.yaml");
const AT: &str = "2026-03-01T00:00:00Z";
const LATER_AT: &str = "2026-03-02T00:00:00Z";
const COMPARED_AT: &str = "2026-03-03T00:00:00Z";

fn command(query: &[&str]) -> Command {
    let mut command = cli();
    command.args(["synthetic-kubernetes", AT]).args(query);
    command
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
    command.env_clear();
    command
}

fn pipe(query: &[&str], input: &[u8]) -> Output {
    feed(command(query), input)
}

fn feed(mut command: Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn read(query: &[&str], input: &[u8]) -> Value {
    let reply = checked(pipe(query, input));
    assert_eq!(reply["synthetic"], true);
    reply["result"].clone()
}

fn checked(out: Output) -> Value {
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{:?}",
        out.stderr
    );
    let reply = std::str::from_utf8(&out.stdout).unwrap();
    for excluded in [
        "canary",
        "CANARY",
        "synthetic.invalid",
        "service-key",
        "other-key",
        "e30=",
        r#""default""#,
        "key.1",
    ] {
        assert!(!reply.contains(excluded), "{excluded}");
    }
    serde_json::from_str(reply).unwrap()
}

#[test]
fn kube_references_keep_namespaces_separate_and_project_only_inferred_impact() {
    let report = read(&["references"], FIXTURE);
    assert_eq!(report["secrets"], 3);
    assert_eq!(report["workloads"], 2);
    assert_eq!(report["skipped_objects"], 1);
    let requests = report["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 7);
    for (index, location, asset) in [
        (0, "environment_key", "asset.1"),
        (2, "environment_source", "asset.1"),
        (4, "secret_volume", "asset.1"),
        (5, "projected_volume", "asset.1"),
        (6, "image_pull", "asset.3"),
    ] {
        assert_eq!(requests[index]["location"], location);
        assert_eq!(requests[index]["resolution"]["status"], "resolved");
        assert_eq!(requests[index]["resolution"]["target_id"], asset);
        assert_eq!(requests[index]["resolution"]["confidence"], "inferred");
        assert_eq!(
            requests[index]["resolution"]["observation_ids"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    for (index, missing) in [(1, "key_not_declared"), (3, "secret_not_supplied")] {
        assert_eq!(requests[index]["workload"], "workload.1");
        assert_eq!(requests[index]["optional"], true);
        assert_eq!(
            requests[index]["resolution"],
            json!({"status":"unresolved"})
        );
        assert_eq!(requests[index]["missing"], missing);
    }
    assert_eq!(requests[6]["workload"], "workload.2");
    let impact = read(&["impact", "asset.1"], FIXTURE);
    assert_eq!(impact["incomplete_source_coverage"], true);
    assert!(impact["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "workload.1" && entry["confirmed_path_found"] == false));
    assert!(!impact["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "workload.2"));
    assert_eq!(impact["links"].as_array().unwrap().len(), 4);
    for id in [
        "ref.request.0001",
        "ref.request.0003",
        "ref.request.0005",
        "ref.request.0006",
    ] {
        assert!(impact["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|link| link["relationship_id"] == id));
    }
    assert_eq!(read(&["impact", "asset.2"], FIXTURE)["links"], json!([]));
    assert_eq!(
        read(&["impact", "asset.3"], FIXTURE)["links"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn kube_sub_paths_preserve_selected_keys_without_resolving_mount_expressions() {
    let materials = json!({
        "apiVersion":"v1","kind":"Secret","metadata":{"name":"tls-canary"},
        "stringData":{"key-canary":"synthetic-canary","cert-canary":"synthetic-canary"}
    });
    let other = json!({
        "apiVersion":"v1","kind":"Secret","metadata":{"name":"other-canary"},
        "stringData":{"other-key":"synthetic-canary"}
    });
    let mut pod = json!({
        "apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-canary"},
        "spec":{
            "containers":[{
                "name":"main","volumeMounts":[
                    {"name":"mapped","mountPath":"/canary-a","subPath":"directory"},
                    {"name":"projection","mountPath":"/canary-b","subPath":"cert-canary"},
                    {"name":"dynamic","mountPath":"/canary-c","subPathExpr":"$(CANARY)"}
                ]
            }],
            "volumes":[
                {"name":"mapped","secret":{"secretName":"tls-canary","items":[
                    {"key":"key-canary","path":"directory/private-canary"},
                    {"key":"cert-canary","path":"directory-other/public-canary"}
                ]}},
                {"name":"projection","projected":{"sources":[
                    {"secret":{"name":"tls-canary"}}, {"secret":{"name":"other-canary"}},
                    {"configMap":{"name":"metadata-canary"}}
                ]}},
                {"name":"dynamic","secret":{"secretName":"tls-canary"}}
            ]
        }
    });
    let dynamic = json!({
        "apiVersion":"v1","kind":"Pod","metadata":{"name":"only-dynamic-canary"},
        "spec":{
            "containers":[{"name":"main","volumeMounts":[
                {"name":"dynamic","mountPath":"/canary-only","subPathExpr":"$(CANARY)"}
            ]}],
            "volumes":[{"name":"dynamic","projected":{"sources":[{"secret":{"name":"tls-canary"}}]}}]
        }
    });
    let bundle = |pod: &Value| {
        serde_json::to_vec(&json!({
            "apiVersion":"v1","kind":"List","items":[materials,other,pod,dynamic]
        }))
        .unwrap()
    };
    let original = bundle(&pod);
    let snapshot = pipe(&["snapshot"], &original);
    let mut wire = checked(snapshot.clone());
    assert_eq!(wire["schema_version"], 8);
    assert_eq!(
        wire["workloads"][0]["selectors"],
        json!([
            {"secret":1,"key":2,"location":"secret_volume_sub_path","optional":false},
            {"secret":1,"key":1,"location":"projected_volume_sub_path","optional":false},
            {"secret":1,"key":0,"location":"secret_volume_sub_path_expression","optional":false}
        ])
    );
    let report = read(&["references"], &original);
    let requests = report["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 4);
    for request in &requests[..2] {
        assert_eq!(request["resolution"]["target_id"], "asset.1");
    }
    for request in &requests[2..] {
        assert_eq!(request["resolution"]["status"], "unresolved");
        assert_eq!(request["missing"], "mount_path_unresolved");
    }
    let impact = read(&["impact", "asset.1"], &original);
    assert_eq!(impact["links"].as_array().unwrap().len(), 2);
    assert!(!impact["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "workload.2"));
    wire["schema_version"] = json!(1);
    let mut replay = cli();
    replay.args(["from-kubernetes-snapshot", "references"]);
    assert_eq!(
        feed(replay, &serde_json::to_vec(&wire).unwrap())
            .status
            .code(),
        Some(1)
    );

    let dir = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("ds-kube-sub-path-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    let before = scratch.0.join("earlier");
    let after = scratch.0.join("later");
    fs::write(&before, original).unwrap();
    pod["spec"]["containers"][0]["volumeMounts"][0]["subPath"] = json!("directory-other");
    fs::write(&after, bundle(&pod)).unwrap();
    let comparison = pair(&before, &after, &["snapshot"]).output().unwrap();
    let paired = checked(comparison.clone());
    assert_eq!(paired["schema_version"], 9);
    let changes = checked(reopen(&comparison.stdout, &["changes"]));
    assert_eq!(changes["result"]["unchanged"], 3);
    let rows = changes["result"]["changes"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .any(|row| row["earlier"]["location"] == "secret_volume_sub_path"));
    assert!(rows
        .iter()
        .any(|row| row["later"]["location"] == "secret_volume_sub_path"));

    pod["spec"]["containers"][0]["volumeMounts"][0]["subPath"] = json!("../bad-canary");
    assert_eq!(pipe(&["references"], &bundle(&pod)).status.code(), Some(1));
    pod["spec"]["containers"][0]["volumeMounts"][0]["subPath"] = json!("directory");
    pod["spec"]["containers"][0]["volumeMounts"][0]["subPathExpr"] = json!("$(CANARY)");
    assert_eq!(pipe(&["references"], &bundle(&pod)).status.code(), Some(1));
}

#[test]
fn kube_manifest_input_refuses_duplicates_limits_and_unsealed_reads() {
    let secret = json!({
        "kind":"Secret", "apiVersion":"v1", "metadata":{"name":"canary-secret"},
        "data":{".canary":"SYNTHETIC-CANARY"},
        "stringData":{".canary":"SYNTHETIC-CANARY-OVERRIDE"}
    });
    let pod = json!({
        "kind":"Pod", "apiVersion":"v1", "metadata":{"name":"canary-consumer","namespace":"default"},
        "spec":{"containers":[{
            "name":"main","env":[{
                "name":"CANARY_ENV","valueFrom":{"secretKeyRef":{"name":"canary-secret","key":".canary"}}
            }]
        }]}
    });
    let bundle = |items| {
        serde_json::to_vec(&json!({"apiVersion":"v1","kind":"List","items":items})).unwrap()
    };
    let input = bundle(vec![secret.clone(), pod.clone()]);
    let report = read(&["references"], &input);
    assert_eq!(report["requests"][0]["resolution"]["target_id"], "asset.1");
    assert_eq!(report["requests"][0]["optional"], false);
    assert_eq!(
        report["requests"][0]["resolution"]["observation_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let mut invalid = vec![
        bundle(vec![secret.clone(), secret.clone(), pod.clone()]),
        bundle(vec![secret.clone(), pod.clone(), pod.clone()]),
        b"---\napiVersion: v1\nkind: Secret\nmetadata: &object {name: canary-secret}\n".to_vec(),
        b"apiVersion: v1\nkind: Secret\nmetadata: {name: canary-secret}\ndata:\n  x: first\n  x: second\n".to_vec(),
        b"apiVersion: v1\nkind: Secret\nmetadata: {name: canary-secret}\ndata:\n  x: !!str value\n".to_vec(),
        br#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"canary","unused":{"x":2,"\u0078":3}}}"#.to_vec(),
        b"apiVersion: v1\nkind: Pod\nmetadata: {name: canary}\nspec: {containers: []}\n".to_vec(),
        b"apiVersion: v1\nkind: Secret\nmetadata: {name: canary}\n---\nplain trailing text\n".to_vec(),
        b"%YAML 1.2\n---\napiVersion: v1\nkind: Secret\nmetadata: {name: canary}\n".to_vec(),
        b"apiVersion: v1\nkind: Secret\nmetadata: {name: canary}\ndata: {field: true}\n".to_vec(),
        bundle(vec![json!({"kind":"ConfigMap","apiVersion":"v1"}); 65]),
        vec![b' '; 64 * 1024 + 1],
    ];
    let value = json!({"kind":"Secret","apiVersion":"v1","metadata":{"name":"canary"}});
    let mut deep = value.clone();
    let deep_array = format!("{}1{}", "[".repeat(25), "]".repeat(25));
    deep["unused"] = serde_json::from_str(&deep_array).unwrap();
    invalid.push(serde_json::to_vec(&deep).unwrap());
    let mut mismatch = pod.clone();
    mismatch["spec"]["containers"][0]["env"][0]["valueFrom"]["secretKeyRef"]["optional"] =
        json!("true");
    invalid.push(bundle(vec![secret.clone(), mismatch]));
    let mut clash = pod;
    clash["spec"]["containers"][0]["env"][0]["value"] = json!("SYNTHETIC-CANARY");
    invalid.push(bundle(vec![secret, clash]));
    for (index, input) in invalid.into_iter().enumerate() {
        let out = pipe(&["references"], &input);
        assert_eq!(out.status.code(), Some(1), "invalid case {index}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }

    let file = File::open(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/kubernetes-references-v1.yaml"
    ))
    .unwrap();
    let out = command(&["references"]).stdin(file).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn pair(earlier: &Path, later: &Path, args: &[&str]) -> Command {
    let mut command = cli();
    command
        .args(["synthetic-kubernetes-between", AT])
        .arg(earlier)
        .arg(LATER_AT)
        .arg(later)
        .arg(COMPARED_AT)
        .args(args);
    command
}

fn reopen(wire: &[u8], args: &[&str]) -> Output {
    let mut command = cli();
    command.arg("from-kubernetes-comparison").args(args);
    feed(command, wire)
}

#[test]
fn kube_ingress_tls_links_namespaced_secrets_and_replays_renamed_targets() {
    let secret = |namespace| {
        json!({
            "kind":"Secret", "apiVersion":"v1", "metadata":{"name":"tls-canary","namespace":namespace},
            "type":"kubernetes.io/tls", "stringData":{"tls.crt":"SYNTHETIC-CANARY","tls.key":"SYNTHETIC-CANARY"}
        })
    };
    let ingress = |namespace, entries| {
        json!({
            "kind":"Ingress", "apiVersion":"networking.k8s.io/v1",
            "metadata":{"name":"edge-canary","namespace":namespace},
            "spec":{"tls":entries}
        })
    };
    let primary = ingress(
        "default",
        json!([
            {"hosts":["edge-canary.synthetic.invalid"],"secretName":"tls-canary"},
            {"secretName":"missing-canary"},
            {"hosts":["other-canary.synthetic.invalid"]},
            {"secretName":""},
        ]),
    );
    let other = ingress("other-canary", json!([{"secretName":"tls-canary"}]));
    let pod = json!({
        "kind":"Pod", "apiVersion":"v1", "metadata":{"name":"edge-canary"},
        "spec":{"containers":[{"name":"proxy-canary"}]}
    });
    let mut skipped = primary.clone();
    skipped["apiVersion"] = json!("networking.k8s.io/v1beta1");
    let bundle = |items| {
        serde_json::to_vec(&json!({"apiVersion":"v1","kind":"List","items":items})).unwrap()
    };
    let earlier = bundle(vec![
        secret("default"),
        secret("other-canary"),
        primary.clone(),
        other.clone(),
        pod.clone(),
        skipped,
    ]);
    let snapshot = pipe(&["snapshot"], &earlier);
    let wire = checked(snapshot.clone());
    let fixture: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/kubernetes-ingress-tls-v2.json"
    ))
    .unwrap();
    assert_eq!(wire, fixture);
    let report = read(&["references"], &earlier);
    let requests = report["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests
        .iter()
        .all(|request| request["location"] == "ingress_tls" && request["optional"] == false));
    assert_eq!(requests[0]["resolution"]["target_id"], "asset.1");
    assert_eq!(requests[1]["missing"], "secret_not_supplied");
    assert_eq!(requests[2]["resolution"]["target_id"], "asset.2");
    let impact = read(&["impact", "asset.1"], &earlier);
    let reached = impact["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|entry| entry["id"] == "workload.1" && entry["confirmed_path_found"] == false));
    assert!(!reached.iter().any(|entry| entry["id"] == "workload.2"));
    let archived = |query, bytes: &[u8]| {
        let mut command = cli();
        command.args(["from-kubernetes-snapshot", query]);
        feed(command, bytes)
    };
    assert_eq!(
        checked(archived("references", &snapshot.stdout))["result"],
        report
    );
    for (pointer, invalid) in [
        ("/schema_version", json!(1)),
        ("/workloads/0/kind", json!("pod_spec")),
        ("/workloads/0/selectors/0/key", json!(1)),
        ("/workloads/0/selectors/0/optional", json!(true)),
        ("/workloads/0/selectors/0/location", json!("image_pull")),
    ] {
        let mut tampered = wire.clone();
        *tampered.pointer_mut(pointer).unwrap() = invalid;
        let output = archived("references", &serde_json::to_vec(&tampered).unwrap());
        assert_eq!(output.status.code(), Some(1), "{pointer}");
        assert!(output.stdout.is_empty());
    }
    for invalid in [
        json!("bad-canary"),
        json!([{"secretName":[]}]),
        json!([{
            "secretName":"tls-canary", "namespace":"other-canary"
        }]),
    ] {
        let mut object = primary.clone();
        object["spec"]["tls"] = invalid;
        let output = pipe(&["snapshot"], &bundle(vec![object]));
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }

    let dir = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("ds-kube-ingress-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    let before = scratch.0.join("earlier");
    let after = scratch.0.join("later");
    let same_with_new_target = ingress("default", json!([{"secretName":"next-canary"}]));
    let mut replacement = secret("default");
    replacement["metadata"]["name"] = json!("next-canary");
    let later = bundle(vec![
        secret("other-canary"),
        replacement,
        pod,
        same_with_new_target,
        other,
    ]);
    fs::write(&before, earlier).unwrap();
    fs::write(&after, later).unwrap();
    let comparison = pair(&before, &after, &["snapshot"]).output().unwrap();
    let paired = checked(comparison.clone());
    assert_eq!(paired["schema_version"], 2);
    assert_eq!(
        paired["workloads"],
        json!([
            {"earlier":1,"later":2},{"earlier":2,"later":3},{"earlier":3,"later":1}
        ])
    );
    let changes = checked(reopen(&comparison.stdout, &["changes"]));
    assert_eq!(changes["result"]["matched_workloads"], 3);
    assert_eq!(changes["result"]["unchanged"], 1);
    let changes = changes["result"]["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 3);
    assert!(changes
        .iter()
        .any(|row| row["change"] == "observed_later_only"
            && row["later"]["location"] == "ingress_tls"
            && row["later"]["availability"] == "resolved"));
    let mut wrong_kind = paired;
    wrong_kind["workloads"][0]["later"] = json!(1);
    wrong_kind["workloads"][2]["later"] = json!(2);
    let output = reopen(&serde_json::to_vec(&wrong_kind).unwrap(), &["changes"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}

#[test]
fn kube_discovery_replays_ingress_impact_from_verified_extensionless_files() {
    let dir = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("ds-kube-recorded-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    let root = scratch.0.join("source");
    let db = scratch.0.join("catalog");
    let keys = scratch.0.join("keys");
    for path in [&root, &db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let ingress = root.join("a-canary");
    let secret = root.join("b-canary");
    fs::write(&ingress, b"apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: edge-canary}\nspec:\n  tls: [{secretName: tls-canary}]\n").unwrap();
    fs::write(&secret, br#"{"\u0061piVersion":"v1","kind":"Secret","metadata":{"name":"tls-canary"},"stringData":{"tls.key":"SYNTHETIC-CANARY","tls.crt":""}}"#).unwrap();
    let [root, db, keys, ingress, secret] =
        [&root, &db, &keys, &ingress, &secret].map(|path| path.to_str().unwrap());
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());
    let domain = "domain.synthetic";
    let run = "cluster-files";
    let capture = checked(
        cli()
            .args([
                "capture-formats",
                db,
                keys,
                domain,
                run,
                "sample",
                "--",
                root,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(capture["observation"]["items"].as_array().unwrap().len(), 2);
    let evidence = |label| {
        let mut command = cli();
        command.args([
            "review-occurrence-formats",
            db,
            keys,
            domain,
            run,
            "--profile",
            "unprofiled-file",
            "--evidence",
            label,
        ]);
        checked(feed(command, b""))
    };
    let found = evidence("kubernetes-manifest");
    let items = found["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["position"]["ordinal"], 0);
    assert_eq!(items[1]["position"]["ordinal"], 1);
    assert_eq!(
        items[0]["observation"]["sample"]["rule_version"],
        ds_domain::formats::RULE_VERSION
    );
    assert_eq!(
        evidence("credential-value-reference")["items"][0]["position"]["ordinal"],
        0
    );
    assert_eq!(
        evidence("credential-value-literal")["items"][0]["position"]["ordinal"],
        1
    );

    let observe = |first_occurrence, first, second_occurrence, second| {
        let mut command = cli();
        command.args([
            "observe-occurrence-kubernetes",
            db,
            keys,
            domain,
            run,
            "2099-03-01T00:00:00Z",
            "--",
            first_occurrence,
            first,
            second_occurrence,
            second,
        ]);
        feed(command, b"")
    };
    let swapped = observe("occ.00000", secret, "occ.00001", ingress);
    assert_eq!(swapped.status.code(), Some(1));
    assert!(swapped.stdout.is_empty());
    let output = observe("occ.00000", ingress, "occ.00001", secret);
    let snapshot = checked(output.clone());
    assert_eq!(snapshot["schema_version"], 4);
    assert_eq!(snapshot["recorded_sources"]["ordinals"], json!([0, 1]));
    assert_eq!(snapshot["recorded_sources"]["capture"]["candidates"], 2);
    assert_eq!(
        snapshot["object_sources"],
        json!({"secrets":[1],"workloads":[0]})
    );
    assert_eq!(snapshot["secrets"].as_array().unwrap().len(), 1);
    assert_eq!(
        snapshot["workloads"][0]["selectors"][0]["location"],
        "ingress_tls"
    );
    let archived = |query: &[&str], bytes: &[u8]| {
        let mut command = cli();
        command.arg("from-kubernetes-snapshot").args(query);
        feed(command, bytes)
    };
    let references = checked(archived(&["references"], &output.stdout));
    assert_eq!(
        references["result"]["recorded_sources"],
        snapshot["recorded_sources"]
    );
    assert_eq!(
        references["result"]["requests"][0]["resolution"]["target_id"],
        "asset.1"
    );
    assert_eq!(
        references["result"]["object_occurrences"],
        json!({"secrets":[1],"workloads":[0]})
    );
    assert_eq!(
        references["result"]["requests"][0]["workload_occurrence"],
        0
    );
    assert_eq!(references["result"]["requests"][0]["secret_occurrence"], 1);
    let reverse = observe("occ.00001", secret, "occ.00000", ingress);
    let reversed = checked(reverse.clone());
    assert_eq!(reversed["recorded_sources"]["ordinals"], json!([1, 0]));
    assert_eq!(
        reversed["object_sources"],
        json!({"secrets":[0],"workloads":[1]})
    );
    let reversed_references = checked(archived(&["references"], &reverse.stdout));
    for field in ["object_occurrences", "requests"] {
        assert_eq!(
            reversed_references["result"][field],
            references["result"][field]
        );
    }

    for (field, invalid) in [
        ("/schema_version", json!(3)),
        ("/object_sources", Value::Null),
        ("/object_sources/secrets", json!([])),
        ("/object_sources/secrets/0", json!(0)),
        ("/object_sources/secrets/0", json!(2)),
        ("/recorded_sources/ordinals", json!([1, 1])),
        ("/recorded_sources/ordinals", json!([0, 2])),
        (
            "/recorded_sources/capture/completed_at",
            json!("2099-03-02T00:00:00Z"),
        ),
    ] {
        let mut altered = snapshot.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        let refused = archived(&["references"], &serde_json::to_vec(&altered).unwrap());
        assert_eq!(refused.status.code(), Some(1), "{field}");
        assert!(refused.stdout.is_empty());
    }
    let mut legacy = snapshot.clone();
    legacy["schema_version"] = json!(3);
    legacy.as_object_mut().unwrap().remove("object_sources");
    let legacy = checked(archived(
        &["references"],
        &serde_json::to_vec(&legacy).unwrap(),
    ));
    assert!(legacy["result"].get("object_occurrences").is_none());
    assert!(legacy["result"]["requests"][0]
        .get("workload_occurrence")
        .is_none());
    let mut store = cli();
    store.args(["put-kubernetes", db, keys, domain, "ingress-review"]);
    assert_eq!(checked(feed(store, &output.stdout)), json!({"stored":true}));

    // A replacement is refused by the selector. The saved projection can be replayed.
    fs::write(
        secret,
        b"apiVersion: v1\nkind: Secret\nmetadata: {name: replacement-canary}\n",
    )
    .unwrap();
    let stale = observe("occ.00000", ingress, "occ.00001", secret);
    assert_eq!(stale.status.code(), Some(1));
    assert!(stale.stdout.is_empty());
    let mut get = cli();
    get.args(["get-kubernetes", db, keys, domain, "ingress-review"]);
    let reopened = feed(get, b"");
    assert_eq!(checked(reopened.clone()), snapshot);
    let impact = checked(archived(&["impact", "asset.1"], &reopened.stdout));
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "workload.1" && entry["confirmed_path_found"] == false));
}

fn certificate(start: i32, end: (i32, u8, u8)) -> String {
    let mut params =
        rcgen::CertificateParams::new(vec!["cert-canary.synthetic.invalid".into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(start, 1, 1);
    params.not_after = rcgen::date_time_ymd(end.0, end.1, end.2);
    let key = rcgen::KeyPair::generate().unwrap();
    let der = params.self_signed(&key).unwrap();
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in data_encoding::BASE64
        .encode(der.der())
        .as_bytes()
        .chunks(64)
    {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[test]
fn kube_recorded_tls_certificates_replay_inferred_ingress_impact() {
    let dir = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("ds-kube-tls-evidence-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    let source = scratch.0.join("source-canary");
    let db = scratch.0.join("catalog");
    let keys = scratch.0.join("keys");
    for path in [&db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let expired = certificate(2020, (2040, 1, 1));
    let current = certificate(2025, (2100, 1, 1));
    let future = certificate(2100, (2110, 1, 1));
    let secret = |name, kind, data, string_data| {
        json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":name},
            "type":kind,"data":data,"stringData":string_data})
    };
    let tls = "kubernetes.io/tls";
    let ingress = |namespace, targets: &[&str]| {
        json!({"apiVersion":"networking.k8s.io/v1","kind":"Ingress",
            "metadata":{"name":"ingress-canary","namespace":namespace},
            "spec":{"tls":targets.iter().map(|name| json!({"secretName":name})).collect::<Vec<_>>()}})
    };
    let marker = "-----BEGIN PRIVATE KEY-----\nSYNTHETIC-CANARY\n-----END PRIVATE KEY-----\n";
    let pod = |name, key| {
        json!({
            "kind":"Pod","apiVersion":"v1","metadata":{"name":name},
            "spec":{
                "containers":[{"name":"app","volumeMounts":[
                    {"name":"tls","mountPath":"/canary","subPath":key}
                ]}],
                "volumes":[{"name":"tls","secret":{"secretName":"encoded-canary"}}]
            }
        })
    };
    let bundle = json!({"apiVersion":"v1","kind":"List","items":[
        secret("encoded-canary", tls, json!({"tls.crt": data_encoding::BASE64.encode(format!("{expired}{current}").as_bytes())}), json!({"tls.key":marker})),
        secret("text-canary", tls, json!({"tls.crt":"invalid-canary"}), json!({"tls.crt":future})),
        secret("mixed-canary", tls, json!({}), json!({"tls.crt":format!("{current}{marker}")})),
        secret("missing-canary", tls, json!({}), json!({"tls.key":&current})),
        secret("opaque-canary", "Opaque", json!({}), json!({"tls.crt":&current})),
        ingress("default", &["encoded-canary","text-canary","mixed-canary","missing-canary","opaque-canary"]),
        ingress("other-canary", &["encoded-canary"]),
        pod("certificate-pod-canary", "tls.crt"),
        pod("private-key-pod-canary", "tls.key"),
        json!({
            "kind":"Pod","apiVersion":"v1","metadata":{"name":"image-pull-canary"},
            "spec":{"containers":[{"name":"app"}],"imagePullSecrets":[{"name":"encoded-canary"}]}
        }),
    ]});
    fs::write(&source, serde_json::to_vec(&bundle).unwrap()).unwrap();
    let [db, keys, source] = [&db, &keys, &source].map(|path| path.to_str().unwrap());
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());
    let domain = "domain.synthetic";
    checked(
        cli()
            .args([
                "capture-formats",
                db,
                keys,
                domain,
                "tls-files",
                "sample",
                "--",
                source,
            ])
            .output()
            .unwrap(),
    );
    let output = cli()
        .args([
            "observe-occurrence-kubernetes",
            db,
            keys,
            domain,
            "tls-files",
            "2099-03-01T00:00:00Z",
            "--",
            "occ.00000",
            source,
        ])
        .output()
        .unwrap();
    for private in ["BEGIN CERTIFICATE", "PRIVATE KEY", "tls.crt", "tls.key"] {
        assert!(!std::str::from_utf8(&output.stdout)
            .unwrap()
            .contains(private));
    }
    let snapshot = checked(output.clone());
    assert_eq!(snapshot["schema_version"], 9);
    let reopen = |query: &[&str], bytes: &[u8]| {
        let mut command = cli();
        command.arg("from-kubernetes-snapshot").args(query);
        feed(command, bytes)
    };
    let findings = checked(reopen(&["references"], &output.stdout));
    let tls_secrets = findings["result"]["tls_secrets"].as_array().unwrap();
    assert_eq!(tls_secrets.len(), 4);
    assert_eq!(tls_secrets[0]["secret"], "asset.1");
    assert_eq!(tls_secrets[0]["secret_occurrence"], 0);
    assert_eq!(tls_secrets[0]["certificate_key"], 1);
    let certificates = &tls_secrets[0]["evidence"]["certificates"];
    assert_eq!(
        certificates[0],
        json!({"id":"certificate.1.1","not_before":"2020-01-01T00:00:00Z","not_after":"2040-01-01T00:00:00Z","window":"expired"})
    );
    assert_eq!(certificates[1]["window"], "within");
    assert_eq!(
        tls_secrets[1]["evidence"]["certificates"][0]["window"],
        "future"
    );
    assert_eq!(tls_secrets[2]["evidence"], json!({"status":"unavailable"}));
    assert_eq!(tls_secrets[3]["evidence"], json!({"status":"missing"}));
    let requests = findings["result"]["requests"].as_array().unwrap();
    assert_eq!(requests[0]["resolution"]["target_id"], "asset.1");
    assert_eq!(requests[2]["resolution"]["target_id"], "asset.3");
    assert_eq!(requests[5]["missing"], "secret_not_supplied");
    for (field, invalid) in [
        ("/schema_version", json!(4)),
        ("/object_sources", Value::Null),
        ("/tls_certificates", json!([])),
        ("/tls_certificates/1/secret", json!(1)),
        ("/tls_certificates/3/secret", json!(6)),
        ("/tls_certificates/0/certificate_key", json!(0)),
        ("/tls_certificates/0/certificate_key", json!(3)),
        ("/tls_certificates/0/certificate_key", Value::Null),
        ("/tls_certificates/1/evidence/certificates", json!([])),
        (
            "/tls_certificates/2/evidence",
            json!({"status":"unavailable","raw":"bad-canary"}),
        ),
        (
            "/tls_certificates/0/evidence/certificates/0/not_after",
            json!(0),
        ),
    ] {
        let mut altered = snapshot.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        let refused = reopen(&["references"], &serde_json::to_vec(&altered).unwrap());
        assert_eq!(refused.status.code(), Some(1), "{field}");
        assert!(refused.stdout.is_empty());
    }
    let mut store = cli();
    store.args(["put-kubernetes", db, keys, domain, "tls-review"]);
    assert_eq!(checked(feed(store, &output.stdout)), json!({"stored":true}));
    fs::remove_file(source).unwrap();
    let bind = |scan| {
        cli()
            .args([
                "bind-kubernetes-source",
                db,
                keys,
                domain,
                "tls-review",
                scan,
            ])
            .output()
            .unwrap()
    };
    assert_eq!(bind("missing-scan").status.code(), Some(1));
    for _ in 0..2 {
        assert_eq!(
            checked(bind("tls-files")),
            json!({"schema_version":1,"bound":true})
        );
    }
    let reopened = cli()
        .args(["get-kubernetes", db, keys, domain, "tls-review"])
        .output()
        .unwrap();
    assert_eq!(checked(reopened.clone()), snapshot);
    assert_eq!(checked(reopen(&["references"], &reopened.stdout)), findings);
    let impact = checked(reopen(&["impact", "certificate.1.1"], &reopened.stdout));
    let reached = impact["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|entry| entry["id"] == "certificate-field.1"));
    assert!(reached
        .iter()
        .any(|entry| entry["id"] == "workload.1" && entry["confirmed_path_found"] == false));
    assert!(reached.iter().any(|entry| entry["id"] == "workload.3"));
    assert!(!reached.iter().any(|entry| {
        matches!(
            entry["id"].as_str(),
            Some("workload.2" | "workload.4" | "workload.5")
        )
    }));
    let secret = checked(reopen(&["impact", "asset.1"], &reopened.stdout));
    assert!(secret["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "workload.4"));

    let mut historical = snapshot;
    for entry in historical["tls_certificates"].as_array_mut().unwrap() {
        entry.as_object_mut().unwrap().remove("certificate_key");
    }
    historical["schema_version"] = json!(8);
    let legacy = checked(reopen(
        &["impact", "certificate.1.1"],
        &serde_json::to_vec(&historical).unwrap(),
    ));
    assert!(legacy["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["id"] == "asset.1"));
}

#[test]
fn kube_recorded_registry_credentials_replay_image_pull_lineage() {
    let dir = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("ds-kube-registry-evidence-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    let source = scratch.0.join("source");
    let db = scratch.0.join("catalog");
    let keys = scratch.0.join("keys");
    for path in [&source, &db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    let secrets_file = source.join("a-secret-canary");
    let workloads_file = source.join("b-workload-canary");
    let docker = "kubernetes.io/dockerconfigjson";
    let legacy = "kubernetes.io/dockercfg";
    let auth = data_encoding::BASE64.encode(b"user-canary:token-CANARY");
    let modern = json!({"auths":{"registry-canary.invalid":{"auth":auth}}}).to_string();
    let secret = |name, kind, data, string_data| {
        json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":name,"namespace":"same-canary"},
            "type":kind,"data":data,"stringData":string_data})
    };
    let empty_legacy = json!({"legacy-canary.invalid":{"password":""}}).to_string();
    let helper_only = json!({"credsStore":"helper-canary"}).to_string();
    let duplicate =
        r#"{"auths":{"registry-canary.invalid":{"password":"a"},"registry-canary.invalid":{}}}"#;
    let bundle = json!({"apiVersion":"v1","kind":"List","items":[
        secret("encoded-canary", docker, json!({".dockerconfigjson":data_encoding::BASE64.encode(modern.as_bytes())}), json!({})),
        secret("legacy-canary", legacy, json!({".dockercfg":"invalid-canary"}), json!({".dockercfg":empty_legacy})),
        secret("missing-canary", docker, json!({}), json!({"other":"unrelated-canary"})),
        secret("duplicate-canary", docker, json!({}), json!({".dockerconfigjson":duplicate})),
        secret("helper-only-canary", docker, json!({}), json!({".dockerconfigjson":helper_only})),
        secret("opaque-canary", "Opaque", json!({}), json!({".dockerconfigjson":&modern})),
        secret("invalid-base64-canary", docker, json!({".dockerconfigjson":"invalid-canary"}), json!({})),
    ]});
    fs::write(&secrets_file, serde_json::to_vec(&bundle).unwrap()).unwrap();

    let workload = |name, namespace, spec| json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":namespace},"spec":spec});
    let consumers = json!({"kind":"List","apiVersion":"v1","items":[
        workload("pull-canary","same-canary",
            json!({"containers":[{"name":"container-canary","image":"image-canary.invalid/test"}],
                 "imagePullSecrets":[{"name":"encoded-canary"},{"name":"encoded-canary"},{"name":"legacy-canary"}]})),
        workload("env-canary","same-canary",
            json!({"containers":[{"name":"container-canary","image":"image-canary.invalid/test",
                 "envFrom":[{"secretRef":{"name":"encoded-canary"}}]}]})),
        workload("different-canary","other-canary",
            json!({"containers":[{"name":"container-canary","image":"image-canary.invalid/test"}],
                 "imagePullSecrets":[{"name":"encoded-canary"}]})),
    ]});
    fs::write(&workloads_file, serde_json::to_vec(&consumers).unwrap()).unwrap();

    let [db, keys, source, secrets, workloads] =
        [&db, &keys, &source, &secrets_file, &workloads_file].map(|path| path.to_str().unwrap());
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());
    let domain = "domain.synthetic";
    checked(
        cli()
            .args([
                "capture-formats",
                db,
                keys,
                domain,
                "registry-files",
                "sample",
                "--",
                source,
            ])
            .output()
            .unwrap(),
    );
    let output = cli()
        .args([
            "observe-occurrence-kubernetes",
            db,
            keys,
            domain,
            "registry-files",
            "2099-03-01T00:00:00Z",
            "--",
            "occ.00000",
            secrets,
            "occ.00001",
            workloads,
        ])
        .output()
        .unwrap();
    let snapshot = checked(output.clone());
    assert_eq!(snapshot["schema_version"], 6);
    assert!(snapshot.get("tls_certificates").is_none());
    let reopen = |query: &[&str], bytes: &[u8]| {
        let mut command = cli();
        command.arg("from-kubernetes-snapshot").args(query);
        feed(command, bytes)
    };
    let findings = checked(reopen(&["references"], &output.stdout));
    let credentials = findings["result"]["registry_secrets"].as_array().unwrap();
    assert_eq!(credentials.len(), 6);
    assert_eq!(
        credentials[0],
        json!({
            "secret":"asset.1","secret_occurrence":0,"kind":"docker_config_json",
            "evidence":{"status":"observed","entries":1,"credential_value_kinds":["literal"]},
            "image_pull_workloads":["workload.1"]
        })
    );
    assert_eq!(
        credentials[1],
        json!({
            "secret":"asset.2","secret_occurrence":0,"kind":"docker_cfg",
            "evidence":{"status":"observed","entries":1,"credential_value_kinds":["empty"]},
            "image_pull_workloads":["workload.1"]
        })
    );
    assert_eq!(credentials[2]["evidence"], json!({"status":"missing"}));
    for registry in &credentials[3..] {
        assert_eq!(registry["evidence"], json!({"status":"unavailable"}));
    }
    assert_eq!(credentials[5]["secret"], "asset.7");
    assert_eq!(
        findings["result"]["requests"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["missing"],
        "secret_not_supplied"
    );
    for (field, invalid) in [
        ("/schema_version", json!(5)),
        ("/registry_credentials/1/secret", json!(1)),
        ("/registry_credentials/1/secret", json!(8)),
        ("/registry_credentials/0/evidence/entries", json!(0)),
        ("/registry_credentials/0/evidence/entries", json!(129)),
        (
            "/registry_credentials/0/evidence/credential_value_kinds",
            json!(16),
        ),
        (
            "/registry_credentials/3/evidence",
            json!({"status":"unavailable","raw":"bad-canary"}),
        ),
    ] {
        let mut altered = snapshot.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        let refused = reopen(&["references"], &serde_json::to_vec(&altered).unwrap());
        assert_eq!(refused.status.code(), Some(1), "{field}");
        assert!(refused.stdout.is_empty());
    }
    let mut store = cli();
    store.args(["put-kubernetes", db, keys, domain, "registry-review"]);
    assert_eq!(checked(feed(store, &output.stdout)), json!({"stored":true}));
    fs::remove_file(secrets).unwrap();
    fs::remove_file(workloads).unwrap();
    let saved = cli()
        .args(["get-kubernetes", db, keys, domain, "registry-review"])
        .output()
        .unwrap();
    assert_eq!(checked(saved.clone()), snapshot);
    assert_eq!(checked(reopen(&["references"], &saved.stdout)), findings);
    let restored = ds_domain::kubernetes::Snapshot::decode(&saved.stdout).unwrap();
    let mut later = snapshot.clone();
    later["observed_at"] = json!("2099-03-02T00:00:00Z");
    let later =
        ds_domain::kubernetes::Snapshot::decode(&serde_json::to_vec(&later).unwrap()).unwrap();
    let pair = ds_domain::kubernetes::comparison::Comparison::new(
        "2099-03-03T00:00:00Z",
        restored,
        later,
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let sealed_pair = pair.encode().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&sealed_pair).unwrap()["schema_version"],
        7
    );
    assert_eq!(
        ds_domain::kubernetes::comparison::Comparison::decode(&sealed_pair)
            .unwrap()
            .endpoints()[1]
            .registry_credentials()
            .len(),
        6
    );
    let impact = checked(reopen(&["impact", "asset.1"], &saved.stdout));
    let reached = impact["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|entry| entry["id"] == "workload.1" && entry["confirmed_path_found"] == false));
    assert!(!reached.iter().any(|entry| entry["id"] == "workload.3"));
}

#[test]
fn kube_recorded_service_accounts_supply_scoped_image_pull_lineage() {
    let dir = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("ds-kube-service-account-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    for folder in ["catalog", "keys", "before", "after"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(scratch.0.join(folder))
            .unwrap();
    }

    let list = |items: &[Value]| json!({"apiVersion":"v1","kind":"List","items":items});
    let account = |name, namespace, secrets: &[&str]| {
        json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":name,"namespace":namespace},
            "automountServiceAccountToken":false,
            "imagePullSecrets":secrets.iter().map(|name| json!({"name":name})).collect::<Vec<_>>(),
            "secrets":[{"name":"unrelated-canary"}]})
    };
    let accounts = list(&[
        account("default", "local-canary", &["default-pull-canary"]),
        account(
            "builder-canary",
            "local-canary",
            &["build-pull-canary", "missing-pull-canary"],
        ),
        account("default", "foreign-canary", &["default-pull-canary"]),
        account("unused-canary", "local-canary", &["unrelated-canary"]),
    ]);
    let secret = |name, namespace| {
        let config =
            json!({"auths":{"registry-canary.invalid":{"password":"secret-CANARY"}}}).to_string();
        json!({"apiVersion":"v1","kind":"Secret","type":"kubernetes.io/dockerconfigjson",
            "metadata":{"name":name,"namespace":namespace},"stringData":{".dockerconfigjson":config}})
    };
    let secrets = list(&[
        secret("default-pull-canary", "local-canary"),
        secret("build-pull-canary", "local-canary"),
        secret("override-pull-canary", "local-canary"),
        secret("default-pull-canary", "foreign-canary"),
    ]);
    let pod = |name, namespace, options: Value| {
        let mut spec = json!({"containers":[{"name":"app-canary","image":"registry-canary.invalid/app"}],
            "automountServiceAccountToken":false});
        spec.as_object_mut()
            .unwrap()
            .extend(options.as_object().unwrap().clone());
        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":namespace},"spec":spec})
    };
    let deployment = json!({"apiVersion":"apps/v1","kind":"Deployment",
        "metadata":{"name":"builder-workload-canary","namespace":"local-canary"},
        "spec":{"template":{"spec":{"containers":[{"name":"build-canary","image":"registry-canary.invalid/build"}],
            "serviceAccountName":"builder-canary","imagePullSecrets":[]}}}});
    let mut pods = vec![
        pod("default-workload-canary", "local-canary", json!({})),
        deployment,
        pod(
            "override-workload-canary",
            "local-canary",
            json!({
            "serviceAccountName":"builder-canary","imagePullSecrets":[{"name":"override-pull-canary"}]}),
        ),
        pod(
            "missing-account-workload-canary",
            "local-canary",
            json!({"serviceAccountName":"missing-account-canary"}),
        ),
        pod(
            "foreign-workload-canary",
            "foreign-canary",
            json!({"imagePullSecrets":null}),
        ),
    ];
    let [accounts_path, secrets_path, before_path] = [
        ("before/a-accounts", accounts),
        ("before/b-secrets", secrets),
        ("before/c-workloads", list(&pods)),
    ]
    .map(|(name, manifest)| {
        let path = scratch.0.join(name);
        fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        path
    });
    pods[0]["spec"]["imagePullSecrets"] = json!([{"name":"default-pull-canary"}]);
    let after_path = scratch.0.join("after/c-workloads");
    fs::write(&after_path, serde_json::to_vec(&list(&pods)).unwrap()).unwrap();

    let db = scratch.0.join("catalog");
    let keys = scratch.0.join("keys");
    let [db, keys, accounts, secrets, before, after] = [
        &db,
        &keys,
        &accounts_path,
        &secrets_path,
        &before_path,
        &after_path,
    ]
    .map(|path| path.to_str().unwrap());
    let format = checked(
        cli()
            .args(["synthetic-format-file", accounts])
            .output()
            .unwrap(),
    );
    assert_eq!(format["hint"]["format"], "kubernetes_manifest");
    assert_eq!(
        format["hint"]["credential_value_kinds"],
        json!(["reference"])
    );
    let domain = "domain.synthetic";
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());
    for (run, workload) in [("before", before), ("after", after)] {
        checked(
            cli()
                .args([
                    "scan",
                    "--summary",
                    "--record-move-evidence",
                    "--save",
                    db,
                    keys,
                    domain,
                    run,
                    "--",
                    accounts,
                    secrets,
                    workload,
                ])
                .output()
                .unwrap(),
        );
    }

    // The later workload file sorts before the shared account and Secret files.
    let earlier_files = [
        "occ.00000",
        accounts,
        "occ.00001",
        secrets,
        "occ.00002",
        before,
    ];
    let later_files = [
        "occ.00001",
        accounts,
        "occ.00002",
        secrets,
        "occ.00000",
        after,
    ];
    let output = cli()
        .args([
            "observe-occurrence-kubernetes",
            db,
            keys,
            domain,
            "before",
            "2099-03-01T00:00:00Z",
            "--",
        ])
        .args(earlier_files)
        .output()
        .unwrap();
    let snapshot = checked(output.clone());
    assert_eq!(snapshot["schema_version"], 7);
    assert_eq!(snapshot["skipped_objects"], 1);
    assert_eq!(
        snapshot["service_account_pulls"]["accounts"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        snapshot["service_account_pulls"]["assignments"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let references = |bytes: &[u8]| {
        let mut command = cli();
        command.args(["from-kubernetes-snapshot", "references"]);
        checked(feed(command, bytes))
    };
    let report = references(&output.stdout);
    let requests = report["result"]["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 5);
    assert_eq!(requests[0]["location"], "service_account_image_pull");
    assert_eq!(
        requests[0]["service_account"],
        json!({"account":1,"occurrence":0,"selection":"defaulted"})
    );
    assert_eq!(requests[0]["resolution"]["target_id"], "asset.1");
    assert_eq!(requests[0]["secret_occurrence"], 1);
    assert_eq!(requests[0]["workload_occurrence"], 2);
    assert_eq!(
        requests[1]["service_account"],
        json!({"account":2,"occurrence":0,"selection":"named"})
    );
    assert_eq!(requests[1]["resolution"]["target_id"], "asset.2");
    assert_eq!(requests[2]["missing"], "secret_not_supplied");
    assert_eq!(requests[3]["location"], "image_pull");
    assert!(requests[3].get("service_account").is_none());
    assert_eq!(requests[3]["resolution"]["target_id"], "asset.3");
    assert_eq!(requests[4]["resolution"]["target_id"], "asset.4");
    assert_eq!(
        report["result"]["registry_secrets"][0]["image_pull_workloads"],
        json!(["workload.1"])
    );

    for (field, invalid) in [
        ("/schema_version", json!(6)),
        ("/service_account_pulls/accounts/0/scope", json!(2)),
        ("/service_account_pulls/accounts/0/file", json!(3)),
        ("/service_account_pulls/accounts/0/secrets", json!([])),
        ("/service_account_pulls/accounts/0/secrets/0", json!(300)),
        ("/service_account_pulls/assignments/0/account", json!(2)),
        ("/service_account_pulls/assignments/1/workload", json!(3)),
        (
            "/workloads/2/selectors/0/location",
            json!("service_account_image_pull"),
        ),
    ] {
        let mut modified = snapshot.clone();
        *modified.pointer_mut(field).unwrap() = invalid;
        let mut command = cli();
        command.args(["from-kubernetes-snapshot", "references"]);
        let refused = feed(command, &serde_json::to_vec(&modified).unwrap());
        assert_eq!(refused.status.code(), Some(1), "{field}");
        assert!(refused.stdout.is_empty());
    }
    let mut put = cli();
    put.args(["put-kubernetes", db, keys, domain, "account-review"]);
    assert_eq!(checked(feed(put, &output.stdout)), json!({"stored":true}));

    let comparison = checked(
        cli()
            .args([
                "compare-occurrence-kubernetes",
                db,
                keys,
                domain,
                "before",
                "2099-03-01T00:00:00Z",
                "after",
                "2099-03-02T00:00:00Z",
                "2099-03-03T00:00:00Z",
                "changes",
                "--",
            ])
            .args(earlier_files)
            .arg("--")
            .args(later_files)
            .output()
            .unwrap(),
    );
    let changes = comparison["result"]["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    assert!(changes.iter().any(|change| change["earlier"]["location"]
        == "service_account_image_pull"
        && change["earlier"]["service_account"]["occurrence"] == 0));
    assert!(changes
        .iter()
        .any(|change| change["later"]["location"] == "image_pull"));
    assert!(comparison["result"].get("registry_changes").is_none());

    for source in [accounts, secrets, before, after] {
        fs::remove_file(source).unwrap();
    }
    let archived = cli()
        .args(["get-kubernetes", db, keys, domain, "account-review"])
        .output()
        .unwrap();
    assert_eq!(checked(archived.clone()), snapshot);
    assert_eq!(references(&archived.stdout), report);

    let export = |report, scan_run| {
        cli()
            .args([
                "export-kubernetes-source",
                db,
                keys,
                domain,
                report,
                scan_run,
            ])
            .output()
            .unwrap()
    };
    let bound = checked(export("account-review", "72"));
    let scan = checked(
        cli()
            .args(["snapshot", db, keys, domain, "before"])
            .output()
            .unwrap(),
    );
    assert_eq!(bound["scan_run"], 72);
    assert_eq!(bound["scan"], scan);
    assert_eq!(bound["report"], snapshot);
    assert_eq!(export("account-review", "0").status.code(), Some(1));

    let mut invalid_source = snapshot;
    invalid_source["recorded_sources"]["capture"]["complete"] = json!(false);
    let mut put = cli();
    put.args(["put-kubernetes", db, keys, domain, "wrong-scan"]);
    assert_eq!(
        checked(feed(put, &serde_json::to_vec(&invalid_source).unwrap())),
        json!({"stored":true})
    );
    let refused = export("wrong-scan", "72");
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
}

#[test]
fn kube_registry_comparison_aligns_evidence_and_image_pull_consumers() {
    let dir = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("ds-kube-registry-pair-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    for folder in ["before", "after", "catalog", "keys"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(scratch.0.join(folder))
            .unwrap();
    }

    let docker = "kubernetes.io/dockerconfigjson";
    let secret = |name, kind, password| {
        let config = json!({"auths":{"registry-canary.invalid":{"password":password}}}).to_string();
        json!({
            "apiVersion":"v1","kind":"Secret","type":kind,
            "metadata":{"name":name,"namespace":"local-canary"},
            "stringData":{".dockerconfigjson":config}
        })
    };
    let pod = |name, namespace, pulls: &[&str]| {
        json!({
            "apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":namespace},
            "spec":{"containers":[{"name":"container-canary","image":"registry-canary.invalid/sample"}],
                 "imagePullSecrets":pulls.iter().map(|name| json!({"name":name})).collect::<Vec<_>>()}
        })
    };
    let list = |items: &[Value]| json!({"apiVersion":"v1","kind":"List","items":items});
    let earlier_secrets = list(&[
        secret("stable-canary", docker, "earlier-canary"),
        secret("changed-canary", docker, "literal-canary"),
        secret("moved-canary", docker, "moved-canary"),
        secret("old-canary", docker, "old-canary"),
    ]);
    let later_secrets = list(&[
        secret("new-canary", docker, "new-canary"),
        secret("moved-canary", docker, "moved-canary"),
        secret("changed-canary", docker, ""),
        secret("stable-canary", docker, "later-canary"),
        secret("old-canary", "Opaque", "old-canary"),
    ]);
    let earlier_pods = list(&[
        pod("stable-pod-canary", "local-canary", &["stable-canary"]),
        pod("before-pod-canary", "local-canary", &["moved-canary"]),
        pod(
            "retained-pod-canary",
            "local-canary",
            &["changed-canary", "changed-canary"],
        ),
        pod("after-pod-canary", "local-canary", &[]),
        pod("foreign-pod-canary", "foreign-canary", &["changed-canary"]),
    ]);
    let later_pods = list(&[
        pod(
            "after-pod-canary",
            "local-canary",
            &["moved-canary", "new-canary"],
        ),
        pod("retained-pod-canary", "local-canary", &["changed-canary"]),
        pod("before-pod-canary", "local-canary", &[]),
        pod("stable-pod-canary", "local-canary", &["stable-canary"]),
        pod("foreign-pod-canary", "foreign-canary", &["changed-canary"]),
    ]);
    let [before_registry, before_workloads, after_registry, after_workloads] = [
        ("before/a-registry", earlier_secrets),
        ("before/b-workloads", earlier_pods),
        ("after/b-registry", later_secrets),
        ("after/a-workloads", later_pods),
    ]
    .map(|(name, manifest)| {
        let path = scratch.0.join(name);
        fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        path
    });

    let db = scratch.0.join("catalog");
    let keys = scratch.0.join("keys");
    let db = db.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    let domain = "domain.synthetic";
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());
    for (run, selected) in [
        ("earlier", [&before_registry, &before_workloads]),
        ("later", [&after_registry, &after_workloads]),
    ] {
        checked(
            cli()
                .args([
                    "scan",
                    "--summary",
                    "--record-move-evidence",
                    "--save",
                    db,
                    keys,
                    domain,
                    run,
                ])
                .args(selected)
                .output()
                .unwrap(),
        );
    }

    let [before_registry, before_workloads, after_registry, after_workloads] = [
        &before_registry,
        &before_workloads,
        &after_registry,
        &after_workloads,
    ]
    .map(|path| path.to_str().unwrap());
    let output = cli()
        .args([
            "compare-occurrence-kubernetes",
            db,
            keys,
            domain,
            "earlier",
            "2099-03-01T00:00:00Z",
            "later",
            "2099-03-02T00:00:00Z",
            "2099-03-03T00:00:00Z",
            "snapshot",
            "--",
            "occ.00000",
            before_registry,
            "occ.00001",
            before_workloads,
            "--",
            "occ.00001",
            after_registry,
            "occ.00000",
            after_workloads,
        ])
        .output()
        .unwrap();
    let snapshot = checked(output.clone());
    assert_eq!(snapshot["schema_version"], 7);
    let replay = |bytes: &[u8]| {
        let mut command = cli();
        command.args(["from-kubernetes-comparison", "changes"]);
        checked(feed(command, bytes))
    };
    let reply = replay(&output.stdout);
    let changes = reply["result"]["registry_changes"].as_array().unwrap();
    assert_eq!(changes.len(), 4);
    let get = |kind: &str| changes.iter().find(|row| row["change"] == kind).unwrap();

    let evidence = get("evidence_changed");
    assert_eq!(evidence["earlier"]["secret"], 2);
    assert_eq!(evidence["later"]["secret"], 3);
    assert_eq!(evidence["earlier"]["secret_occurrence"], 0);
    assert_eq!(evidence["later"]["secret_occurrence"], 1);
    assert_eq!(
        evidence["earlier"]["observation"]["evidence"]["credential_value_kinds"],
        json!(["literal"])
    );
    assert_eq!(
        evidence["later"]["observation"]["evidence"]["credential_value_kinds"],
        json!(["empty"])
    );
    assert_eq!(
        evidence["earlier"]["image_pull_workloads"],
        json!([{"workload":3,"occurrence":1}])
    );
    assert_eq!(
        evidence["later"]["image_pull_workloads"],
        json!([{"workload":2,"occurrence":0}])
    );
    assert_eq!(
        evidence["matched_image_pull_workloads"],
        json!([{"earlier":3,"later":2}])
    );

    let consumers = get("image_pull_consumers_changed");
    assert_eq!(consumers["earlier"]["secret"], 3);
    assert_eq!(consumers["later"]["secret"], 2);
    assert_eq!(
        consumers["earlier"]["observation"],
        consumers["later"]["observation"]
    );
    assert_eq!(
        consumers["earlier"]["image_pull_workloads"],
        json!([{"workload":2,"occurrence":1}])
    );
    assert_eq!(
        consumers["later"]["image_pull_workloads"],
        json!([{"workload":1,"occurrence":0}])
    );
    assert!(consumers.get("matched_image_pull_workloads").is_none());

    let older = get("observed_earlier_only");
    assert_eq!(older["earlier"]["secret"], 4);
    assert_eq!(older["later"]["secret"], 5);
    assert!(older["later"].get("observation").is_none());
    let newer = get("observed_later_only");
    assert!(newer.get("earlier").is_none());
    assert_eq!(newer["later"]["secret"], 1);

    let mut store = cli();
    store.args([
        "put-kubernetes-comparison",
        db,
        keys,
        domain,
        "registry-pair",
    ]);
    assert_eq!(checked(feed(store, &output.stdout)), json!({"stored":true}));
    for path in [
        before_registry,
        before_workloads,
        after_registry,
        after_workloads,
    ] {
        fs::remove_file(path).unwrap();
    }
    let reopened = cli()
        .args([
            "get-kubernetes-comparison",
            db,
            keys,
            domain,
            "registry-pair",
        ])
        .output()
        .unwrap();
    assert_eq!(checked(reopened.clone()), snapshot);
    assert_eq!(replay(&reopened.stdout), reply);
}

#[test]
fn kube_recorded_comparison_replays_source_occurrences_for_changed_tls_references() {
    let dir = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .parent()
        .unwrap()
        .join(format!("ds-kube-recorded-pair-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    let source = scratch.0.join("source");
    let db = scratch.0.join("catalog");
    let keys = scratch.0.join("keys");
    for path in [&source, &db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let paths = [
        "a-ingress",
        "b-old",
        "c-shared",
        "d-ingress",
        "e-new",
        "f-replacement",
    ]
    .map(|name| source.join(name));
    let [earlier_ingress, old, shared, later_ingress, new, replacement] =
        paths.each_ref().map(|path| path.to_str().unwrap());
    let secret = |name, kind| {
        json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":name},
        "type":kind,"stringData":{"tls.key":"SYNTHETIC-CANARY"}})
    };
    let ingress = |first, second| {
        json!({"apiVersion":"networking.k8s.io/v1","kind":"Ingress",
        "metadata":{"name":"ingress-canary","namespace":"default"},
        "spec":{"tls":[{"secretName":first},{"secretName":second},{"secretName":"shared-canary"}]}})
    };
    let expiring = certificate(2098, (2099, 3, 1));
    let continuing = certificate(2098, (2099, 4, 1));
    let mut shared_secret = secret("shared-canary", "kubernetes.io/tls");
    shared_secret["stringData"]["tls.crt"] = json!(format!("{expiring}{continuing}{continuing}"));
    let reissued = certificate(2098, (2099, 3, 1));
    let bundle = format!("{}{reissued}{continuing}", continuing.replace('\n', "\r\n"));
    let mut replacement_secret = secret("shared-canary", "kubernetes.io/tls");
    replacement_secret["data"] =
        json!({"tls.crt": data_encoding::BASE64.encode(bundle.as_bytes())});
    for (path, value) in [
        (earlier_ingress, ingress("old-canary", "shared-canary")),
        (old, secret("old-canary", "kubernetes.io/tls")),
        (shared, shared_secret),
        (later_ingress, ingress("shared-canary", "next-canary")),
        (new, secret("next-canary", "kubernetes.io/tls")),
        (replacement, replacement_secret),
    ] {
        fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }
    let db = db.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());
    let domain = "domain.synthetic";
    for (run, selected) in [
        ("earlier", [earlier_ingress, old, shared]),
        ("later", [shared, later_ingress, new]),
        ("replacement", [later_ingress, new, replacement]),
    ] {
        checked(
            cli()
                .args([
                    "scan",
                    "--summary",
                    "--record-move-evidence",
                    "--save",
                    db,
                    keys,
                    domain,
                    run,
                ])
                .args(selected)
                .output()
                .unwrap(),
        );
    }
    let earlier_at = "2099-03-01T00:00:00Z";
    let later_at = "2099-03-02T00:00:00Z";
    let compared_at = "2099-03-03T00:00:00Z";
    let runs = ["earlier", earlier_at, "later", later_at, compared_at];
    let before = [
        "occ.00002",
        shared,
        "occ.00000",
        earlier_ingress,
        "occ.00001",
        old,
    ];
    let after = [
        "occ.00002",
        new,
        "occ.00001",
        later_ingress,
        "occ.00000",
        shared,
    ];
    let compare = |runs: [&str; 5], mode, before: [&str; 6], after: [&str; 6]| {
        cli()
            .args(["compare-occurrence-kubernetes", db, keys, domain])
            .args(runs)
            .args([mode, "--"])
            .args(before)
            .arg("--")
            .args(after)
            .output()
            .unwrap()
    };
    let snapshot = compare(runs, "snapshot", before, after);
    let wire = checked(snapshot.clone());
    assert_eq!(wire["schema_version"], 10);
    assert_eq!(wire["earlier"]["schema_version"], 9);
    assert_eq!(wire["later"]["schema_version"], 9);
    let certificates = checked(reopen(&snapshot.stdout, &["later", "references"]));
    assert_eq!(
        certificates["result"]["tls_secrets"][0],
        json!({"secret":"asset.1","secret_occurrence":2,"evidence":{"status":"missing"}})
    );
    assert_eq!(
        wire["earlier"]["recorded_sources"]["ordinals"],
        json!([2, 0, 1])
    );
    assert_eq!(
        wire["later"]["recorded_sources"]["ordinals"],
        json!([2, 1, 0])
    );
    assert_eq!(wire["earlier"]["object_sources"]["workloads"], json!([1]));
    assert_eq!(wire["later"]["object_sources"]["workloads"], json!([1]));
    let reply = checked(compare(runs, "changes", before, after));
    assert_eq!(reply, checked(reopen(&snapshot.stdout, &["changes"])));
    let changes = &reply["result"];
    assert_eq!(changes["earlier_capture"], 1);
    assert_eq!(changes["later_capture"], 2);
    assert_eq!(changes["matched_workloads"], 1);
    assert_eq!(changes["unchanged"], 2);
    let identities = json!([{"secret":{"earlier":1,"later":2},"identical":[
        {"earlier":1,"later":1},{"earlier":2,"later":2},{"earlier":3,"later":3}
    ]}]);
    assert_eq!(wire["tls_certificate_matches"], identities);
    assert_eq!(changes["tls_certificate_matches"], identities);
    for (field, invalid) in [
        ("/schema_version", json!(5)),
        ("/tls_certificate_matches", json!([])),
        ("/tls_certificate_matches", Value::Null),
        ("/tls_certificate_matches/0/secret/later", json!(1)),
        ("/tls_certificate_matches/0/identical/0/later", json!(4)),
        ("/tls_certificate_matches/0/identical/1/later", json!(3)),
        ("/tls_certificate_matches/0/identical/0/earlier", json!(2)),
        (
            "/tls_certificate_matches/0/identical",
            json!([{"earlier":1,"later":2}]),
        ),
        (
            "/tls_certificate_matches/0/identical/0",
            json!({"earlier":1,"later":1,"digest":"canary"}),
        ),
        ("/later/recorded_sources/capture/sequence", json!(1)),
    ] {
        let mut tampered = wire.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        let output = reopen(&serde_json::to_vec(&tampered).unwrap(), &["changes"]);
        assert_eq!(output.status.code(), Some(1), "{field}");
        assert!(output.stdout.is_empty());
    }
    let tls = changes["tls_changes"].as_array().unwrap();
    assert_eq!(tls.len(), 3);
    assert_eq!(tls[0]["change"], "validity_windows_changed");
    assert_eq!(tls[0]["earlier"]["secret"], 1);
    assert_eq!(tls[0]["later"]["secret"], 2);
    assert_eq!(tls[0]["earlier"]["secret_occurrence"], 2);
    assert_eq!(tls[0]["later"]["secret_occurrence"], 0);
    assert_eq!(
        tls[0]["earlier"]["ingresses"],
        json!([{"workload":1,"occurrence":0}])
    );
    assert_eq!(
        tls[0]["later"]["ingresses"],
        json!([{"workload":1,"occurrence":1}])
    );
    assert_eq!(
        tls[0]["earlier"]["evidence"]["certificates"][0]["window"],
        "within"
    );
    assert_eq!(
        tls[0]["later"]["evidence"]["certificates"][0]["window"],
        "expired"
    );
    assert_eq!(
        tls[0]["later"]["evidence"]["certificates"][1]["window"],
        "within"
    );
    assert_eq!(tls[1]["change"], "observed_earlier_only");
    assert!(tls[1].get("later").is_none());
    assert_eq!(tls[1]["earlier"]["evidence"]["status"], "missing");
    assert_eq!(tls[2]["change"], "observed_later_only");
    assert!(tls[2].get("earlier").is_none());
    assert_eq!(tls[2]["later"]["evidence"]["status"], "missing");

    let mut version_five = wire.clone();
    version_five["schema_version"] = json!(5);
    for side in ["earlier", "later"] {
        let endpoint = &mut version_five[side];
        endpoint["schema_version"] = json!(5);
        for entry in endpoint["tls_certificates"].as_array_mut().unwrap() {
            entry.as_object_mut().unwrap().remove("certificate_key");
        }
    }
    version_five
        .as_object_mut()
        .unwrap()
        .remove("tls_certificate_matches");
    let mut legacy = version_five.clone();
    legacy["earlier"]["schema_version"] = json!(4);
    legacy["earlier"]
        .as_object_mut()
        .unwrap()
        .remove("tls_certificates");
    let legacy = checked(reopen(&serde_json::to_vec(&legacy).unwrap(), &["changes"]));
    let legacy_tls = &legacy["result"]["tls_changes"][0];
    assert_eq!(legacy_tls["change"], "evidence_changed");
    assert_eq!(legacy_tls["earlier"]["secret_occurrence"], 2);
    assert!(legacy_tls["earlier"].get("evidence").is_none());

    let mut reordered = version_five;
    reordered["later"]["tls_certificates"][1]["evidence"]["certificates"]
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    let after_reorder = checked(reopen(
        &serde_json::to_vec(&reordered).unwrap(),
        &["changes"],
    ));
    let tls_reorder = &after_reorder["result"]["tls_changes"][0];
    assert_eq!(tls_reorder["change"], "validity_windows_changed");
    assert_eq!(
        tls_reorder["later"]["evidence"]["certificates"][1]["window"],
        "expired"
    );
    let mut same_window = reordered.clone();
    same_window["earlier"]["observed_at"] = json!("2099-02-28T00:00:00Z");
    same_window["later"]["observed_at"] = json!(earlier_at);
    let same_window = checked(reopen(
        &serde_json::to_vec(&same_window).unwrap(),
        &["changes"],
    ));
    assert_eq!(
        same_window["result"]["tls_changes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        same_window["result"]["tls_changes"][0]["change"],
        "observed_earlier_only"
    );

    reordered["later"]["tls_certificates"][1]["evidence"]["certificates"]
        .as_array_mut()
        .unwrap()
        .pop();
    let dates_changed = checked(reopen(
        &serde_json::to_vec(&reordered).unwrap(),
        &["changes"],
    ));
    assert_eq!(
        dates_changed["result"]["tls_changes"][0]["change"],
        "validity_dates_changed"
    );

    let changed = checked(compare(
        [
            "earlier",
            "2099-02-28T00:00:00Z",
            "replacement",
            earlier_at,
            compared_at,
        ],
        "changes",
        before,
        [
            "occ.00001",
            new,
            "occ.00000",
            later_ingress,
            "occ.00002",
            replacement,
        ],
    ));
    let checked_tls = &changed["result"]["tls_changes"][0];
    assert_eq!(checked_tls["change"], "certificate_contents_changed");
    assert_eq!(
        checked_tls["earlier"]["evidence"]["certificates"][0]["not_after"],
        checked_tls["later"]["evidence"]["certificates"][1]["not_after"]
    );
    assert_eq!(
        checked_tls["earlier"]["evidence"]["certificates"][0]["window"],
        "within"
    );
    assert_eq!(
        checked_tls["later"]["evidence"]["certificates"][1]["window"],
        "within"
    );
    assert_eq!(
        changed["result"]["tls_certificate_matches"],
        json!([
            {"secret":{"earlier":1,"later":2},"identical":[{"earlier":2,"later":1},{"earlier":3,"later":3}]}
        ])
    );
    let rows = changes["changes"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (change, side, workload, secret) in [
        ("observed_earlier_only", "earlier", 0, 1),
        ("observed_later_only", "later", 1, 2),
    ] {
        let row = rows.iter().find(|row| row["change"] == change).unwrap();
        assert_eq!(row[side]["location"], "ingress_tls");
        assert_eq!(row[side]["availability"], "resolved");
        assert_eq!(row[side]["workload_occurrence"], workload);
        assert_eq!(row[side]["secret_occurrence"], secret);
    }
    let mut swapped = after;
    swapped.swap(1, 3);
    for refused in [
        compare(runs, "snapshot", before, swapped),
        compare(
            ["later", earlier_at, "earlier", later_at, compared_at],
            "changes",
            after,
            before,
        ),
    ] {
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
    let mut keep = cli();
    keep.args([
        "put-kubernetes-comparison",
        db,
        keys,
        domain,
        "attributed-pair",
    ]);
    assert_eq!(
        checked(feed(keep, &snapshot.stdout)),
        json!({"stored":true})
    );
    let bind = |run, first, second| {
        cli()
            .args([
                "bind-kubernetes-comparison-source",
                db,
                keys,
                domain,
                run,
                first,
                second,
            ])
            .output()
            .unwrap()
    };
    assert_eq!(
        bind("attributed-pair", "later", "earlier").status.code(),
        Some(1)
    );
    assert_eq!(
        checked(bind("attributed-pair", "earlier", "later")),
        json!({"schema_version":1,"bound":true})
    );

    fs::write(
        shared,
        serde_json::to_vec(&secret("updated-canary", "Opaque")).unwrap(),
    )
    .unwrap();
    let stale = compare(runs, "snapshot", before, after);
    assert_eq!(stale.status.code(), Some(1));
    assert!(stale.stdout.is_empty());
    let mut get = cli();
    get.args([
        "get-kubernetes-comparison",
        db,
        keys,
        domain,
        "attributed-pair",
    ]);
    let saved = feed(get, b"");
    assert_eq!(checked(saved.clone()), wire);
    assert_eq!(checked(reopen(&saved.stdout, &["changes"])), reply);

    let export = |run, first, second| {
        cli()
            .args([
                "export-kubernetes-comparison-source",
                db,
                keys,
                domain,
                run,
                first,
                second,
            ])
            .output()
            .unwrap()
    };
    let bound = checked(export("attributed-pair", "72", "41"));
    assert_eq!(bound["scan_runs"], json!([72, 41]));
    assert_eq!(bound["comparison"], wire);
    for (side, run) in [("earlier_scan", "earlier"), ("later_scan", "later")] {
        let scan = cli()
            .args(["snapshot", db, keys, domain, run])
            .output()
            .unwrap();
        assert_eq!(bound[side], checked(scan));
    }
    let mut unbound = wire;
    unbound["earlier"]["recorded_sources"]["capture"]["complete"] = json!(false);
    let mut store = cli();
    store.args([
        "put-kubernetes-comparison",
        db,
        keys,
        domain,
        "wrong-capture",
    ]);
    assert_eq!(
        checked(feed(store, &serde_json::to_vec(&unbound).unwrap())),
        json!({"stored":true})
    );
    for output in [
        export("wrong-capture", "72", "41"),
        export("attributed-pair", "72", "72"),
        bind("wrong-capture", "earlier", "later"),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn kube_comparison_replays_semantic_changes_without_positional_identity() {
    let binary = Path::new(env!("CARGO_BIN_EXE_dumbest-security"));
    let dir = binary
        .parent()
        .unwrap()
        .join(format!("ds-kube-pair-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    let before = scratch.0.join("earlier-canary");
    let after = scratch.0.join("later-canary");
    let later = include_bytes!("../../../fixtures/kubernetes-references-later-v1.yaml");
    fs::write(&before, FIXTURE).unwrap();
    fs::write(&after, later).unwrap();
    let report = checked(pair(&before, &after, &["changes"]).output().unwrap());
    assert_eq!(report["synthetic"], true);
    let changes = &report["result"];
    assert_eq!(changes["earlier_at"], AT);
    assert_eq!(changes["later_at"], LATER_AT);
    assert_eq!(changes["compared_at"], COMPARED_AT);
    assert_eq!(changes["matched_workloads"], 1);
    assert_eq!(
        changes["earlier_only_workloads"],
        json!([{"workload":2,"references":1}])
    );
    assert_eq!(
        changes["later_only_workloads"],
        json!([{"workload":1,"references":1}])
    );
    assert_eq!(changes["unchanged"], 2);
    let rows = changes["changes"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(
        rows.iter().filter(|row| row["change"] == "revised").count(),
        3
    );
    for (before_slot, after_slot, prior, next) in [
        (1, 2, "resolved", "key_not_declared"),
        (2, 1, "key_not_declared", "resolved"),
        (4, 3, "secret_not_supplied", "resolved"),
    ] {
        let row = rows
            .iter()
            .find(|row| row["earlier"]["slot"] == before_slot)
            .unwrap();
        assert_eq!(row["earlier"]["availability"], prior);
        assert_eq!(row["later"]["availability"], next);
        assert_eq!(row["later"]["slot"], after_slot);
        assert_eq!(row["earlier"]["workload"], 1);
        assert_eq!(row["later"]["workload"], 2);
    }
    let changed = rows.iter().find(|row| row["earlier"]["slot"] == 2).unwrap();
    assert_eq!(changed["earlier"]["optional"], true);
    assert_eq!(changed["later"]["optional"], false);
    assert!(rows
        .iter()
        .any(|row| row["change"] == "observed_earlier_only"
            && row["earlier"]["location"] == "secret_volume"));
    assert!(rows
        .iter()
        .any(|row| row["change"] == "observed_later_only"
            && row["later"]["location"] == "image_pull"));

    let snapshot = pair(&before, &after, &["snapshot"]).output().unwrap();
    let wire = checked(snapshot);
    let fixture: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/kubernetes-comparison-v1.json"
    ))
    .unwrap();
    assert_eq!(wire, fixture);
    let bytes = serde_json::to_vec(&wire).unwrap();
    assert_eq!(checked(reopen(&bytes, &["changes"])), report);
    assert_eq!(
        checked(reopen(&bytes, &["earlier", "references"]))["result"],
        read(&["references"], FIXTURE)
    );
    let impact = checked(reopen(&bytes, &["later", "impact", "asset.3"]));
    assert_eq!(impact["result"]["incomplete_source_coverage"], true);
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|node| node["id"] == "workload.2"));

    let mut attributed = wire.clone();
    attributed["schema_version"] = json!(4);
    for (side, date, sequence, ordinals) in
        [("earlier", AT, 11, [2, 4]), ("later", LATER_AT, 19, [7, 9])]
    {
        attributed[side]["schema_version"] = json!(4);
        attributed[side]["recorded_sources"] = json!({
            "capture":{"sequence":sequence,"completed_at":date,"complete":true,
                "profile_registry_version":5,"candidates":10},
            "ordinals":ordinals
        });
        attributed[side]["object_sources"] = json!({"secrets":[0,0,0],"workloads":[1,1]});
    }
    let report = checked(reopen(
        &serde_json::to_vec(&attributed).unwrap(),
        &["changes"],
    ));
    let revised = report["result"]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["change"] == "revised" && row["earlier"]["availability"] == "key_not_declared"
        })
        .unwrap();
    assert_eq!(revised["earlier"]["workload_occurrence"], 4);
    assert_eq!(revised["earlier"]["secret_occurrence"], 2);
    assert_eq!(revised["later"]["workload_occurrence"], 9);
    assert_eq!(revised["later"]["secret_occurrence"], 7);
    attributed["earlier"]["object_sources"]["secrets"] = json!([1, 0, 0]);
    let refused = reopen(&serde_json::to_vec(&attributed).unwrap(), &["changes"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());

    for (pointer, invalid) in [
        ("/compared_at", json!(AT)),
        ("/schema_version", json!(2)),
        ("/workloads/0/later", json!(1)),
        ("/workloads/0", json!([1, 2])),
        ("/scopes/0/scope/later", json!(0)),
        ("/scopes/0/secrets/0/keys/0/later", json!(999)),
        ("/earlier/secrets/0/keys", json!(65535)),
    ] {
        let mut malformed = wire.clone();
        *malformed.pointer_mut(pointer).unwrap() = invalid;
        let output = reopen(&serde_json::to_vec(&malformed).unwrap(), &["changes"]);
        assert_eq!(output.status.code(), Some(1), "{pointer}");
        assert!(output.stdout.is_empty());
    }
    let mut injected = wire.clone();
    injected["workloads"][0]["resource_name"] = json!("CANARY");
    let rejected = reopen(&serde_json::to_vec(&injected).unwrap(), &["changes"]);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    let mut duplicate = wire.clone();
    duplicate["scopes"][0]["secrets"][0]["keys"][1]["later"] =
        duplicate["scopes"][0]["secrets"][0]["keys"][0]["later"].clone();
    let rejected = reopen(&serde_json::to_vec(&duplicate).unwrap(), &["changes"]);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    let regular = File::create(scratch.0.join("regular-output")).unwrap();
    assert_eq!(
        pair(&before, &after, &["snapshot"])
            .stdout(regular)
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        pair(&before, &before, &["changes"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );

    let reorder = std::str::from_utf8(FIXTURE)
        .unwrap()
        .trim_end()
        .rsplit("\n---\n")
        .collect::<Vec<_>>()
        .join("\n---\n");
    fs::write(&after, reorder).unwrap();
    let unchanged =
        checked(pair(&before, &after, &["changes"]).output().unwrap())["result"].clone();
    assert_eq!(unchanged["matched_workloads"], 2);
    assert_eq!(unchanged["unchanged"], 7);
    assert_eq!(unchanged["changes"], json!([]));

    let mut padded = FIXTURE.to_vec();
    padded.resize(ds_discovery::kubernetes::MAX_INPUT, b' ');
    fs::write(&after, &padded).unwrap();
    assert_eq!(
        checked(pair(&before, &after, &["changes"]).output().unwrap())["result"]["unchanged"],
        7
    );
    padded.push(b' ');
    fs::write(&after, padded).unwrap();
    let rejected = pair(&before, &after, &["changes"]).output().unwrap();
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());

    let secret = json!({
        "kind":"Secret","apiVersion":"v1","metadata":{"name":"canary"},
        "stringData":{"key":"SYNTHETIC-CANARY"}
    });
    let pod = |optional: &[bool]| {
        json!({
            "kind":"Pod","apiVersion":"v1","metadata":{"name":"canary"},
            "spec":{"containers":[{
                "name":"main","envFrom":optional.iter().map(|&value|
                    json!({"secretRef":{"name":"canary","optional":value}})).collect::<Vec<_>>()
            }]}
        })
    };
    fs::write(
        &before,
        serde_json::to_vec(&pod(&[true, false, false])).unwrap(),
    )
    .unwrap();
    fs::write(
        &after,
        serde_json::to_vec(&json!({
            "apiVersion":"v1","kind":"List","items":[secret,pod(&[false, true])]
        }))
        .unwrap(),
    )
    .unwrap();
    let comparison = checked(pair(&before, &after, &["changes"]).output().unwrap());
    let rows = comparison["result"]["changes"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for optional in [false, true] {
        assert!(rows.iter().any(|row| row["change"] == "revised"
            && row["earlier"]["optional"] == optional
            && row["later"]["optional"] == optional
            && row["earlier"]["availability"] == "secret_not_supplied"
            && row["later"]["availability"] == "resolved"));
    }
    assert!(
        rows.iter()
            .any(|row| row["change"] == "observed_earlier_only"
                && row["earlier"]["optional"] == false)
    );
}

#[test]
fn kube_comparison_reopens_from_the_encrypted_catalog_and_its_copy() {
    let binary = Path::new(env!("CARGO_BIN_EXE_dumbest-security"));
    let dir = binary
        .parent()
        .unwrap()
        .join(format!("ds-kube-catalog-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Scratch(dir);
    let db = scratch.0.join("catalog");
    let keys = scratch.0.join("keys");
    let copy = scratch.0.join("copy");
    let copy_keys = scratch.0.join("copy-keys");
    for path in [&db, &keys, &copy, &copy_keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (db, keys, copy, copy_keys) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        copy.to_str().unwrap(),
        copy_keys.to_str().unwrap(),
    );
    for keys in [keys, copy_keys] {
        let out = cli().args(["init-key", keys]).output().unwrap();
        assert!(out.status.success() && out.stderr.is_empty());
    }
    let domain = "domain.synthetic";
    let run = "pair-1";
    let fixture = include_bytes!("../../../fixtures/kubernetes-comparison-v1.json");
    let before = scratch.0.join("earlier");
    let after = scratch.0.join("later");
    fs::write(&before, FIXTURE).unwrap();
    fs::write(
        &after,
        include_bytes!("../../../fixtures/kubernetes-references-later-v1.yaml"),
    )
    .unwrap();
    let live = pair(&before, &after, &["snapshot"]).output().unwrap();
    assert!(live.status.success());

    let put = || {
        let mut command = cli();
        command.args(["put-kubernetes-comparison", db, keys, domain, run]);
        command
    };
    let file = scratch.0.join("regular-input");
    fs::write(&file, fixture).unwrap();
    let out = put().stdin(File::open(&file).unwrap()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(fs::read_dir(db).unwrap().count(), 0);

    for wire in [live.stdout.as_slice(), fixture.as_slice()] {
        assert_eq!(checked(feed(put(), wire)), json!({"stored":true}));
    }
    let mut conflicting = serde_json::from_slice::<Value>(fixture).unwrap();
    conflicting["compared_at"] = json!("2026-03-04T00:00:00Z");
    assert_eq!(
        feed(put(), &serde_json::to_vec(&conflicting).unwrap())
            .status
            .code(),
        Some(1)
    );
    let list = ["list-kubernetes-comparisons", db, keys, domain];
    let page = checked(cli().args(list).output().unwrap());
    assert_eq!(
        page,
        json!({"schema_version":1,"next_after":null,"runs":[{
            "run":run,"earlier_at":AT,"later_at":LATER_AT,"compared_at":COMPARED_AT,
            "earlier_workloads":2,"later_workloads":2,"matched_workloads":1
        }]})
    );
    assert_eq!(
        checked(cli().args(list).arg(run).output().unwrap())["runs"],
        json!([])
    );
    let copied = checked(
        cli()
            .args(["copy", db, keys, domain, copy, copy_keys])
            .output()
            .unwrap(),
    );
    assert_eq!(copied["verified"], true);
    let changes = checked(pair(&before, &after, &["changes"]).output().unwrap());
    for (db, keys) in [(db, keys), (copy, copy_keys)] {
        let get = ["get-kubernetes-comparison", db, keys, domain, run];
        let output = cli().args(get).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, live.stdout);
        assert_eq!(checked(reopen(&output.stdout, &["changes"])), changes);
        let regular = scratch.0.join("regular-output");
        let output = cli()
            .args(get)
            .stdout(File::create(&regular).unwrap())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(fs::metadata(regular).unwrap().len(), 0);
    }
}
