use super::{cli, Fixture};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

fn pipe(args: &[&str], input: &Value) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(input).unwrap())
    {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn accepted(output: Output) -> Value {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let body = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!body.contains("CANARY") && !body.contains("path_hex"));
    serde_json::from_str(body).unwrap()
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"{\"error\":\"query_failed\"}\n");
}

#[test]
fn capture_lineage_replays_workload_cutoffs_and_temporal_queries() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let source = fixture.0.join("CANARY-file");
    fs::write(&source, b"synthetic fixture").unwrap();
    let scope = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "capture-CANARY",
    ];
    let scan = |scope: &[&str]| {
        let output = cli(&[
            &["scan", "--summary", "--save"][..],
            scope,
            &["--", source.to_str().unwrap()],
        ]
        .concat());
        assert!(output.status.success(), "{output:?}");
    };
    scan(&scope);
    let capture = |scope: &[&str], request: &Value| {
        pipe(
            &[&["capture-lineage-snapshot"][..], scope].concat(),
            request,
        )
    };
    let latest = json!({"schema_version":1});
    let at = |through| json!({"schema_version":1,"references_through":through});
    let receipts = |request: &Value| {
        pipe(
            &["workload-receipt-page", scope[0], scope[1], scope[2]],
            request,
        )
    };
    assert_eq!(accepted(receipts(&latest))["receipts"], json!([]));
    let before = accepted(capture(&scope, &latest));
    assert_eq!(before["references"], json!([]));
    assert!(before["references_receipt"].is_null());
    assert_eq!(before["scan"]["profiles"], json!(["unprofiled-file"]));

    let [start, middle, end] = [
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
    let references = json!([
        {"workload":7,"occurrence":0,"observed_ns":ns(start),"valid_from_ns":ns(start),"valid_to_ns":ns(end)},
        {"workload":9,"occurrence":0,"observed_ns":ns(end),"valid_from_ns":ns(middle)},
        {"workload":12,"occurrence":0,"observed_ns":ns(start),"valid_from_ns":ns(middle),"valid_to_ns":ns(end)}
    ]);
    let lineage = |scope: &[&str]| {
        accepted(pipe(
            &[&["lineage-snapshot"][..], scope].concat(),
            &references,
        ))
    };
    let store = |command, scope: &[&str], record: &Value| {
        accepted(pipe(&[&[command][..], scope].concat(), record))
    };
    let record = lineage(&scope);
    assert_eq!(
        store("put-lineage", &scope, &record),
        json!({"stored":true})
    );
    let put = "put-lineage-with-receipt";
    assert_eq!(
        store(put, &scope, &record),
        json!({"stored":true,"sequence":1})
    );
    let current = accepted(capture(&scope, &latest));
    assert_eq!(current["references_through"], 1);
    assert_eq!(current["references_receipt"], 1);
    assert_eq!(current["references"], references);
    let first_page = accepted(receipts(&latest));
    assert_eq!(first_page["through"], 1);
    assert_eq!(first_page["receipts"][0]["capture"], 1);
    assert_eq!(first_page["receipts"][0]["references"], 3);
    assert_eq!(
        accepted(pipe(&["from-workload-receipt-page"], &first_page))["result"],
        first_page
    );
    assert_eq!(accepted(capture(&scope, &at(0))), before);
    refused(capture(&scope, &at(2)));
    refused(capture(&scope, &at(-1)));
    refused(capture(
        &scope,
        &json!({"schema_version":1,"path":"CANARY"}),
    ));

    let other = [scope[0], scope[1], scope[2], "other"];
    scan(&other);
    let record = lineage(&other);
    for _ in 0..2 {
        assert_eq!(
            store(put, &other, &record),
            json!({"stored":true,"sequence":2})
        );
    }
    let mut conflicting = record;
    conflicting["references"][0]["workload"] = json!(30);
    refused(pipe(&[&[put][..], &other].concat(), &conflicting));
    assert_eq!(accepted(capture(&other, &latest))["references"], references);
    assert_eq!(accepted(capture(&scope, &latest))["references_through"], 2);
    assert_eq!(accepted(receipts(&latest))["receipts"][1]["sequence"], 2);
    assert_eq!(
        accepted(receipts(&json!({"schema_version":1,"through":1}))),
        first_page
    );
    refused(receipts(&json!({"schema_version":1,"after":1})));
    assert_eq!(accepted(capture(&scope, &at(1))), current);
    let replay = "from-capture-lineage-snapshot";
    let context = accepted(pipe(&[replay, "source"], &current));
    assert_eq!(
        context["result"]["reference_coverage"],
        json!({"receipt":1,"declared":3})
    );
    let timeline = |value, known| {
        accepted(pipe(
            &[
                replay,
                "timeline",
                "occ.00000",
                start,
                end,
                "--known-at",
                known,
            ],
            value,
        ))
    };
    let history = timeline(&current, end);
    let items = history["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    for (workload, transition) in [(7, "ended"), (9, "began"), (12, "transient")] {
        assert!(items.iter().any(|item| item["transition"] == transition
            && item["assertion"]["from_id"] == format!("workload.{workload}")));
    }
    assert_eq!(timeline(&current, start)["result"]["total"], 2);
    assert_eq!(timeline(&before, end)["result"]["total"], 0);
    let diff = accepted(pipe(
        &[replay, "impact-diff", "occ.00000", start, end],
        &current,
    ));
    assert_eq!(diff["result"]["gained"], json!(["workload.9"]));
    assert_eq!(diff["result"]["lost"], json!(["workload.7"]));
    for invalid in [
        ("references_receipt", json!(2)),
        ("references_receipt", Value::Null),
        ("scan", json!({"path":"CANARY"})),
    ] {
        let mut modified = current.clone();
        modified[invalid.0] = invalid.1;
        refused(pipe(&[replay], &modified));
    }
    let mut modified = current.clone();
    modified["references"][0]["occurrence"] = json!(1);
    refused(pipe(&[replay], &modified));
    let mut modified = current;
    modified["references"].as_array_mut().unwrap().swap(0, 1);
    refused(pipe(&[replay], &modified));
}

#[test]
fn compares_explicit_capture_positions_at_one_reference_cutoff() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let [db_path, earlier, later] = ["catalog", "old", "new"].map(|name| fixture.0.join(name));
    for path in [&db_path, &earlier, &later] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    for (root, files) in [
        (&earlier, &["a-CANARY.env", "b-CANARY.pub"][..]),
        (&later, &["a-CANARY", "b-CANARY.env", "c-CANARY.pub"][..]),
    ] {
        for file in files {
            fs::write(root.join(file), "synthetic fixture").unwrap();
        }
    }
    let [db, keys] = [&db_path, &keys_path].map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    for (run, path) in [("before-CANARY", earlier), ("after-CANARY", later)] {
        accepted(cli(&[
            &["scan", "--summary", "--save"][..],
            &scope,
            &[run, "--", path.to_str().unwrap()],
        ]
        .concat()));
    }
    let date = |day| format!("2099-06-0{day}T00:00:00Z");
    let ns = |day| {
        ds_domain::graph::timestamp(&date(day))
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let attach = |run, declarations: Value| {
        let args = [&scope[..], &[run]].concat();
        let lineage = accepted(pipe(
            &[&["lineage-snapshot"][..], &args].concat(),
            &declarations,
        ));
        accepted(pipe(
            &[&["put-lineage-with-receipt"][..], &args].concat(),
            &lineage,
        ))
    };
    assert_eq!(
        attach(
            "before-CANARY",
            json!([
                {"workload":7,"occurrence":0,"observed_ns":ns(2),"valid_from_ns":ns(2)},
                {"workload":8,"occurrence":0,"observed_ns":ns(2),"valid_from_ns":ns(2)},
                {"workload":10,"occurrence":1,"observed_ns":ns(5),"valid_from_ns":ns(2)}
            ])
        )["sequence"],
        1
    );
    let compare = [&["compare-capture-lineage"][..], &scope].concat();
    let replay = "from-capture-lineage-comparison";
    let initial = json!({
        "schema_version":1,
        "earlier":{"run":"before-CANARY","as_of":date(3)},
        "later":{"run":"after-CANARY","as_of":date(4)},
        "references_through":1,
        "files":[{"earlier":1,"later":2},{"earlier":0,"later":1}],
        "alignment":{"workloads":[]}
    });
    let before = accepted(pipe(&compare, &initial));
    assert_eq!(
        before["later"]["references"]["summary"]["receipt"],
        Value::Null
    );
    let save = |id, request: &Value| {
        pipe(
            &[&["save-capture-lineage-comparison"][..], &scope, &[id]].concat(),
            request,
        )
    };
    let get = |id| cli(&[&["get-capture-lineage-comparison"][..], &scope, &[id]].concat());
    let mut unpinned = initial.clone();
    unpinned["references_through"] = Value::Null;
    let archive = "review-00";
    assert_eq!(
        accepted(save(archive, &unpinned)),
        json!({"stored":true,"references_through":1})
    );
    assert_eq!(
        attach(
            "after-CANARY",
            json!([
                {"workload":19,"occurrence":1,"observed_ns":ns(2),"valid_from_ns":ns(2),"valid_to_ns":ns(4)},
                {"workload":8,"occurrence":1,"observed_ns":ns(2),"valid_from_ns":ns(2)},
                {"workload":21,"occurrence":1,"observed_ns":ns(2),"valid_from_ns":ns(5)},
                {"workload":22,"occurrence":0,"observed_ns":ns(2),"valid_from_ns":ns(2)}
            ])
        )["sequence"],
        2
    );
    assert_eq!(accepted(pipe(&compare, &initial)), before);
    assert_eq!(accepted(get(archive)), before);
    assert_eq!(
        accepted(save(archive, &unpinned)),
        json!({"stored":true,"references_through":1})
    );
    let mut request = initial.clone();
    request["references_through"] = json!(2);
    request["alignment"]["workloads"] = json!([{"earlier":7,"later":19}]);
    refused(save(archive, &request));
    assert_eq!(accepted(get(archive)), before);
    for id in ["review-01", "review-02", "review-03", "review-04"] {
        assert_eq!(accepted(save(id, &initial))["references_through"], 1);
    }
    let list = [&["list-capture-lineage-comparisons"][..], &scope].concat();
    let page = accepted(cli(&list));
    assert_eq!(page["runs"].as_array().unwrap().len(), 4);
    assert_eq!(page["runs"][0]["run"], archive);
    assert_eq!(page["runs"][0]["paired_files"], 2);
    assert_eq!(page["runs"][0]["references_through"], 1);
    let cursor = page["next_after"].as_str().unwrap();
    assert_eq!(cursor, "review-03");
    let last = accepted(cli(&[&list[..], &[cursor]].concat()));
    assert_eq!(last["runs"][0]["run"], "review-04");
    assert!(last["next_after"].is_null());
    let snapshot = accepted(pipe(&compare, &request));
    let report = accepted(pipe(&[replay, "report"], &snapshot));
    let report = &report["result"];
    assert_eq!(report["references_through"], 2);
    assert_eq!(report["confidence"], "declared");
    assert_eq!(report["files"][0]["earlier"]["ordinal"], 0);
    assert_eq!(report["files"][0]["later"]["ordinal"], 1);
    assert_eq!(
        report["files"][0]["paired"][0]["earlier"]["state"],
        "active"
    );
    assert_eq!(report["files"][0]["paired"][0]["later"]["state"], "ended");
    assert_eq!(
        report["files"][0]["unpaired_earlier"][0]["declaration"]["workload"],
        8
    );
    assert_eq!(
        report["files"][0]["unpaired_later"][0]["declaration"]["workload"],
        8
    );
    assert_eq!(
        report["files"][0]["unpaired_later"][1]["state"],
        "not_yet_effective"
    );
    assert_eq!(report["files"][1]["unpaired_earlier"], json!([]));
    assert_eq!(report["files"][1]["unpaired_later"], json!([]));
    for (file, expected) in [
        (
            "earlier.occ.00000",
            vec!["earlier.workload.7", "earlier.workload.8"],
        ),
        ("later.occ.00001", vec!["later.workload.8"]),
    ] {
        let reply = accepted(pipe(&[replay, "impact", file], &snapshot));
        let workloads: Vec<_> = reply["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| {
                let id = row["id"].as_str().unwrap();
                if id.contains(".workload.") {
                    assert_eq!(row["confirmed_path_found"], false);
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(workloads, expected);
    }
    for (field, invalid) in [
        (
            "files",
            json!([{"earlier":0,"later":1},{"earlier":1,"later":1}]),
        ),
        ("files", json!([{"earlier":0,"later":3}])),
        (
            "alignment",
            json!({"workloads":[{"earlier":10,"later":19}]}),
        ),
        ("references_through", json!(3)),
        ("earlier", json!({"run":"after-CANARY","as_of":date(3)})),
    ] {
        let mut bad = request.clone();
        bad[field] = invalid;
        refused(pipe(&compare, &bad));
    }
    let mut bad = snapshot.clone();
    bad["later"]["positions"][0]["path"] = json!("CANARY");
    refused(pipe(&[replay], &bad));
    let mut bad = snapshot;
    bad["later"]["references"]["summary"]["receipt"] = json!(1);
    refused(pipe(&[replay], &bad));
}
