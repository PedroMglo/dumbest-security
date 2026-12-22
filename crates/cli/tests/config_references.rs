#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use serde_json::{json, Value};
use std::{
    fs::File,
    io::{ErrorKind, Write},
    process::{Command, Output, Stdio},
};

const FIXTURE: &[u8] = include_bytes!("../../../fixtures/config-references-v1.json");
const AT: &str = "2026-03-01T00:00:00Z";

fn command(query: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
    command
        .env_clear()
        .args(["synthetic-config-refs", AT])
        .args(query);
    command
}

fn query(args: &[&str], data: &[u8]) -> Output {
    let mut child = command(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(data) {
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn result(args: &[&str], data: &[u8]) -> Value {
    let out = query(args, data);
    assert!(out.status.success(), "{:?}", out.stderr);
    let text = std::str::from_utf8(&out.stdout).unwrap();
    assert!(!text.contains("SYNTHETIC_"));
    assert!(!text.contains("synthetic_app_password"));
    assert!(!text.contains("key.1"));
    let value: Value = serde_json::from_str(text).unwrap();
    assert_eq!(value["synthetic"], true);
    value["result"].clone()
}

#[test]
fn reports_scoped_references_and_adds_only_inferred_unique_edges() {
    let resolutions = result(&["references"], FIXTURE);
    assert_eq!(resolutions["literal_slots"], 1);
    assert_eq!(
        resolutions["unsupported_expressions"],
        json!(["request.1.4", "request.1.5"])
    );
    let requests = resolutions["requests"].as_array().unwrap();
    let resolved = |id: &str| {
        &requests
            .iter()
            .find(|request| request["request_id"] == id)
            .unwrap()["resolution"]
    };
    assert_eq!(requests.len(), 6);
    assert_eq!(
        resolved("request.1.1"),
        &json!({
            "status":"resolved", "consumer_id":"workload.1", "target_id":"asset.1",
            "relation":"REFERENCES", "confidence":"inferred", "evidence_truncated":false,
            "observation_ids":["observation.binding.1", "observation.config.1.1"]
        })
    );
    assert_eq!(
        resolved("request.1.2"),
        &json!({
            "status":"ambiguous", "candidate_ids":["asset.3", "asset.4"],
            "distinct_targets":2, "truncated":false
        })
    );
    assert_eq!(resolved("request.2.1")["target_id"], "asset.2");
    for id in ["request.1.3", "request.1.7", "request.3.1"] {
        assert_eq!(resolved(id)["status"], "unresolved");
    }
    let impact = result(&["impact", "asset.1"], FIXTURE);
    assert_eq!(impact["incomplete_source_coverage"], true);
    let reached = impact["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|node| node["id"] == "workload.1" && node["confirmed_path_found"] == false));
    assert!(!reached
        .iter()
        .any(|node| matches!(node["id"].as_str(), Some("workload.2" | "workload.3"))));
    assert_eq!(impact["links"].as_array().unwrap().len(), 1);
    assert_eq!(impact["links"][0]["relationship_id"], "ref.request.1.1");
    for asset in ["asset.3", "asset.4"] {
        assert_eq!(result(&["impact", asset], FIXTURE)["links"], json!([]));
    }
}

#[test]
fn bounds_ambiguity_and_rejects_malformed_or_unsealed_input() {
    let bindings: Vec<_> = (1..=17)
        .map(|target| json!({"scope":1,"target":target,"name":"SYNTHETIC_KEY"}))
        .collect();
    let data = json!({
        "schema_version":1, "targets": vec!["other"; 17], "bindings": bindings,
        "workloads":[{"scope":1,"values":["${SYNTHETIC_KEY}"]}]
    });
    let review = result(&["references"], &serde_json::to_vec(&data).unwrap());
    let resolution = &review["requests"][0]["resolution"];
    assert_eq!(resolution["status"], "ambiguous");
    assert_eq!(resolution["distinct_targets"], 17);
    assert_eq!(resolution["truncated"], true);
    assert_eq!(resolution["candidate_ids"].as_array().unwrap().len(), 16);

    let mut invalid = Vec::new();
    for (pointer, value) in [
        ("/schema_version", json!(2)),
        ("/bindings/0/target", json!(18)),
        ("/bindings/0/scope", json!(0)),
        ("/bindings/0/name", json!("SYNTHETIC/CANARY")),
        ("/bindings/0", json!([1, 1, "SYNTHETIC_KEY"])),
        ("/workloads/0", json!([1, ["${SYNTHETIC_KEY}"]])),
        (
            "/workloads/0",
            json!({"scope":1,"values":[],"value":"SYNTHETIC_CANARY"}),
        ),
        ("/workloads/0/values", json!(vec![""; 257])),
        ("/workloads/0/values/0", json!("x".repeat(513))),
    ] {
        let mut bad = data.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        invalid.push(serde_json::to_vec(&bad).unwrap());
    }
    invalid.extend([
        b"[1,[],[],[]]".to_vec(),
        br#"{"schema_version":1,"schema_version":1,"targets":[],"bindings":[],"workloads":[]}"#
            .to_vec(),
        vec![b' '; 64 * 1024 + 1],
        FIXTURE[..FIXTURE.len() / 2].to_vec(),
    ]);
    for bytes in invalid {
        let refused = query(&["references"], &bytes);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(refused.stderr, b"{\"error\":\"query_failed\"}\n");
    }

    let file = File::open(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/config-references-v1.json"
    ))
    .unwrap();
    let refused = command(&["references"]).stdin(file).output().unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
}
