use super::{cli, Fixture};
use ds_domain::{
    graph::timestamp,
    ssh::workloads::{transfer::Source, Review},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

#[test]
fn ssh_workload_review_replays_archived_file_and_line_evidence() {
    let pipe = |args: &[&str], bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        child.wait_with_output().unwrap()
    };
    let accepted = |output: Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let text = std::str::from_utf8(&output.stdout).unwrap();
        for forbidden in ["CANARY", "AAAAC3Nza", ".invalid", "AAAAAA=", "path_hex"] {
            assert!(!text.contains(forbidden));
        }
        output.stdout
    };
    let refused = |output: Output| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let first = root.join("a-CANARY");
    let second = root.join("b-CANARY");
    let lines: Vec<_> = include_str!("../../../../fixtures/ssh-known-hosts-v1.txt")
        .lines()
        .collect();
    fs::write(&first, [lines[0], lines[1], lines[3]].join("\n")).unwrap();
    fs::write(&second, lines[2]).unwrap();
    fs::write(root.join("c-unselected-CANARY"), b"unselected fixture").unwrap();
    let [db, keys, root, first, second] =
        [&db, &keys, &root, &first, &second].map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let saved = [db, keys, "domain.synthetic", "scope"];
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &saved,
        &["--", root],
    ]
    .concat()));
    let observed = "2099-06-02T00:00:00Z";
    let later = "2099-06-03T00:00:00Z";
    let inventory = accepted(pipe(
        &[
            &["observe-occurrence-ssh"][..],
            &saved,
            &[
                observed,
                "known-hosts",
                "snapshot",
                "--",
                "occ.00000",
                first,
                "occ.00001",
                second,
            ],
        ]
        .concat(),
        b"",
    ));
    let store =
        |run, bytes: &[u8]| accepted(pipe(&[&["put-ssh"][..], &domain, &[run]].concat(), bytes));
    store("keys", &inventory);
    let local = |run, opts: &[&str], request: Value| {
        pipe(
            &[&["review-ssh-workloads"][..], &domain, &[run], opts].concat(),
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let plain = json!({"schema_version":1});
    let archived_empty = accepted(local("keys", &["--snapshot"], plain.clone()));
    let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = [
        json!({"workload":5,"occurrence":0,"observed_ns":ns(observed),"valid_from_ns":ns(observed),"valid_to_ns":ns(later)}),
        json!({"workload":5,"occurrence":1,"observed_ns":ns(observed),"valid_from_ns":ns(observed)}),
        json!({"workload":7,"occurrence":1,"observed_ns":ns(later),"valid_from_ns":ns(observed)}),
        json!({"workload":9,"occurrence":2,"observed_ns":ns(observed),"valid_from_ns":ns(observed)}),
    ];
    let lineage = accepted(pipe(
        &[&["lineage-snapshot"][..], &saved].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    ));
    accepted(pipe(&[&["put-lineage"][..], &saved].concat(), &lineage));

    let snapshot = accepted(local("keys", &["--snapshot"], plain.clone()));
    assert!(Review::decode(&snapshot).unwrap().key_graph().is_some());
    let original = accepted(local("keys", &[], plain.clone()));
    let decoded: Value = serde_json::from_slice(&original).unwrap();
    let report = &decoded["result"];
    assert_eq!(
        report["reference_coverage"],
        json!({"receipt":1,"declared":4})
    );
    assert_eq!(report["files"][0]["entries"][1]["host_role"], "revoked");
    assert_eq!(
        report["files"][0]["entries"][1]["recorded_position"]["line"],
        3
    );
    assert_eq!(
        report["files"][1]["entries"][0]["host_role"],
        "cert_authority"
    );
    assert_eq!(report["files"][1]["declared_after_known_at"], 1);
    assert_eq!(report["potential_workloads_by_key"], json!({"key.00":[5]}));
    assert_eq!(report["key_usage_unverified"], true);
    let current: Value = serde_json::from_slice(&accepted(local(
        "keys",
        &[],
        json!({"schema_version":1,"effective_at":later,"known_at":later}),
    )))
    .unwrap();
    assert_eq!(
        current["result"]["potential_workloads_by_key"],
        json!({"key.00":[5,7]})
    );
    assert_eq!(current["result"]["files"][0]["declarations"]["ended"], 1);
    assert_eq!(
        accepted(local(
            "keys",
            &["--snapshot"],
            json!({"schema_version":1,"references_through":0})
        )),
        archived_empty
    );
    refused(local(
        "keys",
        &[],
        json!({"schema_version":1,"known_at":"2099-06-01T00:00:00Z"}),
    ));
    refused(local(
        "keys",
        &[],
        json!({"schema_version":1,"effective_at":"2000-01-01T00:00:00Z"}),
    ));
    refused(local(
        "keys",
        &[],
        json!({"schema_version":1,"references_through":2}),
    ));
    refused(local(
        "keys",
        &[],
        json!({"schema_version":1,"path":"CANARY"}),
    ));

    let mut invalid: Value = serde_json::from_slice(&inventory).unwrap();
    invalid["recorded_sources"]["capture"]["sequence"] = json!(999);
    store("other-source", &serde_json::to_vec(&invalid).unwrap());
    refused(local("other-source", &[], plain.clone()));
    let mut invalid: Value = serde_json::from_slice(&snapshot).unwrap();
    invalid["references"]["items"][0]["occurrence"] = json!(2);
    refused(pipe(
        &["from-ssh-workload-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));

    fs::write(first, b"changed synthetic file").unwrap();
    assert_eq!(accepted(local("keys", &[], plain)), original);
    assert_eq!(
        accepted(pipe(&["from-ssh-workload-review"], &snapshot)),
        original
    );
    let exported = accepted(pipe(
        &[&["export-ssh-source"][..], &domain, &["keys", "41"]].concat(),
        b"",
    ));
    let source = Source::decode(&exported).unwrap();
    assert_eq!(source.scan_run(), 41);
    assert_eq!(
        source.inventory().encode().unwrap(),
        inventory.strip_suffix(b"\n").unwrap()
    );
}
