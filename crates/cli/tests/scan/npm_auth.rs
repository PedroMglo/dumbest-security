use super::{cli, Fixture};
use ds_domain::{formats::occurrence_review::capture_impact::Snapshot, graph::timestamp};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

#[test]
fn npm_registry_auth_replays_verified_impact_for_extensionless_files() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for path in [&db, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let sources = [
        (
            "a-CANARY",
            "//packages-CANARY.invalid/team/:_authToken=CANARY-token\n",
        ),
        (
            "b-CANARY",
            "//packages-CANARY.invalid/:_authToken=${CANARY_TOKEN?}\n",
        ),
        (
            "c-CANARY",
            "# //packages-CANARY.invalid/:_authToken=CANARY-comment\nname=fixture\n",
        ),
    ]
    .map(|(name, data)| {
        let path = source.join(name);
        fs::write(&path, data).unwrap();
        path
    });
    let [literal, reference, comment] = sources.each_ref().map(|path| path.to_str().unwrap());
    let [db, keys, source] = [&db, &keys, &source].map(|path| path.to_str().unwrap());
    let capture = [db, keys, "domain.synthetic", "capture"];
    let accepted = |output: Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let rendered = std::str::from_utf8(&output.stdout).unwrap();
        assert!(!rendered.contains("CANARY") && !rendered.contains("path_hex"));
        output.stdout
    };
    let pipe = |args: &[&str], input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        accepted(child.wait_with_output().unwrap())
    };
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &capture,
        &[source],
    ]
    .concat()));
    let observed = "2099-06-02T00:00:00Z";
    accepted(cli(&[
        &["observe-occurrence-formats"][..],
        &capture,
        &[
            observed,
            "--",
            "occ.00000",
            "inline",
            literal,
            "occ.00001",
            "reference",
            reference,
            "occ.00002",
            "comment",
            comment,
        ],
    ]
    .concat()));
    let at = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = [(31, 0), (32, 1), (33, 2)].map(|(workload, occurrence)| {
        json!({"workload":workload,"occurrence":occurrence,"observed_ns":at,"valid_from_ns":at})
    });
    let lineage = pipe(
        &[&["lineage-snapshot"][..], &capture].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    );
    pipe(&[&["put-lineage"][..], &capture].concat(), &lineage);

    let impact = |label, options: &[&str]| {
        accepted(cli(&[
            &["capture-format-impact"][..],
            &capture,
            &[label, "--as-of", "2099-06-03T00:00:00Z"],
            options,
        ]
        .concat()))
    };
    let matched_workloads = |label| {
        let report: Value = serde_json::from_slice(&impact(label, &[])).unwrap();
        report["result"]["workloads"].clone()
    };
    assert_eq!(matched_workloads("npm-registry-auth"), json!([31, 32]));
    assert_eq!(matched_workloads("credential-value-literal"), json!([31]));
    assert_eq!(matched_workloads("credential-value-reference"), json!([32]));
    let direct = impact("npm-registry-auth", &[]);
    let snapshot = impact("npm-registry-auth", &["--snapshot"]);
    assert!(Snapshot::decode(&snapshot).is_some());
    fs::write(literal, b"changed synthetic file").unwrap();
    assert_eq!(impact("npm-registry-auth", &[]), direct);
    assert_eq!(pipe(&["from-capture-format-impact"], &snapshot), direct);
}
