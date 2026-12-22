use super::{accepted, broker_command, cli, submit, Bundle, Target, NAME, PORT};
use ds_domain::graph::timestamp;
use serde_json::{json, Value};
use std::{
    env, fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

const OBSERVED: &str = "2099-06-03T00:00:00Z";
const SCAN: &str = "107";
const REPORT: &str = "507";
const REQUEST: &[u8] = br#"{"schema_version":1}"#;

pub(super) fn prepare(binary: &Path, fixture: &Path) {
    let archive = fixture.join("ssh-archive");
    let catalog = archive.join("catalog");
    let keys = archive.join("keys");
    for path in [&archive, &catalog, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let path = archive.join("known-hosts-canary");
    fs::write(
        &path,
        include_bytes!("../../../../../fixtures/ssh-known-hosts-v1.txt"),
    )
    .unwrap();
    let path = path.to_str().unwrap();
    let dirs = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let scope = [&dirs[..], &["ssh-scan"]].concat();
    let report = [&dirs[..], &["ssh-report"]].concat();
    cli(binary, &["init-key", dirs[1]], b"");
    cli(
        binary,
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &["--", path],
        ]
        .concat(),
        b"",
    );
    let inventory = cli(
        binary,
        &[
            &["observe-occurrence-ssh"][..],
            &scope,
            &[OBSERVED, "known-hosts", "snapshot", "--", "occ.00000", path],
        ]
        .concat(),
        b"",
    );
    cli(binary, &[&["put-ssh"][..], &report].concat(), &inventory);
    let observed = timestamp(OBSERVED).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = serde_json::to_vec(&json!([
        {"workload":37,"occurrence":0,"observed_ns":observed,"valid_from_ns":observed}
    ]))
    .unwrap();
    let lineage = cli(
        binary,
        &[&["lineage-snapshot"][..], &scope].concat(),
        &declarations,
    );
    cli(binary, &[&["put-lineage"][..], &scope].concat(), &lineage);
    let source = cli(
        binary,
        &[&["export-ssh-source"][..], &report, &[SCAN]].concat(),
        b"",
    );
    let local = cli(
        binary,
        &[&["review-ssh-workloads"][..], &report].concat(),
        REQUEST,
    );
    for (name, bytes) in [
        ("ssh-lineage", lineage),
        ("ssh-source", source),
        ("ssh-review", local),
    ] {
        fs::write(fixture.join(name), bytes).unwrap();
    }
}

pub(super) fn exercise(target: Target, bundle: &Bundle, binary: &Path) {
    let dir = PathBuf::from(env::var_os("DS_PG_OCCURRENCE_FIXTURE").unwrap());
    let read = |name| fs::read(dir.join(name)).unwrap();
    let broker = |operation, run, body: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some(run), NAME, PORT, Some(&bundle.0)),
            body,
        ))
    };
    broker("put-lineage", SCAN, &read("ssh-lineage"));
    broker("put-ssh-source", REPORT, &read("ssh-source"));
    let receipt: Value =
        serde_json::from_slice(&broker("attach-workload-references", SCAN, b"")).unwrap();
    let snapshot = broker("review-ssh-workloads", REPORT, REQUEST);
    let report: Value =
        serde_json::from_slice(&cli(binary, &["from-ssh-workload-review"], &snapshot)).unwrap();
    assert_eq!(
        report["result"]["potential_workloads_by_key"],
        json!({"key.00":[37]})
    );
    assert_eq!(
        report["result"]["files"][0]["entries"][2]["host_role"],
        "revoked"
    );
    let mut local: Value = serde_json::from_slice(&read("ssh-review")).unwrap();
    local["result"]["references_through"] = receipt["sequence"].clone();
    local["result"]["reference_coverage"]["receipt"] = receipt["sequence"].clone();
    assert_eq!(report, local);
}
