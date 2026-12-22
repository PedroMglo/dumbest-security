use super::{accepted, broker_command, cli, submit, Bundle, Target, NAME, PORT};
use ds_domain::graph::timestamp;
use serde_json::{json, Value};
use std::{
    env, fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

const OBSERVED: &str = "2099-06-03T00:00:00Z";
const SCAN: &str = "104";
const REPORT: &str = "504";
const KEYBOX: &[u8] = include_bytes!("../../../../../fixtures/openpgp-rsa-binding-v4.kbx");

pub(super) fn prepare(binary: &Path, fixture: &Path) {
    let archive = fixture.join("openpgp-archive");
    let catalog = archive.join("catalog");
    let keys = archive.join("keys");
    for path in [&archive, &catalog, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [first, copy, empty] = [
        ("a-public-canary", KEYBOX),
        ("b-copy-canary", KEYBOX),
        ("c-empty-canary", &KEYBOX[..32]),
    ]
    .map(|(name, bytes)| {
        let path = archive.join(name);
        fs::write(&path, bytes).unwrap();
        path.into_os_string().into_string().unwrap()
    });
    let scope = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "pgp-capture",
    ];
    cli(binary, &["init-key", scope[1]], b"");
    cli(
        binary,
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &["--", &first, &copy, &empty],
        ]
        .concat(),
        b"",
    );
    let observed = timestamp(OBSERVED).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = serde_json::to_vec(&json!([
        {"workload":31,"occurrence":0,"observed_ns":observed,"valid_from_ns":observed},
        {"workload":33,"occurrence":1,"observed_ns":observed,"valid_from_ns":observed},
        {"workload":35,"occurrence":2,"observed_ns":observed,"valid_from_ns":observed},
    ]))
    .unwrap();
    let lineage = cli(
        binary,
        &[&["lineage-snapshot"][..], &scope].concat(),
        &declarations,
    );
    cli(binary, &[&["put-lineage"][..], &scope].concat(), &lineage);
    let paths = [
        "--",
        "occ.00000",
        &first,
        "occ.00001",
        &copy,
        "occ.00002",
        &empty,
    ];
    let observe = |mode: &[&str]| {
        cli(
            binary,
            &[
                &["observe-occurrence-openpgp"][..],
                &scope,
                &[OBSERVED],
                mode,
                &paths,
            ]
            .concat(),
            b"",
        )
    };
    for (name, bytes) in [
        ("openpgp-lineage", lineage),
        ("openpgp-source", observe(&["source", SCAN])),
        ("openpgp-local", observe(&["workload-report"])),
    ] {
        fs::write(fixture.join(name), bytes).unwrap();
    }
    fs::remove_dir_all(archive).unwrap();
}

pub(super) fn exercise(target: Target, bundle: &Bundle, binary: &Path) {
    let fixture = PathBuf::from(env::var_os("DS_PG_OCCURRENCE_FIXTURE").unwrap());
    let read = |name| fs::read(fixture.join(name)).unwrap();
    let broker = |operation, run, body: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some(run), NAME, PORT, Some(&bundle.0)),
            body,
        ))
    };
    broker("put-lineage", SCAN, &read("openpgp-lineage"));
    broker("put-openpgp-source", REPORT, &read("openpgp-source"));
    let receipt: Value =
        serde_json::from_slice(&broker("attach-workload-references", SCAN, b"")).unwrap();
    let request = serde_json::to_vec(&json!({
        "schema_version": 1, "references_through": receipt["sequence"]
    }))
    .unwrap();
    let reopened = broker("review-openpgp-workloads", REPORT, &request);
    let replayed: Value =
        serde_json::from_slice(&cli(binary, &["from-openpgp-workload-review"], &reopened)).unwrap();
    let mut local: Value = serde_json::from_slice(&read("openpgp-local")).unwrap();
    local["result"]["references_through"] = receipt["sequence"].clone();
    local["result"]["reference_coverage"]["receipt"] = receipt["sequence"].clone();
    assert_eq!(
        replayed["result"]["potential_workloads_by_key"],
        json!({"key.00":[31,33],"key.01":[31,33]})
    );
    assert_eq!(replayed, local);
    let empty: Value = serde_json::from_slice(&cli(
        binary,
        &["from-openpgp-workload-review", "workload", "35"],
        &reopened,
    ))
    .unwrap();
    assert_eq!(empty["result"]["files"][0]["entries"], json!([]));
}
