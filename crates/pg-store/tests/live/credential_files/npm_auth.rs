use super::{
    accepted, broker_command, cli, fs, submit, Bundle, DirBuilderExt, Path, Target, NAME, PORT,
};
use ds_domain::{
    formats::lineage::{npm_workloads::Review, transfer::Source, FormatLineage},
    graph::timestamp,
};
use serde_json::{json, Value};

const CAPTURE: &str = "106";
const FILE_SCAN: &str = "108";
const OBSERVED: &str = "2099-06-02T00:00:00Z";
const EFFECTIVE: &str = "2099-06-03T00:00:00Z";
const LABEL: &str = "npm-registry-auth";

pub(super) fn prepare(binary: &Path, fixture: &Path) {
    let archive = fixture.join("npm-archive");
    let db = archive.join("catalog");
    let keys = archive.join("keys");
    let source = archive.join("auth-canary");
    let cert = archive.join("certificate-canary");
    let key = archive.join("key-canary");
    for path in [&archive, &db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    fs::write(
        &source,
        b"//packages-canary.invalid/team/:_authToken=${NPM_TOKEN_CANARY?}\n\
          //packages-canary.invalid/team/:certfile=certificate-canary\n\
          //packages-canary.invalid/team/:keyfile=key-canary\n",
    )
    .unwrap();
    fs::write(&cert, b"-----BEGIN CERTIFICATE-----\nCANARY\n").unwrap();
    fs::write(&key, b"-----BEGIN PRIVATE KEY-----\nCANARY\n").unwrap();
    let [db, keys, source, cert, key] =
        [&db, &keys, &source, &cert, &key].map(|path| path.to_str().unwrap());
    let capture = [db, keys, "domain.synthetic", "npm-capture"];
    let command = |prefix: &[&str], suffix: &[&str], input| {
        cli(binary, &[prefix, &capture, suffix].concat(), input)
    };
    cli(binary, &["init-key", keys], b"");
    command(
        &["scan", "--summary", "--record-move-evidence", "--save"],
        &[source],
        b"",
    );
    command(
        &["observe-occurrence-formats"],
        &[OBSERVED, "--", "occ.00000", "npm-evidence", source],
        b"",
    );
    let at = timestamp(OBSERVED).unwrap().timestamp_nanos_opt().unwrap();
    let references = serde_json::to_vec(&json!([
        {"workload":43,"occurrence":0,"observed_ns":at,"valid_from_ns":at}
    ]))
    .unwrap();
    let lineage = command(&["lineage-snapshot"], &[], &references);
    command(&["put-lineage"], &[], &lineage);
    let observations = command(&["export-occurrence-formats"], &["--", "occ.00000"], b"");
    let local = command(
        &["capture-format-impact"],
        &[LABEL, "--as-of", EFFECTIVE],
        b"",
    );
    let file_capture = [db, keys, "domain.synthetic", "npm-file-capture"];
    cli(
        binary,
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &file_capture,
            &["--", source, cert, key],
        ]
        .concat(),
        b"",
    );
    let files = cli(
        binary,
        &[
            &["observe-occurrence-npm-lineage"][..],
            &file_capture,
            &[
                OBSERVED,
                "--base",
                archive.to_str().unwrap(),
                "--",
                "occ.00000",
                source,
                "occ.00001",
                cert,
                "occ.00002",
                key,
            ],
        ]
        .concat(),
        b"",
    );
    let format = cli(binary, &["from-format-lineage", "snapshot"], &files);
    let report = [db, keys, "domain.synthetic", "npm-file-report"];
    cli(binary, &[&["put-format"][..], &report].concat(), &format);
    cli(
        binary,
        &[&["put-format-lineage"][..], &report].concat(),
        &files,
    );
    let source = cli(
        binary,
        &[&["export-format-lineage-source"][..], &report, &[FILE_SCAN]].concat(),
        b"",
    );
    let file_references = serde_json::to_vec(&json!([
        {"workload":81,"occurrence":0,"observed_ns":at,"valid_from_ns":at},
        {"workload":82,"occurrence":2,"observed_ns":at,"valid_from_ns":at}
    ]))
    .unwrap();
    let scan_lineage = cli(
        binary,
        &[&["lineage-snapshot"][..], &file_capture].concat(),
        &file_references,
    );
    cli(
        binary,
        &[&["put-lineage"][..], &file_capture].concat(),
        &scan_lineage,
    );
    let local_review = cli(
        binary,
        &[&["review-npm-workloads"][..], &report].concat(),
        br#"{"schema_version":1}"#,
    );
    for (name, bytes) in [
        ("npm-lineage", lineage),
        ("npm-formats", observations),
        ("npm-local", local),
        ("npm-file-source", source),
        ("npm-file-scan-lineage", scan_lineage),
        ("npm-file-workload-review", local_review),
    ] {
        fs::write(fixture.join(name), bytes).unwrap();
    }
    fs::remove_dir_all(archive).unwrap();
}

pub(super) fn exercise(target: Target, bundle: &Bundle, binary: &Path, fixture: &Path) {
    let read = |name| fs::read(fixture.join(name)).unwrap();
    let broker_at = |operation, run, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some(run), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    let broker = |operation, input: &[u8]| broker_at(operation, CAPTURE, input);
    assert_eq!(
        broker("put-lineage", &read("npm-lineage")),
        b"{\"stored\":true}\n"
    );
    broker("attach-workload-references", b"");
    let imported: Value =
        serde_json::from_slice(&broker("put-occurrence-formats", &read("npm-formats"))).unwrap();
    let sequences = imported["sequences"].as_array().unwrap();
    assert_eq!(sequences.len(), 1);
    let sequence = sequences[0].as_i64().unwrap();
    assert!(sequence > 0);
    let request =
        serde_json::to_vec(&json!({"schema_version":1,"label":LABEL,"as_of":EFFECTIVE})).unwrap();
    let snapshot = broker("capture-format-impact", &request);
    let replayed: Value =
        serde_json::from_slice(&cli(binary, &["from-capture-format-impact"], &snapshot)).unwrap();
    let mut local: Value = serde_json::from_slice(&read("npm-local")).unwrap();
    assert_eq!(local["result"]["occurrences"][0]["sequence"], 1);
    local["result"]["occurrences"][0]["sequence"] = json!(sequence);
    assert_eq!(replayed["result"]["workloads"], json!([43]));
    assert_eq!(
        replayed["result"]["capture"]["sequence"],
        CAPTURE.parse::<u32>().unwrap()
    );
    assert_eq!(
        replayed["result"]["occurrences"],
        local["result"]["occurrences"]
    );
    let source = read("npm-file-source");
    assert_eq!(
        broker_at("put-lineage", FILE_SCAN, &read("npm-file-scan-lineage")),
        b"{\"stored\":true}\n"
    );
    assert_eq!(
        broker("put-format-lineage-source", &source),
        b"{\"stored\":true}\n"
    );
    let restored = broker("get-format-lineage-source", b"");
    let expected = Source::decode(&source).unwrap();
    assert_eq!(Source::decode(&restored).unwrap(), expected);
    assert_eq!(
        &FormatLineage::decode(&broker("get-format-lineage", b"")).unwrap(),
        expected.lineage()
    );
    let coverage: Value = serde_json::from_slice(&cli(
        binary,
        &["from-format-lineage-source", "npm-coverage"],
        &restored,
    ))
    .unwrap();
    assert_eq!(coverage["result"]["matched_references"], 2);
    let sources = &coverage["result"]["recorded_sources"];
    assert_eq!(sources["capture"]["sequence"], 2);
    assert_eq!(sources["capture"]["candidates"], 3);
    assert_eq!(sources["ordinals"], json!([0, 1, 2]));
    assert_eq!(coverage["result"]["source_inventory"]["scan_run"], 108);

    let file_receipt: Value =
        serde_json::from_slice(&broker_at("attach-workload-references", FILE_SCAN, b"")).unwrap();
    let reviewed = broker("review-npm-workloads", br#"{"schema_version":1}"#);
    let report = Review::decode(&reviewed).unwrap();
    assert!(report.graph().is_some());
    let replayed: Value =
        serde_json::from_slice(&cli(binary, &["from-npm-workload-review"], &reviewed)).unwrap();
    let mut local: Value = serde_json::from_slice(&read("npm-file-workload-review")).unwrap();
    let sequence = &file_receipt["sequence"];
    local["result"]["reference_coverage"]["receipt"] = sequence.clone();
    local["result"]["references_through"] = sequence.clone();
    assert_eq!(replayed, local);
    assert_eq!(
        replayed["result"]["files"][0]["declarations"]["active"][0]["workload"],
        81
    );
    assert_eq!(
        replayed["result"]["files"][2]["declarations"]["active"][0]["workload"],
        82
    );
}
