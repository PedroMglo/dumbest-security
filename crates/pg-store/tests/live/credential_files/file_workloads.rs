use super::{
    accepted, broker_command, cli, fs, submit, Bundle, DirBuilderExt, Path, Target, NAME, PORT,
};
use ds_domain::{
    formats::lineage::{kubeconfig_workloads, maven_workloads, pip_tls_workloads},
    graph::timestamp,
};
use serde_json::{json, Value};

const OBSERVED: &str = "2099-06-02T00:00:00Z";
const REQUEST: &[u8] = br#"{"schema_version":1}"#;

struct Fixture {
    format: &'static str,
    scan: &'static str,
    report: &'static str,
    configuration: &'static [u8],
    file: &'static [u8],
    settings: &'static [u8],
}

const FIXTURES: [Fixture; 3] = [
    Fixture {
        format: "kubeconfig",
        scan: "109",
        report: "110",
        configuration: b"apiVersion: v1\nkind: Config\nclusters:\n- name: CANARY\n  cluster: {certificate-authority: key-canary}\ncontexts:\n- name: CANARY\n  context: {cluster: CANARY}\n",
        file: b"-----BEGIN CERTIFICATE-----\nCANARY\n",
        settings: br#"[{"context":1,"role":"certificate-authority"}]"#,
    },
    Fixture {
        format: "maven",
        scan: "111",
        report: "112",
        configuration: b"<settings><servers><server><id>CANARY</id><privateKey>key-canary</privateKey></server></servers></settings>",
        file: b"-----BEGIN PRIVATE KEY-----\nCANARY\n",
        settings: br#"[{"server":1,"role":"private-key"}]"#,
    },
    Fixture {
        format: "pip-tls",
        scan: "113",
        report: "114",
        configuration: b"[global]\nindex-url=https://CANARY:CANARY@packages.example.invalid/simple\ncert=key-canary\nclient-cert=key-canary\n",
        file: b"-----BEGIN CERTIFICATE-----\nCANARY\n",
        settings: br#"[{"section":"global","role":"cert"},{"section":"global","role":"client-cert"}]"#,
    },
];

pub(super) fn prepare(binary: &Path, root: &Path) {
    for case in &FIXTURES {
        let directory = root.join(case.format);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        prepare_case(binary, &directory, case);
    }
}

fn prepare_case(binary: &Path, directory: &Path, case: &Fixture) {
    let archive = directory.join("archive");
    let catalog = archive.join("catalog");
    let keys = archive.join("keys");
    for path in [&archive, &catalog, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = archive.join("settings-canary");
    let file = archive.join("key-canary");
    fs::write(&file, case.file).unwrap();
    fs::write(&config, case.configuration).unwrap();
    let [catalog, keys, config, file] =
        [&catalog, &keys, &config, &file].map(|path| path.to_str().unwrap());

    let capture = [catalog, keys, "domain.synthetic", "capture"];
    let report = [catalog, keys, "domain.synthetic", "report"];
    let run = |operation: &str, target: &[&str], suffix: &[&str], input: &[u8]| {
        cli(binary, &[&[operation][..], target, suffix].concat(), input)
    };
    cli(binary, &["init-key", keys], b"");
    cli(
        binary,
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &capture,
            &["--", config, file],
        ]
        .concat(),
        b"",
    );
    let mut selection = vec![OBSERVED];
    if matches!(case.format, "maven" | "pip-tls") {
        selection.extend(["--base", archive.to_str().unwrap()]);
    }
    selection.extend(["--", "occ.00001", config, "occ.00000", file]);
    let files = run(
        &format!("observe-occurrence-{}-lineage", case.format),
        &capture,
        &selection,
        b"",
    );
    let format = cli(binary, &["from-format-lineage", "snapshot"], &files);
    run("put-format", &report, &[], &format);
    run("put-format-lineage", &report, &[], &files);

    let ns = timestamp(OBSERVED).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = json!([
        {"workload":81,"occurrence":1,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":82,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns}
    ]);
    let scan = run(
        "lineage-snapshot",
        &capture,
        &[],
        &serde_json::to_vec(&declarations).unwrap(),
    );
    run("put-lineage", &capture, &[], &scan);
    let source = run("export-format-lineage-source", &report, &[case.scan], b"");
    let local = run(
        &format!("review-{}-workloads", case.format),
        &report,
        &[],
        REQUEST,
    );
    for (name, bytes) in [("scan", scan), ("source", source), ("local", local)] {
        fs::write(directory.join(name), bytes).unwrap();
    }
    fs::remove_dir_all(archive).unwrap();
}

pub(super) fn exercise(target: Target, bundle: &Bundle, binary: &Path, root: &Path) {
    for case in &FIXTURES {
        exercise_case(target, bundle, binary, &root.join(case.format), case);
    }
    for (name, run, bytes) in [
        (
            "pip",
            "8341",
            crate::pip_tls_workload_contract::comparison(true)
                .encode()
                .unwrap(),
        ),
        (
            "java",
            "8441",
            crate::java_tls_workload_contract::comparison(true)
                .encode()
                .unwrap(),
        ),
    ] {
        let comparison = format!("{name}-tls-workload-comparison");
        let archived = |operation, input: &[u8]| {
            accepted(submit(
                broker_command(
                    target,
                    &format!("{operation}-{comparison}"),
                    Some(run),
                    NAME,
                    PORT,
                    Some(&bundle.0),
                ),
                input,
            ))
        };
        assert_eq!(archived("put", &bytes), b"{\"stored\":true}\n");
        let reopened = archived("get", b"");
        let replay = |snapshot: &[u8]| cli(binary, &[&format!("from-{comparison}")], snapshot);
        assert_eq!(replay(&reopened), replay(&bytes));
    }
}

fn exercise_case(target: Target, bundle: &Bundle, binary: &Path, directory: &Path, case: &Fixture) {
    let read = |name| fs::read(directory.join(name)).unwrap();
    let broker = |operation: &str, run, input: &[u8]| {
        accepted(submit(
            broker_command(target, operation, Some(run), NAME, PORT, Some(&bundle.0)),
            input,
        ))
    };
    assert_eq!(
        broker("put-lineage", case.scan, &read("scan")),
        b"{\"stored\":true}\n"
    );
    assert_eq!(
        broker("put-format-lineage-source", case.report, &read("source")),
        b"{\"stored\":true}\n"
    );
    let receipt: Value =
        serde_json::from_slice(&broker("attach-workload-references", case.scan, b"")).unwrap();
    let reviewed = broker(
        &format!("review-{}-workloads", case.format),
        case.report,
        REQUEST,
    );
    let graph = match case.format {
        "maven" => maven_workloads::Review::decode(&reviewed).unwrap().graph(),
        "kubeconfig" => kubeconfig_workloads::Review::decode(&reviewed)
            .unwrap()
            .graph(),
        "pip-tls" => pip_tls_workloads::Review::decode(&reviewed)
            .unwrap()
            .graph(),
        _ => unreachable!(),
    };
    assert!(graph.is_some());
    let replayed: Value = serde_json::from_slice(&cli(
        binary,
        &[&format!("from-{}-workload-review", case.format)],
        &reviewed,
    ))
    .unwrap();
    let mut local: Value = serde_json::from_slice(&read("local")).unwrap();
    local["result"]["reference_coverage"]["receipt"] = receipt["sequence"].clone();
    local["result"]["references_through"] = receipt["sequence"].clone();
    assert_eq!(replayed, local);
    assert_eq!(
        replayed["result"]["files"][0]["declarations"]["active"][0]["workload"],
        81
    );
    assert_eq!(
        replayed["result"]["files"][1]["declarations"]["active"][0]["workload"],
        82
    );
    assert_eq!(
        replayed["result"]["files"][1]["settings"],
        serde_json::from_slice::<Value>(case.settings).unwrap()
    );
}
