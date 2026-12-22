use super::{private_link::CLIENT_IF, Target, DATABASE, NAME, PASSWORD, PORT};
use ds_domain::{coverage::Summary, scan_lineage::ScanLineage, snapshot::Snapshot};
use ds_pg_store::private_frame;
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    net::{Ipv4Addr, TcpListener},
    path::Path,
    process::{Command, Output, Stdio},
};

fn command(target: Target, op: &str, run: Option<&str>, identity: &str, port: u16) -> Command {
    broker_command(target, op, run, identity, port, None)
}

pub(super) fn broker_command(
    target: Target,
    op: &str,
    run: Option<&str>,
    identity: &str,
    port: u16,
    bundle: Option<&Path>,
) -> Command {
    let (source, peer) = target.addresses();
    let interface = match target {
        Target::Loopback => "lo",
        Target::Lan | Target::Overlay => CLIENT_IF,
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_ds-pg-store"));
    if let Some(directory) = bundle {
        command.arg("private-tcp-files").arg(directory);
    } else {
        command.arg("private-tcp");
    }
    command
        .env_clear()
        .args([
            op,
            &source.to_string(),
            &peer.to_string(),
            &port.to_string(),
            interface,
            identity,
            DATABASE,
        ])
        .args(run)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

pub(super) fn submit(mut command: Command, frame: &[u8]) -> Output {
    let mut child = command.spawn().unwrap();
    if let Some(mut writer) = child.stdin.take() {
        if let Err(error) = writer.write_all(frame) {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
    }
    child.wait_with_output().unwrap()
}

fn frame(ca: &[u8], password: &[u8], projection: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    private_frame::write(&mut frame, ca, password, projection).unwrap();
    frame
}

pub(super) fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

pub(super) fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"{\"error\":\"storage_refused\"}\n");
}

pub(super) fn exercise_java_tls_replay(target: Target, ca: &[u8]) {
    let broker = |operation: &str, run: &str, body: &[u8]| {
        submit(
            command(target, operation, Some(run), NAME, PORT),
            &frame(ca, PASSWORD, body),
        )
    };
    let put = |operation: &str, run: &str, value: &Value| {
        broker(operation, run, &serde_json::to_vec(value).unwrap())
    };
    let stored = b"{\"stored\":true}\n";
    let mut archive = json!(crate::java_tls_workload_contract::comparison(true));
    for (side, scan, inventory) in [("earlier", 9651, "9653"), ("later", 9652, "9654")] {
        let review = &mut archive[side];
        let (lineage, source) = crate::java_tls_replay::bound_source(review, scan);
        let received: Value = serde_json::from_slice(&accepted(put(
            "put-lineage-with-receipt",
            &scan.to_string(),
            &json!(lineage),
        )))
        .unwrap();
        assert_eq!(received["stored"], true);
        let receipt = received["sequence"].as_i64().unwrap();
        assert_eq!(
            accepted(broker(
                "put-x509-source",
                inventory,
                &source.encode().unwrap()
            )),
            stored
        );
        review["references_through"] = json!(receipt);
        review["references"]["summary"]["receipt"] = json!(receipt);
    }

    assert_eq!(
        accepted(put("put-java-tls-workload-comparison", "9656", &archive)),
        stored
    );
    let mut request =
        json!({"schema_version":1,"certificates":"9655","earlier":"9653","later":"9654"});
    let replay = "replay-java-tls-workload-comparison";
    refused(put(replay, "9656", &request));
    assert_eq!(
        accepted(put("put-x509-comparison", "9655", &archive["certificates"])),
        stored
    );
    let original = accepted(broker("get-java-tls-workload-comparison", "9656", b""));
    assert_eq!(accepted(put(replay, "9656", &request)), original);
    request["earlier"] = json!("9654");
    request["later"] = json!("9653");
    refused(put(replay, "9656", &request));
}

pub(super) fn exercise(
    target: Target,
    ca: &[u8],
    coverage: &[u8],
    administer: &mut impl FnMut(&str),
) {
    let auth = frame(ca, PASSWORD, b"");
    let read = || accepted(submit(command(target, "get", Some("1"), NAME, PORT), &auth));
    assert_eq!(Summary::decode(&read()), Summary::decode(coverage));
    exercise_openpgp(target, ca, &auth);
    exercise_openpgp_workload_archive(target, ca, &auth);

    let read_scan = |id: &str| {
        let coverage = accepted(submit(command(target, "get", Some(id), NAME, PORT), &auth));
        let snapshot = accepted(submit(
            command(target, "get-scan", Some(id), NAME, PORT),
            &auth,
        ));
        (
            Summary::decode(&coverage).unwrap(),
            Snapshot::decode(&snapshot).unwrap(),
        )
    };
    let write_scan = |id: &str, snapshot: &Snapshot| {
        let body = serde_json::to_vec(snapshot).unwrap();
        submit(
            command(target, "put-scan", Some(id), NAME, PORT),
            &frame(ca, PASSWORD, &body),
        )
    };
    crate::projection_contract::exercise(|run, _, _, snapshot| {
        let response = accepted(write_scan(run.as_str(), snapshot));
        assert_eq!(
            serde_json::from_slice::<Value>(&response).unwrap(),
            json!({"stored":true})
        );
        read_scan(run.as_str())
    });
    let page = accepted(submit(
        command(target, "list-scans", None, NAME, PORT),
        &auth,
    ));
    assert_eq!(
        serde_json::from_slice::<Value>(&page).unwrap(),
        json!({"schema_version":1,"runs":[31,32,33,39],"next_after":null})
    );

    administer("set repeatable read");
    crate::projection_contract::exercise_concurrent(|run, [a, b]| {
        let id = run.as_str();
        let outcomes = crate::projection_contract::concurrent(
            || write_scan(id, &a.snapshot),
            || write_scan(id, &b.snapshot),
        )
        .map(|result| {
            if result.status.success() {
                accepted(result);
                true
            } else {
                refused(result);
                false
            }
        });
        let (coverage, snapshot) = read_scan(id);
        (outcomes, coverage, snapshot)
    });
    administer("reset isolation");

    refused(submit(
        command(target, "get", Some("1"), "wrong.synthetic.invalid", PORT),
        &auth,
    ));
    refused(submit(
        command(target, "get", Some("1"), NAME, PORT),
        &frame(ca, b"wrong-synthetic-password", b""),
    ));
    refused(submit(
        command(target, "get", Some("1"), NAME, PORT),
        &frame(ca, PASSWORD, coverage),
    ));
    administer("grant update");
    refused(submit(command(target, "get", Some("1"), NAME, PORT), &auth));
    administer("revoke update");
    assert_eq!(Summary::decode(&read()), Summary::decode(coverage));

    if matches!(target, Target::Loopback) {
        assert_no_early_connect(target, ca);
    }
    if matches!(target, Target::Overlay) {
        exercise_lineage(target, ca, &auth, administer);
    }
}

pub(super) fn exercise_reuse_review(target: Target, ca: &[u8]) {
    let review = super::reuse_review::exercise(|operation, id, body| {
        submit(
            command(
                target,
                operation,
                (!id.is_empty()).then_some(id),
                NAME,
                PORT,
            ),
            &frame(ca, PASSWORD, body),
        )
    });
    let export = accepted(submit(
        command(
            target,
            "reuse-review",
            Some(super::reuse_review::REPORT_RUN),
            NAME,
            PORT,
        ),
        &frame(ca, PASSWORD, &review),
    ));
    let archive = Some(super::reuse_review::REPORT_RUN);
    accepted(submit(
        command(target, "put-reuse-review", archive, NAME, PORT),
        &frame(ca, PASSWORD, &export),
    ));
    let reopened = accepted(submit(
        command(target, "get-reuse-review", archive, NAME, PORT),
        &frame(ca, PASSWORD, b""),
    ));
    assert_eq!(reopened, export);
    let [_, _, recorded] = super::reuse_review_archive::reviews();
    let recorded_run = Some("879");
    accepted(submit(
        command(target, "put-reuse-review", recorded_run, NAME, PORT),
        &frame(ca, PASSWORD, &recorded.encode().unwrap()),
    ));
    let archived_workloads = accepted(submit(
        command(target, "get-reuse-review", recorded_run, NAME, PORT),
        &frame(ca, PASSWORD, b""),
    ));
    assert_eq!(
        ds_domain::credential_reuse::review::Review::decode(&archived_workloads),
        Some(recorded)
    );
    if let Some(binary) = std::env::var_os("DS_PG_SCAN_BIN") {
        let mut reader = Command::new(binary);
        reader
            .env_clear()
            .arg("from-reuse-review")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let reply = accepted(submit(reader, &reopened));
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(reply["result"]["matches"].as_array().unwrap().len(), 4);
    }
}

fn exercise_openpgp_workload_archive(target: Target, ca: &[u8], auth: &[u8]) {
    use ds_domain::openpgp::workloads::comparison::{storage::Page, Comparison};

    let expected = super::openpgp_workload_archive::comparison(true);
    let bytes = expected.encode().unwrap();
    let run = Some("820");
    for _ in 0..2 {
        assert_eq!(
            accepted(submit(
                command(target, "put-openpgp-workload-comparison", run, NAME, PORT),
                &frame(ca, PASSWORD, &bytes),
            )),
            b"{\"stored\":true}\n"
        );
    }
    let reopened = accepted(submit(
        command(target, "get-openpgp-workload-comparison", run, NAME, PORT),
        auth,
    ));
    assert_eq!(Comparison::decode(&reopened), Some(expected));
    let page: Page = serde_json::from_slice(&accepted(submit(
        command(
            target,
            "list-openpgp-workload-comparisons",
            None,
            NAME,
            PORT,
        ),
        auth,
    )))
    .unwrap();
    assert_eq!(page.runs[0].earlier.reference_receipt, Some(9));
    assert_eq!(page.runs[0].later.reference_receipt, Some(4));
    if let Some(binary) = std::env::var_os("DS_PG_SCAN_BIN") {
        let mut reader = Command::new(binary);
        reader
            .env_clear()
            .arg("from-openpgp-workload-comparison")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let report: Value = serde_json::from_slice(&accepted(submit(reader, &reopened))).unwrap();
        assert_eq!(
            report["result"]["workloads"][0]["shared_keys"],
            json!(["key.00"])
        );
    }
}

fn exercise_openpgp(target: Target, ca: &[u8], auth: &[u8]) {
    use ds_domain::openpgp::{OpenPgpPage, OpenPgpSnapshot};

    let fixture = include_bytes!("../../../../fixtures/openpgp-recorded-snapshot-v4.json");
    let expected = OpenPgpSnapshot::decode(fixture).unwrap();
    let run = Some("92");
    for _ in 0..2 {
        let out = submit(
            command(target, "put-openpgp", run, NAME, PORT),
            &frame(ca, PASSWORD, fixture),
        );
        assert_eq!(accepted(out), b"{\"stored\":true}\n");
    }
    let reopened = accepted(submit(
        command(target, "get-openpgp", run, NAME, PORT),
        auth,
    ));
    assert_eq!(OpenPgpSnapshot::decode(&reopened), Some(expected));
    let page: OpenPgpPage = serde_json::from_slice(&accepted(submit(
        command(target, "list-openpgp", None, NAME, PORT),
        auth,
    )))
    .unwrap();
    assert_eq!(page.runs[0].snapshot_version, 4);
    assert_eq!(page.runs[0].recorded_files, Some(3));
    assert_eq!(page.runs[0].verified_bindings, Some(1));

    let fixture = include_bytes!("../../../../fixtures/openpgp-recorded-pair-v5.json");
    let expected = OpenPgpSnapshot::decode(fixture).unwrap();
    let run = Some("93");
    let out = submit(
        command(target, "put-openpgp", run, NAME, PORT),
        &frame(ca, PASSWORD, fixture),
    );
    assert_eq!(accepted(out), b"{\"stored\":true}\n");
    let reopened = accepted(submit(
        command(target, "get-openpgp", run, NAME, PORT),
        auth,
    ));
    assert_eq!(OpenPgpSnapshot::decode(&reopened), Some(expected));
    let page: OpenPgpPage = serde_json::from_slice(&accepted(submit(
        command(target, "list-openpgp", Some("92"), NAME, PORT),
        auth,
    )))
    .unwrap();
    assert_eq!(page.runs[0].snapshot_version, 5);
    assert_eq!(page.runs[0].later_recorded_files, Some(2));
    assert_eq!(page.runs[0].verified_bindings, Some(1));
}

fn exercise_lineage(target: Target, ca: &[u8], auth: &[u8], administer: &mut impl FnMut(&str)) {
    let report = include_bytes!("../../../../fixtures/scan-lineage-v1.json");
    let expected = ScanLineage::decode(report).unwrap();
    let stored = accepted(submit(
        command(target, "put-lineage", Some("40"), NAME, PORT),
        &frame(ca, PASSWORD, report),
    ));
    assert_eq!(
        serde_json::from_slice::<Value>(&stored).unwrap(),
        json!({"stored":true})
    );
    let read = || submit(command(target, "get-lineage", Some("40"), NAME, PORT), auth);
    assert_eq!(ScanLineage::decode(&accepted(read())).unwrap(), expected);
    administer("drop lineage constraint");
    refused(read());
    administer("restore lineage constraint");
    assert_eq!(ScanLineage::decode(&accepted(read())).unwrap(), expected);
}

pub(super) fn exercise_apache_auth_review(target: Target, ca: &[u8]) {
    use ds_domain::formats::lineage::apache_auth_workloads::Review;

    let query = |operation, run, body: &[u8]| {
        accepted(submit(
            command(target, operation, Some(run), NAME, PORT),
            &frame(ca, PASSWORD, body),
        ))
    };
    let stored = query(
        "put-lineage-with-receipt",
        "748",
        include_bytes!("../../../../fixtures/scan-lineage-v1.json"),
    );
    let stored: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(stored["stored"], true);
    let receipt = stored["sequence"].as_i64().unwrap();
    let source = crate::apache_auth_source::source(748).encode().unwrap();
    assert_eq!(
        query("put-format-lineage-source", "749", &source),
        b"{\"stored\":true}\n"
    );
    for (through, expected) in [(receipt - 1, None), (receipt, Some(receipt))] {
        let request =
            serde_json::to_vec(&json!({"schema_version":1,"references_through":through})).unwrap();
        let bytes = query("review-apache-auth-workloads", "749", &request);
        let review = Review::decode(&bytes).unwrap();
        let report = review.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, expected);
        assert_eq!(report.files[1].ordinal, 0);
        assert_eq!(report.files[1].settings.len(), 2);
        assert_eq!(
            report.files[1]
                .declarations
                .active
                .first()
                .map(|item| item.workload()),
            expected.map(|_| 7)
        );
    }
}

pub(super) fn exercise_ssh_pair_source(target: Target, ca: &[u8]) {
    use ds_domain::{
        formats::lineage::{transfer::Source, FormatLineage},
        ssh::{known_hosts::comparison::Comparison, workloads::transfer::PairSource, SshSnapshot},
    };
    let (scans, [earlier, later], pair) = super::ssh_pair_source::records();
    let submit_frame = |operation: &str, run: &str, body: &[u8]| {
        submit(
            command(target, operation, Some(run), NAME, PORT),
            &frame(ca, PASSWORD, body),
        )
    };
    let stored = |output| {
        assert_eq!(
            serde_json::from_slice::<Value>(&accepted(output)).unwrap(),
            json!({"stored":true})
        );
    };
    let [earlier_bytes, later_bytes] = [&earlier, &later].map(|lineage| lineage.encode().unwrap());
    for (run, scan_run, scan, configuration) in [
        ("743", 741, &scans[0], &earlier_bytes),
        ("744", 742, &scans[1], &later_bytes),
    ] {
        stored(submit_frame(
            "put-scan",
            &scan_run.to_string(),
            &serde_json::to_vec(scan).unwrap(),
        ));
        let configuration = FormatLineage::decode(configuration).unwrap();
        let source = Source::new(scan_run, scan.clone(), configuration).unwrap();
        stored(submit_frame(
            "put-format-lineage-source",
            run,
            &source.encode().unwrap(),
        ));
    }
    let pair_record = SshSnapshot::decode(&pair.encode().unwrap()).unwrap();
    let source = PairSource::new([741, 742], scans, pair_record).unwrap();
    stored(submit_frame(
        "put-ssh-pair-source",
        "745",
        &source.encode().unwrap(),
    ));
    let reply = accepted(submit_frame(
        "compare-ssh-config-known-hosts",
        "743",
        br#"{"schema_version":1,"later_configuration_run":744,"key_pair_run":745}"#,
    ));
    let expected = Comparison::new(earlier, later, pair).unwrap();
    assert_eq!(Comparison::decode(&reply), Some(expected));
}

pub(super) fn exercise_openpgp_pair_source(target: Target, ca: &[u8]) {
    use ds_domain::{
        formats::lineage::{transfer::Source, FormatLineage},
        openpgp::{
            gnupg::comparison::Comparison, workloads::transfer::PairSource, OpenPgpSnapshot,
        },
    };
    let (scans, [earlier, later], pair) = super::openpgp_pair_source::records();
    let submit_frame = |operation: &str, run: &str, body: &[u8]| {
        submit(
            command(target, operation, Some(run), NAME, PORT),
            &frame(ca, PASSWORD, body),
        )
    };
    let stored = |output| {
        assert_eq!(
            serde_json::from_slice::<Value>(&accepted(output)).unwrap(),
            json!({"stored":true})
        );
    };
    for (run, scan_run, scan, configuration) in [
        ("753", 751, &scans[0], &earlier),
        ("754", 752, &scans[1], &later),
    ] {
        stored(submit_frame(
            "put-scan",
            &scan_run.to_string(),
            &serde_json::to_vec(scan).unwrap(),
        ));
        let configuration = FormatLineage::decode(&configuration.encode().unwrap()).unwrap();
        let source = Source::new(scan_run, scan.clone(), configuration).unwrap();
        stored(submit_frame(
            "put-format-lineage-source",
            run,
            &source.encode().unwrap(),
        ));
    }
    let pair_record = OpenPgpSnapshot::decode(&pair.encode().unwrap()).unwrap();
    let source = PairSource::new([751, 752], scans, pair_record).unwrap();
    stored(submit_frame(
        "put-openpgp-pair-source",
        "755",
        &source.encode().unwrap(),
    ));
    let reply = accepted(submit_frame(
        "compare-gnupg-keyrings",
        "753",
        br#"{"schema_version":1,"later_configuration_run":754,"key_pair_run":755}"#,
    ));
    let expected = Comparison::new(earlier, later, pair).unwrap();
    assert_eq!(Comparison::decode(&reply).unwrap(), expected);
    let request = br#"{"schema_version":1,"earlier_configuration":"753","later_configuration":"754","key_pair":"755"}"#;
    for _ in 0..2 {
        stored(submit_frame(
            "save-gnupg-keyring-comparison",
            "756",
            request,
        ));
    }
    let replayed = accepted(submit_frame("get-gnupg-keyring-comparison", "756", b""));
    assert_eq!(Comparison::decode(&replayed).unwrap(), expected);
}

pub(super) fn exercise_keepass_review(target: Target, ca: &[u8]) {
    use ds_domain::{
        file_objects::history::Capture,
        keepass::{
            workloads::{transfer::Source, FileRole, Review},
            KeepassSnapshot, RecordedKeepassSource,
        },
    };

    let lineage =
        ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json")).unwrap();
    let inventory = KeepassSnapshot::decode(include_bytes!(
        "../../../../fixtures/keepass-snapshot-v1.json"
    ))
    .unwrap()
    .with_recorded_source(RecordedKeepassSource {
        capture: Capture {
            sequence: 17,
            completed_at: "2023-11-14T22:13:21Z".into(),
            complete: true,
            profile_registry_version: 2,
            candidates: 2,
        },
        vault_ordinal: 1,
        key_file_ordinal: Some(0),
    })
    .unwrap();
    let source = Source::new(40, lineage.scan().clone(), inventory)
        .unwrap()
        .encode()
        .unwrap();
    let invoke = |operation, id, projection: &[u8]| {
        accepted(submit(
            command(target, operation, Some(id), NAME, PORT),
            &frame(ca, PASSWORD, projection),
        ))
    };
    assert_eq!(
        invoke("put-keepass-source", "808", &source),
        b"{\"stored\":true}\n"
    );
    let receipt: Value =
        serde_json::from_slice(&invoke("attach-workload-references", "40", b"")).unwrap();
    let capture = ds_domain::scan_lineage::capture::CaptureLineage::decode(&invoke(
        "capture-lineage-snapshot",
        "40",
        br#"{"schema_version":1}"#,
    ))
    .unwrap();
    assert_eq!(
        capture.source().reference_coverage.receipt,
        receipt["sequence"].as_i64()
    );
    assert_eq!(
        capture.graph().unwrap().graph(),
        lineage.graph().unwrap().graph()
    );
    let earlier = ds_domain::scan_lineage::capture::CaptureLineage::decode(&invoke(
        "capture-lineage-snapshot",
        "40",
        br#"{"schema_version":1,"references_through":0}"#,
    ))
    .unwrap();
    assert_eq!(
        earlier.graph().unwrap().graph(),
        lineage.scan().graph().unwrap().graph()
    );
    let request = json!({"schema_version":1,"effective_at":"2023-11-14T22:13:23Z",
        "references_through":receipt["sequence"]});
    let review = Review::decode(&invoke(
        "review-keepass-workloads",
        "808",
        &serde_json::to_vec(&request).unwrap(),
    ))
    .unwrap();
    let report = review.report().unwrap();
    assert_eq!(
        report.reference_coverage.receipt,
        receipt["sequence"].as_i64()
    );
    assert_eq!(report.files[1].role, FileRole::KeyFile);
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert!(report.files[0].declarations.active.is_empty());
    assert!(!report.inventory_effective);
    assert!(review.graph().is_some());
}

fn assert_no_early_connect(target: Target, ca: &[u8]) {
    let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_nonblocking(true).unwrap();
    let port = peer.local_addr().unwrap().port();
    let auth = frame(ca, PASSWORD, b"");
    refused(submit(
        command(target, "get", Some("1"), NAME, port),
        &auth[..auth.len() - 1],
    ));
    refused(submit(
        command(target, "put", Some("1"), NAME, port),
        &frame(ca, PASSWORD, b"{}"),
    ));
    for operation in [
        "put-occurrence-formats",
        "export-occurrence-formats",
        "occurrence-format-history",
        "put-occurrence-eligibility",
        "review-occurrence-formats",
        "capture-format-impact",
        "capture-lineage-snapshot",
        "put-capture-format-impact-comparison",
        "put-identity-comparison",
        "put-openpgp",
        "put-openpgp-source",
        "review-openpgp-workloads",
        "put-openpgp-workload-comparison",
        "put-ssh-source",
        "review-ssh-workloads",
        "put-keepass-source",
        "review-keepass-workloads",
        "put-reuse-review",
        "put-move-review",
        "put-x509-source",
        "review-x509-workloads",
        "replay-java-tls-workload-comparison",
    ] {
        refused(submit(
            command(target, operation, Some("1"), NAME, port),
            &frame(
                ca,
                PASSWORD,
                br#"{"schema_version":1,"path":"synthetic-canary"}"#,
            ),
        ));
    }
    refused(submit(
        command(target, "compare-occurrence-formats", None, NAME, port),
        &frame(ca, PASSWORD, br#"{"schema_version":1,"earlier":"synthetic-canary","later":"41","pairs":[{"earlier":{"ordinal":0},"later":{"ordinal":0}}]}"#),
    ));
    refused(submit(
        command(target, "compare-capture-format-impact", None, NAME, port),
        &frame(ca, PASSWORD, br#"{"schema_version":1,"label":"json-object","earlier":{"run":"041","as_of":"2099-06-03T00:00:00Z"},"later":{"run":"42","as_of":"2099-06-04T00:00:00Z"},"alignment":{"workloads":[]}}"#),
    ));
    for (operation, malformed) in [
        ("identity-snapshot", br#"{"schema_version":1,"asset":7,"effective_ns":1700000005000000000,"verified_formats_through":-1}"#.as_slice()),
        ("identity-comparison-snapshot", br#"{"schema_version":1,"asset":7,"earlier_ns":1700000002000000000,"later_ns":1700000005000000000,"with_verified_formats":true,"path":"synthetic-canary"}"#.as_slice()),
    ] {
        refused(submit(
            command(target, operation, None, NAME, port),
            &frame(ca, PASSWORD, malformed),
        ));
    }
    for operation in ["put-workload-object-source", "review-file-object-history"] {
        refused(submit(
            command(target, operation, None, NAME, port),
            &frame(
                ca,
                PASSWORD,
                br#"{"schema_version":1,"path":"synthetic-canary"}"#,
            ),
        ));
    }
    let mut invalid_review: Value = serde_json::from_slice(include_bytes!(
        "../../../../fixtures/identity-comparison-v4.json"
    ))
    .unwrap();
    invalid_review["workload_reviews"][0]["path"] = json!("synthetic-canary");
    refused(submit(
        command(target, "put-identity-comparison", Some("1"), NAME, port),
        &frame(ca, PASSWORD, &serde_json::to_vec(&invalid_review).unwrap()),
    ));
    refused(submit(
        command(
            target,
            "reuse-review",
            Some(super::reuse_review::REPORT_RUN),
            NAME,
            port,
        ),
        &frame(
            ca,
            PASSWORD,
            br#"{"schema_version":1,"selections":[{"slot":0,"event":1,"value":"synthetic"}]}"#,
        ),
    ));
    let mut cmd = command(target, "get", Some("1"), NAME, port);
    cmd.stdout(Stdio::null());
    refused(submit(cmd, &auth));
    let mut cmd = command(target, "get", Some("1"), NAME, port);
    cmd.stdin(Stdio::null());
    refused(submit(cmd, &auth));
    assert_eq!(peer.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
}
