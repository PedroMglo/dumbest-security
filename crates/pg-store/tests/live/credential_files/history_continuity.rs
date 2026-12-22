use super::{accepted, broker_command, cli, refused, submit, Bundle, CaptureImpactFixture};
use crate::live::{Target, NAME, PORT};
use ds_domain::graph::timestamp;
use serde_json::{json, Value};
use std::{env, fs, os::unix::fs::DirBuilderExt, path::Path, process::Output};

const START: &str = "2099-06-01T00:00:00Z";
const END: &str = "2099-06-02T00:00:00Z";
const REVIEWED: &str = "2099-06-03T00:00:00Z";
const EARLIER: &str = "9102";
const LATER: &str = "9101";
const BEFORE_REF: &str = "reference.1.17.00000";
const AFTER_REF: &str = "reference.2.19.00001";
const ARCHIVE: &str = "9103";

fn ns(at: &str) -> i64 {
    timestamp(at).unwrap().timestamp_nanos_opt().unwrap()
}

pub(in crate::live) fn prepare(binary: &Path) -> CaptureImpactFixture {
    let root = env::current_dir()
        .unwrap()
        .join(format!(".ds-synthetic-continuity-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let fixture = CaptureImpactFixture(root);
    let (catalog, keys, source) = (
        fixture.0.join("catalog"),
        fixture.0.join("keys"),
        fixture.0.join("source"),
    );
    for path in [&catalog, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let scope = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let run = |op: &str, capture: &str, args: &[&str], data: &[u8]| {
        cli(
            binary,
            &[&[op][..], &scope, &[capture], args].concat(),
            data,
        )
    };
    cli(binary, &["init-key", scope[1]], b"");
    let scan = |capture| {
        cli(
            binary,
            &[
                &["scan", "--summary", "--record-move-evidence", "--save"][..],
                &scope,
                &[capture, "--", source.to_str().unwrap()],
            ]
            .concat(),
            b"",
        )
    };
    let original = source.join("a-canary");
    let moved = source.join("b-canary");
    fs::write(&original, br#"{"token":"synthetic-source-canary"}"#).unwrap();
    scan("first");
    run(
        "observe-occurrence-formats",
        "first",
        &[
            START,
            "--",
            "occ.00000",
            "sample-first",
            original.to_str().unwrap(),
        ],
        b"",
    );
    fs::rename(&original, &moved).unwrap();
    fs::write(&original, b"TOKEN=${SYNTHETIC_REFERENCE_CANARY}\n").unwrap();
    fs::write(&moved, b"[app]\ntoken = 'renewed-source-canary'\n").unwrap();
    scan("last");
    run(
        "observe-occurrence-formats",
        "last",
        &[
            END,
            "--",
            "occ.00000",
            "sample-replacement",
            original.to_str().unwrap(),
            "occ.00001",
            "sample-moved",
            moved.to_str().unwrap(),
        ],
        b"",
    );
    for (capture, workload, ordinal, event, version, at, until) in [
        ("first", 17, 0, "801", "5", START, Some(ns(END))),
        ("last", 19, 1, "802", "8", END, None),
    ] {
        let declared = serde_json::to_vec(&json!([{
            "workload":workload,"occurrence":ordinal,"observed_ns":ns(at),
            "valid_from_ns":ns(at),"valid_to_ns":until
        }]))
        .unwrap();
        let lineage = run("lineage-snapshot", capture, &[], &declared);
        run("put-lineage", capture, &[], &lineage);
        fs::write(fixture.0.join(format!("{capture}-lineage")), lineage).unwrap();
        let position = format!("occ.{ordinal:05}");
        run(
            "assign",
            capture,
            &[&position, event, "0", "7", version, at],
            b"",
        );
    }
    for (event, report, at) in [("801", "sample-first", START), ("802", "sample-moved", END)] {
        run(
            "declare-identity-format",
            event,
            &["0", at, report, "0"],
            b"",
        );
        let snapshot = run("get-format", report, &[], b"");
        fs::write(fixture.0.join(format!("{report}-declared")), snapshot).unwrap();
    }
    let comparison = cli(
        binary,
        &[
            &["identity-comparison-snapshot"][..],
            &scope,
            &[
                "7",
                START,
                END,
                "--with-references",
                "--review-workload-pair",
                BEFORE_REF,
                AFTER_REF,
                REVIEWED,
            ],
        ]
        .concat(),
        b"",
    );
    for (file, bytes) in [
        (
            "object-source",
            cli(
                binary,
                &[
                    &["export-workload-object-source"][..],
                    &scope,
                    &[BEFORE_REF, AFTER_REF, EARLIER, LATER],
                ]
                .concat(),
                b"",
            ),
        ),
        (
            "first-formats",
            run(
                "export-occurrence-formats",
                "first",
                &["--", "occ.00000"],
                b"",
            ),
        ),
        (
            "last-formats",
            run(
                "export-occurrence-formats",
                "last",
                &["--", "occ.00000", "occ.00001"],
                b"",
            ),
        ),
        (
            "history",
            run("file-object-history-snapshot", "first", &["occ.00000"], b""),
        ),
        (
            "history-verified",
            run(
                "file-object-history-snapshot",
                "first",
                &["occ.00000", "--with-verified-formats"],
                b"",
            ),
        ),
        (
            "history-membership",
            run(
                "file-object-history-snapshot",
                "first",
                &[
                    "occ.00000",
                    "--with-verified-formats",
                    "--identity-at",
                    END,
                    "--with-format-evidence",
                ],
                b"",
            ),
        ),
        (
            "local-workloads",
            cli(
                binary,
                &["from-identity-comparison-snapshot", "workloads"],
                &comparison,
            ),
        ),
    ] {
        fs::write(fixture.0.join(file), bytes).unwrap();
    }
    run(
        "observe-occurrence-formats",
        "last",
        &[
            REVIEWED,
            "--",
            "occ.00001",
            "sample-followup",
            moved.to_str().unwrap(),
        ],
        b"",
    );
    let followup = run(
        "export-occurrence-formats",
        "last",
        &["--", "occ.00001"],
        b"",
    );
    fs::write(fixture.0.join("late-format"), followup).unwrap();
    fixture
}

pub(super) fn exercise(
    target: Target,
    bundle: &Bundle,
    scanner: &Path,
    fixture: &Path,
    administer: &mut impl FnMut(&str),
) {
    let read = |name: &str| fs::read(fixture.join(name)).unwrap();
    let invoke = |op: &str, run: Option<&str>, body: &[u8]| {
        submit(
            broker_command(target, op, run, NAME, PORT, Some(&bundle.0)),
            body,
        )
    };
    let call = |op: &str, run: Option<&str>, input: &Value| {
        invoke(op, run, &serde_json::to_vec(input).unwrap())
    };
    let decode = |out: Output| {
        let bytes = accepted(out);
        assert!(!String::from_utf8_lossy(&bytes).contains("canary"));
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let mut observation_receipts = Vec::new();
    for (side, run, ordinal, event, version, date) in [
        ("first", EARLIER, 0, 9801, 5, START),
        ("last", LATER, 1, 9802, 8, END),
    ] {
        let lineage = decode(invoke(
            "put-lineage-with-receipt",
            Some(run),
            &read(&format!("{side}-lineage")),
        ));
        assert_eq!(lineage["stored"], true);
        let stored = decode(invoke(
            "put-occurrence-formats",
            Some(run),
            &read(&format!("{side}-formats")),
        ));
        observation_receipts.extend(stored["sequences"].as_array().unwrap().iter().cloned());
        let decision = json!({"schema_version":1,"event":event,"prior":null,
            "run":run.parse::<u32>().unwrap(),"ordinal":ordinal,"asset":7,
            "version":version,"effective_ns":ns(date)});
        assert!(decode(call("put-identity-event", None, &decision))["sequence"].is_number());
    }
    let mut format_sequences = Vec::new();
    for (report, run, event, at) in [
        ("sample-first-declared", "9301", 9801, START),
        ("sample-moved-declared", "9302", 9802, END),
    ] {
        assert_eq!(
            decode(invoke("put-format", Some(run), &read(report))),
            json!({"stored":true})
        );
        let saved = decode(call(
            "declare-identity-format",
            None,
            &json!({"schema_version":1,"event":event,
            "prior":0,"effective_ns":ns(at),"source":{"run":run.parse::<u32>().unwrap(),"position":0}}),
        ));
        format_sequences.push(saved["sequence"].clone());
    }
    let mut history = json!({
        "schema_version":1,
        "history":serde_json::from_slice::<Value>(&read("history")).unwrap(),
        "runs":[{"capture":1,"run":9102},{"capture":2,"run":9101}]
    });
    let history_op = "review-file-object-history";
    let verified = decode(call(history_op, None, &history));
    let through = verified["verified_formats"]["through"].clone();
    let mut expected: Value = serde_json::from_slice(&read("history-verified")).unwrap();
    expected["verified_formats"]["through"] = through.clone();
    expected["verified_formats"]["origin"]["sequence"] = observation_receipts[0].clone();
    expected["verified_formats"]["items"][0]["original_location"]["sequence"] =
        observation_receipts[1].clone();
    expected["verified_formats"]["items"][0]["moved_object"]["sequence"] =
        observation_receipts[2].clone();
    assert_eq!(verified, expected);
    let mut membership_request = history.clone();
    membership_request["through"] = through.clone();
    membership_request["identity"] = json!({"effective_at":END});
    membership_request["format_evidence"] = json!({});
    let membership = decode(call(history_op, None, &membership_request));
    let local_membership: Value = serde_json::from_slice(&read("history-membership")).unwrap();
    assert_eq!(membership["verified_formats"], expected["verified_formats"]);
    for location in [
        "/origin_decision",
        "/items/0/membership/original_location",
        "/items/0/membership/moved_object",
    ] {
        let actual = membership.pointer(location).unwrap();
        let local = local_membership.pointer(location).unwrap();
        for field in [
            "run",
            "ordinal",
            "incomplete_source_coverage",
            "effective_ns",
        ] {
            assert_eq!(actual[field], local[field], "{location}/{field}");
        }
        for field in ["asset", "version"] {
            assert_eq!(
                actual["declaration"]["declaration"][field],
                local["declaration"]["declaration"][field],
                "{location}/{field}"
            );
        }
    }
    assert!(membership["items"][0]["membership"]["original_location"]["declaration"].is_null());
    for path in [
        "/format_evidence/origin/sample",
        "/format_evidence/items/0/moved_object/sample",
    ] {
        assert_eq!(
            membership.pointer(path).unwrap(),
            local_membership.pointer(path).unwrap()
        );
    }
    let format_withdrawal = decode(call(
        "declare-identity-format",
        None,
        &json!({
            "schema_version":1,"event":9802,"prior":format_sequences[1],"effective_ns":ns(END),"source":null
        }),
    ));
    let latest_format = decode(call(history_op, None, &membership_request));
    assert_eq!(
        latest_format["format_evidence"]["through"],
        format_withdrawal["sequence"]
    );
    assert!(latest_format["format_evidence"]["items"][0]["moved_object"]["sample"].is_null());
    assert_eq!(
        latest_format["origin_decision"],
        membership["origin_decision"]
    );
    membership_request["format_evidence"]["through"] =
        membership["format_evidence"]["through"].clone();
    assert_eq!(
        decode(call(history_op, None, &membership_request)),
        membership
    );

    let late = decode(invoke(
        "put-occurrence-formats",
        Some(LATER),
        &read("late-format"),
    ));
    assert_eq!(
        decode(call(history_op, None, &history))["verified_formats"]["items"][0]["moved_object"]
            ["sequence"],
        late["sequences"][0]
    );
    history["through"] = through;
    assert_eq!(decode(call(history_op, None, &history)), expected);
    history["runs"].as_array_mut().unwrap().swap(0, 1);
    refused(call(history_op, None, &history));

    let review = "identity-comparison-snapshot";
    let mut query = json!({"schema_version":1,
        "comparison":{"schema_version":1,"asset":7,"earlier_ns":ns(START),
                       "later_ns":ns(END),"with_references":true},
        "reviews":[{"before":"reference.9102.17.00000","after":"reference.9101.19.00001",
                    "observed_ns":ns(REVIEWED)}]});
    refused(call(review, None, &query));
    assert_eq!(
        decode(invoke(
            "put-workload-object-source",
            None,
            &read("object-source")
        )),
        json!({"stored":true})
    );
    let compared = accepted(call(review, None, &query));
    let archive: Value = serde_json::from_slice(&compared).unwrap();
    assert_eq!(archive["schema_version"], 4);
    assert_eq!(
        archive["workload_reviews"][0]["object_location"],
        "different_location"
    );
    assert_eq!(
        decode(invoke("put-identity-comparison", Some(ARCHIVE), &compared)),
        json!({"stored":true})
    );
    let saved = || invoke("get-identity-comparison", Some(ARCHIVE), b"");
    assert_eq!(accepted(saved()), compared);
    let projected: Value = serde_json::from_slice(&cli(
        scanner,
        &["from-identity-comparison-snapshot", "workloads"],
        &compared,
    ))
    .unwrap();
    let local: Value = serde_json::from_slice(&read("local-workloads")).unwrap();
    for side in ["before", "after"] {
        assert_eq!(
            projected["result"]["items"][0][side]["versions"],
            local["result"]["items"][0][side]["versions"]
        );
    }
    query["comparison"]["through"] = archive["before"][0]["context"]["through"].clone();
    assert!(decode(call(
        "put-identity-event",
        None,
        &json!({"schema_version":1,"event":9803,"prior":9802,"run":9101,"ordinal":1,
                "asset":0,"version":0,"effective_ns":ns(END)}),
    ))["sequence"]
        .is_number());
    assert_eq!(accepted(call(review, None, &query)), compared);
    let latest = decode(call(history_op, None, &membership_request));
    assert_eq!(
        latest["items"][0]["membership"]["moved_object"]["declaration"]["declaration"]["event"],
        9803
    );
    assert!(latest["format_evidence"]["items"][0]["moved_object"].is_null());
    membership_request["identity"]["through"] = membership["origin_decision"]["through"].clone();
    assert_eq!(
        decode(call(history_op, None, &membership_request)),
        membership
    );

    administer("grant workload object update");
    refused(call(review, None, &query));
    refused(saved());
    administer("revoke workload object update");
    assert_eq!(accepted(saved()), compared);
}
