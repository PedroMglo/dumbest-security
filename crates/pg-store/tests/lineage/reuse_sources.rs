use super::{invoke, refused, result, Cluster, Value, FIXTURE};
use ds_domain::{
    credential_reuse::{
        review::{Relationship, Review},
        transfer::Source,
        CredentialKind, RecordedCapture, RecordedOrigins, ReuseSnapshot,
    },
    graph::timestamp,
    scan_lineage::ScanLineage,
    snapshot::Snapshot,
};
use serde_json::json;

#[test]
fn recorded_reuse_replays_exact_bound_captures_at_both_journal_cutoffs() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0007_credential_reuse.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
        include_str!("../../../../migrations/postgres/0047_credential_reuse_source.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let dates = ["2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z"];
    let times = dates.map(|date| timestamp(date).unwrap().timestamp_nanos_opt().unwrap());
    let fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
    let scans = times.map(|at| {
        let mut scan = fixture["scan"].clone();
        scan["started_ns"] = json!(at - 1_000_000);
        scan["completed_ns"] = json!(at);
        scan["summary"]["visited"] = json!(32);
        scan["summary"]["regular_file_visits"] = json!(32);
        scan["summary"]["unique_candidates"] = json!(32);
        scan["profiles"] = json!(vec!["dotenv"; 32]);
        Snapshot::decode(&serde_json::to_vec(&scan).unwrap()).unwrap()
    });
    let report = || {
        ReuseSnapshot::recorded(
            "2026-03-03T00:00:00Z",
            dates,
            RecordedOrigins {
                earlier: RecordedCapture {
                    sequence: 35,
                    candidates: 32,
                    ordinals: (0..32).rev().collect(),
                },
                later: RecordedCapture {
                    sequence: 36,
                    candidates: 32,
                    ordinals: (0..32).collect(),
                },
            },
            &[CredentialKind::Token; 64],
            &[0; 64],
        )
        .unwrap()
    };
    let encode = |ids| {
        Source::new(ids, scans.clone(), report())
            .unwrap()
            .encode()
            .unwrap()
    };
    let expected = encode([801, 802]);
    let send = |operation, run, body: &[u8]| invoke(&pg, operation, run, body);
    let put = |body: &[u8]| send("put-reuse-source", "88", body);
    let read = || send("get-reuse-source", "88", b"");
    let requested = |body: &[u8]| send("review-recorded-reuse", "88", body);
    let stored = json!({"stored":true});

    refused(put(&expected));
    refused(send("get-reuse", "88", b""));
    assert_eq!(
        result(send(
            "put-scan",
            "801",
            &serde_json::to_vec(&scans[0]).unwrap()
        )),
        stored
    );
    let mut different = serde_json::to_value(&scans[1]).unwrap();
    different["profiles"][0] = json!("ssh-public");
    assert_eq!(
        result(send(
            "put-scan",
            "803",
            &serde_json::to_vec(&different).unwrap()
        )),
        stored
    );
    refused(put(&encode([801, 803])));
    refused(send("get-reuse", "88", b""));
    for id in ["802", "804"] {
        assert_eq!(
            result(send(
                "put-scan",
                id,
                &serde_json::to_vec(&scans[1]).unwrap()
            )),
            stored
        );
    }
    assert!(pg.sql("ALTER TABLE ds_private.credential_reuse_source_v1 ADD CHECK (run_id <> 88)"));
    refused(put(&expected));
    refused(send("get-reuse", "88", b""));
    assert!(pg.sql("ALTER TABLE ds_private.credential_reuse_source_v1 DROP CONSTRAINT credential_reuse_source_v1_run_id_check"));

    assert_eq!(result(put(&expected)), stored);
    assert_eq!(result(put(&expected)), stored);
    refused(put(&encode([801, 804])));
    assert_eq!(Source::decode(&read().stdout), Source::decode(&expected));
    let mut unexpected: Value = serde_json::from_slice(&expected).unwrap();
    unexpected["report"]["raw_value"] = json!("SYNTHETIC-CANARY");
    refused(put(&serde_json::to_vec(&unexpected).unwrap()));

    let event = |id, prior, run, ordinal, asset, version, effective_ns| {
        let body = json!({"schema_version":1,"event":id,"prior":prior,"run":run,
            "ordinal":ordinal,"asset":asset,"version":version,"effective_ns":effective_ns});
        result(send(
            "put-identity-event",
            "",
            &serde_json::to_vec(&body).unwrap(),
        ))["sequence"]
            .as_i64()
            .unwrap()
    };
    assert_eq!(event(11, None, 801, 0, 7, 1, times[0]), 1);
    assert_eq!(event(12, None, 802, 0, 7, 2, times[1]), 2);
    assert_eq!(event(13, None, 804, 1, 7, 1, times[1]), 3);
    for (side, id) in ["801", "802"].into_iter().enumerate() {
        let refs = json!([{"workload":side+41,"occurrence":0,"observed_ns":times[side],"valid_from_ns":times[side]}]);
        let with_lineage = ScanLineage::from_reference_bytes(
            scans[side].clone(),
            &serde_json::to_vec(&refs).unwrap(),
        )
        .unwrap();
        assert_eq!(
            result(send(
                "put-lineage-with-receipt",
                id,
                &serde_json::to_vec(&with_lineage).unwrap()
            ))["sequence"],
            side + 1
        );
    }

    let pin = br#"{"schema_version":1,"through":3,"with_references":true,"references_through":1}"#;
    let replayed = requested(pin);
    assert!(
        replayed.status.success() && replayed.stderr.is_empty(),
        "{replayed:?}"
    );
    let reviewed = Review::decode(&replayed.stdout).unwrap();
    assert_eq!(reviewed.bindings().len(), 64);
    assert_eq!(reviewed.bindings()[31].decision.run, 35);
    assert_eq!(reviewed.bindings()[31].decision.ordinal, 0);
    assert_eq!(
        reviewed.bindings()[32]
            .decision
            .declaration
            .unwrap()
            .declaration
            .run,
        36
    );
    assert!(reviewed.bindings()[33].decision.declaration.is_none());
    assert_eq!(reviewed.pairs().count(), 1024);
    assert_eq!(
        reviewed.matches().next().unwrap().relationship,
        Relationship::DifferentVersionsOfOneAsset
    );
    let workloads = reviewed.workload_report().unwrap();
    assert_eq!(workloads.captures[0].coverage.receipt, Some(1));
    assert_eq!(workloads.captures[1].coverage.receipt, None);

    assert_eq!(event(14, Some(12), 802, 0, 0, 0, times[1]), 4);
    assert_eq!(requested(pin).stdout, replayed.stdout);
    let latest = requested(br#"{"schema_version":1,"with_references":true}"#);
    let latest = Review::decode(&latest.stdout).unwrap();
    assert_eq!(latest.through(), 4);
    assert_eq!(
        latest.bindings()[32]
            .decision
            .declaration
            .unwrap()
            .declaration
            .asset,
        0
    );
    assert!(latest.matches().next().is_none());
    assert_eq!(
        latest.workload_report().unwrap().captures[1]
            .coverage
            .receipt,
        Some(2)
    );
    for invalid in [
        br#"{"schema_version":1,"through":5}"#.as_slice(),
        br#"{"schema_version":1,"with_references":true,"references_through":3}"#,
        br#"{"schema_version":1,"references_through":1}"#,
    ] {
        refused(requested(invalid));
    }
    assert!(pg.sql("GRANT UPDATE ON ds_private.credential_reuse_source_v1 TO ds_coverage"));
    refused(requested(pin));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.credential_reuse_source_v1 FROM ds_coverage"));
    assert_eq!(requested(pin).stdout, replayed.stdout);
}
