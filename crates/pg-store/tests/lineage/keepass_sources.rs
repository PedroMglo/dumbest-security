use super::{invoke, keepass, refused, result, Cluster, Value, FIXTURE};
use ds_domain::{
    file_objects::history::Capture,
    keepass::{
        workloads::{transfer::Source, FileRole, Review},
        KeepassSnapshot, RecordedKeepassSource,
    },
    scan_lineage::ScanLineage,
};
use serde_json::json;

#[test]
fn keepass_workloads_replay_through_an_exact_scan_binding() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0011_keepass.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let lineage = ScanLineage::decode(FIXTURE).unwrap();
    let inventory = KeepassSnapshot::decode(keepass::INVENTORY)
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
    let bytes = inventory.encode().unwrap();
    let source = |run| {
        Source::new(
            run,
            lineage.scan().clone(),
            KeepassSnapshot::decode(&bytes).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let put = |run, frame: &[u8]| invoke(&pg, "put-keepass-source", run, frame);
    let get = |run| invoke(&pg, "get-keepass", run, b"");
    let query = |run, query: &Value| {
        invoke(
            &pg,
            "review-keepass-workloads",
            run,
            &serde_json::to_vec(query).unwrap(),
        )
    };
    let reopen = |out| Review::decode(&serde_json::to_vec(&result(out)).unwrap()).unwrap();
    let stored = json!({"stored":true});
    let request = json!({"schema_version":1,
        "effective_at":"2023-11-14T22:13:23Z","known_at":"2026-03-01T00:00:00Z"});
    assert_eq!(result(invoke(&pg, "put-lineage", "71", FIXTURE)), stored);
    refused(put("501", &source(71)));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0034_keepass_source.sql"
    )));
    let mut different: Value = serde_json::from_slice(FIXTURE).unwrap();
    different["scan"]["profiles"][0] = json!("ssh-public");
    assert_eq!(
        result(invoke(
            &pg,
            "put-lineage",
            "72",
            &serde_json::to_vec(&different).unwrap()
        )),
        stored
    );
    refused(put("501", &source(72)));
    refused(get("501"));
    let mut invalid: Value = serde_json::from_slice(&source(71)).unwrap();
    invalid["inventory"]["recorded_source"]["path"] = json!("CANARY");
    refused(put("501", &serde_json::to_vec(&invalid).unwrap()));
    assert!(pg.sql("ALTER TABLE ds_private.keepass_source_v1 ADD CONSTRAINT fixture_limit CHECK(scan_run_id <> 71)"));
    refused(put("501", &source(71)));
    refused(get("501"));
    assert!(pg.sql("ALTER TABLE ds_private.keepass_source_v1 DROP CONSTRAINT fixture_limit"));
    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| put("501", &source(71)));
        let b = scope.spawn(|| put("501", &source(71)));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(result(a), stored);
    assert_eq!(result(b), stored);
    assert_eq!(result(invoke(&pg, "put-lineage", "73", FIXTURE)), stored);
    refused(put("501", &source(73)));
    assert_eq!(result(invoke(&pg, "put-keepass", "502", &bytes)), stored);
    refused(query("502", &request));

    let before = reopen(query("501", &request));
    assert!(before
        .report()
        .unwrap()
        .reference_coverage
        .receipt
        .is_none());
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "71", b"")),
        json!({"sequence":1})
    );
    let review = reopen(query("501", &request));
    let report = review.report().unwrap();
    assert_eq!(report.capture.sequence, 17);
    assert_eq!(report.files[0].role, FileRole::Vault);
    assert!(report.files[0].declarations.active.is_empty());
    assert_eq!(report.files[1].role, FileRole::KeyFile);
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert_eq!(report.files[1].declarations.not_yet_effective, 1);
    let graph = review.graph().unwrap();
    assert!(graph
        .graph()
        .relationships
        .iter()
        .any(|edge| { edge.from_id == "workload.7" && edge.to_id == "file.key" }));
    let mut pinned = request.clone();
    pinned["references_through"] = json!(0);
    assert_eq!(reopen(query("501", &pinned)), before);
    refused(query(
        "501",
        &json!({"schema_version":1,"references_through":2}),
    ));
    assert!(pg.sql("GRANT UPDATE(scan_run_id) ON ds_private.keepass_source_v1 TO ds_coverage"));
    refused(query("501", &request));
    assert!(pg.sql("REVOKE UPDATE(scan_run_id) ON ds_private.keepass_source_v1 FROM ds_coverage"));
    assert!(pg.sql("ALTER TABLE ds_private.keepass_source_v1 DROP CONSTRAINT keepass_source_v1_scan_run_id_fkey"));
    refused(query("501", &request));
    assert!(pg.sql("ALTER TABLE ds_private.keepass_source_v1 ADD FOREIGN KEY (scan_run_id) REFERENCES ds_private.scan_v1(run_id)"));
    assert_eq!(reopen(query("501", &request)), review);
    exercise_paired_workloads(&pg, &lineage, &request);
}

fn exercise_paired_workloads(pg: &Cluster, first: &ScanLineage, request: &Value) {
    use ds_domain::keepass::{workloads::comparison::Comparison, KeepassComparison};

    let mut second: Value = serde_json::from_slice(FIXTURE).unwrap();
    for field in ["started_ns", "completed_ns"] {
        second["scan"][field] = json!(second["scan"][field].as_i64().unwrap() + 1_000_000_000);
    }
    second["references"] = json!([{
        "workload":70, "occurrence":1, "observed_ns":1700000003000000000_i64,
        "valid_from_ns":1700000002000000000_i64
    }]);
    let encoded = serde_json::to_vec(&second).unwrap();
    let second = ScanLineage::decode(&encoded).unwrap();
    assert_eq!(
        result(invoke(pg, "put-lineage", "74", &encoded)),
        json!({"stored":true})
    );
    assert_eq!(
        result(invoke(pg, "attach-workload-references", "74", b"")),
        json!({"sequence":2})
    );
    let record = |sequence, completed_at: &str| RecordedKeepassSource {
        capture: Capture {
            sequence,
            completed_at: completed_at.into(),
            complete: true,
            profile_registry_version: 2,
            candidates: 2,
        },
        vault_ordinal: 1,
        key_file_ordinal: Some(0),
    };
    let pair = KeepassComparison::decode(include_bytes!(
        "../../../../fixtures/keepass-comparison-v1.json"
    ))
    .unwrap()
    .with_recorded_sources([
        record(17, "2023-11-14T22:13:21Z"),
        record(18, "2023-11-14T22:13:22Z"),
    ])
    .unwrap();
    let pair = serde_json::to_value(pair).unwrap();
    let mut input = serde_json::to_vec(&pair).unwrap();
    for (side, scan, scan_run, id) in [
        ("earlier", first.scan(), 71, "503"),
        ("later", second.scan(), 74, "504"),
    ] {
        let inventory = KeepassSnapshot::decode(&serde_json::to_vec(&pair[side]).unwrap()).unwrap();
        let source = Source::new(scan_run, scan.clone(), inventory).unwrap();
        assert_eq!(
            result(invoke(
                pg,
                "put-keepass-source",
                id,
                &source.encode().unwrap()
            )),
            json!({"stored":true})
        );
        let mut query = request.clone();
        if side == "later" {
            query["known_at"] = json!("2026-03-02T00:00:00Z");
            query["effective_at"] = json!("2023-11-14T22:13:24Z");
        }
        let review = result(invoke(
            pg,
            "review-keepass-workloads",
            id,
            &serde_json::to_vec(&query).unwrap(),
        ));
        input.push(b'\n');
        input.extend(serde_json::to_vec(&review).unwrap());
    }
    input.extend(b"\n{\"workloads\":[{\"earlier\":7,\"later\":70}]}");
    let comparison = Comparison::from_records(&input).unwrap();
    let projected = serde_json::to_value(comparison.report().unwrap()).unwrap();
    assert_eq!(
        projected["workloads"][0]["files"][0]["change"],
        "active_later_only"
    );
    assert_eq!(
        projected["workloads"][0]["files"][1]["change"],
        "active_earlier_only"
    );
    let bytes = comparison.encode().unwrap();
    let put = |id, frame: &[u8]| invoke(pg, "put-keepass-workload-comparison", id, frame);
    let get = |id| invoke(pg, "get-keepass-workload-comparison", id, b"");
    let list = |after| invoke(pg, "list-keepass-workload-comparisons", after, b"");
    refused(put("97", &bytes));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0035_keepass_workload_comparison.sql"
    )));
    assert_eq!(result(put("97", &bytes)), json!({"stored":true}));
    let reopened = result(get("97"));
    assert_eq!(
        Comparison::decode(&serde_json::to_vec(&reopened).unwrap()),
        Some(comparison)
    );
    let mut conflict = reopened.clone();
    conflict["alignment"]["workloads"] = json!([]);
    refused(put("97", &serde_json::to_vec(&conflict).unwrap()));
    assert_eq!(
        result(put("97", &serde_json::to_vec(&reopened).unwrap())),
        json!({"stored":true})
    );
    let page = result(list(""));
    assert_eq!(page["runs"][0]["earlier"]["reference_receipt"], 1);
    assert_eq!(page["runs"][0]["later"]["reference_receipt"], 2);
    assert_eq!(page["runs"][0]["matched_entries"], 1);
    assert_eq!(result(list("97"))["runs"], json!([]));

    let replay = |sources: &Value| {
        invoke(
            pg,
            "replay-keepass-workload-comparison",
            "97",
            &serde_json::to_vec(sources).unwrap(),
        )
    };
    let sources = json!({
        "schema_version":1, "inventory_comparison":"88", "earlier":"503", "later":"504"
    });
    refused(replay(&sources));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0012_keepass_comparison.sql"
    )));
    refused(replay(&sources));
    assert_eq!(
        result(invoke(
            pg,
            "put-keepass-comparison",
            "88",
            &serde_json::to_vec(&pair).unwrap()
        )),
        json!({"stored":true})
    );
    assert_eq!(result(replay(&sources)), reopened);
    assert_eq!(
        result(invoke(pg, "attach-workload-references", "73", b"")),
        json!({"sequence":3})
    );
    assert_eq!(result(replay(&sources)), reopened);

    assert_eq!(
        result(invoke(
            pg,
            "put-keepass",
            "505",
            &serde_json::to_vec(&pair["later"]).unwrap()
        )),
        json!({"stored":true})
    );
    let mut different = pair;
    different["matches"] = json!([]);
    assert_eq!(
        result(invoke(
            pg,
            "put-keepass-comparison",
            "89",
            &serde_json::to_vec(&different).unwrap()
        )),
        json!({"stored":true})
    );
    for (field, invalid) in [
        ("inventory_comparison", "89"),
        ("earlier", "504"),
        ("later", "505"),
        ("later", "0504"),
    ] {
        let mut wrong = sources.clone();
        wrong[field] = json!(invalid);
        refused(replay(&wrong));
    }
    assert!(pg.sql("GRANT UPDATE(scan_run_id) ON ds_private.keepass_source_v1 TO ds_coverage"));
    refused(replay(&sources));
    assert!(pg.sql("REVOKE UPDATE(scan_run_id) ON ds_private.keepass_source_v1 FROM ds_coverage"));
    assert_eq!(result(replay(&sources)), reopened);

    assert!(pg
        .sql("GRANT UPDATE(snapshot) ON ds_private.keepass_workload_comparison_v1 TO ds_coverage"));
    refused(list(""));
    assert!(pg.sql(
        "REVOKE UPDATE(snapshot) ON ds_private.keepass_workload_comparison_v1 FROM ds_coverage"
    ));
    assert!(pg.sql(
        "INSERT INTO ds_private.keepass_workload_comparison_v1
        SELECT id, snapshot FROM generate_series(98,113) AS id
        CROSS JOIN ds_private.keepass_workload_comparison_v1 WHERE run_id=97"
    ));
    assert_eq!(result(list(""))["next_after"], "112");
    assert!(pg.sql(
        "UPDATE ds_private.keepass_workload_comparison_v1
        SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=113"
    ));
    refused(list(""));
    refused(get("113"));
}
