use super::{broker_command, invoke, refused, result, Cluster, Value, FIXTURE};
use ds_domain::{
    file_objects::history::{Capture, Page as FileHistory},
    formats::{
        occurrence_review::{
            capture_impact::{
                comparison::{Comparison, Outcome, MAX_BYTES, MAX_REQUEST_BYTES},
                Snapshot as Impact,
            },
            transfer::{
                history::Page as HistoryPage, Batch, Eligibility, Observation, ReadEligibility,
                BATCH_SIZE,
            },
            Page, PAGE_SIZE,
        },
        Format, FormatSnapshot,
    },
    scan_lineage::ScanLineage,
};
use serde_json::json;

const OBSERVED: &str = "2023-11-14T22:13:22Z";
const EFFECTIVE: &str = "2023-11-14T22:13:23Z";
const LATER: &str = "2023-11-14T22:13:24Z";

fn observation(ordinal: u32, source_sequence: i64, at: &str, format: Format) -> Observation {
    Observation {
        ordinal,
        source_sequence,
        sample: FormatSnapshot::new(at, vec![(format, false)])
            .unwrap()
            .sample_evidence(0)
            .unwrap(),
    }
}

#[test]
fn file_history_reopens_each_position_at_a_pinned_observation_cutoff() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let fixture = ScanLineage::decode(FIXTURE).unwrap();
    let mut scans = Vec::new();
    let mut captures = Vec::new();
    for index in 0..18 {
        let run = 501 + index;
        let mut wire = json!(fixture.scan());
        wire["completed_ns"] = json!(fixture.scan().completed_ns() + index * 1_000_000_000);
        let bytes = serde_json::to_vec(&wire).unwrap();
        let scan = ds_domain::snapshot::Snapshot::decode(&bytes).unwrap();
        assert_eq!(
            result(invoke(&pg, "put-scan", &run.to_string(), &bytes)),
            json!({"stored":true})
        );
        captures.push(Capture {
            sequence: 101 + index,
            completed_at: scan.capture_run().completed_at.unwrap(),
            complete: true,
            profile_registry_version: 2,
            candidates: 2,
        });
        scans.push(scan);
    }
    let import = |index: usize, observations| {
        let batch = Batch::new(scans[index].clone(), observations).unwrap();
        result(invoke(
            &pg,
            "put-occurrence-formats",
            &(501 + index).to_string(),
            &batch.encode().unwrap(),
        ))
    };
    assert_eq!(
        import(
            0,
            vec![observation(0, 100, OBSERVED, Format::AssignmentText)]
        ),
        json!({"sequences":[1]})
    );
    assert_eq!(
        import(
            1,
            vec![
                observation(0, 301, LATER, Format::JsonObject),
                observation(1, 401, LATER, Format::Toml),
            ]
        ),
        json!({"sequences":[2,3]})
    );

    let entries: Vec<_> = captures[1..17]
        .iter()
        .enumerate()
        .map(|(index, capture)| {
            let (location, object) = if index == 0 {
                (
                    json!({"position":{"ordinal":0,"profile":"dotenv"},"metadata_changed":false,"object":"different_tag"}),
                    json!({"status":"matched","position":{"ordinal":1,"profile":"ssh-public"},
                           "same_path":false,"metadata_changed":true,"modified_time_changed":true}),
                )
            } else {
                (Value::Null, json!({"status":"no_tag_match"}))
            };
            json!({"capture":capture,"location":location,"object":object})
        })
        .collect();
    let bindings: Vec<_> = (0..17)
        .map(|index| json!({"capture":101+index,"run":501+index}))
        .collect();
    let mut first = json!({
        "schema_version":1,
        "history":{
            "schema_version":1,"origin":captures[0],"occurrence":{"ordinal":0,"profile":"dotenv"},
            "through":118,"after":101,"items":entries,"next_after":117
        },
        "runs":bindings
    });
    let query = |request: &Value| {
        invoke(
            &pg,
            "review-file-object-history",
            "",
            &serde_json::to_vec(request).unwrap(),
        )
    };
    let check = query(&first);
    assert!(check.status.success(), "{check:?}");
    let page = FileHistory::decode(&check.stdout).unwrap();
    let annotations = page.verified_formats.unwrap();
    assert_eq!(annotations.through, 3);
    assert_eq!(annotations.origin.unwrap().capture, 101);
    assert_eq!(
        annotations.items[0]
            .original_location
            .as_ref()
            .unwrap()
            .sequence,
        2
    );
    assert_eq!(
        annotations.items[0].moved_object.as_ref().unwrap().sequence,
        3
    );
    assert_eq!(page.next_after, Some(117));

    let mut next = first.clone();
    next["history"]["after"] = json!(117);
    next["history"]["next_after"] = Value::Null;
    next["history"]["items"] = json!([{
        "capture":captures[17],"location":null,"object":{"status":"no_tag_match"}
    }]);
    next["runs"] = json!([{"capture":101,"run":501},{"capture":118,"run":518}]);
    refused(query(&next));
    next["through"] = json!(3);
    let continued = result(query(&next));
    assert_eq!(
        continued["verified_formats"]["items"],
        json!([{"original_location":null,"moved_object":null}])
    );
    assert_eq!(continued["items"][0]["capture"]["sequence"], json!(118));

    assert_eq!(
        import(1, vec![observation(1, 402, LATER, Format::JsonObject)]),
        json!({"sequences":[4]})
    );
    assert_eq!(
        import(1, vec![observation(1, 399, LATER, Format::Toml)]),
        json!({"sequences":[5]})
    );
    let latest = result(query(&first));
    assert_eq!(latest["verified_formats"]["through"], 5);
    assert_eq!(
        latest["verified_formats"]["items"][0]["moved_object"]["sequence"],
        4
    );
    first["through"] = json!(3);
    assert_eq!(query(&first).stdout, check.stdout);

    for (path, replacement) in [
        ("/history/occurrence/profile", json!("ssh-public")),
        ("/history/items/0/capture/complete", json!(false)),
        ("/history/items/0/object/position/profile", json!("dotenv")),
        ("/runs/1/run", json!(598)),
        ("/runs/1/run", json!(501)),
        ("/runs/1/capture", json!(103)),
        ("/through", json!(6)),
    ] {
        let mut invalid = first.clone();
        *invalid.pointer_mut(path).unwrap() = replacement;
        refused(query(&invalid));
    }

    let mut identities = first.clone();
    identities["identity"] = json!({"effective_at": LATER});
    refused(query(&identities));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0017_identity_journal.sql"
    )));
    let append = |event, prior, run, ordinal, asset, version| {
        let body = json!({"schema_version":1,"event":event,"prior":prior,"run":run,"ordinal":ordinal,
            "asset":asset,"version":version,"effective_ns":1_700_000_001_000_000_000i64});
        result(invoke(
            &pg,
            "put-identity-event",
            "",
            &serde_json::to_vec(&body).unwrap(),
        ))
    };
    assert_eq!(append(81, None, 501, 0, 7, 1), json!({"sequence":1}));
    assert_eq!(append(82, None, 502, 0, 88, 1), json!({"sequence":2}));
    assert_eq!(append(83, None, 502, 1, 7, 2), json!({"sequence":3}));
    let baseline = query(&identities);
    assert!(baseline.status.success());
    let page = FileHistory::decode(&baseline.stdout).unwrap();
    let origin = page.origin_decision.as_ref().unwrap();
    assert_eq!(origin.run, 101);
    assert_eq!(origin.through, 3);
    assert_eq!(origin.declaration.unwrap().declaration.asset, 7);
    let later = page.items[0].membership.as_ref().unwrap();
    let location = later.original_location.as_ref().unwrap();
    let moved = later.moved_object.as_ref().unwrap();
    assert_eq!((location.run, location.ordinal), (102, 0));
    assert_eq!((moved.run, moved.ordinal), (102, 1));
    assert_eq!(location.declaration.unwrap().declaration.asset, 88);
    assert_eq!(moved.declaration.unwrap().declaration.version, 2);
    assert!(page.items[1]
        .membership
        .as_ref()
        .unwrap()
        .moved_object
        .is_none());
    assert_eq!(page.verified_formats.unwrap().through, 3);

    assert_eq!(append(84, Some(83), 502, 1, 0, 0), json!({"sequence":4}));
    let updated = result(query(&identities));
    assert_eq!(updated["origin_decision"]["through"], 4);
    assert_eq!(updated["verified_formats"]["through"], 3);
    let withdrawn = &updated["items"][0]["membership"]["moved_object"]["declaration"];
    assert_eq!(withdrawn["declaration"]["asset"], 0);
    assert_eq!(withdrawn["declaration"]["event"], 84);
    identities["identity"]["through"] = json!(3);
    assert_eq!(query(&identities).stdout, baseline.stdout);
    let mut unknown = identities.clone();
    unknown["identity"]["through"] = json!(0);
    let unknown = result(query(&unknown));
    assert!(unknown["origin_decision"]["declaration"].is_null());
    assert!(unknown["items"][0]["membership"]["moved_object"]["declaration"].is_null());

    next["identity"] = json!({"effective_at": LATER});
    refused(query(&next));
    next["identity"]["through"] = json!(3);
    let continued = result(query(&next));
    assert_eq!(continued["origin_decision"]["through"], 3);
    assert_eq!(
        continued["items"][0]["membership"],
        json!({"original_location":null,"moved_object":null})
    );
    for (field, invalid) in [
        ("/identity/through", json!(-1)),
        ("/identity/through", json!(5)),
        ("/identity/effective_at", json!("2000")),
        ("/identity", Value::Null),
    ] {
        let mut tampered = identities.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        refused(query(&tampered));
    }
    assert!(pg.sql("GRANT UPDATE (asset) ON ds_private.identity_event_v1 TO ds_coverage"));
    refused(query(&identities));
    assert_eq!(query(&first).stdout, check.stdout);
}

#[test]
fn file_history_replays_declared_formats_at_its_own_cutoff() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let call = |op, run, body: &Value| invoke(&pg, op, run, &serde_json::to_vec(body).unwrap());
    let fixture = ScanLineage::decode(FIXTURE).unwrap();
    let first = fixture.scan().clone();
    let mut later = json!(first);
    later["completed_ns"] = json!(first.completed_ns() + 1_000_000_000i64);
    let later =
        ds_domain::snapshot::Snapshot::decode(&serde_json::to_vec(&later).unwrap()).unwrap();
    let capture = |sequence, scan: &ds_domain::snapshot::Snapshot| Capture {
        sequence,
        completed_at: scan.capture_run().completed_at.unwrap(),
        complete: true,
        profile_registry_version: 2,
        candidates: 2,
    };
    for (run, scan, samples) in [
        (
            "72",
            &first,
            vec![observation(0, 100, OBSERVED, Format::JsonObject)],
        ),
        (
            "41",
            &later,
            vec![observation(1, 200, LATER, Format::AssignmentText)],
        ),
    ] {
        assert_eq!(
            result(call("put-scan", run, &json!(scan))),
            json!({"stored":true})
        );
        let batch = Batch::new(scan.clone(), samples).unwrap();
        assert!(result(invoke(
            &pg,
            "put-occurrence-formats",
            run,
            &batch.encode().unwrap()
        ))["sequences"]
            .is_array());
    }
    let append = |event, prior, run, ordinal, asset, version| {
        result(call(
            "put-identity-event",
            "",
            &json!({"schema_version":1,"event":event,"prior":prior,
            "run":run,"ordinal":ordinal,"asset":asset,"version":version,"effective_ns":1_700_000_001_000_000_000i64}),
        ))
    };
    assert_eq!(append(81, None, 72, 0, 7, 1), json!({"sequence":1}));
    assert_eq!(append(82, None, 41, 0, 88, 1), json!({"sequence":2}));
    assert_eq!(append(83, None, 41, 1, 7, 2), json!({"sequence":3}));
    let mut query = json!({"schema_version":1,"history":{
        "schema_version":1,"origin":capture(101,&first),"occurrence":{"ordinal":0,"profile":"dotenv"},
        "through":102,"after":101,"next_after":null,"items":[{"capture":capture(102,&later),
            "location":{"position":{"ordinal":0,"profile":"dotenv"},"metadata_changed":false,"object":"different_tag"},
            "object":{"status":"matched","position":{"ordinal":1,"profile":"ssh-public"},"same_path":false,"metadata_changed":true,"modified_time_changed":true}}]},
        "runs":[{"capture":101,"run":72},{"capture":102,"run":41}],
        "identity":{"effective_at":LATER},"format_evidence":{}});
    let review = |input: &Value| call("review-file-object-history", "", input);
    refused(review(&query));
    for migration in [
        include_str!("../../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../../migrations/postgres/0019_identity_format_evidence.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    for (run, time, format) in [
        ("91", OBSERVED, Format::AssignmentText),
        ("92", LATER, Format::Toml),
        ("93", LATER, Format::JsonObject),
    ] {
        let report = FormatSnapshot::new(time, vec![(format, false)]).unwrap();
        assert_eq!(
            result(call("put-format", run, &json!(report))),
            json!({"stored":true})
        );
    }
    let declare = |event, prior, source| {
        result(call(
            "declare-identity-format",
            "",
            &json!({
                "schema_version":1,"event":event,"prior":prior,"effective_ns":1_700_000_004_000_000_000i64,"source":source
            }),
        ))
    };
    assert_eq!(
        declare(81, 0, json!({"run":91,"position":0})),
        json!({"sequence":1})
    );
    assert_eq!(
        declare(83, 0, json!({"run":92,"position":0})),
        json!({"sequence":2})
    );
    let initial = review(&query);
    let page = FileHistory::decode(&initial.stdout).unwrap();
    let evidence = page.format_evidence.as_ref().unwrap();
    assert_eq!(evidence.through, 2);
    assert_eq!(evidence.origin.as_ref().unwrap().membership_sequence, 1);
    assert!(evidence.items[0].original_location.is_none());
    assert_eq!(
        evidence.items[0]
            .moved_object
            .as_ref()
            .unwrap()
            .membership_sequence,
        3
    );
    let initial_view = serde_json::to_value(page.view()).unwrap();
    assert_eq!(
        initial_view["format_evidence"]["items"][0]["moved_object"]["sample"]["observations"],
        json!(["toml"])
    );
    assert_eq!(
        initial_view["verified_formats"]["items"][0]["moved_object"]["sample"]["observations"],
        json!(["assignment-text"])
    );

    assert_eq!(
        declare(82, 0, json!({"run":93,"position":0})),
        json!({"sequence":3})
    );
    assert_eq!(declare(83, 2, Value::Null), json!({"sequence":4}));
    let changed = review(&query);
    let changed = FileHistory::decode(&changed.stdout).unwrap();
    let view = serde_json::to_value(changed.view()).unwrap();
    assert_eq!(view["origin_decision"]["through"], 3);
    assert_eq!(view["verified_formats"]["through"], 2);
    assert_eq!(
        view["format_evidence"]["items"][0]["original_location"]["sample"]["observations"],
        json!(["json-object"])
    );
    assert_eq!(
        view["format_comparisons"][0]["moved_object"]["unavailable"],
        "target_withdrawn"
    );
    assert_eq!(view["verified_formats"], initial_view["verified_formats"]);
    query["through"] = json!(2);
    query["identity"]["through"] = json!(3);
    query["format_evidence"]["through"] = json!(2);
    assert_eq!(review(&query).stdout, initial.stdout);
    assert_eq!(append(84, Some(83), 41, 1, 0, 0), json!({"sequence":4}));
    let mut later_identity = query.clone();
    later_identity["identity"]["through"] = json!(4);
    assert!(
        result(review(&later_identity))["format_evidence"]["items"][0]["moved_object"].is_null()
    );
    assert_eq!(review(&query).stdout, initial.stdout);

    let mut invalid = query.clone();
    invalid.as_object_mut().unwrap().remove("identity");
    refused(review(&invalid));
    for cutoff in [-1, 5] {
        let mut invalid = query.clone();
        invalid["format_evidence"]["through"] = json!(cutoff);
        refused(review(&invalid));
    }
    let mut continued = query.clone();
    continued["history"]["after"] = json!(102);
    continued["history"]["items"] = json!([]);
    continued["runs"].as_array_mut().unwrap().pop();
    continued["format_evidence"] = json!({});
    refused(review(&continued));
    continued["format_evidence"]["through"] = json!(2);
    assert_eq!(
        result(review(&continued))["format_evidence"]["items"],
        json!([])
    );

    assert!(pg.sql(
        "GRANT UPDATE (effective_ns) ON ds_private.identity_format_evidence_v1 TO ds_coverage"
    ));
    refused(review(&query));
    query.as_object_mut().unwrap().remove("format_evidence");
    assert!(review(&query).status.success());
}

#[test]
fn archives_verified_identity_comparisons_against_pinned_origins() {
    use ds_domain::identity_lineage::snapshot::comparison::storage::StoredComparison;

    const FIRST: i64 = 1_700_000_003_000_000_000;
    const SECOND: i64 = 1_700_000_005_000_000_000;
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../../migrations/postgres/0016_identity_comparison.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
        include_str!("../../../../migrations/postgres/0019_identity_format_evidence.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let scan = ScanLineage::decode(FIXTURE).unwrap().scan().clone();
    let call = |operation, run, body: &Value| {
        invoke(&pg, operation, run, &serde_json::to_vec(body).unwrap())
    };
    let read = |run| invoke(&pg, "get-identity-comparison", run, b"");
    let list = |after| invoke(&pg, "list-identity-comparisons", after, b"");
    let put = |run: &str, body: &[u8]| invoke(&pg, "put-identity-comparison", run, body);
    let version = |sequence, format| {
        let archived = Batch::new(
            scan.clone(),
            vec![observation(0, sequence, OBSERVED, format)],
        )
        .unwrap()
        .encode()
        .unwrap();
        result(invoke(&pg, "put-occurrence-formats", "55", &archived))
    };
    assert_eq!(
        result(invoke(&pg, "put-lineage", "55", FIXTURE)),
        json!({"stored":true})
    );
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "55", b"")),
        json!({"sequence":1})
    );
    for (event, ordinal, prior, version, effective_ns) in [
        (1, 0, None, 1, FIRST),
        (2, 1, None, 1, FIRST),
        (3, 0, Some(1), 2, SECOND),
    ] {
        let declaration = json!({"schema_version":1,"event":event,"prior":prior,"run":55,
            "ordinal":ordinal,"asset":7,"version":version,"effective_ns":effective_ns});
        assert_eq!(
            result(call("put-identity-event", "", &declaration))["sequence"],
            event
        );
    }
    let declared = FormatSnapshot::new(OBSERVED, vec![(Format::Toml, false)]).unwrap();
    assert_eq!(
        result(call(
            "put-format",
            "51",
            &serde_json::to_value(declared).unwrap()
        )),
        json!({"stored":true})
    );
    assert_eq!(
        result(call(
            "declare-identity-format",
            "",
            &json!({"schema_version":1,"event":1,
        "prior":0,"effective_ns":FIRST,"source":{"run":51,"position":0}})
        )),
        json!({"sequence":1})
    );
    assert_eq!(version(10, Format::JsonObject), json!({"sequences":[1]}));

    let comparison = |through| {
        let out = call(
            "identity-comparison-snapshot",
            "",
            &json!({"schema_version":1,"asset":7,
            "earlier_ns":FIRST,"later_ns":SECOND,"through":3,"references_through":1,"formats_through":1,
            "verified_formats_through":through}),
        );
        assert!(out.status.success(), "{out:?}");
        out.stdout
    };
    let original = comparison(1);
    let decoded: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(decoded["schema_version"], 3);
    let mut forged = decoded.clone();
    for side in ["before", "after"] {
        forged[side][0]["verified_formats"]["observations"][0]["sample"]["observations"] =
            json!(["json-array"]);
    }
    let canonical = StoredComparison::decode(&serde_json::to_vec(&forged).unwrap())
        .unwrap()
        .encode()
        .unwrap();
    refused(put("71", &canonical));
    refused(read("71"));
    for side in ["before", "after"] {
        forged[side][0]["verified_formats"]["observations"] = json!([]);
    }
    let missing = serde_json::to_vec(&forged).unwrap();
    assert!(StoredComparison::decode(&missing).is_some());
    refused(put("71", &missing));
    assert!(result(list(""))["runs"].as_array().unwrap().is_empty());

    let results = std::thread::scope(|scope| {
        let first = scope.spawn(|| put("71", &original));
        let second = scope.spawn(|| put("71", &original));
        [first.join().unwrap(), second.join().unwrap()]
    });
    for out in results {
        assert_eq!(result(out), json!({"stored":true}));
    }
    assert_eq!(read("71").stdout, original);

    assert_eq!(version(20, Format::JsonArray), json!({"sequences":[2]}));
    let current = comparison(2);
    refused(put("71", &current));
    assert_eq!(read("71").stdout, original);
    assert_eq!(result(put("72", &current)), json!({"stored":true}));
    for run in 9000..=9004 {
        assert_eq!(
            result(put(&run.to_string(), &original)),
            json!({"stored":true})
        );
    }
    let first = result(list("8999"));
    assert_eq!(first["runs"].as_array().unwrap().len(), 4);
    assert_eq!(first["next_after"], "9003");
    assert_eq!(first["runs"][0]["verified_formats_through"], 1);
    assert_eq!(first["runs"][0]["formats_through"], 1);
    assert_eq!(result(list("9003"))["runs"][0]["run"], "9004");

    assert!(pg.sql("GRANT UPDATE(sample) ON ds_private.occurrence_format_v1 TO ds_coverage"));
    refused(read("71"));
    refused(list("8999"));
    assert!(pg.sql("REVOKE UPDATE(sample) ON ds_private.occurrence_format_v1 FROM ds_coverage"));
    let replacement: String = canonical.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(pg.sql(&format!("UPDATE ds_private.identity_comparison_v1 SET snapshot=decode('{replacement}','hex') WHERE run_id=9004")));
    refused(read("9004"));
    refused(list("8999"));
    assert_eq!(read("9003").stdout, original);

    assert!(pg.sql("UPDATE ds_private.occurrence_format_v1 SET sample=convert_to(replace(convert_from(sample,'UTF8'),'json-object','json-array'),'UTF8') WHERE sequence=1"));
    refused(read("71"));
    assert_eq!(read("72").stdout, current);
    refused(put("71", &original));
}

#[test]
fn identity_pages_bind_archived_observations_to_exact_members_under_one_cutoff() {
    use ds_domain::identity_lineage::snapshot::{comparison::ComparisonSnapshot, IdentitySnapshot};

    const FIRST: i64 = 1_700_000_003_000_000_000;
    const SECOND: i64 = 1_700_000_005_000_000_000;
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let mut fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
    for field in ["visited", "regular_file_visits", "unique_candidates"] {
        fixture["scan"]["summary"][field] = json!(33);
    }
    fixture["scan"]["profiles"] = json!(vec!["dotenv"; 33]);
    let lineage = serde_json::to_vec(&fixture).unwrap();
    let scan = ScanLineage::decode(&lineage).unwrap().scan().clone();
    for run in ["55", "80"] {
        assert_eq!(
            result(invoke(&pg, "put-lineage", run, &lineage)),
            json!({"stored":true})
        );
        assert!(
            result(invoke(&pg, "attach-workload-references", run, b""))["sequence"].is_number()
        );
    }
    let command =
        |operation, body: &Value| invoke(&pg, operation, "", &serde_json::to_vec(body).unwrap());
    let page = |body: &Value| {
        let out = command("identity-snapshot", body);
        assert!(out.status.success(), "{out:?}");
        assert!(IdentitySnapshot::decode_page(&out.stdout).is_some());
        serde_json::from_slice::<IdentitySnapshot>(&out.stdout).unwrap()
    };
    for index in 0..33 {
        let run = if index % 2 == 0 { 55 } else { 80 };
        let appointment = json!({"schema_version":1,"event":index+1,"prior":null,"run":run,
            "ordinal":index/2,"asset":7,"version":1,"effective_ns":FIRST});
        assert_eq!(
            result(command("put-identity-event", &appointment))["sequence"],
            index + 1
        );
    }
    let plain = json!({"schema_version":1,"asset":7,"effective_ns":FIRST});
    assert!(page(&plain).verified_formats().is_none());
    let request = json!({"schema_version":1,"asset":7,"effective_ns":FIRST,
        "with_references":true,"with_verified_formats":true});
    refused(command("identity-snapshot", &request));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0024_occurrence_formats.sql"
    )));
    let empty = page(&request);
    assert_eq!(empty.verified_formats().unwrap().through(), 0);
    assert!(empty.verified_formats().unwrap().observations().is_empty());

    let import = |run, samples| {
        let batch = Batch::new(scan.clone(), samples).unwrap().encode().unwrap();
        result(invoke(&pg, "put-occurrence-formats", run, &batch))
    };
    assert_eq!(
        import(
            "55",
            vec![
                observation(0, 10, OBSERVED, Format::JsonObject),
                observation(16, 11, LATER, Format::ZipHeader)
            ]
        ),
        json!({"sequences":[1,2]})
    );
    assert_eq!(
        import("80", vec![observation(0, 10, OBSERVED, Format::JsonArray)]),
        json!({"sequences":[3]})
    );
    let first = page(&request);
    assert_eq!(first.context().next_after, Some(32));
    assert_eq!(first.context().references_through, Some(2));
    let key = |report: &IdentitySnapshot| {
        report
            .verified_formats()
            .unwrap()
            .observations()
            .iter()
            .map(|evidence| (evidence.capture, evidence.ordinal, evidence.sequence))
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&first), [(55, 0, 1), (80, 0, 3)]);
    let mut pinned = request.clone();
    pinned["through"] = json!(33);
    pinned["references_through"] = json!(2);
    pinned["verified_formats_through"] = json!(3);
    let mut next = pinned.clone();
    next["after"] = json!(32);
    let last = page(&next);
    assert!(last.context().next_after.is_none());
    assert_eq!(key(&last), [(55, 16, 2)]);

    assert_eq!(
        import("55", vec![observation(0, 50, LATER, Format::JsonArray)]),
        json!({"sequences":[4]})
    );
    assert_eq!(
        import("55", vec![observation(0, 2, OBSERVED, Format::Opaque)]),
        json!({"sequences":[5]})
    );
    assert_eq!(key(&page(&request)), [(55, 0, 4), (80, 0, 3)]);
    assert!(page(&pinned) == first);
    assert!(page(&next) == last);
    let change = json!({"schema_version":1,"event":34,"prior":1,"run":55,
        "ordinal":0,"asset":7,"version":2,"effective_ns":SECOND});
    assert_eq!(
        result(command("put-identity-event", &change))["sequence"],
        34
    );
    let query = json!({"schema_version":1,"asset":7,"earlier_ns":FIRST,"later_ns":SECOND,
        "verified_formats_through":3,"with_references":true});
    let out = command("identity-comparison-snapshot", &query);
    assert!(out.status.success(), "{out:?}");
    let comparison = ComparisonSnapshot::decode(&out.stdout).unwrap();
    assert_eq!(comparison.verified_formats_through(), Some(3));
    for pages in comparison.endpoints() {
        assert_eq!(pages.len(), 2);
        let mut keys: Vec<_> = pages.iter().flat_map(key).collect();
        keys.sort_unstable();
        assert_eq!(keys, [(55, 0, 1), (55, 16, 2), (80, 0, 3)]);
        assert!(pages
            .iter()
            .all(|page| page.verified_formats().unwrap().through() == 3));
    }
    let mut future = pinned.clone();
    future["verified_formats_through"] = json!(6);
    refused(command("identity-snapshot", &future));

    assert!(pg.sql(
        "UPDATE ds_private.occurrence_format_v1 SET sample=convert_to('x','UTF8') WHERE sequence=4"
    ));
    refused(command("identity-snapshot", &request));
    assert!(page(&pinned) == first);
    assert!(pg.sql("GRANT UPDATE(sample) ON ds_private.occurrence_format_v1 TO ds_coverage"));
    refused(command("identity-snapshot", &pinned));
    assert!(page(&plain).verified_formats().is_none());
}

#[test]
fn compares_explicitly_aligned_occurrences_with_pinned_archived_revisions() {
    use ds_domain::formats::occurrence_review::transfer::paired::Comparison as PairedComparison;
    use ds_domain::formats::{CredentialValueKinds, RULE_VERSION};

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let mut fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
    for field in ["visited", "regular_file_visits", "unique_candidates"] {
        fixture["scan"]["summary"][field] = json!(5);
    }
    fixture["scan"]["profiles"] = json!(["dotenv", "dotenv", "dotenv", "dotenv", "dotenv"]);
    let first = serde_json::to_vec(&fixture).unwrap();
    fixture["scan"]["completed_ns"] = json!(1700000002000000000_i64);
    fixture["scan"]["profiles"][3] = json!("ssh-public");
    fixture["references"][0]["occurrence"] = json!(3);
    fixture["references"][1]["occurrence"] = json!(4);
    let second = serde_json::to_vec(&fixture).unwrap();
    let lineage = [first.as_slice(), second.as_slice()];
    let [first, second] =
        [&first, &second].map(|bytes| ScanLineage::decode(bytes).unwrap().scan().clone());
    for (run, scan) in [("80", &first), ("23", &second)] {
        assert_eq!(
            result(invoke(
                &pg,
                "put-scan",
                run,
                &serde_json::to_vec(scan).unwrap()
            )),
            json!({"stored":true})
        );
    }
    let observed = |ordinal, sequence, at, format| {
        let mut observation = observation(ordinal, sequence, at, format);
        observation.sample.rule_version = RULE_VERSION;
        observation
    };
    let header = |ordinal, source_sequence, at, format| {
        let sample = FormatSnapshot::with_prefix_samples(
            at,
            vec![(format, CredentialValueKinds::default())],
            None,
            vec![0],
        )
        .unwrap()
        .sample_evidence(0)
        .unwrap();
        Observation {
            ordinal,
            source_sequence,
            sample,
        }
    };
    let import = |run, scan, records| {
        let batch = Batch::new(scan, records).unwrap().encode().unwrap();
        result(invoke(&pg, "put-occurrence-formats", run, &batch))
    };
    assert_eq!(
        import(
            "80",
            first,
            vec![
                observed(0, 10, OBSERVED, Format::JsonObject),
                header(1, 20, OBSERVED, Format::SqliteHeader),
            ]
        ),
        json!({"sequences":[1,2]})
    );
    assert_eq!(
        import(
            "23",
            second.clone(),
            vec![
                observed(0, 30, LATER, Format::JsonObject),
                header(1, 20, LATER, Format::ZipHeader),
                observed(3, 10, LATER, Format::JsonArray),
            ]
        ),
        json!({"sequences":[3,4,5]})
    );
    let compare = |query: &Value| {
        invoke(
            &pg,
            "compare-occurrence-formats",
            "",
            &serde_json::to_vec(query).unwrap(),
        )
    };
    let reopen = |out: std::process::Output| {
        assert!(out.status.success(), "{out:?}");
        PairedComparison::decode(&out.stdout).unwrap()
    };
    let request = json!({"schema_version":1,"earlier":"80","later":"23","through":null,"pairs":[
        {"earlier":{"ordinal":2},"later":{"ordinal":0}},
        {"earlier":{"ordinal":0},"later":{"ordinal":3,"source_sequence":null}},
        {"earlier":{"ordinal":1},"later":{"ordinal":1}},
    ]});
    let original = reopen(compare(&request));
    let original_report = serde_json::to_value(original.report().unwrap()).unwrap();
    assert_eq!(original_report["through"], 5);
    assert_eq!(original_report["earlier"]["sequence"], 80);
    assert_eq!(original_report["later"]["sequence"], 23);
    assert_eq!(
        original_report["rows"][0]["later"]["position"]["ordinal"],
        3
    );
    assert_eq!(original_report["rows"][0]["status"], "changed");
    assert_eq!(
        original_report["rows"][1]["format"]["header_comparison"]["label_changed"],
        true
    );
    assert_eq!(original_report["rows"][2]["status"], "missing_observation");

    assert_eq!(
        import(
            "23",
            second.clone(),
            vec![observed(3, 100, "2023-11-14T22:13:26Z", Format::JsonObject)]
        ),
        json!({"sequences":[6]})
    );
    assert_eq!(
        import("23", second, vec![observed(3, 2, LATER, Format::Opaque)]),
        json!({"sequences":[7]})
    );
    let updated = reopen(compare(&request));
    let report = serde_json::to_value(updated.report().unwrap()).unwrap();
    assert_eq!(report["rows"][0]["status"], "same_observations");
    assert_eq!(report["rows"][0]["later"]["observation"]["sequence"], 6);
    assert_eq!(
        report["rows"][0]["later"]["observation"]["source_sequence"],
        100
    );
    let mut pinned = request.clone();
    pinned["through"] = json!(5);
    assert_eq!(reopen(compare(&pinned)), original);

    let mut referenced = pinned.clone();
    referenced["with_references"] = json!(true);
    refused(compare(&referenced));
    for migration in [
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let before_attachments = reopen(compare(&referenced));
    assert_eq!(
        serde_json::to_value(before_attachments.report().unwrap()).unwrap()["reference_coverage"]
            ["through"],
        0
    );
    for (run, input) in ["80", "23"].into_iter().zip(lineage) {
        assert_eq!(
            result(invoke(&pg, "put-lineage", run, input)),
            json!({"stored":true})
        );
        assert_eq!(
            result(invoke(&pg, "attach-workload-references", run, b"")),
            json!({"sequence": if run == "80" { 1 } else { 2 }})
        );
    }
    let with_receipts = reopen(compare(&referenced));
    let report = serde_json::to_value(with_receipts.report().unwrap()).unwrap();
    assert_eq!(report["through"], 5);
    assert_eq!(
        report["reference_coverage"],
        json!({"through":2,"first":{"receipt":1,"declared":2},"second":{"receipt":2,"declared":2}})
    );
    let references = &report["rows"][0]["workload_references"];
    assert_eq!(references["first"].as_array().unwrap().len(), 2);
    assert_eq!(references["second"].as_array().unwrap().len(), 1);
    assert_eq!(references["second"][0]["occurrence"], 3);
    assert_eq!(
        report["rows"][1]["workload_references"],
        json!({"first":[],"second":[]})
    );
    referenced["references_through"] = json!(0);
    assert_eq!(reopen(compare(&referenced)), before_attachments);
    referenced["references_through"] = json!(3);
    refused(compare(&referenced));
    assert!(pg.sql("GRANT UPDATE(sequence) ON ds_private.workload_receipt_v1 TO ds_coverage"));
    referenced["references_through"] = json!(2);
    refused(compare(&referenced));
    assert_eq!(reopen(compare(&pinned)), original);

    let mut exact = request.clone();
    exact["pairs"][1]["later"]["source_sequence"] = json!(10);
    let report = serde_json::to_value(reopen(compare(&exact)).report().unwrap()).unwrap();
    assert_eq!(report["rows"], original_report["rows"]);
    let mut reversed = request.clone();
    reversed["earlier"] = json!("23");
    reversed["later"] = json!("80");
    refused(compare(&reversed));
    for (path, value) in [
        ("/earlier", json!("023")),
        ("/later", json!("80")),
        ("/through", json!(8)),
        ("/pairs/1/earlier/ordinal", json!(5)),
        ("/pairs/0/later/ordinal", json!(3)),
        ("/pairs/1/later/source_sequence", json!(20)),
        ("/pairs/1/later/source_sequence", json!(101)),
    ] {
        let mut invalid = request.clone();
        *invalid
            .pointer_mut(path)
            .unwrap_or_else(|| panic!("missing path {path}")) = value;
        refused(compare(&invalid));
    }
}

#[test]
fn occurrence_history_pages_and_reexports_original_sequences() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let scan = ScanLineage::decode(FIXTURE).unwrap().scan().clone();
    let scan_bytes = serde_json::to_vec(&scan).unwrap();
    for run in ["58", "59"] {
        assert_eq!(
            result(invoke(&pg, "put-scan", run, &scan_bytes)),
            json!({"stored":true})
        );
    }
    let history = |run, request: Value| {
        invoke(
            &pg,
            "occurrence-format-history",
            run,
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let export = |run, request: Value| {
        invoke(
            &pg,
            "export-occurrence-formats",
            run,
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let plain = json!({"schema_version":1,"ordinal":0});
    let reopen = |out: std::process::Output| {
        assert!(out.status.success(), "{out:?}");
        HistoryPage::decode(&out.stdout).unwrap()
    };
    let empty = reopen(history("58", plain.clone()));
    assert_eq!(empty.through, 0);
    assert!(empty.items.is_empty());
    let setup = Batch::from_selected_observations(
        scan.clone(),
        (100..118)
            .map(|source| observation(0, source, OBSERVED, Format::JsonObject))
            .collect(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let mut invalid: Value = serde_json::from_slice(&setup).unwrap();
    invalid["schema_version"] = json!(1);
    refused(invoke(
        &pg,
        "put-occurrence-formats",
        "58",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    assert_eq!(
        result(invoke(&pg, "put-occurrence-formats", "58", &setup)),
        json!({"sequences":(1..=18).collect::<Vec<_>>()})
    );
    let before = reopen(history("58", plain.clone()));
    assert_eq!(before.through, 18);
    assert_eq!(before.next_after, Some(115));
    assert_eq!(before.items[0].source_sequence, 100);
    assert_eq!(before.items[0].sequence, 1);
    assert_eq!(before.items.len(), 16);

    let late = Batch::new(
        scan.clone(),
        vec![
            observation(0, 15, OBSERVED, Format::OtherText),
            observation(1, 300, OBSERVED, Format::JsonObject),
        ],
    )
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(
        result(invoke(&pg, "put-occurrence-formats", "58", &late)),
        json!({"sequences":[19,20]})
    );
    let after = reopen(history("58", plain.clone()));
    assert_eq!(after.through, 20);
    assert_eq!(
        (after.items[0].source_sequence, after.items[0].sequence),
        (15, 19)
    );
    assert_eq!(
        (after.items[1].source_sequence, after.items[1].sequence),
        (100, 1)
    );
    let pinned = json!({"schema_version":1,"ordinal":0,"through":18});
    assert_eq!(reopen(history("58", pinned.clone())), before);
    let next = reopen(history(
        "58",
        json!({"schema_version":1,"ordinal":0,"through":18,"after":115}),
    ));
    assert_eq!(
        next.items
            .iter()
            .map(|item| item.source_sequence)
            .collect::<Vec<_>>(),
        [116, 117]
    );
    assert!(next.next_after.is_none());
    for request in [
        json!({"schema_version":1,"ordinal":0,"after":115}),
        json!({"schema_version":1,"ordinal":0,"through":21}),
        json!({"schema_version":1,"ordinal":2}),
        json!({"schema_version":1,"ordinal":0,"after":-1}),
    ] {
        refused(history("58", request));
    }

    let selected = json!({"schema_version":1,"through":20,"selections":[
        {"ordinal":1},{"ordinal":0,"source_sequence":117},
        {"ordinal":0,"source_sequence":15},{"ordinal":0,"source_sequence":100}
    ]});
    let payload = export("58", selected.clone());
    assert!(payload.status.success());
    let outbound = Batch::decode(&payload.stdout).unwrap();
    assert_eq!(
        outbound
            .observations()
            .iter()
            .map(|item| (item.ordinal, item.source_sequence))
            .collect::<Vec<_>>(),
        [(0, 15), (0, 100), (0, 117), (1, 300)]
    );
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, "put-occurrence-formats", "59", &payload.stdout)),
            json!({"sequences":[21,22,23,24]})
        );
    }
    assert_eq!(
        Batch::decode(
            &export(
                "59",
                json!({"schema_version":1,"selections":selected["selections"]})
            )
            .stdout
        ),
        Some(outbound)
    );
    let latest = export(
        "58",
        json!({"schema_version":1,"through":17,"selections":[{"ordinal":0}]}),
    );
    assert!(latest.status.success());
    let latest = Batch::decode(&latest.stdout).unwrap();
    assert_eq!(latest.observations()[0].source_sequence, 116);
    for request in [
        json!({"schema_version":1,"through":18,"selections":[{"ordinal":0,"source_sequence":15}]}),
        json!({"schema_version":1,"selections":[{"ordinal":1,"source_sequence":117}]}),
        json!({"schema_version":1,"selections":[{"ordinal":0},{"ordinal":0,"source_sequence":117}]}),
        json!({"schema_version":1,"selections":[{"ordinal":1,"source_sequence":300},{"ordinal":0,"source_sequence":300}]}),
        json!({"schema_version":1,"selections":[{"ordinal":0,"source_sequence":117},{"ordinal":1,"source_sequence":299}]}),
    ] {
        refused(export("58", request));
    }
    let conflict = Batch::from_selected_observations(
        scan,
        vec![
            observation(0, 117, LATER, Format::JsonArray),
            observation(0, 400, LATER, Format::JsonObject),
        ],
    )
    .unwrap()
    .encode()
    .unwrap();
    refused(invoke(&pg, "put-occurrence-formats", "59", &conflict));
    assert_eq!(reopen(history("59", plain)).through, 24);

    assert!(pg.sql("UPDATE ds_private.occurrence_format_v1 SET sample=convert_to('{}','UTF8') WHERE sequence=17"));
    refused(history("58", pinned));
    let earlier = reopen(history(
        "58",
        json!({"schema_version":1,"ordinal":0,"through":16}),
    ));
    assert_eq!(earlier.items.len(), 16);
    assert!(earlier.next_after.is_none());
}

#[test]
fn occurrence_archive_pages_commit_with_idempotent_source_cursors() {
    use ds_domain::formats::occurrence_review::transfer::archive::{Cursor, Page};

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let fixture = ScanLineage::decode(FIXTURE).unwrap();
    let scan = fixture.scan();
    let call = |page: &Page| {
        invoke(
            &pg,
            "put-occurrence-format-page",
            "41",
            &page.encode().unwrap(),
        )
    };
    let cutoff = BATCH_SIZE as i64 + 2;
    let observations = (1..cutoff)
        .map(|seq| observation(0, seq, OBSERVED, Format::JsonObject))
        .collect();
    let first = Page::from_window(scan.clone(), cutoff, None, observations).unwrap();
    refused(call(&first));
    assert_eq!(
        result(invoke(
            &pg,
            "put-scan",
            "41",
            &serde_json::to_vec(scan).unwrap()
        )),
        json!({"stored":true})
    );
    let cursor = first.next_after().unwrap();
    assert_eq!(
        cursor,
        Cursor {
            ordinal: 0,
            source_sequence: 128
        }
    );
    let expected = json!({"source_through":cutoff,"after":null,"next_after":cursor,"sequences":(1..=128).collect::<Vec<_>>()});
    assert_eq!(result(call(&first)), expected);
    assert_eq!(result(call(&first)), expected);

    let second = Page::from_window(
        scan.clone(),
        cutoff,
        Some(cursor),
        vec![
            observation(0, cutoff - 1, OBSERVED, Format::JsonObject),
            observation(1, cutoff, LATER, Format::Toml),
        ],
    )
    .unwrap();
    let expected =
        json!({"source_through":cutoff,"after":cursor,"next_after":null,"sequences":[129,130]});
    assert_eq!(result(call(&second)), expected);
    assert_eq!(result(call(&second)), expected);
    let empty = Page::from_window(
        scan.clone(),
        cutoff,
        Some(Cursor {
            ordinal: 1,
            source_sequence: cutoff,
        }),
        vec![],
    )
    .unwrap();
    assert_eq!(result(call(&empty))["sequences"], json!([]));
    let mut invalid = serde_json::to_value(&second).unwrap();
    invalid["next_after"] = json!({"ordinal":1,"source_sequence":130});
    refused(invoke(
        &pg,
        "put-occurrence-format-page",
        "41",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let conflicting = Page::from_window(
        scan.clone(),
        cutoff + 1,
        None,
        vec![
            observation(0, cutoff + 1, LATER, Format::JsonObject),
            observation(1, cutoff, LATER, Format::JsonObject),
        ],
    )
    .unwrap();
    refused(call(&conflicting));
    let out = invoke(
        &pg,
        "occurrence-format-history",
        "41",
        br#"{"schema_version":1,"ordinal":0,"after":127,"through":130}"#,
    );
    assert!(out.status.success(), "{out:?}");
    let history = HistoryPage::decode(&out.stdout).unwrap();
    assert_eq!(
        history
            .items
            .iter()
            .map(|row| row.source_sequence)
            .collect::<Vec<_>>(),
        [128, 129]
    );
    refused(invoke(
        &pg,
        "occurrence-format-history",
        "41",
        br#"{"schema_version":1,"ordinal":0,"through":131}"#,
    ));
}

#[test]
fn coverage_snapshot_uses_one_archive_prefix_and_requires_matching_eligibility() {
    use ds_domain::formats::{
        occurrence_review::{capture_coverage::Snapshot as CoverageSnapshot, Coverage},
        CredentialValueKind, CredentialValueKinds,
    };

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
        include_str!("../../../../migrations/postgres/0027_occurrence_eligibility.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let fixture = ScanLineage::decode(FIXTURE).unwrap();
    let scan = fixture.scan();
    let scan_bytes = serde_json::to_vec(scan).unwrap();
    let coverage = |request: Value| {
        invoke(
            &pg,
            "capture-format-coverage",
            "",
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let decode = |out: std::process::Output| {
        assert!(out.status.success(), "{out:?}");
        CoverageSnapshot::decode(&out.stdout).unwrap()
    };
    let group = json!({"schema_version":1,"runs":["42","41"]});
    for run in ["41", "42"] {
        assert_eq!(
            result(invoke(&pg, "put-scan", run, &scan_bytes)),
            json!({"stored":true})
        );
    }
    refused(coverage(group.clone()));
    for (run, states) in [
        (
            "41",
            [ReadEligibility::WholeFile, ReadEligibility::AboveReadLimit],
        ),
        (
            "42",
            [ReadEligibility::Untracked, ReadEligibility::WholeFile],
        ),
    ] {
        let eligibility = Eligibility::new(scan.clone(), states)
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            result(invoke(&pg, "put-occurrence-eligibility", run, &eligibility)),
            json!({"stored":true})
        );
    }
    let initial = decode(coverage(group.clone()));
    assert_eq!(initial.through(), 0);
    assert_eq!(initial.captures()[0].coverage.untracked, 1);
    assert_eq!(initial.captures()[1].coverage.above_read_limit, 1);
    let header = Observation {
        ordinal: 1,
        source_sequence: 2,
        sample: FormatSnapshot::with_prefix_samples(
            OBSERVED,
            vec![(Format::KdbxHeader, CredentialValueKinds::default())],
            None,
            vec![0],
        )
        .unwrap()
        .sample_evidence(0)
        .unwrap(),
    };
    let import = |run, samples| {
        invoke(
            &pg,
            "put-occurrence-formats",
            run,
            &Batch::new(scan.clone(), samples).unwrap().encode().unwrap(),
        )
    };
    assert_eq!(
        result(import(
            "41",
            vec![observation(0, 1, OBSERVED, Format::JsonObject), header]
        )),
        json!({"sequences":[1,2]})
    );
    let pinned = decode(coverage(group.clone()));
    assert_eq!(pinned.through(), 2);
    assert_eq!(pinned.captures()[0].capture.sequence, 42);
    assert_eq!(pinned.captures()[0].coverage.awaiting_observation, 1);
    assert_eq!(pinned.captures()[1].capture.sequence, 41);
    assert_eq!(
        pinned.captures()[1].coverage,
        Coverage {
            observed: 2,
            ..Coverage::default()
        }
    );
    assert_eq!(pinned.captures()[1].prefix_observed, 1);
    let profile = scan.profile_at(1).unwrap();
    let same_profile = u32::from(scan.profile_at(0) == Some(profile));
    let by_profile = |through| {
        decode(coverage(json!({
            "schema_version":2,"runs":["42","41"],"through":through,"profile":profile.label(),
        })))
    };
    let scoped = by_profile(2);
    assert_eq!(scoped.captures(), pinned.captures());
    assert_eq!(scoped.profile(), Some(profile));
    let reads = scoped.profile_reads(1).unwrap();
    assert_eq!(reads.candidates(), 1 + u64::from(same_profile));
    assert_eq!(reads.coverage.observed, 1 + same_profile);
    assert_eq!(reads.prefix_observed, 1);
    assert!(!reads.content_complete());
    let earlier = by_profile(1).profile_reads(1).unwrap();
    assert_eq!(earlier.coverage.observed, same_profile);
    assert_eq!(earlier.coverage.above_read_limit, 1);
    assert_eq!(earlier.prefix_observed, 0);
    let review = invoke(
        &pg,
        "review-occurrence-formats",
        "41",
        br#"{"schema_version":1,"through":2}"#,
    );
    assert!(review.status.success(), "{review:?}");
    assert_eq!(
        Page::decode(&review.stdout).unwrap().coverage,
        pinned.captures()[1].coverage
    );
    let gap = |through, gap| {
        let input = serde_json::to_vec(&json!({
            "schema_version":1,
            "through":through,
            "filter":{"kind":"read_gap","gap":gap},
        }))
        .unwrap();
        let output = invoke(&pg, "review-occurrence-formats", "41", &input);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let wire: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(wire["schema_version"], 8);
        Page::decode(&output.stdout).unwrap()
    };
    let above = gap(1, "above_read_limit");
    assert_eq!(above.items.len(), 1);
    assert_eq!(above.items[0].position.ordinal, 1);
    assert_eq!(
        above.items[0].observation,
        ds_domain::formats::occurrence_review::Observation::AboveReadLimit
    );
    assert!(gap(2, "above_read_limit").items.is_empty());
    let header = gap(2, "prefix_only");
    assert_eq!(header.items.len(), 1);
    assert_eq!(header.items[0].position.ordinal, 1);
    assert_eq!(header.items, gap(2, "any").items);

    // Populate another capture and append a revision of an already counted occurrence.
    assert_eq!(
        result(import("42", vec![observation(1, 3, LATER, Format::Toml)])),
        json!({"sequences":[3]})
    );
    assert_eq!(
        result(import("41", vec![observation(0, 4, LATER, Format::Toml)])),
        json!({"sequences":[4]})
    );
    let current = decode(coverage(group.clone()));
    assert_eq!(current.through(), 4);
    assert_eq!(current.captures()[0].coverage.observed, 1);
    assert_eq!(current.captures()[1], pinned.captures()[1]);
    let mut replay = group.clone();
    replay["through"] = json!(2);
    assert_eq!(decode(coverage(replay.clone())), pinned);
    // The ordinary read limit still applies without the extended state marker.
    assert_eq!(
        result(import(
            "41",
            vec![observation(1, 5, LATER, Format::JsonObject)]
        )),
        json!({"sequences":[5]})
    );
    refused(coverage(group.clone()));
    assert_eq!(decode(coverage(replay.clone())), pinned);

    let extended = FormatSnapshot::with_credential_values(
        LATER,
        vec![(
            Format::TerraformStateJson,
            CredentialValueKind::Literal.into(),
        )],
        None,
    )
    .unwrap()
    .with_extended_state_read()
    .unwrap();
    assert_eq!(
        result(import(
            "41",
            vec![Observation {
                ordinal: 1,
                source_sequence: 6,
                sample: extended.sample_evidence(0).unwrap(),
            }]
        )),
        json!({"sequences":[6]})
    );
    let after_extended = decode(coverage(group));
    assert_eq!(after_extended.through(), 6);
    assert_eq!(after_extended.captures()[1].coverage.observed, 2);
    assert_eq!(after_extended.captures()[1].prefix_observed, 0);
    assert_eq!(decode(coverage(replay)), pinned);
}

#[test]
fn registry_auth_details_replay_with_the_original_workload() {
    use ds_domain::formats::{
        registry_auth::{RegistryAuthDetails, RegistryEntry},
        CredentialValueKind, CredentialValueKinds, FormatEvidence,
    };

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
        include_str!("../../../../migrations/postgres/0027_occurrence_eligibility.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let call = |op, input: &[u8]| invoke(&pg, op, "57", input);
    let scan = ScanLineage::decode(FIXTURE).unwrap().scan().clone();
    assert_eq!(
        result(call("put-lineage-with-receipt", FIXTURE)),
        json!({"stored":true,"sequence":1})
    );
    let eligibility = Eligibility::new(scan.clone(), [ReadEligibility::WholeFile; 2])
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(
        result(call("put-occurrence-eligibility", &eligibility)),
        json!({"stored":true})
    );
    let literal = CredentialValueKind::Literal;
    let reference = CredentialValueKind::Reference;
    let details = RegistryAuthDetails {
        registry_count: 2,
        auth_entries: 1,
        registry_helpers: 1,
        default_helper: false,
        entries: vec![
            RegistryEntry {
                auth_entry: true,
                registry_token: literal.into(),
                ..Default::default()
            },
            RegistryEntry {
                helper: true,
                ..Default::default()
            },
        ],
    };
    let format = Format::RegistryAuthJson;
    let mut kinds = CredentialValueKinds::from(literal);
    kinds |= reference.into();
    let sample = FormatSnapshot::with_credential_values(OBSERVED, vec![(format, kinds)], None)
        .unwrap()
        .with_registry_auth(details.clone())
        .unwrap()
        .sample_evidence(0)
        .unwrap();
    let batch = Batch::new(
        scan,
        vec![Observation {
            ordinal: 0,
            source_sequence: 4,
            sample,
        }],
    )
    .unwrap()
    .encode()
    .unwrap();
    let mut invalid: Value = serde_json::from_slice(&batch).unwrap();
    invalid["observations"][0]["sample"]["registry_auth"]["entries"][0]["selector"] =
        json!("SYNTHETIC-CANARY");
    refused(call(
        "put-occurrence-formats",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    for _ in 0..2 {
        assert_eq!(
            result(call("put-occurrence-formats", &batch)),
            json!({"sequences":[1]})
        );
    }
    let out = call(
        "review-occurrence-formats",
        br#"{"schema_version":1,"with_references":true}"#,
    );
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
    let page = Page::decode(&out.stdout).unwrap();
    let impact = page
        .workload_impact(FormatEvidence::Detected(format), EFFECTIVE, None)
        .unwrap();
    assert_eq!(impact.workloads, [7]);
    assert_eq!(impact.occurrences[0].position.ordinal, 0);
    assert_eq!(
        impact.occurrences[0].sample.registry_auth.as_ref(),
        Some(&details)
    );
}

#[test]
fn occurrence_review_replays_local_eligibility_and_pinned_journal_prefixes() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
        include_str!("../../../../migrations/postgres/0027_occurrence_eligibility.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let call = |op, input: &[u8]| invoke(&pg, op, "57", input);
    let mut fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
    let candidates = BATCH_SIZE + PAGE_SIZE + 3;
    for field in ["visited", "regular_file_visits", "unique_candidates"] {
        fixture["scan"]["summary"][field] = json!(candidates);
    }
    fixture["scan"]["summary"]["schema_version"] = json!(2);
    fixture["scan"]["summary"]["profile_registry_version"] = json!(4);
    fixture["scan"]["summary"]["unmatched_regular_file_visits"] = json!(3);
    fixture["scan"]["summary"]["unprofiled_candidates"] = json!(3);
    let mut profiles = vec!["dotenv"; candidates];
    for ordinal in [2, candidates - 2, candidates - 1] {
        profiles[ordinal] = "unprofiled-file";
    }
    fixture["scan"]["profiles"] = json!(profiles);
    let lineage = serde_json::to_vec(&fixture).unwrap();
    let scan = ScanLineage::decode(&lineage).unwrap().scan().clone();
    let states = [ReadEligibility::Untracked, ReadEligibility::AboveReadLimit]
        .into_iter()
        .chain(std::iter::repeat_n(
            ReadEligibility::WholeFile,
            candidates - 2,
        ));
    let eligibility = Eligibility::new(scan.clone(), states)
        .unwrap()
        .encode()
        .unwrap();
    let review = |request: Value| {
        call(
            "review-occurrence-formats",
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let reopen = |out: std::process::Output| {
        assert!(out.status.success(), "{out:?}");
        Page::decode(&out.stdout).unwrap()
    };
    let plain = json!({"schema_version":1});

    refused(call("put-occurrence-eligibility", &eligibility));
    assert_eq!(
        result(call("put-scan", &serde_json::to_vec(&scan).unwrap())),
        json!({"stored":true})
    );
    refused(review(plain.clone()));
    for _ in 0..2 {
        assert_eq!(
            result(call("put-occurrence-eligibility", &eligibility)),
            json!({"stored":true})
        );
    }
    let mut invalid: Value = serde_json::from_slice(&eligibility).unwrap();
    invalid["scan"]["profiles"][0] = json!("ssh-public");
    let wrong_scan = serde_json::to_vec(&invalid).unwrap();
    assert!(Eligibility::decode(&wrong_scan).is_some());
    refused(call("put-occurrence-eligibility", &wrong_scan));
    let mut invalid: Value = serde_json::from_slice(&eligibility).unwrap();
    for states in [
        "w".repeat(candidates),
        "w".repeat(candidates - 1),
        format!("x{}", "w".repeat(candidates - 1)),
    ] {
        invalid["eligibility"] = json!(states);
        refused(call(
            "put-occurrence-eligibility",
            &serde_json::to_vec(&invalid).unwrap(),
        ));
    }
    invalid = serde_json::from_slice(&eligibility).unwrap();
    invalid["path"] = json!("synthetic-canary");
    refused(call(
        "put-occurrence-eligibility",
        &serde_json::to_vec(&invalid).unwrap(),
    ));

    let initial = reopen(review(plain.clone()));
    assert_eq!(initial.window.through, 0);
    assert_eq!(initial.coverage.untracked, 1);
    assert_eq!(initial.coverage.above_read_limit, 1);
    assert_eq!(initial.coverage.awaiting_observation, candidates as u32 - 2);
    assert_eq!(initial.items.len(), PAGE_SIZE);
    assert_eq!(initial.window.next_after, Some(15));
    for invalid in [
        json!({"schema_version":1,"after":15}),
        json!({"schema_version":1,"through":1}),
        json!({"schema_version":1,"after":candidates,"through":0}),
        json!({"schema_version":1,"after":0,"through":0,"with_references":true}),
        json!({"schema_version":1,"references_through":0}),
        json!({"schema_version":1,"assess":"json-object"}),
        json!({"schema_version":1,"filter":{"kind":"evidence","label":"synthetic-canary"}}),
        json!({"schema_version":1,"filter":{"kind":"profile","profile":"unrecognised"}}),
        json!({"schema_version":1,"filter":{"kind":"profile","profile":"unprofiled-file","observation":null}}),
    ] {
        refused(review(invalid));
    }
    // Review without references works before the workload journal is provisioned.
    refused(review(json!({"schema_version":1,"with_references":true})));
    for migration in [
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    assert_eq!(
        result(call("put-lineage", &lineage)),
        json!({"stored":true})
    );
    let archived = |records| Batch::new(scan.clone(), records).unwrap().encode().unwrap();
    assert_eq!(
        result(call(
            "put-occurrence-formats",
            &archived(vec![
                observation(2, 10, OBSERVED, Format::JsonObject),
                observation(candidates as u32 - 1, 30, OBSERVED, Format::JsonObject),
            ])
        )),
        json!({"sequences":[1,2]})
    );
    let assess = "potential-credential-field";
    let with_refs = json!({"schema_version":1,"with_references":true,"assess":assess});
    let before_attachment = reopen(review(with_refs.clone()));
    assert_eq!(before_attachment.workload_references().unwrap().through, 0);
    assert_eq!(
        result(call("attach-workload-references", b"")),
        json!({"sequence":1})
    );
    let before = reopen(review(with_refs));
    assert_eq!(before.coverage.observed, 2);
    assert_eq!(before.workload_references().unwrap().through, 1);
    assert_eq!(before.capture_assessment().unwrap().counts().no_match, 2);
    let found = reopen(review(
        json!({"schema_version":1,"filter":{"kind":"evidence","label":"json-object"},"assess":assess}),
    ));
    assert_eq!(
        found
            .items
            .iter()
            .map(|entry| entry.position.ordinal)
            .collect::<Vec<_>>(),
        [2, candidates as u32 - 1]
    );
    assert_eq!(found.capture_assessment(), before.capture_assessment());
    let profile_request = json!({
        "schema_version":1, "through":2, "with_references":true, "references_through":1, "assess":assess,
        "filter":{"kind":"profile","profile":"unprofiled-file",
            "observation":{"kind":"evidence","label":"json-object"}}
    });
    let profile = reopen(review(profile_request.clone()));
    assert_eq!(profile.coverage, before.coverage);
    assert_eq!(profile.capture_assessment(), before.capture_assessment());
    assert_eq!(profile.items, found.items);
    let counts = profile.profile_coverage().unwrap();
    assert_eq!(counts.observed, 2);
    assert_eq!(counts.awaiting_observation, 1);
    assert_eq!(counts.above_read_limit, 0);
    assert_eq!(counts.untracked, 0);
    assert_eq!(profile.workload_references().unwrap().through, 1);
    let mut counted_request = profile_request.clone();
    counted_request["count_matches"] = json!(true);
    counted_request["after"] = json!(2);
    let counted = reopen(review(counted_request));
    assert_eq!(counted.items, &profile.items[1..]);
    assert_eq!(
        serde_json::to_value(counted.evidence_matches()).unwrap(),
        json!({"occurrences":2,"prefixes":0,"before_page":1})
    );
    let mut survey_request = profile_request.clone();
    survey_request.as_object_mut().unwrap().remove("assess");
    survey_request["assess_all"] = json!(true);
    let survey = reopen(review(survey_request.clone()));
    assert_eq!(survey.items, profile.items);
    assert_eq!(survey.workload_references(), profile.workload_references());
    let assessment = survey.credential_survey().unwrap();
    assert_eq!(assessment.capture().first(), before.capture_assessment());
    let profile_counts = assessment.profile().unwrap()[0].counts();
    assert_eq!(profile_counts.no_match, 2);
    assert_eq!(profile_counts.unassessed, 1);
    let mut conflicting = survey_request.clone();
    conflicting["assess"] = json!(assess);
    refused(review(conflicting));
    let pending = reopen(review(
        json!({"schema_version":1,"filter":{"kind":"awaiting_observation"}}),
    ));
    assert_eq!(pending.items[0].position.ordinal, 3);
    assert_eq!(pending.window.next_after, Some(18));

    assert_eq!(
        result(call(
            "put-occurrence-formats",
            &archived(vec![observation(2, 50, LATER, Format::JsonArray)])
        )),
        json!({"sequences":[3]})
    );
    assert_eq!(
        result(call(
            "put-occurrence-formats",
            &archived(vec![observation(2, 5, OBSERVED, Format::Opaque)])
        )),
        json!({"sequences":[4]})
    );
    let latest = reopen(review(plain.clone()));
    assert_eq!(latest.window.through, 4);
    assert_eq!(reopen(review(profile_request)), profile);
    assert_eq!(reopen(review(survey_request)), survey);
    assert!(matches!(
        latest.items[2].observation,
        ds_domain::formats::occurrence_review::Observation::Observed { sequence: 3, .. }
    ));
    assert_eq!(
        reopen(review(
            json!({"schema_version":1,"with_references":true,"through":2,"references_through":1,"assess":assess})
        )),
        before
    );
    let next = reopen(review(
        json!({"schema_version":1,"with_references":true,"through":2,"references_through":0,"after":before.window.next_after,"assess":assess}),
    ));
    assert_eq!(next.items[0].position.ordinal, 16);
    assert_eq!(next.workload_references().unwrap().through, 0);
    assert_eq!(next.capture_assessment(), before.capture_assessment());

    assert!(pg.sql("INSERT INTO ds_private.occurrence_format_v1 SELECT 5, run_id, 999, 55, sample FROM ds_private.occurrence_format_v1 WHERE sequence=1"));
    refused(review(plain.clone()));
    assert!(pg.sql("UPDATE ds_private.occurrence_format_v1 SET ordinal=3 WHERE sequence=5"));
    assert_eq!(reopen(review(plain.clone())).coverage.observed, 3);

    assert_eq!(
        result(call(
            "put-occurrence-formats",
            &archived(vec![observation(0, 60, LATER, Format::JsonObject)])
        )),
        json!({"sequences":[6]})
    );
    refused(review(plain.clone()));
    let historical = json!({"schema_version":1,"through":2});
    assert_eq!(reopen(review(historical.clone())).coverage, before.coverage);
    assert!(
        pg.sql("GRANT UPDATE(eligibility) ON ds_private.occurrence_eligibility_v1 TO ds_coverage")
    );
    refused(review(historical.clone()));
    assert!(pg.sql(
        "REVOKE UPDATE(eligibility) ON ds_private.occurrence_eligibility_v1 FROM ds_coverage"
    ));
    assert!(pg.sql("ALTER TABLE ds_private.occurrence_eligibility_v1 DROP CONSTRAINT occurrence_eligibility_v1_run_id_fkey"));
    refused(review(historical.clone()));
    assert!(pg.sql("ALTER TABLE ds_private.occurrence_eligibility_v1 ADD FOREIGN KEY (run_id) REFERENCES ds_private.scan_v1(run_id)"));
    assert_eq!(reopen(review(historical.clone())).coverage, before.coverage);
    assert!(pg
        .sql("UPDATE ds_private.occurrence_eligibility_v1 SET eligibility=convert_to('x','UTF8')"));
    refused(review(historical));

    use ds_domain::formats::CredentialValueKind::{Empty, Literal};
    let pair_call = |op, input: &[u8]| invoke(&pg, op, "58", input);
    let candidate = candidates as u32 - 1;
    fixture["references"] = json!([2, candidate].map(|ordinal| json!({
        "workload": ordinal + 1, "occurrence": ordinal,
        "observed_ns": 1700000002000000000_i64, "valid_from_ns": 1700000002000000000_i64,
    })));
    assert_eq!(
        result(pair_call(
            "put-lineage",
            &serde_json::to_vec(&fixture).unwrap()
        )),
        json!({"stored":true})
    );
    assert_eq!(
        result(pair_call("attach-workload-references", b"")),
        json!({"sequence":2})
    );
    assert_eq!(
        result(pair_call("put-occurrence-eligibility", &eligibility)),
        json!({"stored":true})
    );
    let sample = |ordinal,
                  source_sequence,
                  at,
                  format,
                  kind: ds_domain::formats::CredentialValueKind| {
        Observation {
            ordinal,
            source_sequence,
            sample: FormatSnapshot::with_credential_values(at, vec![(format, kind.into())], None)
                .unwrap()
                .sample_evidence(0)
                .unwrap(),
        }
    };
    let cargo = Format::CargoRegistryCredentials;
    let store = |records| result(pair_call("put-occurrence-formats", &archived(records)));
    assert_eq!(
        store(vec![
            sample(2, 10, OBSERVED, cargo, Empty),
            sample(candidate, 30, OBSERVED, cargo, Literal),
        ]),
        json!({"sequences":[7,8]})
    );
    let mut request = json!({
        "schema_version":1,
        "filter":{"kind":"profile","profile":"unprofiled-file","observation":{
            "kind":"evidence_pair","first":"cargo-registry-credentials","second":"credential-value-literal"
        }}
    });
    let read = |request: &Value| {
        reopen(pair_call(
            "review-occurrence-formats",
            &serde_json::to_vec(request).unwrap(),
        ))
    };
    let before = read(&request);
    assert_eq!(serde_json::to_value(&before).unwrap()["schema_version"], 6);
    assert_eq!(before.items.len(), 1);
    assert_eq!(before.items[0].position.ordinal, candidate);
    assert_eq!(
        store(vec![
            sample(2, 11, LATER, Format::JsonObject, Literal),
            sample(candidate, 31, LATER, cargo, Empty),
        ]),
        json!({"sequences":[9,10]})
    );
    let after = read(&request);
    assert!(after.items.is_empty());
    assert_eq!(after.profile_coverage(), before.profile_coverage());
    request["through"] = json!(before.window.through);
    assert_eq!(read(&request), before);
    let impact_at = |through| {
        let body = json!({
            "schema_version": 1, "label": "cargo-registry-credentials",
            "second_label": "credential-value-literal", "as_of": EFFECTIVE, "known_at": LATER,
            "through": through,
        });
        let out = pair_call("capture-format-impact", &serde_json::to_vec(&body).unwrap());
        assert!(out.status.success(), "{out:?}");
        Impact::decode(&out.stdout).unwrap()
    };
    let pinned = impact_at(Some(before.window.through));
    assert_eq!(pinned.report().unwrap().workloads, [candidate as u16 + 1]);
    let current = impact_at(None);
    assert!(current.report().unwrap().workloads.is_empty());
    assert_eq!(current.report().unwrap().referenced_occurrences, 2);
}

#[test]
fn occurrence_formats_replay_a_complete_capture_impact() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let mut fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
    for field in ["visited", "regular_file_visits", "unique_candidates"] {
        fixture["scan"]["summary"][field] = json!(BATCH_SIZE);
    }
    fixture["scan"]["profiles"] = json!(vec!["dotenv"; BATCH_SIZE]);
    fixture["references"] = json!((0..BATCH_SIZE)
        .map(|ordinal| json!({
            "workload": ordinal + 1, "occurrence": ordinal,
            "observed_ns": 1700000002000000000_i64, "valid_from_ns": 1700000002000000000_i64,
        }))
        .collect::<Vec<_>>());
    let lineage = serde_json::to_vec(&fixture).unwrap();
    let scan = ScanLineage::decode(&lineage).unwrap().scan().clone();
    let import = |body: &[u8]| invoke(&pg, "put-occurrence-formats", "55", body);
    let query = |known: &str, through: Option<i64>, references: Option<i64>| {
        serde_json::to_vec(&json!({"schema_version":1,"label":"json-object",
            "as_of":EFFECTIVE,"known_at":known,"through":through,"references_through":references,
        }))
        .unwrap()
    };
    let impact = |request: &[u8]| invoke(&pg, "capture-format-impact", "55", request);
    let reopen = |out: std::process::Output| {
        assert!(out.status.success(), "{out:?}");
        Impact::decode(&out.stdout).unwrap()
    };
    let current = query(EFFECTIVE, None, None);
    let full = Batch::new(
        scan.clone(),
        (0..BATCH_SIZE as u32)
            .map(|ordinal| {
                observation(
                    ordinal,
                    i64::from(ordinal) + 10,
                    OBSERVED,
                    Format::JsonObject,
                )
            })
            .collect(),
    )
    .unwrap()
    .encode()
    .unwrap();
    refused(import(&full));
    assert_eq!(
        result(invoke(&pg, "put-lineage", "55", &lineage)),
        json!({"stored":true})
    );
    let before = reopen(impact(&current));
    assert_eq!(before.report().unwrap().referenced_occurrences, 0);
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "55", b"")),
        json!({"sequence":1})
    );
    let unobserved = reopen(impact(&current));
    assert_eq!(
        unobserved.report().unwrap().referenced_unobserved,
        BATCH_SIZE
    );

    let mut bad: Value = serde_json::from_slice(&full).unwrap();
    bad["scan"]["profiles"][0] = json!("ssh-public");
    let different_scan = serde_json::to_vec(&bad).unwrap();
    assert!(Batch::decode(&different_scan).is_some());
    refused(import(&different_scan));
    let mut bad: Value = serde_json::from_slice(&full).unwrap();
    bad["observations"][0]["sample"]["path"] = json!("fixture-CANARY");
    refused(import(&serde_json::to_vec(&bad).unwrap()));
    assert_eq!(reopen(impact(&current)), unobserved);

    assert!(pg.sql("ALTER TABLE ds_private.occurrence_format_v1 ADD CONSTRAINT fixture_limit CHECK (source_sequence <> 137)"));
    refused(import(&full));
    assert_eq!(reopen(impact(&current)), unobserved);
    assert!(pg.sql("ALTER TABLE ds_private.occurrence_format_v1 DROP CONSTRAINT fixture_limit"));
    let sequences = json!({"sequences":(1..=BATCH_SIZE).collect::<Vec<_>>()});
    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| import(&full));
        let b = scope.spawn(|| import(&full));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(result(a), sequences);
    assert_eq!(result(b), sequences);
    let original = reopen(impact(&current));
    let first = original.report().unwrap();
    assert_eq!(first.workloads.len(), BATCH_SIZE);
    assert_eq!(first.occurrences.last().unwrap().position.ordinal, 127);
    assert_eq!(first.capture.sequence, 55);
    for (profile, expected) in [("dotenv", BATCH_SIZE), ("ssh-public", 0)] {
        let request = json!({
            "schema_version":1,"label":"json-object","as_of":EFFECTIVE,
            "through":128,"references_through":1,"profile":profile,
        });
        let selected = reopen(impact(&serde_json::to_vec(&request).unwrap()));
        let report = selected.report().unwrap();
        assert_eq!(report.profile.unwrap().label(), profile);
        assert_eq!(report.reference_coverage.declared, BATCH_SIZE);
        assert_eq!(report.referenced_occurrences, expected);
        assert_eq!(report.workloads.len(), expected);
    }

    let one = |sequence, at, format| {
        Batch::new(scan.clone(), vec![observation(127, sequence, at, format)])
            .unwrap()
            .encode()
            .unwrap()
    };
    refused(import(&one(137, OBSERVED, Format::OtherText)));
    let later = one(200, LATER, Format::JsonObject);
    assert_eq!(result(import(&later)), json!({"sequences":[129]}));
    let arrived_late = one(2, OBSERVED, Format::OtherText);
    assert_eq!(result(import(&arrived_late)), json!({"sequences":[130]}));
    let updated = reopen(impact(&current));
    let report = updated.report().unwrap();
    assert_eq!(report.referenced_observed_after_known_at, 1);
    assert_eq!(report.workloads.len(), BATCH_SIZE - 1);
    let known = reopen(impact(&query(LATER, None, None)));
    assert_eq!(
        known.report().unwrap().occurrences.last().unwrap().sequence,
        129
    );
    assert_eq!(
        reopen(impact(&query(EFFECTIVE, Some(128), Some(1)))),
        original
    );
    let excluded = reopen(impact(&query(EFFECTIVE, Some(0), Some(0))));
    assert_eq!(excluded, before);
    refused(impact(&query(EFFECTIVE, Some(131), None)));
    refused(impact(&query(EFFECTIVE, None, Some(2))));

    assert!(pg.sql("GRANT UPDATE(sample) ON ds_private.occurrence_format_v1 TO ds_coverage"));
    refused(import(&full));
    refused(impact(&current));
    assert!(pg.sql("REVOKE UPDATE(sample) ON ds_private.occurrence_format_v1 FROM ds_coverage"));
    assert!(pg.sql("ALTER TABLE ds_private.occurrence_format_v1 DISABLE TRIGGER ALL"));
    refused(impact(&current));
    assert!(pg.sql("ALTER TABLE ds_private.occurrence_format_v1 ENABLE TRIGGER ALL"));
    assert!(pg.sql("UPDATE ds_private.occurrence_format_v1 SET sample=convert_to('{}','UTF8') WHERE sequence=129"));
    refused(impact(&current));
    refused(import(&later));
    assert_eq!(
        reopen(impact(&query(EFFECTIVE, Some(128), Some(1)))),
        original
    );

    fixture["scan"]["completed_ns"] = json!(1700000002000000000_i64);
    let next_lineage = serde_json::to_vec(&fixture).unwrap();
    let next_scan = ScanLineage::decode(&next_lineage).unwrap().scan().clone();
    assert_eq!(
        result(invoke(&pg, "put-lineage", "56", &next_lineage)),
        json!({"stored":true})
    );
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "56", b"")),
        json!({"sequence":2})
    );
    let archived = Batch::new(
        next_scan,
        vec![observation(127, 5, OBSERVED, Format::JsonArray)],
    )
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(
        result(invoke(&pg, "put-occurrence-formats", "56", &archived)),
        json!({"sequences":[131]})
    );
    let next = invoke(&pg, "capture-format-impact", "56", &current);
    assert!(next.status.success());
    let previous = impact(&query(EFFECTIVE, Some(128), Some(1)));
    assert!(previous.status.success());
    let alignment = br#"{"workloads":[{"earlier":128,"later":128}]}"#;
    let pair =
        Comparison::from_records(&[&previous.stdout[..], &next.stdout[..], alignment].concat())
            .unwrap();
    let report = pair.report().unwrap();
    assert_eq!(report.workloads.len(), 255);
    assert_eq!(report.earlier.capture.sequence, 55);
    assert_eq!(report.later.capture.sequence, 56);
    assert_eq!(report.workloads[0].outcome, Outcome::RecordedEarlierOnly);
}

#[test]
fn capture_impact_comparison_pins_both_journals_for_both_captures() {
    use std::{fs, process::Stdio};

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
        include_str!("../../../../migrations/postgres/0024_occurrence_formats.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let completed = 1_700_000_002_000_000_000_i64;
    let [_, second] = [
        ("42", 7, completed - 1, Format::JsonObject),
        ("19", 11, completed, Format::Yaml),
    ]
    .map(|(run, workload, completed_ns, format)| {
        let mut fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
        fixture["scan"]["completed_ns"] = json!(completed_ns);
        fixture["references"] = json!([0, 1].map(|ordinal| json!({
            "workload":workload + ordinal, "occurrence":ordinal,
            "observed_ns":completed, "valid_from_ns":completed,
        })));
        let bytes = serde_json::to_vec(&fixture).unwrap();
        let scan = ScanLineage::decode(&bytes).unwrap().scan().clone();
        assert_eq!(
            result(invoke(&pg, "put-lineage", run, &bytes)),
            json!({"stored":true})
        );
        let receipt = result(invoke(&pg, "attach-workload-references", run, b""));
        let batch = Batch::new(scan.clone(), vec![observation(0, 1, OBSERVED, format)])
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            result(invoke(&pg, "put-occurrence-formats", run, &batch)),
            json!({"sequences":[receipt["sequence"]]})
        );
        scan
    });
    let mut request = json!({
        "schema_version":1,
        "label":"json-object",
        "earlier":{"run":"42","as_of":EFFECTIVE},
        "later":{"run":"19","as_of":EFFECTIVE,"known_at":LATER},
        "alignment":{"workloads":[{"earlier":8,"later":12},{"earlier":7,"later":11}]},
    });
    let compare = |query: &Value| {
        invoke(
            &pg,
            "compare-capture-format-impact",
            "",
            &serde_json::to_vec(query).unwrap(),
        )
    };
    let reopen = |out: std::process::Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
        Comparison::decode(&out.stdout).unwrap()
    };
    let initial = reopen(compare(&request));
    let report = initial.report().unwrap();
    assert_eq!(report.earlier.capture.sequence, 42);
    assert_eq!(report.later.capture.sequence, 19);
    assert_eq!((report.earlier.through, report.later.through), (2, 2));
    assert_eq!(
        (
            report.earlier.references_through,
            report.later.references_through
        ),
        (2, 2)
    );
    assert_eq!(report.workloads[0].outcome, Outcome::RecordedEarlierOnly);
    assert_eq!(report.workloads[1].outcome, Outcome::Inconclusive);

    let impact_set = |request: &Value| {
        invoke(
            &pg,
            "capture-format-impact-set",
            "",
            &serde_json::to_vec(request).unwrap(),
        )
    };
    let mut group_request = json!({
        "runs":["19","42"],
        "impact":{"schema_version":1,"label":"json-object","as_of":EFFECTIVE,"known_at":LATER},
    });
    let group = result(impact_set(&group_request));
    assert_eq!(group["through"], 2);
    assert_eq!(group["references_through"], 2);
    assert_eq!(group["captures"][0]["capture"]["sequence"], 19);
    assert_eq!(group["captures"][0]["workloads"], json!([]));
    assert_eq!(group["captures"][1]["capture"]["sequence"], 42);
    assert_eq!(group["captures"][1]["workloads"], json!([7]));
    assert_eq!(group["captures"][1]["matches"][0]["position"]["ordinal"], 0);
    let mut export_request = group_request.clone();
    export_request["snapshot"] = json!(true);
    let exported = impact_set(&export_request);
    assert!(
        exported.status.success() && exported.stderr.is_empty(),
        "{exported:?}"
    );
    let snapshot = ds_domain::formats::occurrence_review::capture_impact::set::SnapshotSet::decode(
        &exported.stdout,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(snapshot.report().unwrap()).unwrap(),
        group
    );

    let put =
        |id: &str, bytes: &[u8]| invoke(&pg, "put-capture-format-impact-comparison", id, bytes);
    let get = |id| invoke(&pg, "get-capture-format-impact-comparison", id, b"");
    let save = |id: &str, query: &Value| {
        invoke(
            &pg,
            "save-capture-format-impact-comparison",
            id,
            &serde_json::to_vec(query).unwrap(),
        )
    };
    let replay = |id| invoke(&pg, "replay-capture-format-impact-comparison", id, b"");
    let list = |cursor| invoke(&pg, "list-capture-format-impact-comparisons", cursor, b"");
    let initial_bytes = initial.encode().unwrap();
    refused(put("9201", &initial_bytes));
    refused(save("9302", &request));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0033_capture_impact_comparison.sql"
    )));
    for id in 9201..=9217 {
        assert_eq!(
            result(put(&id.to_string(), &initial_bytes)),
            json!({"stored":true})
        );
    }
    assert_eq!(
        result(put("9201", &[initial_bytes.as_slice(), b"\n "].concat())),
        json!({"stored":true})
    );
    let first_page = result(list(""));
    assert_eq!(first_page["runs"].as_array().unwrap().len(), 16);
    assert_eq!(first_page["next_after"], "9216");
    assert_eq!(first_page["runs"][0]["aligned_workloads"], 2);
    assert_eq!(first_page["runs"][0]["earlier"]["sequence"], 42);
    assert_eq!(first_page["runs"][0]["later"]["through"], 2);
    assert_eq!(result(list("9216"))["runs"][0]["run"], "9217");
    refused(list("09216"));

    let first_receipt = json!({"stored":true,"through":2,"references_through":2});
    std::thread::scope(|scope| {
        let left = scope.spawn(|| result(save("9302", &request)));
        let right = scope.spawn(|| result(save("9302", &request)));
        assert_eq!(left.join().unwrap(), first_receipt);
        assert_eq!(right.join().unwrap(), first_receipt);
    });
    assert_eq!(reopen(replay("9302")), initial);
    assert_eq!(reopen(replay("9201")), initial);
    refused(replay("9303"));

    let mut invalid = json!(initial);
    invalid["later"]["targets"][0]["path"] = json!("CANARY");
    refused(put("9301", &serde_json::to_vec(&invalid).unwrap()));
    refused(put("9301", &vec![b' '; MAX_BYTES + 1]));
    let path = pg.root.join("regular-impact-output");
    refused(
        broker_command(&pg, "get-capture-format-impact-comparison", "9201")
            .stdin(Stdio::null())
            .stdout(fs::File::create_new(&path).unwrap())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap(),
    );
    assert_eq!(fs::metadata(path).unwrap().len(), 0);

    let [previous, later] = [("42", EFFECTIVE), ("19", LATER)].map(|(run, known_at)| {
        let query =
            json!({"schema_version":1,"label":"json-object","as_of":EFFECTIVE,"known_at":known_at});
        let out = invoke(
            &pg,
            "capture-format-impact",
            run,
            &serde_json::to_vec(&query).unwrap(),
        );
        assert!(out.status.success());
        out.stdout
    });
    let alignment = serde_json::to_vec(&request["alignment"]).unwrap();
    assert_eq!(
        Comparison::from_records(&[previous, later, alignment].concat()).unwrap(),
        initial
    );

    let updated = Batch::new(second, vec![observation(0, 2, LATER, Format::JsonObject)])
        .unwrap()
        .encode()
        .unwrap();
    let (during, inserted) = std::thread::scope(|scope| {
        let comparison = scope.spawn(|| reopen(compare(&request)));
        let import = scope.spawn(|| result(invoke(&pg, "put-occurrence-formats", "19", &updated)));
        (comparison.join().unwrap(), import.join().unwrap())
    });
    assert_eq!(inserted, json!({"sequences":[3]}));
    let latest = reopen(compare(&request));
    let latest_report = latest.report().unwrap();
    assert_eq!(
        (latest_report.earlier.through, latest_report.later.through),
        (3, 3)
    );
    assert_eq!(latest_report.workloads[0].outcome, Outcome::RecordedAtBoth);
    assert!(during == initial || during == latest);
    let current_group = result(impact_set(&group_request));
    assert_eq!(current_group["through"], 3);
    assert_eq!(current_group["captures"][0]["workloads"], json!([11]));
    group_request["impact"]["through"] = json!(2);
    group_request["impact"]["references_through"] = json!(2);
    assert_eq!(result(impact_set(&group_request)), group);
    let mut invalid_group = group_request;
    invalid_group["runs"] = json!(["19", "41"]);
    refused(impact_set(&invalid_group));
    refused(put("9201", &latest.encode().unwrap()));
    assert_eq!(reopen(get("9201")), initial);
    assert_eq!(result(save("9302", &request)), first_receipt);
    assert_eq!(reopen(replay("9302")), initial);
    let mut conflict = request.clone();
    conflict["through"] = json!(3);
    refused(save("9302", &conflict));
    let mut mixed = json!(initial);
    mixed["later"]["through"] = json!(3);
    assert_eq!(
        result(put("9303", &serde_json::to_vec(&mixed).unwrap())),
        json!({"stored":true})
    );
    assert!(get("9303").status.success());
    refused(replay("9303"));
    assert!(
        pg.sql("GRANT UPDATE(snapshot) ON ds_private.capture_impact_comparison_v1 TO ds_coverage")
    );
    refused(get("9201"));
    assert!(pg.sql(
        "REVOKE UPDATE(snapshot) ON ds_private.capture_impact_comparison_v1 FROM ds_coverage"
    ));
    assert!(pg.sql("UPDATE ds_private.capture_impact_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=9217"));
    refused(get("9217"));
    refused(list(""));
    assert_eq!(reopen(get("9201")), initial);
    request["through"] = json!(2);
    request["references_through"] = json!(2);
    assert_eq!(reopen(compare(&request)), initial);

    for (field, invalid) in [
        ("/earlier/run", json!("042")),
        ("/earlier/run", json!("19")),
        ("/later/run", json!("20")),
        ("/later/as_of", json!("2023-11-14T22:13:21Z")),
        ("/through", json!(-1)),
        ("/through", json!(4)),
        ("/references_through", json!(1)),
        ("/references_through", json!(3)),
        ("/alignment/workloads/0/earlier", json!(7)),
        ("/alignment/workloads/0/later", json!(11)),
        ("/alignment/workloads/0/later", json!(0)),
        ("/alignment/workloads/0/later", json!(99)),
    ] {
        let mut bad = request.clone();
        *bad.pointer_mut(field).unwrap() = invalid;
        refused(compare(&bad));
    }
    let mut bad = request.clone();
    bad["earlier"]["path"] = json!("CANARY");
    refused(compare(&bad));
    refused(invoke(
        &pg,
        "compare-capture-format-impact",
        "",
        &[b' '; MAX_REQUEST_BYTES + 1],
    ));
    refused(invoke(
        &pg,
        "compare-capture-format-impact",
        "42",
        &serde_json::to_vec(&request).unwrap(),
    ));

    assert!(pg.sql("GRANT UPDATE (sample) ON ds_private.occurrence_format_v1 TO ds_coverage"));
    refused(compare(&request));
    refused(save("9302", &request));
    refused(replay("9302"));
    assert_eq!(reopen(get("9302")), initial);
    assert!(pg.sql("REVOKE UPDATE (sample) ON ds_private.occurrence_format_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.occurrence_format_v1 SET sample=convert_to('{}','UTF8') WHERE sequence=3"));
    assert_eq!(reopen(compare(&request)), initial);
    assert_eq!(reopen(replay("9302")), initial);
    assert!(pg.sql("UPDATE ds_private.occurrence_format_v1 SET sample=convert_to(replace(convert_from(sample,'UTF8'),'json-object','json-array'),'UTF8') WHERE sequence=1"));
    assert!(compare(&request).status.success());
    assert_eq!(reopen(get("9302")), initial);
    refused(replay("9302"));
    refused(save("9302", &request));
    request["through"] = json!(3);
    refused(compare(&request));
}
