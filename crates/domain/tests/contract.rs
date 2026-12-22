use ds_domain::graph::{decode, ValidationMode};
use serde_json::{json, Value};

#[test]
fn occurrence_comparison_pins_both_decisions_across_pages() {
    use ds_domain::identity_lineage::journal::occurrence_comparison::{Change, Comparison};

    let bytes = include_bytes!("../../../fixtures/identity-occurrence-comparison-v1.json");
    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    let comparison = Comparison::decode(bytes).unwrap();
    assert_eq!(comparison.change(), Change::Withdrawn);
    assert_eq!(serde_json::to_value(comparison).unwrap(), fixture);

    let decode = |value: &Value| Comparison::decode(&serde_json::to_vec(value).unwrap());
    let mut page = fixture.clone();
    page["after"] = json!(2);
    page["history"]["previous_event"] = json!(102);
    page["history"]["items"] = json!([fixture["history"]["items"][2]]);
    let paged = decode(&page).unwrap();
    assert_eq!(paged.history().items.len(), 1);
    assert_eq!(paged.earlier().declaration.unwrap().declaration.event, 102);
    assert_eq!(paged.change(), Change::Withdrawn);

    for (path, invalid) in [
        ("/later/through", json!(4)),
        ("/later/incomplete_source_coverage", json!(false)),
        (
            "/earlier/effective_ns",
            fixture["later"]["effective_ns"].clone(),
        ),
        (
            "/earlier/declaration",
            fixture["later"]["declaration"].clone(),
        ),
        ("/later/declaration", Value::Null),
        ("/earlier/declaration/declaration/event", json!(103)),
        ("/later/declaration/declaration/prior", json!(101)),
    ] {
        let mut bad = page.clone();
        *bad.pointer_mut(path).unwrap() = invalid;
        assert!(decode(&bad).is_none(), "{path}");
    }

    let second = &fixture["history"]["items"][1];
    let mut version = fixture.clone();
    version["earlier"]["declaration"] = fixture["history"]["items"][0].clone();
    version["earlier"]["effective_ns"] =
        fixture["history"]["items"][0]["declaration"]["effective_ns"].clone();
    version["later"]["declaration"] = second.clone();
    version["later"]["effective_ns"] = second["declaration"]["effective_ns"].clone();
    assert_eq!(decode(&version).unwrap().change(), Change::VersionChanged);
    version["later"]["declaration"]["declaration"]["asset"] = json!(8);
    version["history"]["items"][1]["declaration"]["asset"] = json!(8);
    assert_eq!(decode(&version).unwrap().change(), Change::Reassigned);

    let mut gap = page;
    gap["after"] = json!(3);
    gap["history"]["previous_event"] = json!(103);
    gap["history"]["items"] = json!([]);
    assert!(decode(&gap).is_some());
    let mut vanished = gap.clone();
    vanished["later"]["declaration"] = Value::Null;
    assert!(decode(&vanished).is_none());
    gap["later"]["declaration"] = fixture["history"]["items"][0].clone();
    assert!(decode(&gap).is_none());
}

#[test]
fn occurrence_snapshot_checks_the_scope_cutoff_and_effective_receipt() {
    use ds_domain::identity_lineage::journal::occurrence_snapshot::{Snapshot, MAX_BYTES};

    let bytes = include_bytes!("../../../fixtures/identity-occurrence-snapshot-v1.json");
    let snapshot = Snapshot::decode(bytes).unwrap();
    assert_eq!(
        snapshot.decision().declaration.unwrap().declaration.asset,
        0
    );
    assert_eq!(snapshot.history().items.len(), 3);

    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    let decode = |value: &Value| Snapshot::decode(&serde_json::to_vec(value).unwrap());
    let first = fixture["history"]["items"][0].clone();
    let mut later_page = fixture.clone();
    later_page["after"] = json!(1);
    later_page["history"]["previous_event"] = json!(101);
    later_page["history"]["items"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    later_page["decision"]["effective_ns"] = first["declaration"]["effective_ns"].clone();
    later_page["decision"]["declaration"] = first.clone();
    assert_eq!(decode(&later_page).unwrap().after(), 1);
    later_page["history"]["previous_event"] = Value::Null;
    assert!(decode(&later_page).is_none());

    for (field, invalid) in [
        ("run", json!(37)),
        ("ordinal", json!(1)),
        ("through", json!(4)),
        ("incomplete_source_coverage", json!(false)),
        ("declaration", Value::Null),
        ("declaration", first),
        ("declaration", json!([3, 1700000008000000000_i64, {}])),
    ] {
        let mut bad = fixture.clone();
        bad["decision"][field] = invalid;
        assert!(decode(&bad).is_none(), "{field}");
    }
    for (field, invalid) in [
        ("next_after", json!(3)),
        ("previous_event", json!(101)),
        ("items", json!([])),
    ] {
        let mut bad = fixture.clone();
        bad["history"][field] = invalid;
        assert!(decode(&bad).is_none(), "{field}");
    }
    let mut repeated = fixture;
    repeated["history"]["items"][2]["declaration"]["event"] = json!(101);
    repeated["decision"]["declaration"]["declaration"]["event"] = json!(101);
    assert!(decode(&repeated).is_none());
    let mut oversized = bytes.to_vec();
    oversized.resize(MAX_BYTES + 1, b' ');
    assert!(Snapshot::decode(&oversized).is_none());
}

#[test]
fn identity_format_declarations_validate_the_page_and_preserve_its_graph() {
    use ds_domain::identity_lineage::snapshot::IdentitySnapshot;

    let bytes = include_bytes!("../../../fixtures/identity-snapshot-v1.json");
    let original = IdentitySnapshot::decode_page(bytes).unwrap();
    assert!(original.formats.is_none());
    let mut enhanced: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/identity-snapshot-v2.json"
    ))
    .unwrap();
    let read = |value: &Value| IdentitySnapshot::decode_page(&serde_json::to_vec(value).unwrap());
    let page = read(&enhanced).unwrap();
    assert_eq!(
        serde_json::to_value(page.graph.graph()).unwrap(),
        serde_json::to_value(original.graph.graph()).unwrap()
    );
    let formats = page.formats.unwrap();
    assert_eq!(formats.through, 5);
    assert!(
        formats.members["occ.1.00000"]
            .sample
            .as_ref()
            .unwrap()
            .prefix_only
    );
    assert!(formats.members["occ.1.00001"].sample.is_none());

    let sample = "/formats/declarations/0/sample";
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/formats", Value::Null),
        ("/formats/through", json!(4)),
        ("/formats/declarations/0/membership_sequence", json!(3)),
        ("/formats/declarations/1/membership_sequence", json!(1)),
        ("/formats/declarations/1/sequence", json!(4)),
        (
            "/formats/declarations/1/effective_ns",
            json!(1700000001000000000i64),
        ),
        (
            "/formats/declarations/1/effective_ns",
            json!(1700000004000000000i64),
        ),
        (
            "/formats/declarations/1",
            json!([2, 5, 1700000003000000000i64, null]),
        ),
        ("/formats/declarations/0/sample/position", json!(64)),
        (
            "/formats/declarations/0/sample/observed_at",
            json!("2023-11-14T22:13:24Z"),
        ),
        ("/formats/declarations/0/sample/rule_version", json!(9)),
        ("/formats/declarations/0/sample/prefix_only", json!(false)),
        (
            "/formats/declarations/0/sample/observations",
            json!(["synthetic-canary"]),
        ),
        (
            "/formats/declarations/0/sample/observations",
            json!(["kdbx-header", "prefix-sample", "prefix-sample"]),
        ),
    ] {
        let mut candidate = enhanced.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        assert!(read(&candidate).is_none(), "{field}");
    }

    let mut whole = enhanced.clone();
    whole["formats"]["declarations"][0]["sample"] = json!({
        "position": 0,
        "observed_at": "2023-11-14T22:13:22Z",
        "rule_version": 13,
        "prefix_only": false,
        "observations": ["other-text", "credential-pattern-http-bearer"]
    });
    assert!(read(&whole).is_some());
    for field in ["path", "format_run", "value"] {
        let mut candidate = whole.clone();
        candidate.pointer_mut(sample).unwrap()[field] = json!("synthetic-canary");
        assert!(read(&candidate).is_none(), "{field}");
    }
    whole.pointer_mut(sample).unwrap()["rule_version"] = json!(12);
    assert!(read(&whole).is_none());
    let declarations = enhanced["formats"]["declarations"].as_array_mut().unwrap();
    declarations[1].as_object_mut().unwrap().remove("sample");
    assert!(read(&enhanced).is_none());
}

#[test]
fn kube_snapshot_requires_ordered_scope_local_names_and_keys() {
    use ds_domain::kubernetes::{Snapshot, MAX_BYTES};

    let bytes = include_bytes!("../../../fixtures/kubernetes-snapshot-v1.json");
    let snapshot = Snapshot::decode(bytes).unwrap();
    assert_eq!(
        Snapshot::decode_stored(&snapshot.encode().unwrap()),
        Some(snapshot)
    );
    assert!(Snapshot::decode_stored(bytes).is_none());
    let original: Value = serde_json::from_slice(bytes).unwrap();
    let mut invalid_id = original.clone();
    invalid_id["workloads"][0]["selectors"][1]["key"] = json!(4);
    let unchecked: Snapshot = serde_json::from_value(invalid_id).unwrap();
    assert!(unchecked.encode().is_none());
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/observed_at", json!("CANARY")),
        ("/skipped_objects", json!(64)),
        ("/secrets/0", json!([1, 1, 2])),
        ("/secrets/1/scope", json!(1)),
        ("/secrets/1/name", json!(2)),
        ("/secrets/1/keys", json!(512)),
        ("/workloads/0/scope", json!(5)),
        ("/workloads/0/selectors/0/key", json!(0)),
        ("/workloads/0/selectors/1/key", json!(4)),
        ("/workloads/0/selectors/2/key", json!(1)),
        ("/workloads/0/selectors/3/secret", json!(3)),
        ("/workloads/1/selectors/0/optional", json!(true)),
        ("/workloads/1/selectors/0/location", json!("CANARY")),
        (
            "/workloads/1/selectors/0",
            json!([1, 0, "image_pull", false]),
        ),
    ] {
        let mut mutated = original.clone();
        *mutated.pointer_mut(field).unwrap() = invalid;
        assert!(
            Snapshot::decode(&serde_json::to_vec(&mutated).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut extra = original;
    extra["secrets"][0]["resource_name"] = json!("CANARY");
    assert!(Snapshot::decode(&serde_json::to_vec(&extra).unwrap()).is_none());
    let duplicate =
        std::str::from_utf8(bytes)
            .unwrap()
            .replacen("\"keys\": 2", "\"keys\": 2, \"keys\": 2", 1);
    assert!(Snapshot::decode(duplicate.as_bytes()).is_none());
    let mut oversized = bytes.to_vec();
    oversized.resize(MAX_BYTES + 1, b' ');
    assert!(Snapshot::decode(&oversized).is_none());
}

#[test]
fn triage_checks_closed_evidence_and_cursor_progress() {
    use ds_domain::triage::{Page, MAX_BYTES};

    let bytes = include_bytes!("../../../fixtures/triage-snapshot-v1.json");
    let page = Page::decode(bytes).unwrap();
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.next_after.unwrap().position, 1);
    let original: Value = serde_json::from_slice(bytes).unwrap();
    for edit in [
        (|v: &mut Value| v["items"][0]["summary"]["unique_candidates"] = json!(0))
            as fn(&mut Value),
        |v| v["items"][0]["summary"]["skipped"] = json!({"foreign_reason": 1}),
        |v| v["items"][1]["coverage_complete"] = json!(true),
        |v| v["items"][1]["review"]["event"] = Value::Null,
        |v| v["items"][1]["review"]["owner"] = json!(42),
        |v| v["items"][1]["review"]["carried"] = json!(false),
        |v| v["items"][1]["membership"]["event"] = json!(0),
        |v| v["items"][1]["membership"]["label"] = json!("CANARY"),
        |v| v["items"][1]["profile"] = json!("CANARY"),
        |v| v["items"].as_array_mut().unwrap().reverse(),
        |v| {
            v["items"].as_array_mut().unwrap().remove(0);
        },
        |v| v["next_after"]["position"] = json!(0),
        |v| v["next_after"]["position"] = json!(2),
        |v| v["after"] = v["next_after"].clone(),
        |v| v["cutoffs"]["scans"] = json!(2),
        |v| v["cutoffs"]["reviews"] = json!(-1),
        |v| v["cutoffs"]["reviews"] = json!(0),
        |v| v["cutoffs"]["identities"] = json!(0),
        |v| v["cutoffs"] = json!([5, 2, 1]),
        |v| {
            let mut item = v["items"][1].clone();
            item["coverage_complete"] = json!(true);
            item["membership"] = json!({"state": "declared", "event": 2, "asset": 7, "version": 5});
            item["review"]["carried"] = json!(false);
            item["review"]["changed"] = json!(false);
            v["items"] = json!([item]);
        },
    ] {
        let mut mutated = original.clone();
        edit(&mut mutated);
        assert!(
            Page::decode(&serde_json::to_vec(&mutated).unwrap()).is_none(),
            "{mutated}"
        );
    }
    let mut oversized = bytes.to_vec();
    oversized.resize(MAX_BYTES + 1, b' ');
    assert!(Page::decode(&oversized).is_none());
}

#[test]
fn identity_comparison_checks_shared_cutoffs_and_immutable_evidence() {
    use ds_domain::identity_lineage::snapshot::comparison::ComparisonSnapshot;
    let bytes = include_bytes!("../../../fixtures/identity-comparison-v1.json");
    let comparison = ComparisonSnapshot::decode(bytes).unwrap();
    let [before, after] = comparison.endpoints();
    assert!(before[0].graph().unwrap().node("workload.1.17").is_some());
    assert!(after[0].graph().unwrap().node("workload.1.19").is_some());
    let original: Value = serde_json::from_slice(bytes).unwrap();
    for patch in [
        (|v: &mut Value| v["after"][0]["context"]["asset"] = json!(8)) as fn(&mut Value),
        |v| v["schema_version"] = json!(2),
        |v| v["after"][0]["context"]["through"] = json!(4),
        |v| v["after"][0]["context"]["references_through"] = json!(2),
        |v| v["after"][0]["context"]["effective_ns"] = json!(1700000003000000000i64),
        |v| v["after"][0]["captures"][0]["completed_ns"] = json!(1700000001000000001i64),
        |v| v["after"][0]["captures"][0]["members"][0]["version"] = json!(9),
        |v| {
            v["after"][0]["captures"][0]["members"][1]["effective_ns"] =
                json!(1700000003000000000i64)
        },
        |v| {
            v["before"][0]["references"][0]["declarations"][0]["valid_to_ns"] =
                json!(1700000005000000001i64)
        },
        |v| {
            let duplicate = v["before"][0].clone();
            v["before"].as_array_mut().unwrap().push(duplicate);
        },
        |v| v["before"] = json!([]),
        |v| v["before"][0]["references"][0]["run_name"] = json!("CANARY"),
    ] {
        let mut mutated = original.clone();
        patch(&mut mutated);
        assert!(ComparisonSnapshot::decode(&serde_json::to_vec(&mutated).unwrap()).is_none());
    }
    let mut oversized = bytes.to_vec();
    oversized.resize(
        ds_domain::identity_lineage::snapshot::comparison::MAX_BYTES + 1,
        b' ',
    );
    assert!(ComparisonSnapshot::decode(&oversized).is_none());
}

#[test]
fn identity_comparison_checks_format_receipt_consistency_across_dates() {
    use ds_domain::identity_lineage::snapshot::comparison::ComparisonSnapshot;

    let bytes = include_bytes!("../../../fixtures/identity-comparison-v2.json");
    let original: Value = serde_json::from_slice(bytes).unwrap();
    assert!(serde_json::from_value::<ComparisonSnapshot>(original.clone()).is_ok());
    let read = |value: &Value| ComparisonSnapshot::decode(&serde_json::to_vec(value).unwrap());
    let formats = serde_json::to_value(read(&original).unwrap().format_changes().unwrap()).unwrap();
    assert_eq!(formats["through"], 6);
    assert_eq!(formats["changes"][0]["kind"], "membership_changed");
    assert_eq!(formats["changes"][0]["occurrence"], "occ.1.00000");
    assert_eq!(formats["changes"][1]["kind"], "withdrawn");
    assert_eq!(formats["changes"][1]["before"]["sequence"], 4);
    assert_eq!(formats["changes"][1]["after"]["sample"], Value::Null);

    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/before/0/schema_version", json!(1)),
        ("/after/0/formats/through", json!(7)),
        ("/after/0/formats/declarations/0/sequence", json!(2)),
        ("/after/0/formats/declarations/0/sequence", json!(4)),
        ("/after/0/formats/declarations/1/sequence", json!(3)),
        (
            "/after/0/formats/declarations/0/effective_ns",
            json!(1700000003000000000i64),
        ),
        (
            "/after/0/formats/declarations",
            json!([original["after"][0]["formats"]["declarations"][1]]),
        ),
    ] {
        let mut mutated = original.clone();
        *mutated.pointer_mut(field).unwrap() = invalid;
        assert!(read(&mutated).is_none(), "{field}");
        assert!(
            serde_json::from_value::<ComparisonSnapshot>(mutated).is_err(),
            "{field}"
        );
    }

    let mut archived = original.clone();
    archived["after"][0]["formats"]["declarations"][0] =
        archived["before"][0]["formats"]["declarations"][1].clone();
    let formats = read(&archived).unwrap().format_changes().unwrap();
    assert_eq!(formats.changes.unwrap().len(), 1);
}

fn graph_v1_schema() -> jsonschema::Validator {
    let schema: Value =
        serde_json::from_str(include_str!("../../../contracts/graph-v1.schema.json")).unwrap();
    assert!(jsonschema::draft202012::meta::is_valid(&schema));
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap()
}

#[test]
fn graph_v1_schema_and_semantics_agree_on_fixture_and_invalid_mutations() {
    let validator = graph_v1_schema();
    let fixture: Value =
        serde_json::from_str(include_str!("../../../fixtures/graph-v1.json")).unwrap();
    let valid = |v: &Value| {
        decode(
            &serde_json::to_vec(v).unwrap(),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
        .is_ok()
    };
    assert!(validator.is_valid(&fixture) && valid(&fixture));
    let comparison = ds_domain::keepass::KeepassComparison::decode(include_bytes!(
        "../../../fixtures/keepass-comparison-v1.json"
    ))
    .unwrap()
    .graph()
    .unwrap();
    let comparison = serde_json::to_value(comparison.graph()).unwrap();
    assert!(validator.is_valid(&comparison) && valid(&comparison));
    let at = "2026-03-01T00:00:00Z";
    let ns = ds_domain::graph::timestamp(at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let identity = ds_domain::identity_lineage::project(
        "domain.synthetic",
        7,
        vec![ds_domain::identity_lineage::Capture {
            sequence: 1,
            run: ds_domain::graph::ScanRun {
                id: "run.scan".into(),
                source_id: "source.scan".into(),
                started_at: at.into(),
                completed_at: Some(at.into()),
                coverage: ds_domain::graph::Coverage::Complete,
            },
            members: vec![ds_domain::identity_lineage::Member {
                ordinal: 1,
                sequence: 1,
                version: 5,
                effective_ns: ns,
                recorded_ns: ns,
                profile: ds_domain::snapshot::Profile::Dotenv,
                registry_version: 2,
                reviewed_move: false,
            }],
        }],
    )
    .unwrap();
    let identity = serde_json::to_value(identity.graph()).unwrap();
    assert!(validator.is_valid(&identity));
    assert!(decode(
        &serde_json::to_vec(&identity).unwrap(),
        "domain.synthetic",
        ValidationMode::Catalog
    )
    .is_ok());
    let bytes = include_bytes!("../../../fixtures/identity-snapshot-v1.json");
    let wire = ds_domain::identity_lineage::snapshot::IdentitySnapshot::decode;
    let (page, graph) = wire(bytes).unwrap();
    assert_eq!(page.asset, 7);
    assert_eq!(page.references_through, Some(1));
    assert!(validator.is_valid(&serde_json::to_value(graph.graph()).unwrap()));
    assert!(graph.node("workload.1.17").is_some());
    let original: Value = serde_json::from_slice(bytes).unwrap();
    let rejects = |patch: fn(&mut Value)| {
        let mut value = original.clone();
        patch(&mut value);
        assert!(wire(&serde_json::to_vec(&value).unwrap()).is_none());
    };
    for patch in [
        (|v: &mut Value| v["captures"][0]["path"] = json!("SYNTHETIC-CANARY")) as fn(&mut Value),
        |v| v["schema_version"] = json!(2),
        |v| v["context"] = json!([7, 1700000003000000000i64, 3, 0, null, 1]),
        |v| v["context"]["next_after"] = json!(2),
        |v| v["context"]["after"] = json!(1),
        |v| v["context"]["through"] = json!(0),
        |v| v["context"]["references_through"] = json!(0),
        |v| v["captures"][0]["started_ns"] = json!(1700000002000000000i64),
        |v| v["captures"][0]["members"][1]["sequence"] = json!(1),
        |v| v["captures"][0]["members"][1]["ordinal"] = json!(19999),
        |v| v["captures"][0]["members"][1]["version"] = json!(0),
        |v| v["captures"][0]["members"][1]["effective_ns"] = json!(1700000004000000000i64),
        |v| v["captures"][0]["members"][1]["registry_version"] = json!(1),
        |v| v["references"][0]["declarations"][0]["occurrence"] = json!(2),
        |v| v["references"][0]["declarations"][0]["valid_to_ns"] = json!(1700000003000000000i64),
    ] {
        rejects(patch);
    }
    let mut oversized = bytes.to_vec();
    oversized.resize(ds_domain::identity_lineage::snapshot::MAX_BYTES + 1, b' ');
    assert!(wire(&oversized).is_none());
    let mut raw = fixture.clone();
    raw["nodes"][2]["password"] = json!("SYNTHETIC-CANARY");
    let mut wrong = fixture.clone();
    wrong["schema_version"] = json!(2);
    let mut missing = fixture.clone();
    missing["relationships"][0]
        .as_object_mut()
        .unwrap()
        .remove("confidence");
    let mut bad_date = fixture;
    bad_date["scan_runs"][0]["started_at"] = json!("2026-02-30T12:00:00Z");
    for invalid in [raw, wrong, missing, bad_date] {
        assert!(!validator.is_valid(&invalid));
        assert!(!valid(&invalid));
    }
}

#[test]
fn graph_v1_transport_requires_named_records_and_enforces_shared_limits() {
    let validator = graph_v1_schema();
    let fixture: Value =
        serde_json::from_str(include_str!("../../../fixtures/graph-v1.json")).unwrap();
    let read = |graph: &Value| {
        decode(
            &serde_json::to_vec(graph).unwrap(),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
    };
    let run = &fixture["scan_runs"][0];
    let observation = &fixture["observations"][0];
    let edge = &fixture["relationships"][0];
    let positional = json!([
        fixture["schema_version"],
        fixture["nodes"],
        fixture["scan_runs"],
        fixture["observations"],
        fixture["relationships"]
    ]);
    assert!(!validator.is_valid(&positional) && read(&positional).is_err());
    for (collection, fields) in [
        (
            "scan_runs",
            json!([
                run["id"],
                run["source_id"],
                run["started_at"],
                run["completed_at"],
                run["coverage"]
            ]),
        ),
        (
            "observations",
            json!([
                observation["id"],
                observation["scan_run_id"],
                observation["observed_at"],
                observation["method"],
                observation["subject_id"],
                observation["rule_id"]
            ]),
        ),
        (
            "relationships",
            json!([
                edge["id"],
                edge["from_id"],
                edge["to_id"],
                edge["relation"],
                edge["confidence"],
                edge["observation_ids"],
                edge["observed_at"]
            ]),
        ),
    ] {
        let mut graph = fixture.clone();
        graph[collection][0] = fields;
        assert!(
            !validator.is_valid(&graph) && read(&graph).is_err(),
            "{collection}"
        );
    }

    let mut graph = fixture.clone();
    graph["scan_runs"][0]
        .as_object_mut()
        .unwrap()
        .remove("completed_at");
    assert!(validator.is_valid(&graph) && read(&graph).is_ok());
    graph["scan_runs"][0]["coverage"] = json!("complete");
    assert!(!validator.is_valid(&graph) && read(&graph).is_err());

    let mut graph = fixture.clone();
    for (precision, valid) in [(43, true), (44, false)] {
        graph["scan_runs"][0]["started_at"] =
            json!(format!("2026-01-01T00:00:00.{}Z", "0".repeat(precision)));
        assert_eq!(validator.is_valid(&graph), valid);
        assert_eq!(read(&graph).is_ok(), valid);
    }
    for (time, valid) in [
        ("2017-01-01t00:00:00z", true),
        ("2016-12-31T23:59:60Z", true),
        ("2017-01-01T05:29:60+05:30", true),
        ("2017-01-01 00:00:00Z", false),
        ("2017-01-01T05:29:00−05:30", false),
        ("2017-01-01T00:00:60Z", false),
        ("2017-01-01T05:30:60+05:30", false),
    ] {
        graph["scan_runs"][0]["started_at"] = json!(time);
        assert_eq!(validator.is_valid(&graph), valid, "{time}");
        assert_eq!(read(&graph).is_ok(), valid, "{time}");
    }

    let mut graph = fixture.clone();
    graph["nodes"][7]["ordinal"] = json!(u64::MAX);
    assert!(validator.is_valid(&graph) && read(&graph).is_ok());
    graph["nodes"][7]["ordinal"] = json!(18_446_744_073_709_551_616_f64);
    assert!(!validator.is_valid(&graph) && read(&graph).is_err());

    let mut graph = fixture;
    let observation = graph["observations"][0].clone();
    let observations = graph["observations"].as_array_mut().unwrap();
    let mut ids = vec![observation["id"].clone()];
    for index in 1..65 {
        let mut additional = observation.clone();
        let id = json!(format!("obs.budget.{index}"));
        additional["id"] = id.clone();
        observations.push(additional);
        ids.push(id);
    }
    graph["relationships"][0]["observation_ids"] = json!(&ids[..64]);
    assert!(validator.is_valid(&graph) && read(&graph).is_ok());
    graph["relationships"][0]["observation_ids"] = json!(ids);
    assert!(!validator.is_valid(&graph) && read(&graph).is_err());
}

#[test]
fn graph_v1_round_trips_native_projections_against_the_schema() {
    use ds_domain::{
        formats::lineage::FormatLineage, openpgp::OpenPgpSnapshot, scan_lineage::ScanLineage,
        ssh::SshSnapshot, x509::X509Snapshot,
    };

    let validator = graph_v1_schema();
    for (producer, graph) in [
        (
            "scan lineage",
            ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json"))
                .unwrap()
                .graph()
                .unwrap(),
        ),
        (
            "format lineage",
            FormatLineage::decode(include_bytes!("../../../fixtures/format-lineage-v1.json"))
                .unwrap()
                .graph()
                .unwrap(),
        ),
        (
            "X.509 verified references",
            X509Snapshot::decode(include_bytes!(
                "../../../fixtures/x509-verified-references-v3.json"
            ))
            .unwrap()
            .graph()
            .unwrap(),
        ),
        (
            "SSH public inventory",
            SshSnapshot::decode(include_bytes!("../../../fixtures/ssh-snapshot-v1.json"))
                .unwrap()
                .graph()
                .unwrap(),
        ),
        (
            "OpenPGP public inventory",
            OpenPgpSnapshot::decode(include_bytes!("../../../fixtures/openpgp-snapshot-v1.json"))
                .unwrap()
                .graph()
                .unwrap(),
        ),
    ] {
        let json = serde_json::to_value(graph.graph()).unwrap();
        assert!(validator.is_valid(&json), "{producer}");
        let bytes = serde_json::to_vec(&json).unwrap();
        let decoded = decode(&bytes, graph.domain(), graph.mode()).unwrap();
        assert_eq!(decoded.graph(), graph.graph(), "{producer}");
    }
}
