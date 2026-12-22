use ds_domain::formats::occurrence_review::transfer::{
    paired::{Comparison, Query, MAX_BYTES},
    BATCH_SIZE,
};
use serde_json::{json, Value};

const FIXTURE: &[u8] = include_bytes!("../../../fixtures/paired-occurrence-formats-v1.json");

#[test]
fn archived_pairs_reuse_the_format_and_credential_comparison_rules() {
    let comparison = Comparison::decode(FIXTURE).unwrap();
    let canonical = comparison.encode().unwrap();
    assert_eq!(Comparison::decode(&canonical).unwrap(), comparison);
    let report = serde_json::to_value(comparison.report().unwrap()).unwrap();
    assert_eq!(report["earlier"]["sequence"], 20);
    assert_eq!(report["later"]["sequence"], 7);
    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows[0]["status"], "changed");
    assert_eq!(rows[0]["earlier"]["position"]["ordinal"], 1);
    assert_eq!(rows[0]["later"]["position"]["ordinal"], 4);
    assert_eq!(
        rows[0]["format"]["pairing"],
        "explicit_occurrence_alignment"
    );
    assert_eq!(
        rows[0]["credential"]["transition"],
        "observed_only_in_first"
    );
    assert_eq!(rows[1]["status"], "changed");
    assert_eq!(
        rows[1]["format"]["header_comparison"]["label_changed"],
        true
    );
    assert_eq!(rows[1]["credential"]["limitation"], "unassessed_sample");
    assert_eq!(rows[2]["status"], "missing_observation");
    assert_eq!(rows[2]["credential"]["limitation"], "missing_observation");

    let mut snapshot: Value = serde_json::from_slice(FIXTURE).unwrap();
    snapshot["pairs"][0]["later"]["observation"]["sample"]["rule_version"] = json!(23);
    snapshot["pairs"][1]["earlier"]["observation"]["sample"]["observed_at"] =
        json!("2026-03-02T12:00:00Z");
    let comparison = Comparison::decode(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let report = serde_json::to_value(comparison.report().unwrap()).unwrap();
    assert_eq!(report["rows"][0]["status"], "incomparable");
    assert_eq!(
        report["rows"][0]["credential"]["limitation"],
        "different_rule_versions"
    );
    assert!(report["rows"][0]["format"]
        .get("observed_earlier_only")
        .is_none());
    assert_eq!(
        report["rows"][1]["format"]["unavailable"],
        "sample_not_later"
    );
    assert_eq!(
        report["rows"][1]["credential"]["limitation"],
        "observation_order"
    );
}

#[test]
fn workload_references_are_valid_only_for_selected_occurrences_at_their_cutoff() {
    let mut snapshot: Value = serde_json::from_slice(FIXTURE).unwrap();
    snapshot["schema_version"] = json!(2);
    snapshot["references"] = json!({
        "through":2,
        "first":{"summary":{"receipt":1,"declared":2},"items":[
            {"occurrence":1,"workload":12,"observed_ns":1772362800000000000_i64,
             "valid_from_ns":1772362800000000000_i64}
        ]},
        "second":{"summary":{"receipt":2,"declared":1},"items":[
            {"occurrence":4,"workload":12,"observed_ns":1772449200000000000_i64,
             "valid_from_ns":1772449200000000000_i64}
        ]}
    });
    let comparison = Comparison::decode(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let canonical = comparison.encode().unwrap();
    assert_eq!(Comparison::decode(&canonical).unwrap(), comparison);
    let report = serde_json::to_value(comparison.report().unwrap()).unwrap();
    assert_eq!(
        report["rows"][0]["workload_references"]["first"][0]["occurrence"],
        1
    );
    assert_eq!(
        report["rows"][0]["workload_references"]["second"][0]["occurrence"],
        4
    );
    assert_eq!(
        report["rows"][1]["workload_references"],
        json!({"first":[],"second":[]})
    );
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/references/through", json!(1)),
        ("/references/second/summary/receipt", json!(1)),
        ("/references/second/items/0/occurrence", json!(2)),
        (
            "/references/second/items/0/observed_ns",
            json!(1772362800000000000_i64),
        ),
    ] {
        let mut candidate = snapshot.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        assert!(
            Comparison::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{field}"
        );
    }
}

#[test]
fn portable_pairs_validate_alignment_receipts_and_capture_scope() {
    let original: Value = serde_json::from_slice(FIXTURE).unwrap();
    for (path, value) in [
        ("/schema_version", json!(2)),
        ("/later/sequence", json!(20)),
        ("/later/completed_at", json!("2026-02-28T10:00:00Z")),
        ("/credential_rule", json!("json-object")),
        ("/pairs/1/earlier/position/ordinal", json!(1)),
        ("/pairs/1/later/position/ordinal", json!(4)),
        ("/pairs/2/later/position/ordinal", json!(5)),
        ("/pairs/0/later/observation/sequence", json!(23)),
        ("/pairs/0/later/observation/sequence", json!(1)),
        ("/pairs/1/earlier/observation/source_sequence", json!(10)),
        (
            "/pairs/0/later/observation/sample/observed_at",
            json!("2026-03-01T11:00:00Z"),
        ),
    ] {
        let mut candidate = original.clone();
        *candidate.pointer_mut(path).unwrap() = value;
        assert!(
            Comparison::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut unknown = original;
    unknown["pairs"][1]["later"]["path"] = json!("synthetic-canary");
    assert!(Comparison::decode(&serde_json::to_vec(&unknown).unwrap()).is_none());
    assert!(Comparison::decode(&vec![b' '; MAX_BYTES + 1]).is_none());

    let query = Query::decode(
        br#"{"schema_version":1,"earlier":"a","later":"b","pairs":[
        {"earlier":{"ordinal":7,"source_sequence":100},"later":{"ordinal":4}},
        {"earlier":{"ordinal":1},"later":{"ordinal":8,"source_sequence":90}}
    ]}"#,
    )
    .unwrap();
    assert_eq!(query.pairs()[0].earlier.ordinal, 1);
    let [first, second] = query.exports().unwrap();
    assert_eq!(first.selections()[1].source_sequence, Some(100));
    assert_eq!(second.selections()[1].source_sequence, Some(90));
}

#[test]
fn full_alignment_preserves_each_explicit_occurrence_pair() {
    let mut fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
    let example = fixture["pairs"][0].clone();
    fixture["earlier"]["candidates"] = json!(BATCH_SIZE);
    fixture["later"]["candidates"] = json!(BATCH_SIZE);
    fixture["through"] = json!(2 * BATCH_SIZE);
    fixture["pairs"] = json!((0..BATCH_SIZE)
        .map(|ordinal| {
            let mut pair = example.clone();
            pair["earlier"]["position"]["ordinal"] = json!(ordinal);
            pair["later"]["position"]["ordinal"] = json!(BATCH_SIZE - 1 - ordinal);
            pair["earlier"]["observation"]["sequence"] = json!(ordinal + 1);
            pair["later"]["observation"]["sequence"] = json!(BATCH_SIZE + ordinal + 1);
            pair["earlier"]["observation"]["source_sequence"] = json!(ordinal + 11);
            pair["later"]["observation"]["source_sequence"] = json!(ordinal + 11);
            pair
        })
        .collect::<Vec<_>>());
    let comparison = Comparison::decode(&serde_json::to_vec(&fixture).unwrap()).unwrap();
    let bytes = comparison.encode().unwrap();
    assert_eq!(Comparison::decode(&bytes).unwrap(), comparison);
    let report = comparison.report().unwrap();
    assert_eq!(report.rows.len(), BATCH_SIZE);
    for (ordinal, row) in report.rows.iter().enumerate() {
        assert_eq!(row.earlier.position.ordinal as usize, ordinal);
        assert_eq!(
            row.later.position.ordinal as usize,
            BATCH_SIZE - 1 - ordinal
        );
    }
}
