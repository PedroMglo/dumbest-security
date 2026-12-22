use ds_domain::file_objects::history::{AtPath, FileObservation, Page, MAX_BYTES};
use serde_json::{json, Value};

#[test]
fn history_checks_capture_order_location_relations_and_modified_time_evidence() {
    let bytes = include_bytes!("../../../fixtures/file-object-history-v1.json");
    let page = Page::decode(bytes).unwrap();
    let mut padded = bytes.to_vec();
    padded.resize(16 * 1024 + 1, b' ');
    assert!(Page::decode(&padded).is_none());
    assert_eq!(
        page.items[1].location.as_ref().unwrap().object,
        AtPath::DifferentTag
    );
    assert!(matches!(
        page.items[1].object,
        FileObservation::Matched {
            same_path: false,
            modified_time_changed: Some(true),
            ..
        }
    ));
    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(serde_json::to_value(page).unwrap(), fixture);
    for (path, value) in [
        ("/next_after", json!(5)),
        ("/after", json!(0)),
        ("/through", json!(4)),
        ("/occurrence/ordinal", json!(1)),
        ("/items/1/capture/sequence", json!(2)),
        (
            "/items/1/capture/completed_at",
            json!("2026-02-28T00:00:00Z"),
        ),
        ("/items/1/location/object", json!("same_tag")),
        ("/items/1/object/position/ordinal", json!(0)),
        ("/items/1/object/same_path", json!(true)),
        ("/items/0/location/metadata_changed", Value::Null),
        (
            "/items/0/object/modified_time_changed",
            json!("synthetic-canary"),
        ),
    ] {
        let mut bad = fixture.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(
            Page::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut bad = fixture;
    bad["items"][0]["object"]["modification_tag"] = json!("synthetic-canary");
    assert!(Page::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
    assert!(Page::decode(&vec![b' '; MAX_BYTES + 1]).is_none());
}

#[test]
fn history_validates_file_version_metadata_against_modification_time() {
    let bytes = include_bytes!("../../../fixtures/file-object-history-v1.json");
    let mut fixture: Value = serde_json::from_slice(bytes).unwrap();
    fixture["items"][0]["object"]["version_metadata_changed"] = json!(false);
    fixture["items"][1]["object"]["version_metadata_changed"] = json!(true);
    let decode = |value: &Value| Page::decode(&serde_json::to_vec(value).unwrap());
    assert!(decode(&fixture).is_none());
    fixture["schema_version"] = json!(6);
    assert_eq!(
        serde_json::to_value(decode(&fixture).unwrap()).unwrap(),
        fixture
    );

    fixture["items"][1]["object"]["version_metadata_changed"] = json!(false);
    assert!(decode(&fixture).is_none());
    fixture["items"][1]["object"]["version_metadata_changed"] = json!(true);
    fixture["items"][1]["object"]["modified_time_changed"] = Value::Null;
    assert!(decode(&fixture).is_none());
}

#[test]
fn history_binds_declared_membership_to_each_observed_occurrence_and_one_cutoff() {
    let bytes = include_bytes!("../../../fixtures/file-object-history-v2.json");
    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(
        serde_json::to_value(Page::decode(bytes).unwrap()).unwrap(),
        fixture
    );
    let moved = "/items/1/membership/moved_object";
    let decisions = [
        ("/schema_version".into(), json!(1)),
        ("/origin_decision".into(), Value::Null),
        ("/items/1/membership".into(), Value::Null),
        (moved.into(), Value::Null),
        (
            "/items/0/membership/moved_object".into(),
            fixture
                .pointer("/items/0/membership/original_location")
                .unwrap()
                .clone(),
        ),
        (format!("{moved}/run"), json!(2)),
        (format!("{moved}/ordinal"), json!(0)),
        (format!("{moved}/through"), json!(10)),
        (
            format!("{moved}/effective_ns"),
            json!(1772755200000000001i64),
        ),
        (format!("{moved}/incomplete_source_coverage"), json!(true)),
        (format!("{moved}/declaration/sequence"), json!(4)),
        (format!("{moved}/declaration/declaration/event"), json!(13)),
        (
            format!("{moved}/declaration/declaration/effective_ns"),
            json!(1772755200000000001i64),
        ),
    ];
    for (field, invalid) in decisions {
        let mut malformed = fixture.clone();
        *malformed.pointer_mut(&field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&malformed).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut raw = fixture;
    raw["items"][1]["membership"]["moved_object"]["path"] = json!("synthetic-canary");
    assert!(Page::decode(&serde_json::to_vec(&raw).unwrap()).is_none());
}
