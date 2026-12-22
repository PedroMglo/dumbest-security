use super::*;
use serde_json::{json, Value};

fn page() -> Page {
    Page::new(
        Capture {
            sequence: 1,
            completed_at: "2026-03-01T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 1,
        },
        Coverage {
            awaiting_observation: 1,
            ..Coverage::default()
        },
        Window {
            through: 0,
            after: None,
            next_after: None,
            filter: Filter::All,
        },
        vec![Entry {
            position: Position {
                ordinal: 0,
                profile: Profile::UnprofiledFile,
            },
            observation: Observation::AwaitingObservation,
        }],
    )
    .unwrap()
}

#[test]
fn local_review_source_survives_round_trip_without_changing_legacy_pages() {
    let legacy = serde_json::to_vec(&page()).unwrap();
    let old = Page::decode(&legacy).unwrap();
    assert!(old.is_synthetic());
    let wire: Value = serde_json::from_slice(&legacy).unwrap();
    assert_eq!(wire["schema_version"], 1);
    assert!(wire.get("source").is_none());
    assert_eq!(serde_json::to_vec(&old).unwrap(), legacy);
    let local = old.with_local_catalog().unwrap();
    let bytes = serde_json::to_vec(&local).unwrap();
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["schema_version"], 10);
    assert_eq!(wire["source"], "local_catalog");
    let decoded = Page::decode(&bytes).unwrap();
    assert!(!decoded.is_synthetic());
    assert_eq!(decoded, local);
    assert_eq!(decoded.items, page().items);
}

#[test]
fn local_review_rejects_missing_ambiguous_and_unknown_source_claims() {
    let wire = serde_json::to_value(page().with_local_catalog().unwrap()).unwrap();
    for version in 1..=9 {
        let mut changed = wire.clone();
        changed["schema_version"] = json!(version);
        assert!(Page::decode(&serde_json::to_vec(&changed).unwrap()).is_none());
    }
    for source in [
        Value::Null,
        json!("synthetic"),
        json!("remote"),
        json!({"path":"CANARY"}),
    ] {
        let mut changed = wire.clone();
        changed["source"] = source;
        assert!(Page::decode(&serde_json::to_vec(&changed).unwrap()).is_none());
    }
    let mut missing = wire.clone();
    missing.as_object_mut().unwrap().remove("source");
    assert!(Page::decode(&serde_json::to_vec(&missing).unwrap()).is_none());
    let duplicate = serde_json::to_string(&wire).unwrap().replacen(
        "\"source\":\"local_catalog\"",
        "\"source\":\"local_catalog\",\"source\":\"local_catalog\"",
        1,
    );
    assert!(Page::decode(duplicate.as_bytes()).is_none());
    let mut extra = wire;
    extra["path_hex"] = json!("CANARY");
    assert!(Page::decode(&serde_json::to_vec(&extra).unwrap()).is_none());
}

#[test]
fn local_review_cannot_reuse_fixture_workload_declarations() {
    assert!(page().with_workload_references(0, None).is_some());
    assert!(page()
        .with_local_catalog()
        .unwrap()
        .with_workload_references(0, None)
        .is_none());
    assert!(page()
        .with_workload_references(0, None)
        .unwrap()
        .with_local_catalog()
        .is_none());
}
