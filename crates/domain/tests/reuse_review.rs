use ds_domain::credential_reuse::review::{
    Relationship, Request, Review, Selection, MAX_BYTES, MAX_REQUEST_BYTES,
};
use serde_json::{json, Value};

const FIXTURE: &[u8] = include_bytes!("../../../fixtures/reuse-review-v1.json");

#[test]
fn recorded_reuse_preserves_all_64_anchors_inside_the_portable_limit() {
    use ds_domain::{
        credential_reuse::{
            CredentialKind, RecordedCapture, RecordedOrigins, ReuseSnapshot, MAX_SNAPSHOT_BYTES,
        },
        graph::Node,
        snapshot::MAX_PROFILES,
    };

    let size = MAX_PROFILES as u32;
    let recorded = |sequence| RecordedCapture {
        sequence,
        candidates: size,
        ordinals: (size - 32..size).collect(),
    };
    let comparison = ReuseSnapshot::recorded(
        "2026-03-03T00:00:00Z",
        ["2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z"],
        RecordedOrigins {
            earlier: recorded(i64::MAX - 1),
            later: recorded(i64::MAX),
        },
        &[CredentialKind::Password; 64],
        &[0; 64],
    )
    .unwrap();
    let bytes = comparison.encode().unwrap();
    assert!(bytes.len() <= MAX_SNAPSHOT_BYTES);
    let comparison = ReuseSnapshot::decode_stored(&bytes).unwrap();
    assert_eq!(
        comparison.recorded_occurrence(63),
        Some((i64::MAX, size - 1))
    );
    let graph = comparison.graph().unwrap();
    assert_eq!(graph.graph().relationships.len(), 32 * 32);
    let expected = format!("capture.{}.occ.{:05}", i64::MAX, size - 1);
    assert!(graph.graph().nodes.iter().any(
        |node| matches!(node, Node::Occurrence { locator_id, .. } if locator_id == &expected)
    ));

    let original: Value = serde_json::from_slice(&bytes).unwrap();
    for (field, invalid) in [
        ("/recorded_origins/later/ordinals/0", json!(size)),
        ("/recorded_origins/later/ordinals/1", json!(size - 32)),
        ("/recorded_origins/later/sequence", json!(i64::MAX - 1)),
        ("/slots/0/ordinal", json!(2)),
        ("/schema_version", json!(2)),
    ] {
        let mut tampered = original.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(ReuseSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none());
    }
}

#[test]
fn review_preserves_match_scope_and_checks_every_receipt() {
    let review = Review::decode(FIXTURE).unwrap();
    assert_eq!(review.through(), 4);
    let matches: Vec<_> = review.matches().collect();
    assert_eq!(
        matches
            .iter()
            .map(|pair| (pair.first_slot, pair.second_slot, pair.relationship))
            .collect::<Vec<_>>(),
        [
            (0, 2, Relationship::DifferentVersionsOfOneAsset),
            (1, 2, Relationship::SameDeclaredVersion),
            (0, 3, Relationship::DifferentDeclaredAssets),
            (1, 3, Relationship::DifferentDeclaredAssets),
        ]
    );
    assert_eq!(Review::decode(&review.encode().unwrap()), Some(review));
    let fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
    for (field, invalid) in [
        ("/through", json!(5)),
        ("/report/captures/first_later_slot", json!(1)),
        ("/bindings/1/slot", json!(0)),
        ("/bindings/0/slot", json!(7)),
        (
            "/bindings/1/capture_completed_ns",
            json!(1772409600000000000i64),
        ),
        (
            "/bindings/2/decision/effective_ns",
            json!(1772409600000000001i64),
        ),
        ("/bindings/2/decision/declaration", Value::Null),
        ("/bindings/2/decision/declaration/sequence", json!(1)),
        (
            "/bindings/2/decision/declaration/declaration/event",
            json!(11),
        ),
        ("/bindings/2/decision/declaration/declaration/run", json!(1)),
        (
            "/bindings/2/decision/declaration/declaration/ordinal",
            json!(4),
        ),
    ] {
        let mut malformed = fixture.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        assert!(
            Review::decode(&serde_json::to_vec(&malformed).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut malformed = fixture;
    malformed["bindings"][1]["note"] = json!("synthetic-canary");
    assert!(Review::decode(&serde_json::to_vec(&malformed).unwrap()).is_none());
    assert!(Review::decode(&vec![b' '; MAX_BYTES + 1]).is_none());
}

#[test]
fn request_requires_distinct_explicit_bindings() {
    let first = Selection { slot: 0, event: 10 };
    let second = Selection { slot: 1, event: 11 };
    assert_eq!(
        Request::new(vec![second, first], Some(5))
            .unwrap()
            .selections(),
        &[first, second]
    );
    assert!(Request::new(vec![first], None).is_none());
    assert!(Request::new(vec![first, first], None).is_none());
    assert!(Request::new(
        vec![
            first,
            Selection {
                event: first.event,
                ..second
            }
        ],
        None
    )
    .is_none());
    assert!(Request::new(vec![first, second], Some(-1)).is_none());
    let request = json!({
        "schema_version": 1,
        "through": 5,
        "selections": [second, first]
    });
    let decoded = Request::decode(&serde_json::to_vec(&request).unwrap()).unwrap();
    assert_eq!(decoded.through(), Some(5));
    assert_eq!(decoded.selections(), &[first, second]);
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/through", json!(-1)),
        ("/selections/0", json!([1, 11])),
        ("/selections/0/slot", json!(64)),
        ("/selections/0/event", json!(10)),
    ] {
        let mut malformed = request.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        assert!(
            Request::decode(&serde_json::to_vec(&malformed).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut malformed = request;
    malformed["selections"][0]["path"] = json!("synthetic-canary");
    assert!(Request::decode(&serde_json::to_vec(&malformed).unwrap()).is_none());
    assert!(Request::decode(&vec![b' '; MAX_REQUEST_BYTES + 1]).is_none());
}

#[test]
fn dense_review_stays_within_the_pipe_limit() {
    use ds_domain::{
        credential_reuse::{
            review::Binding, CredentialKind, ReuseSlot, ReuseSnapshot, MAX_RECORDS,
        },
        identity_lineage::journal::{Decision, DecisionQuery, Event, RecordedEvent},
    };
    use std::num::NonZeroU16;

    let report = ReuseSnapshot::new(
        "2026-03-01T00:00:00Z",
        (0..MAX_RECORDS as u8)
            .map(|slot| ReuseSlot {
                scope: 0,
                asset: slot,
                ordinal: NonZeroU16::MAX,
                kind: CredentialKind::Token,
                representative: 0,
            })
            .collect(),
    )
    .unwrap();
    let through = i64::MAX;
    let effective_ns = report.specimen_observed_ns(0).unwrap();
    let bindings = (0..MAX_RECORDS as u8)
        .map(|slot| {
            let run = u32::MAX - u32::from(slot);
            let ordinal = 19_998;
            let query = DecisionQuery {
                schema_version: 1,
                run,
                ordinal,
                effective_ns,
                through: Some(through),
            };
            let receipt = RecordedEvent {
                sequence: through - i64::from(slot),
                recorded_ns: i64::MAX,
                declaration: Event {
                    schema_version: 1,
                    run,
                    ordinal,
                    effective_ns,
                    event: run,
                    prior: None,
                    asset: run,
                    version: u32::MAX,
                },
            };
            Binding {
                slot,
                capture_completed_ns: effective_ns,
                decision: Decision::new(query, through, true, Some(receipt)).unwrap(),
            }
        })
        .collect();
    let review = Review::new(report, through, bindings).unwrap();
    let bytes = review.encode().unwrap();
    assert!(bytes.len() < MAX_BYTES);
    assert_eq!(Review::decode(&bytes).unwrap().matches().count(), 2016);
}
