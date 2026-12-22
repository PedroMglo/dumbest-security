use ds_domain::keepass::{
    EntryMatch, KeepassComparison, KeepassSnapshot, MAX_ATTACHMENTS, MAX_COMPARISON_BYTES,
    MAX_ENTRIES, MAX_GROUPS, MAX_HISTORY, MAX_MODIFIED_SECONDS, MAX_SNAPSHOT_BYTES,
    MIN_MODIFIED_SECONDS,
};
use serde_json::{json, Value};

const FIXTURE: &[u8] = include_bytes!("../../../fixtures/keepass-snapshot-v1.json");
const PAIR: &[u8] = include_bytes!("../../../fixtures/keepass-comparison-v1.json");

#[test]
fn validates_closed_keepass_metadata_and_canonical_storage() {
    let report = KeepassSnapshot::decode(FIXTURE).unwrap();
    assert!(KeepassSnapshot::decode_stored(FIXTURE).is_none());
    assert_eq!(
        KeepassSnapshot::decode_stored(&report.encode().unwrap()),
        Some(report),
    );
    let fixture = || serde_json::from_slice::<Value>(FIXTURE).unwrap();
    let rejects = |change: fn(&mut Value)| {
        let mut candidate = fixture();
        change(&mut candidate);
        assert!(KeepassSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none());
    };
    for change in [
        (|v: &mut Value| v["schema_version"] = json!(2)) as fn(&mut Value),
        |v| v["integrity"] = json!("kdbx3_plaintext_hashes"),
        |v| v["observed_at"] = json!("2026-02-29T00:00:00Z"),
        |v| v["inventory"]["envelope"] = json!({"authenticated":true}),
        |v| v["inventory"]["groups"][1]["parent"] = json!(1),
        |v| v["inventory"]["groups"][1]["parent"] = Value::Null,
        |v| v["inventory"]["groups"][0] = json!([null]),
        |v| v["inventory"]["entries"][0]["group"] = json!(2),
        |v| v["inventory"]["entries"][0]["uuid"] = json!("SYNTHETIC-CANARY"),
        |v| v["inventory"]["entries"][0]["current"]["password"] = json!("SYNTHETIC-CANARY"),
        |v| v["inventory"]["entries"][0]["current"]["password_field"] = json!("unknown"),
        |v| {
            v["inventory"]["entries"][0]["current"]["modified_unix_seconds"] =
                json!(MIN_MODIFIED_SECONDS - 1);
        },
        |v| {
            v["inventory"]["entries"][0]["current"]["modified_unix_seconds"] =
                json!(MAX_MODIFIED_SECONDS + 1);
        },
        |v| v["inventory"]["attachments"] = json!(MAX_ATTACHMENTS + 1),
    ] {
        rejects(change);
    }
    let duplicate = std::str::from_utf8(FIXTURE).unwrap().replace(
        "\"attachments\": 1",
        "\"attachments\": 1, \"attachments\": 1",
    );
    assert!(KeepassSnapshot::decode(duplicate.as_bytes()).is_none());
    assert!(KeepassSnapshot::decode(&vec![b' '; MAX_SNAPSHOT_BYTES + 1]).is_none());
}

#[test]
fn legacy_snapshot_preserves_the_limits_of_its_integrity_evidence() {
    let mut legacy: Value = serde_json::from_slice(FIXTURE).unwrap();
    legacy["schema_version"] = json!(2);
    legacy["integrity"] = json!("kdbx3_plaintext_hashes");
    let report = KeepassSnapshot::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
    let saved = KeepassSnapshot::decode_stored(&report.encode().unwrap()).unwrap();
    let graph = saved.graph().unwrap();
    assert_eq!(saved, report);
    assert!(graph.graph().observations.iter().any(|evidence| {
        evidence.subject_id == "source.keepass" && evidence.rule_id == "kdbx.legacy-inventory.v1"
    }));
    assert!(graph
        .graph()
        .relationships
        .iter()
        .all(|edge| edge.confidence == ds_domain::graph::Confidence::Declared));
    legacy["integrity"] = json!("authenticated");
    assert!(KeepassSnapshot::decode(&serde_json::to_vec(&legacy).unwrap()).is_none());
}

#[test]
fn comparison_refuses_missing_positions_duplicate_matches_and_claimed_legacy_integrity() {
    let report = KeepassComparison::decode(PAIR).unwrap();
    assert!(KeepassComparison::decode_stored(PAIR).is_none());
    assert_eq!(
        KeepassComparison::decode_stored(&report.encode().unwrap()).as_ref(),
        Some(&report),
    );
    let graph = report.graph().unwrap();
    let matches: Vec<_> = graph
        .graph()
        .relationships
        .iter()
        .filter(|edge| edge.relation == ds_domain::graph::Relation::SameEntryAs)
        .collect();
    assert_eq!(matches.len(), 1);
    let edge = matches[0];
    assert_eq!(edge.from_id, "later.entry.01");
    assert_eq!(edge.to_id, "earlier.entry.00");
    assert_eq!(edge.confidence, ds_domain::graph::Confidence::Declared);
    assert_eq!(edge.observed_at, "2026-03-03T00:00:00Z");
    for edit in [
        (|v: &mut Value| v["matches"][0]["earlier"] = json!(2)) as fn(&mut Value),
        |v| v["matches"][0]["uuid"] = json!("SYNTHETIC-UUID-CANARY"),
        |v| v["matches"] = json!([[0, 1]]),
        |v| v["matches"] = json!([{"earlier":0,"later":1},{"earlier":0,"later":0}]),
        |v| v["matches"] = json!([{"earlier":0,"later":1},{"earlier":1,"later":1}]),
        |v| v["matches"] = json!([{"earlier":1,"later":0},{"earlier":0,"later":1}]),
        |v| v["compared_at"] = json!("2026-02-28T00:00:00Z"),
        |v| v["later"]["observed_at"] = v["earlier"]["observed_at"].clone(),
        |v| {
            v["earlier"]["schema_version"] = json!(2);
            v["earlier"]["integrity"] = json!("kdbx3_plaintext_hashes");
        },
    ] {
        let mut malformed: Value = serde_json::from_slice(PAIR).unwrap();
        edit(&mut malformed);
        assert!(KeepassComparison::decode(&serde_json::to_vec(&malformed).unwrap()).is_none());
    }
    assert!(KeepassComparison::decode(&vec![b' '; MAX_COMPARISON_BYTES + 1]).is_none());
}

#[test]
fn largest_supported_keepass_inventory_fits_and_rebuilds_every_revision() {
    let revision = json!({
        "password_field": "protected",
        "modified_unix_seconds": MIN_MODIFIED_SECONDS
    });
    let groups = (0..MAX_GROUPS)
        .map(|index| json!({"parent":index.checked_sub(1).map(|_| 0)}))
        .collect::<Vec<_>>();
    let entry = json!({
        "group":MAX_GROUPS - 1,
        "current":revision,
        "history":vec![revision; MAX_HISTORY]
    });
    let mut dense = json!({
        "schema_version":1,
        "observed_at":"2026-03-01T00:00:00.123456789Z",
        "inventory":{
            "groups":groups,
            "entries":vec![entry; MAX_ENTRIES],
            "attachments":MAX_ATTACHMENTS
        }
    });
    let report = KeepassSnapshot::decode(&serde_json::to_vec(&dense).unwrap()).unwrap();
    let graph = report.graph().unwrap();
    let revisions = MAX_ENTRIES * (MAX_HISTORY + 1);
    assert_eq!(graph.graph().relationships.len(), revisions);
    assert_eq!(graph.graph().observations.len(), 1 + revisions);
    assert_eq!(
        KeepassSnapshot::decode_stored(&report.encode().unwrap()),
        Some(report),
    );
    let earlier = KeepassSnapshot::decode(&serde_json::to_vec(&dense).unwrap()).unwrap();
    dense["observed_at"] = json!("2026-03-02T00:00:00Z");
    let later = KeepassSnapshot::decode(&serde_json::to_vec(&dense).unwrap()).unwrap();
    let matches = (0..MAX_ENTRIES)
        .map(|index| EntryMatch {
            earlier: index,
            later: MAX_ENTRIES - index - 1,
        })
        .collect();
    let comparison =
        KeepassComparison::new("2026-03-03T00:00:00Z", earlier, later, matches).unwrap();
    let bytes = comparison.encode().unwrap();
    let reopened = KeepassComparison::decode_stored(&bytes).unwrap();
    let graph = reopened.graph().unwrap();
    assert_eq!(reopened, comparison);
    assert_eq!(
        graph.graph().relationships.len(),
        2 * revisions + MAX_ENTRIES
    );
    dense["inventory"]["entries"][0]["history"]
        .as_array_mut()
        .unwrap()
        .push(json!({"password_field":"absent","modified_unix_seconds":null}));
    assert!(KeepassSnapshot::decode(&serde_json::to_vec(&dense).unwrap()).is_none());
}
