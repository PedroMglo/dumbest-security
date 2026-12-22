use super::*;
use serde_json::{json, Value};

fn page() -> IdentitySnapshot {
    let mut wire: Value = serde_json::from_slice(include_bytes!(
        "../../../../../fixtures/identity-snapshot-v1.json"
    ))
    .unwrap();
    wire["context"]["references_through"] = Value::Null;
    wire["references"] = json!([]);
    let Object(page) = serde_json::from_value::<Object<IdentitySnapshot>>(wire).unwrap();
    page
}

#[test]
fn local_identity_snapshot_preserves_provenance_and_legacy_bytes() {
    let legacy = serde_json::to_vec(&page()).unwrap();
    let Object(decoded) = serde_json::from_slice::<Object<IdentitySnapshot>>(&legacy).unwrap();
    assert!(decoded.is_synthetic());
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), legacy);
    assert_eq!(decoded.graph().unwrap().mode(), ValidationMode::Synthetic);
    let local = decoded.with_local_catalog().unwrap();
    let bytes = serde_json::to_vec(&local).unwrap();
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["schema_version"], 5);
    assert_eq!(wire["source"], "local_catalog");
    let Object(decoded) = serde_json::from_slice::<Object<IdentitySnapshot>>(&bytes).unwrap();
    assert!(!decoded.is_synthetic());
    assert!(decoded == local);
    let graph = IdentitySnapshot::decode_page(&bytes).unwrap().graph;
    assert_eq!(graph.domain(), LOCAL_DOMAIN);
    assert_eq!(graph.mode(), ValidationMode::Catalog);
    assert_eq!(
        graph.graph().nodes.len(),
        page().graph().unwrap().graph().nodes.len()
    );
}

#[test]
fn local_identity_snapshot_refuses_ambiguous_source_and_fixture_extensions() {
    let wire = serde_json::to_value(page().with_local_catalog().unwrap()).unwrap();
    for version in 1..=4 {
        let mut changed = wire.clone();
        changed["schema_version"] = json!(version);
        assert!(IdentitySnapshot::decode_page(&serde_json::to_vec(&changed).unwrap()).is_none());
    }
    for source in [
        Value::Null,
        json!("synthetic"),
        json!("remote"),
        json!({"path":"CANARY"}),
    ] {
        let mut changed = wire.clone();
        changed["source"] = source;
        assert!(IdentitySnapshot::decode_page(&serde_json::to_vec(&changed).unwrap()).is_none());
    }
    let mut missing = wire.clone();
    missing.as_object_mut().unwrap().remove("source");
    assert!(IdentitySnapshot::decode_page(&serde_json::to_vec(&missing).unwrap()).is_none());
    let duplicate = serde_json::to_string(&wire).unwrap().replacen(
        "\"source\":\"local_catalog\"",
        "\"source\":\"local_catalog\",\"source\":\"local_catalog\"",
        1,
    );
    assert!(IdentitySnapshot::decode_page(duplicate.as_bytes()).is_none());
    let mut extra = wire.clone();
    extra["path_hex"] = json!("CANARY");
    assert!(IdentitySnapshot::decode_page(&serde_json::to_vec(&extra).unwrap()).is_none());
    let mut reference = wire;
    reference["context"]["references_through"] = json!(0);
    assert!(IdentitySnapshot::decode_page(&serde_json::to_vec(&reference).unwrap()).is_none());
    let Object(referenced) = serde_json::from_slice::<Object<IdentitySnapshot>>(include_bytes!(
        "../../../../../fixtures/identity-snapshot-v1.json"
    ))
    .unwrap();
    assert!(referenced.with_local_catalog().is_none());
    let mut unbound: Value = serde_json::from_slice(include_bytes!(
        "../../../../../fixtures/identity-snapshot-v2.json"
    ))
    .unwrap();
    unbound["context"]["references_through"] = Value::Null;
    unbound["references"] = json!([]);
    let Object(unbound) = serde_json::from_value::<Object<IdentitySnapshot>>(unbound).unwrap();
    assert!(unbound.with_local_catalog().is_none());
}

#[test]
fn fixture_comparisons_refuse_local_identity_pages() {
    let before = page().with_local_catalog().unwrap();
    let mut later: Value = serde_json::to_value(page().with_local_catalog().unwrap()).unwrap();
    later["context"]["effective_ns"] = json!(1700000004000000000_i64);
    let Object(after) = serde_json::from_value::<Object<IdentitySnapshot>>(later).unwrap();
    assert!(comparison::ComparisonSnapshot::new(vec![before], vec![after]).is_none());
}
