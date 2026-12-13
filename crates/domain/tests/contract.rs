use ds_domain::graph::{decode, ValidationMode};
use serde_json::{json, Value};

#[test]
fn graph_v1_schema_and_semantics_agree_on_fixture_and_invalid_mutations() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../contracts/graph-v1.schema.json")).unwrap();
    assert!(jsonschema::draft202012::meta::is_valid(&schema));
    let validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap();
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
