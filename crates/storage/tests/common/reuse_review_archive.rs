use ds_domain::{
    credential_reuse::review::{storage::Store, Review},
    scan_lineage::{ReferenceReceipt, ScanLineage},
    RunId,
};
use serde_json::{json, Value};

const FIXTURE: &[u8] = include_bytes!("../../../../fixtures/reuse-review-v1.json");

pub fn reviews() -> [Review; 3] {
    let explicit = Review::decode(FIXTURE).unwrap();
    let mut recorded: Value = serde_json::from_slice(FIXTURE).unwrap();
    recorded["schema_version"] = json!(2);
    recorded["report"]["schema_version"] = json!(3);
    recorded["report"]["recorded_origins"] = json!({
        "earlier": {"sequence":1,"candidates":2,"ordinals":[0,1]},
        "later": {"sequence":2,"candidates":2,"ordinals":[0,1]},
    });
    for binding in recorded["bindings"].as_array_mut().unwrap() {
        binding["capture_completed_ns"] = binding["decision"]["effective_ns"].clone();
    }
    recorded["bindings"][1]["decision"]["declaration"] = Value::Null;
    let recorded_bytes = serde_json::to_vec(&recorded).unwrap();
    let recorded = Review::decode(&recorded_bytes).unwrap();
    let fixture =
        ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json")).unwrap();
    let captured_ns = recorded.bindings()[0].capture_completed_ns;
    let declarations = serde_json::to_vec(&json!([{
        "workload":19,"occurrence":0,"observed_ns":captured_ns,"valid_from_ns":captured_ns,
    }]))
    .unwrap();
    let evidence = Review::decode(&recorded_bytes)
        .unwrap()
        .with_workload_references(
            7,
            [
                Some(ReferenceReceipt {
                    sequence: 7,
                    declarations: ScanLineage::from_reference_bytes(
                        fixture.scan().clone(),
                        &declarations,
                    )
                    .unwrap()
                    .into_references(),
                }),
                None,
            ],
        )
        .unwrap();
    [explicit, recorded, evidence]
}

pub fn exercise<S: Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let reports = reviews();
    let runs = ["61", "62", "63"].map(|run| RunId::parse(run).unwrap());
    for (run, report) in runs.iter().zip(&reports) {
        assert!(store.read_reuse_review(run).unwrap().is_none());
        store.put_reuse_review(run, report).unwrap();
        store.put_reuse_review(run, report).unwrap();
        let reopened = store.read_reuse_review(run).unwrap().unwrap();
        assert_eq!(reopened, *report);
        assert_eq!(reopened.encode().unwrap(), report.encode().unwrap());
    }
    assert!(store.put_reuse_review(&runs[0], &reports[2]).is_err());
    assert_eq!(
        store.read_reuse_review(&runs[0]).unwrap().unwrap(),
        reports[0]
    );
    let page = store.list_reuse_reviews(None).unwrap();
    assert_eq!(page.next_after, None);
    assert_eq!(page.runs.len(), 3);
    for (index, summary) in page.runs.iter().enumerate() {
        assert_eq!(summary.review_version as usize, index + 1);
        assert_eq!(summary.equal_pairs, 4);
        assert_eq!(summary.reviewed_slots, 4);
    }
    assert_eq!(page.runs[2].references_through, Some(7));
    assert_eq!(page.runs[2].pairs_with_declared_identities, 2);
    assert_eq!(
        store.list_reuse_reviews(Some(&runs[0])).unwrap().runs,
        page.runs[1..]
    );
    assert!(store
        .list_reuse_reviews(Some(&runs[2]))
        .unwrap()
        .runs
        .is_empty());
}
