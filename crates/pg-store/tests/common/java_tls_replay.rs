use ds_domain::{
    graph::timestamp,
    scan_lineage::ScanLineage,
    x509::{workloads::transfer::ProofSource, X509Snapshot},
};
use serde_json::{json, Value};

pub fn bound_source(review: &Value, scan_run: u32) -> (ScanLineage, ProofSource) {
    let inventory =
        X509Snapshot::decode(&serde_json::to_vec(&review["inventory"]).unwrap()).unwrap();
    let capture = &inventory.recorded_sources().unwrap().capture;
    let ns = timestamp(&capture.completed_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let mut lineage: Value =
        serde_json::from_slice(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
            .unwrap();
    lineage["scan"]["started_ns"] = json!(ns - 1);
    lineage["scan"]["completed_ns"] = json!(ns);
    let summary = &mut lineage["scan"]["summary"];
    summary["schema_version"] = json!(2);
    summary["profile_registry_version"] = json!(capture.profile_registry_version);
    summary["unprofiled_candidates"] = json!(0);
    lineage["references"] = review["references"]["items"].clone();
    let lineage = ScanLineage::decode(&serde_json::to_vec(&lineage).unwrap()).unwrap();
    let source = ProofSource::new(scan_run, lineage.scan().clone(), inventory).unwrap();
    (lineage, source)
}
