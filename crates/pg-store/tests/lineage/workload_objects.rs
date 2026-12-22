use super::{invoke, refused, result, Cluster, Value, FIXTURE};
use ds_domain::{
    identity_lineage::snapshot::comparison::{
        workload_source::{Endpoint, Source},
        ReviewedObjectLocation,
    },
    scan_lineage::ScanLineage,
    snapshot::Snapshot,
};
use serde_json::json;

const EARLIER: i64 = 1_700_000_003_000_000_000;
const LATER: i64 = 1_700_000_008_000_000_000;
const EARLIER_RUN: u32 = 901;
const LATER_RUN: u32 = 310;

#[test]
fn archives_reviewed_workload_changes_against_bound_object_sources() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0016_identity_comparison.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let call = |cmd: &str, run: &str, value: &Value| {
        invoke(&pg, cmd, run, &serde_json::to_vec(value).unwrap())
    };
    let archive_id = "801";
    let put = |body: &Value| call("put-identity-comparison", archive_id, body);
    let get = || invoke(&pg, "get-identity-comparison", archive_id, b"");
    let list = || invoke(&pg, "list-identity-comparisons", "", b"");
    let store_source = |body: &Value| call("put-workload-object-source", "", body);
    let compare = |body: &Value| call("identity-comparison-snapshot", "", body);
    let stored = json!({"stored":true});
    let fixture = ScanLineage::decode(FIXTURE).unwrap();
    let earlier_scan = fixture.scan().clone();
    let mut later_wire = json!(earlier_scan);
    later_wire["completed_ns"] = json!(LATER - 1);
    let later_scan = Snapshot::decode(&serde_json::to_vec(&later_wire).unwrap()).unwrap();

    for (run, scan, at, end, number, receipt) in [
        (EARLIER_RUN, &earlier_scan, EARLIER, Some(LATER), 11, 1),
        (LATER_RUN, &later_scan, LATER, None, 21, 2),
    ] {
        let references = (0..2)
            .map(|ordinal| {
                json!({"workload":number+ordinal,"occurrence":ordinal,
                       "observed_ns":at,"valid_from_ns":at,"valid_to_ns":end})
            })
            .collect::<Vec<_>>();
        let lineage = ScanLineage::from_reference_bytes(
            scan.clone(),
            &serde_json::to_vec(&references).unwrap(),
        )
        .unwrap();
        assert_eq!(
            result(call(
                "put-lineage-with-receipt",
                &run.to_string(),
                &json!(lineage)
            )),
            json!({"stored":true,"sequence":receipt})
        );
        for ordinal in 0..2 {
            let event = 2 * (receipt - 1) + ordinal + 1;
            let body = json!({
                "schema_version":1,"event":event,"prior":null,"run":run,
                "ordinal":ordinal,"asset":7,"version":event,"effective_ns":at
            });
            assert_eq!(
                result(call("put-identity-event", "", &body)),
                json!({"sequence":event})
            );
        }
    }

    let source = |earlier_ordinal, later_ordinal, location| {
        json!(Source::new(
            Endpoint {
                run: EARLIER_RUN,
                source_capture: 17,
                ordinal: earlier_ordinal,
                scan: earlier_scan.clone(),
            },
            Endpoint {
                run: LATER_RUN,
                source_capture: 18,
                ordinal: later_ordinal,
                scan: later_scan.clone(),
            },
            location,
        )
        .unwrap())
    };
    let moved = source(0, 1, ReviewedObjectLocation::DifferentLocation);
    let stationary = source(1, 0, ReviewedObjectLocation::SameLocation);
    let mut query = json!({
        "schema_version":1,
        "comparison":{"schema_version":1,"asset":7,"earlier_ns":EARLIER,"later_ns":LATER,
                      "with_references":true},
        "reviews":[
            {"before":"reference.901.11.00000","after":"reference.310.22.00001","observed_ns":LATER},
            {"before":"reference.901.12.00001","after":"reference.310.21.00000","observed_ns":LATER}
        ]
    });
    refused(store_source(&moved));
    refused(compare(&query));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0048_workload_object_source.sql"
    )));
    refused(compare(&query));

    let mut substituted_scan = json!(earlier_scan);
    substituted_scan["profiles"] = json!(["ssh-public", "dotenv"]);
    assert_eq!(result(call("put-scan", "802", &substituted_scan)), stored);
    let mut wrong_source = moved.clone();
    wrong_source["earlier"]["run"] = json!(802);
    refused(store_source(&wrong_source));
    for _ in 0..2 {
        assert_eq!(result(store_source(&moved)), stored);
    }
    refused(compare(&query));
    wrong_source = moved.clone();
    wrong_source["location"] = json!("same_location");
    refused(store_source(&wrong_source));
    assert_eq!(result(store_source(&stationary)), stored);

    let reviewed = result(compare(&query));
    assert_eq!(reviewed["schema_version"], 4);
    assert_eq!(
        reviewed["workload_reviews"][0]["object_location"],
        "different_location"
    );
    assert_eq!(
        reviewed["workload_reviews"][1]["object_location"],
        "same_location"
    );
    assert_eq!(result(put(&reviewed)), stored);
    assert_eq!(result(get()), reviewed);
    assert_eq!(result(list())["runs"][0]["workload_review_count"], 2);

    let mut forged = reviewed.clone();
    forged["workload_reviews"][0]["object_location"] = json!("same_location");
    refused(call("put-identity-comparison", "803", &forged));
    query["reviews"][0]["observed_ns"] = json!(LATER - 1);
    refused(compare(&query));
    query["reviews"][0]["observed_ns"] = json!(LATER);
    let withdrawal = json!({"schema_version":1,"event":5,"prior":4,"run":310,
        "ordinal":1,"asset":0,"version":0,"effective_ns":LATER});
    assert_eq!(
        result(call("put-identity-event", "", &withdrawal)),
        json!({"sequence":5})
    );
    refused(compare(&query));
    query["comparison"]["through"] = json!(4);
    assert_eq!(result(compare(&query)), reviewed);
    assert_eq!(result(get()), reviewed);

    assert!(pg
        .sql("GRANT UPDATE(same_location) ON ds_private.workload_object_source_v1 TO ds_coverage"));
    refused(compare(&query));
    refused(get());
    refused(list());
    assert!(pg.sql(
        "REVOKE UPDATE(same_location) ON ds_private.workload_object_source_v1 FROM ds_coverage"
    ));
    assert_eq!(result(get()), reviewed);
}
