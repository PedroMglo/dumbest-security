use ds_domain::credential_reuse::review::{Relationship, Review, Selection};
use serde_json::{json, Value};
use std::process::Output;

pub const REPORT_RUN: &str = "878";

const EARLIER_RUN: u32 = 876;
const LATER_RUN: u32 = 877;
const EFFECTIVE: i64 = 1700000001000000000;

pub fn selection_request(through: Option<i64>, selections: &[Selection]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": 1,
        "through": through,
        "selections": selections,
    }))
    .unwrap()
}

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"{\"error\":\"storage_refused\"}\n");
}

pub fn exercise(mut send: impl FnMut(&str, &str, &[u8]) -> Output) -> Vec<u8> {
    let fixture: Value =
        serde_json::from_slice(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
            .unwrap();
    let mut scan = fixture["scan"].clone();
    accepted(send(
        "put-scan",
        &EARLIER_RUN.to_string(),
        &serde_json::to_vec(&scan).unwrap(),
    ));
    scan["completed_ns"] = json!(1772323300000000000i64);
    scan["summary"]["complete_within_requested_scope"] = json!(false);
    scan["summary"]["skipped"] = json!({"budget_exhausted":1});
    accepted(send(
        "put-scan",
        &LATER_RUN.to_string(),
        &serde_json::to_vec(&scan).unwrap(),
    ));

    let fixture: Value =
        serde_json::from_slice(include_bytes!("../../../../fixtures/reuse-review-v1.json"))
            .unwrap();
    accepted(send(
        "put-reuse",
        REPORT_RUN,
        &serde_json::to_vec(&fixture["report"]).unwrap(),
    ));

    let mut watermark = 0;
    for (event, run, ordinal, asset, version) in [
        (8701, EARLIER_RUN, 0, 7, 1),
        (8702, EARLIER_RUN, 1, 7, 2),
        (8703, LATER_RUN, 0, 7, 2),
        (8704, LATER_RUN, 1, 9, 1),
    ] {
        let body = json!({
            "schema_version":1,"event":event,"prior":null,"run":run,
            "ordinal":ordinal,"asset":asset,"version":version,"effective_ns":EFFECTIVE,
        });
        let receipt: Value = serde_json::from_slice(&accepted(send(
            "put-identity-event",
            "",
            &serde_json::to_vec(&body).unwrap(),
        )))
        .unwrap();
        watermark = receipt["sequence"].as_i64().unwrap();
    }

    let selections = [
        Selection {
            slot: 2,
            event: 8703,
        },
        Selection {
            slot: 3,
            event: 8704,
        },
        Selection {
            slot: 0,
            event: 8701,
        },
        Selection {
            slot: 1,
            event: 8702,
        },
    ];
    let review = selection_request(None, &selections);
    let original = accepted(send("reuse-review", REPORT_RUN, &review));
    let projected = Review::decode(&original).unwrap();
    assert_eq!(projected.through(), watermark);
    assert_eq!(projected.bindings()[0].decision.run, EARLIER_RUN);
    assert!(!projected.bindings()[0].decision.incomplete_source_coverage);
    assert_eq!(projected.bindings()[2].decision.run, LATER_RUN);
    assert!(projected.bindings()[2].decision.incomplete_source_coverage);
    assert_eq!(
        projected
            .matches()
            .map(|pair| pair.relationship)
            .collect::<Vec<_>>(),
        [
            Relationship::DifferentVersionsOfOneAsset,
            Relationship::SameDeclaredVersion,
            Relationship::DifferentDeclaredAssets,
            Relationship::DifferentDeclaredAssets,
        ]
    );
    let impossible = [
        Selection {
            slot: 0,
            event: 8703,
        },
        selections[1],
    ];
    refused(send(
        "reuse-review",
        REPORT_RUN,
        &selection_request(None, &impossible),
    ));
    refused(send(
        "reuse-review",
        REPORT_RUN,
        &selection_request(Some(watermark - 1), &selections),
    ));
    refused(send(
        "reuse-review",
        REPORT_RUN,
        &selection_request(Some(watermark + 1), &selections),
    ));

    let withdrawal = json!({
        "schema_version":1,"event":8705,"prior":8704,"run":LATER_RUN,"ordinal":1,
        "asset":0,"version":0,"effective_ns":EFFECTIVE,
    });
    accepted(send(
        "put-identity-event",
        "",
        &serde_json::to_vec(&withdrawal).unwrap(),
    ));
    refused(send("reuse-review", REPORT_RUN, &review));
    let pinned = selection_request(Some(watermark), &selections);
    assert_eq!(
        accepted(send("reuse-review", REPORT_RUN, &pinned)),
        original
    );
    pinned
}
