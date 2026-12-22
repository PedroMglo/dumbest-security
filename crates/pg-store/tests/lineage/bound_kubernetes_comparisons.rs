use super::{broker_command, invoke, kube_contract, refused, result, Cluster};
use ds_domain::{
    kubernetes::comparison::{transfer::Source, Comparison},
    snapshot::Snapshot,
};
use serde_json::{json, Value};
use std::{fs, process::Stdio};

const PUT: &str = "put-bound-kubernetes-comparison";
const GET: &str = "get-bound-kubernetes-comparison";

fn source() -> Source {
    let fixture: Value =
        serde_json::from_slice(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
            .unwrap();
    let earlier = Snapshot::decode(&serde_json::to_vec(&fixture["scan"]).unwrap()).unwrap();
    let mut later = fixture["scan"].clone();
    later["started_ns"] = json!(1_700_000_002_000_000_000i64);
    later["completed_ns"] = json!(1_700_000_003_000_000_000i64);
    let later = Snapshot::decode(&serde_json::to_vec(&later).unwrap()).unwrap();
    let mut comparison: Value = serde_json::from_slice(kube_contract::COMPARISON_FIXTURE).unwrap();
    comparison["schema_version"] = json!(6);
    for (side, scan, sequence, secret) in [("earlier", &earlier, 10, 2), ("later", &later, 11, 1)] {
        comparison[side]["schema_version"] = json!(5);
        comparison[side]["recorded_sources"] = json!({
            "capture": {"sequence":sequence,"completed_at":scan.capture_run().completed_at,
                "complete":true,"profile_registry_version":2,"candidates":2},
            "ordinals":[1,0]
        });
        comparison[side]["object_sources"] = json!({"secrets":[0,0,0],"workloads":[1,1]});
        comparison[side]["tls_certificates"] = json!([
            {"secret":secret,"evidence":{"status":"observed","certificates":[
                {"not_before":1767225600,"not_after":1769904000}
            ]}}
        ]);
    }
    comparison["tls_certificate_matches"] = json!([
        {"secret":{"earlier":2,"later":1},"identical":[{"earlier":1,"later":1}]}
    ]);
    let comparison = Comparison::decode(&serde_json::to_vec(&comparison).unwrap()).unwrap();
    Source::new([72, 41], [earlier, later], comparison).unwrap()
}

#[test]
fn binds_both_kubernetes_captures_and_checks_each_portable_scan_on_reopen() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0003_coverage.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0004_scan.sql"
    )));
    let source = source();
    let bytes = source.encode().unwrap();
    refused(invoke(&pg, PUT, "90", &bytes));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0053_bound_kubernetes_comparison.sql"
    )));
    let [earlier, later] = source.scans().map(|scan| serde_json::to_vec(scan).unwrap());
    assert_eq!(
        result(invoke(&pg, "put-scan", "72", &earlier)),
        json!({"stored":true})
    );
    refused(invoke(&pg, PUT, "90", &bytes));
    refused(invoke(&pg, GET, "90", b""));
    assert_eq!(
        result(invoke(&pg, "put-scan", "41", &later)),
        json!({"stored":true})
    );
    let mut same_summary: Value = serde_json::from_slice(&earlier).unwrap();
    same_summary["profiles"].as_array_mut().unwrap().swap(0, 1);
    let different = serde_json::to_vec(&same_summary).unwrap();
    assert_eq!(
        result(invoke(&pg, "put-scan", "73", &different)),
        json!({"stored":true})
    );
    assert_eq!(
        result(invoke(&pg, "put-scan", "74", &earlier)),
        json!({"stored":true})
    );
    let mut envelope: Value = serde_json::from_slice(&bytes).unwrap();
    for scans in [[41, 72], [72, 72], [73, 41]] {
        envelope["scan_runs"] = json!(scans);
        refused(invoke(
            &pg,
            PUT,
            "90",
            &serde_json::to_vec(&envelope).unwrap(),
        ));
    }
    let written = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, PUT, "90", &bytes));
        let second = scope.spawn(|| invoke(&pg, PUT, "90", &bytes));
        [first.join().unwrap(), second.join().unwrap()]
    });
    for output in written {
        assert_eq!(result(output), json!({"stored":true}));
    }
    envelope["scan_runs"] = json!([74, 41]);
    refused(invoke(
        &pg,
        PUT,
        "90",
        &serde_json::to_vec(&envelope).unwrap(),
    ));
    let expected = serde_json::to_value(source.comparison()).unwrap();
    assert_eq!(result(invoke(&pg, GET, "90", b"")), expected);

    let path = pg.root.join("bound-regular-output");
    let file = fs::File::create(&path).unwrap();
    refused(
        broker_command(&pg, GET, "90")
            .stdout(Stdio::from(file))
            .output()
            .unwrap(),
    );
    assert_eq!(fs::metadata(path).unwrap().len(), 0);
    for (run, original, changed) in [(72, &earlier, &different), (41, &later, &earlier)] {
        let replace = |bytes| {
            pg.sql(&format!(
                "UPDATE ds_private.scan_v1 SET projection=decode('{}','hex') WHERE run_id={run}",
                data_encoding::HEXLOWER.encode(bytes)
            ))
        };
        assert!(replace(changed));
        refused(invoke(&pg, GET, "90", b""));
        assert!(replace(original));
        assert_eq!(result(invoke(&pg, GET, "90", b"")), expected);
    }
    assert!(pg.sql(
        "GRANT UPDATE (snapshot) ON ds_private.bound_kubernetes_comparison_v1 TO ds_coverage"
    ));
    refused(invoke(&pg, GET, "90", b""));
    assert!(pg.sql(
        "REVOKE UPDATE (snapshot) ON ds_private.bound_kubernetes_comparison_v1 FROM ds_coverage"
    ));
    assert_eq!(result(invoke(&pg, GET, "90", b"")), expected);
    assert!(pg.sql("ALTER TABLE ds_private.bound_kubernetes_comparison_v1 DROP CONSTRAINT bound_kubernetes_comparison_v1_later_scan_run_id_fkey"));
    refused(invoke(&pg, GET, "90", b""));
}
