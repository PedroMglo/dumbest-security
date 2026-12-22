use super::{broker_command, invoke, kube_contract, refused, result, Cluster};
use ds_domain::{
    file_objects::history::Capture,
    formats::lineage::RecordedFormatSources,
    kubernetes::{
        transfer::Source, Id, ImagePullAssignment, ObjectSources, ServiceAccountPull,
        ServiceAccountPulls, ServiceAccountSelection,
    },
    snapshot::Snapshot,
};
use serde_json::{json, Value};
use std::{fs, process::Stdio};

const PUT: &str = "put-bound-kubernetes";
const GET: &str = "get-bound-kubernetes";

fn source() -> Source {
    let fixture: Value =
        serde_json::from_slice(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
            .unwrap();
    let scan = Snapshot::decode(&serde_json::to_vec(&fixture["scan"]).unwrap()).unwrap();
    let [_, report] = kube_contract::records();
    let one = Id::new(1).unwrap();
    let report = report
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: 10,
                completed_at: scan.capture_run().completed_at.unwrap(),
                complete: true,
                profile_registry_version: 2,
                candidates: 2,
            },
            ordinals: vec![1, 0],
        })
        .unwrap()
        .with_object_sources(ObjectSources {
            secrets: vec![0, 0],
            workloads: vec![1, 1, 1],
        })
        .unwrap()
        .with_service_account_pulls(ServiceAccountPulls {
            accounts: vec![ServiceAccountPull {
                scope: one,
                file: 0,
                secrets: vec![one],
            }],
            assignments: vec![ImagePullAssignment {
                workload: Id::new(3).unwrap(),
                account: one,
                selection: ServiceAccountSelection::Defaulted,
            }],
        })
        .unwrap();
    Source::new(72, scan, report).unwrap()
}

#[test]
fn binds_kubernetes_report_to_exact_scan_and_preserves_service_account_occurrence() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0003_coverage.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0004_scan.sql"
    )));
    let source = source();
    let payload = source.encode().unwrap();
    refused(invoke(&pg, PUT, "90", &payload));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0054_bound_kubernetes.sql"
    )));
    refused(invoke(&pg, PUT, "90", &payload));
    refused(invoke(&pg, GET, "90", b""));

    let scan = serde_json::to_vec(source.scan()).unwrap();
    let mut reordered: Value = serde_json::from_slice(&scan).unwrap();
    reordered["profiles"].as_array_mut().unwrap().swap(0, 1);
    let reordered = serde_json::to_vec(&reordered).unwrap();
    for (run, bytes) in [("72", &scan), ("73", &reordered), ("74", &scan)] {
        assert_eq!(
            result(invoke(&pg, "put-scan", run, bytes)),
            json!({"stored":true})
        );
    }
    let mut envelope: Value = serde_json::from_slice(&payload).unwrap();
    envelope["scan_run"] = json!(73);
    refused(invoke(
        &pg,
        PUT,
        "90",
        &serde_json::to_vec(&envelope).unwrap(),
    ));
    refused(invoke(&pg, GET, "90", b""));

    let concurrent = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, PUT, "90", &payload));
        let second = scope.spawn(|| invoke(&pg, PUT, "90", &payload));
        [first.join().unwrap(), second.join().unwrap()]
    });
    for output in concurrent {
        assert_eq!(result(output), json!({"stored":true}));
    }
    envelope["scan_run"] = json!(74);
    refused(invoke(
        &pg,
        PUT,
        "90",
        &serde_json::to_vec(&envelope).unwrap(),
    ));
    let expected = serde_json::to_value(source.report()).unwrap();
    assert_eq!(result(invoke(&pg, GET, "90", b"")), expected);
    assert_eq!(
        source
            .report()
            .service_account_origin(2)
            .unwrap()
            .occurrence,
        1
    );

    let path = pg.root.join("bound-kube-regular-output");
    let file = fs::File::create(&path).unwrap();
    refused(
        broker_command(&pg, GET, "90")
            .stdout(Stdio::from(file))
            .output()
            .unwrap(),
    );
    assert_eq!(fs::metadata(path).unwrap().len(), 0);

    let replace = |value| {
        pg.sql(&format!(
            "UPDATE ds_private.scan_v1 SET projection=decode('{}','hex') WHERE run_id=72",
            data_encoding::HEXLOWER.encode(value)
        ))
    };
    assert!(replace(&reordered));
    refused(invoke(&pg, GET, "90", b""));
    assert!(replace(&scan));
    assert_eq!(result(invoke(&pg, GET, "90", b"")), expected);

    assert!(pg.sql("GRANT UPDATE (snapshot) ON ds_private.bound_kubernetes_v1 TO ds_coverage"));
    refused(invoke(&pg, GET, "90", b""));
    assert!(pg.sql("REVOKE UPDATE (snapshot) ON ds_private.bound_kubernetes_v1 FROM ds_coverage"));
    assert_eq!(result(invoke(&pg, GET, "90", b"")), expected);
    assert!(pg.sql("ALTER TABLE ds_private.bound_kubernetes_v1 DROP CONSTRAINT bound_kubernetes_v1_scan_run_id_fkey"));
    refused(invoke(&pg, GET, "90", b""));
}
