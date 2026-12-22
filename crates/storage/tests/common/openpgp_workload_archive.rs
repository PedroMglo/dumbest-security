use ds_domain::{
    file_objects::history::Capture,
    graph::timestamp,
    openpgp::{
        workloads::{
            comparison::{
                storage::{Store, PAGE_SIZE},
                Alignment, Comparison, WorkloadPair,
            },
            Review,
        },
        Algorithm, Encoding, OpenPgpSnapshot, PacketObservation, Role,
    },
    scan_lineage::{ReferenceReceipt, ScanLineage},
    RunId,
};
use serde_json::json;

pub fn comparison(aligned: bool) -> Comparison {
    let fixture =
        ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json")).unwrap();
    let endpoints = [
        (17, "2026-03-01T00:00:00Z", 7, 9),
        (18, "2026-03-02T00:00:00Z", 19, 4),
    ];
    let record = |(sequence, observed_at, _, _)| {
        let public = OpenPgpSnapshot::new(
            observed_at,
            Encoding::Binary,
            vec![PacketObservation {
                key: 0,
                blob: None,
                packet: 0,
                role: Role::Primary,
                version: 6,
                algorithm: Algorithm::Ed25519,
                created_unix_seconds: 1_700_000_000,
            }],
            None,
        )
        .unwrap();
        OpenPgpSnapshot::from_recorded_files(
            Capture {
                sequence,
                completed_at: observed_at.into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 1,
            },
            observed_at,
            [(0, public, vec![0])],
        )
        .unwrap()
    };
    let [a, b] = endpoints.map(record);
    let packets =
        OpenPgpSnapshot::between_recorded(a, b, "2026-03-03T00:00:00Z", vec![[0, 0]]).unwrap();
    let [earlier, later] = endpoints.map(|endpoint| {
        let (_, observed, workload, receipt) = endpoint;
        let ns = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
        let declarations = json!([{
            "workload": workload, "occurrence": 0, "observed_ns": ns, "valid_from_ns": ns,
        }]);
        let declarations = ScanLineage::from_reference_bytes(
            fixture.scan().clone(),
            &serde_json::to_vec(&declarations).unwrap(),
        )
        .unwrap()
        .into_references();
        Review::new(
            record(endpoint),
            None,
            None,
            receipt,
            Some(ReferenceReceipt {
                sequence: receipt,
                declarations,
            }),
        )
        .unwrap()
    });
    Comparison::new(
        packets,
        earlier,
        later,
        Alignment {
            workloads: if aligned {
                vec![WorkloadPair {
                    earlier: 7,
                    later: 19,
                }]
            } else {
                Vec::new()
            },
        },
    )
    .unwrap()
}

pub fn exercise<S: Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let aligned = comparison(true);
    let first = RunId::parse("8101").unwrap();
    assert!(store
        .read_openpgp_workload_comparison(&first)
        .unwrap()
        .is_none());
    store
        .put_openpgp_workload_comparison(&first, &aligned)
        .unwrap();
    store
        .put_openpgp_workload_comparison(&first, &aligned)
        .unwrap();
    let unpaired = comparison(false);
    assert!(store
        .put_openpgp_workload_comparison(&first, &unpaired)
        .is_err());
    assert_eq!(
        store
            .read_openpgp_workload_comparison(&first)
            .unwrap()
            .unwrap(),
        aligned
    );
    for offset in 1..=PAGE_SIZE {
        let run = RunId::parse(&(8101 + offset).to_string()).unwrap();
        store
            .put_openpgp_workload_comparison(&run, &aligned)
            .unwrap();
    }
    let page = store.list_openpgp_workload_comparisons(None).unwrap();
    assert_eq!(page.runs.len(), PAGE_SIZE);
    let row = &page.runs[0];
    assert_eq!(row.run, first.as_str());
    assert_eq!(row.compared_at, "2026-03-03T00:00:00Z");
    assert_eq!(row.aligned_workloads, 1);
    assert_eq!(row.earlier.sequence, 17);
    assert_eq!(row.earlier.references_through, 9);
    assert_eq!(row.earlier.reference_receipt, Some(9));
    assert_eq!(row.later.sequence, 18);
    assert_eq!(row.later.reference_receipt, Some(4));
    let cursor = RunId::parse(page.next_after.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.as_str(), (8100 + PAGE_SIZE).to_string());
    let page = store
        .list_openpgp_workload_comparisons(Some(&cursor))
        .unwrap();
    assert!(page.next_after.is_none());
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].run, (8101 + PAGE_SIZE).to_string());
}
