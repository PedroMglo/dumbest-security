use ds_domain::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            pip_tls_files::{PipSection, PipTlsFiles, PipTlsSettings},
            pip_tls_workloads::{
                comparison::{
                    storage::{Store, PAGE_SIZE},
                    Alignment, Comparison, WorkloadPair,
                },
                Review, ReviewRequest,
            },
            FileReference, FormatLineage, RecordedFormatSources,
        },
        Format, FormatSnapshot,
    },
    graph::timestamp,
    scan_lineage::{ReferenceReceipt, ScanLineage},
    RunId,
};
use serde_json::json;

pub const FIRST_RUN: usize = 8341;

pub fn comparison(aligned: bool) -> Comparison {
    let scan = ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
        .unwrap()
        .scan()
        .clone();
    let endpoints = [
        (17, "2026-03-01T00:00:00Z", 7, 3, 6, [1, 0]),
        (18, "2026-03-02T00:00:00Z", 19, 8, 9, [0, 1]),
    ];
    let [earlier, later] = endpoints.map(
        |(sequence, observed, workload, receipt, cutoff, ordinals)| {
            let format = FormatSnapshot::with_credential_values(
                observed,
                vec![
                    (Format::PipIndexConfig, Default::default()),
                    (Format::CertificateArmor, Default::default()),
                ],
                None,
            )
            .unwrap();
            let files = PipTlsFiles {
                sections: vec![PipTlsSettings {
                    section: PipSection::Install,
                    cert: Some(FileReference::Selected { occurrence: 1 }),
                    client_cert: Some(FileReference::Deferred {}),
                }],
            };
            let lineage = FormatLineage::from_pip_tls_files(format, files)
                .unwrap()
                .with_recorded_sources(RecordedFormatSources {
                    capture: Capture {
                        sequence,
                        completed_at: observed.into(),
                        complete: true,
                        profile_registry_version: 4,
                        candidates: 2,
                    },
                    ordinals: ordinals.to_vec(),
                })
                .unwrap();
            let ns = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
            let references = json!([{
                "workload":workload, "occurrence":ordinals[1], "observed_ns":ns, "valid_from_ns":ns
            }]);
            let declarations = ScanLineage::from_reference_bytes(
                scan.clone(),
                &serde_json::to_vec(&references).unwrap(),
            )
            .unwrap()
            .into_references();
            Review::new(
                lineage,
                &ReviewRequest::new(None, None, None).unwrap(),
                cutoff,
                Some(ReferenceReceipt {
                    sequence: receipt,
                    declarations,
                }),
            )
            .unwrap()
        },
    );
    Comparison::new(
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
    let first = RunId::parse(&FIRST_RUN.to_string()).unwrap();
    assert!(store
        .read_pip_tls_workload_comparison(&first)
        .unwrap()
        .is_none());
    store
        .put_pip_tls_workload_comparison(&first, &aligned)
        .unwrap();
    store
        .put_pip_tls_workload_comparison(&first, &aligned)
        .unwrap();
    assert!(store
        .put_pip_tls_workload_comparison(&first, &comparison(false))
        .is_err());
    assert_eq!(
        store
            .read_pip_tls_workload_comparison(&first)
            .unwrap()
            .as_ref(),
        Some(&aligned)
    );
    for offset in 1..=PAGE_SIZE {
        let run = RunId::parse(&(FIRST_RUN + offset).to_string()).unwrap();
        store
            .put_pip_tls_workload_comparison(&run, &aligned)
            .unwrap();
    }
    let page = store.list_pip_tls_workload_comparisons(None).unwrap();
    assert_eq!(page.runs.len(), PAGE_SIZE);
    let row = &page.runs[0];
    assert_eq!(row.run, first.as_str());
    assert_eq!(row.aligned_workloads, 1);
    assert_eq!(row.earlier.sequence, 17);
    assert_eq!(row.earlier.references_through, 6);
    assert_eq!(row.earlier.reference_receipt, Some(3));
    assert_eq!(row.later.sequence, 18);
    assert_eq!(row.later.references_through, 9);
    assert_eq!(row.later.reference_receipt, Some(8));
    let cursor = RunId::parse(page.next_after.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.as_str(), (FIRST_RUN + PAGE_SIZE - 1).to_string());
    let page = store
        .list_pip_tls_workload_comparisons(Some(&cursor))
        .unwrap();
    assert!(page.next_after.is_none());
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].run, (FIRST_RUN + PAGE_SIZE).to_string());
}
