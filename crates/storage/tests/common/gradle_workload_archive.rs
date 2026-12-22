use ds_domain::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            gradle_files::GradleFiles,
            gradle_workloads::{
                comparison::{
                    storage::{Store, PAGE_SIZE},
                    Alignment, Comparison, WorkloadPair,
                },
                Review, ReviewRequest,
            },
            FileReference, FormatLineage, RecordedFormatSources,
        },
        CredentialValueKind, Format, FormatSnapshot,
    },
    graph::timestamp,
    scan_lineage::ReferenceReceipt,
    RunId,
};
use serde_json::json;

pub const FIRST_RUN: usize = 3041;

pub fn comparison(alignment: Alignment) -> Comparison {
    let [earlier, later] = [
        (17, "2026-03-01T00:00:00Z", 7, 3, 6, [1, 0]),
        (42, "2026-03-02T00:00:00Z", 19, 8, 9, [0, 1]),
    ]
    .map(
        |(sequence, observed, workload, receipt, cutoff, ordinals)| {
            let snapshot = FormatSnapshot::with_credential_values(
                observed,
                vec![
                    (
                        Format::GradleProperties,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::JksKeystore, Default::default()),
                ],
                None,
            )
            .unwrap();
            let lineage = FormatLineage::from_gradle_files(
                snapshot,
                GradleFiles {
                    system_key_store: Some(FileReference::Selected { occurrence: 1 }),
                    ..Default::default()
                },
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: Capture {
                    sequence,
                    completed_at: observed.into(),
                    complete: true,
                    profile_registry_version: 5,
                    candidates: 2,
                },
                ordinals: ordinals.to_vec(),
            })
            .unwrap();
            let ns = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
            Review::new(
                lineage,
                &ReviewRequest::new(None, None, Some(cutoff)).unwrap(),
                cutoff,
                Some(ReferenceReceipt {
                    sequence: receipt,
                    declarations: serde_json::from_value(json!([{
                        "workload": workload, "occurrence": ordinals[1],
                        "observed_ns": ns, "valid_from_ns": ns
                    }]))
                    .unwrap(),
                }),
            )
            .unwrap()
        },
    );
    Comparison::new(earlier, later, alignment).unwrap()
}

pub fn aligned() -> Comparison {
    comparison(Alignment {
        workloads: vec![WorkloadPair {
            earlier: 7,
            later: 19,
        }],
    })
}

pub fn exercise<S: Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let aligned = aligned();
    let first = RunId::parse(&FIRST_RUN.to_string()).unwrap();
    assert!(store
        .read_gradle_workload_comparison(&first)
        .unwrap()
        .is_none());
    store
        .put_gradle_workload_comparison(&first, &aligned)
        .unwrap();
    store
        .put_gradle_workload_comparison(&first, &aligned)
        .unwrap();
    assert!(store
        .put_gradle_workload_comparison(&first, &comparison(Alignment { workloads: vec![] }))
        .is_err());
    assert_eq!(
        store
            .read_gradle_workload_comparison(&first)
            .unwrap()
            .as_ref(),
        Some(&aligned)
    );
    for offset in 1..=PAGE_SIZE {
        let run = RunId::parse(&(FIRST_RUN + offset).to_string()).unwrap();
        store
            .put_gradle_workload_comparison(&run, &aligned)
            .unwrap();
    }
    let page = store.list_gradle_workload_comparisons(None).unwrap();
    assert_eq!(page.runs.len(), PAGE_SIZE);
    let row = &page.runs[0];
    assert_eq!(row.run, first.as_str());
    assert_eq!(row.aligned_workloads, 1);
    assert_eq!(row.earlier.sequence, 17);
    assert_eq!(row.earlier.references_through, 6);
    assert_eq!(row.earlier.reference_receipt, Some(3));
    assert_eq!(row.later.sequence, 42);
    assert_eq!(row.later.references_through, 9);
    assert_eq!(row.later.reference_receipt, Some(8));
    let cursor = RunId::parse(page.next_after.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.as_str(), (FIRST_RUN + PAGE_SIZE - 1).to_string());
    let page = store
        .list_gradle_workload_comparisons(Some(&cursor))
        .unwrap();
    assert!(page.next_after.is_none());
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].run, (FIRST_RUN + PAGE_SIZE).to_string());
}
