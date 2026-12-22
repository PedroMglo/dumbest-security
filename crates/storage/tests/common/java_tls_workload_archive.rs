use ds_domain::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            java_tls_files::JavaTlsFiles, FileReference, FormatLineage, RecordedFormatSources,
        },
        Format, FormatSnapshot,
    },
    graph::timestamp,
    scan_lineage::{ReferenceReceipt, ScanLineage},
    x509::{
        comparison::Comparison as Certificates,
        java_tls::workloads::{
            comparison::{
                storage::{Store, PAGE_SIZE},
                Comparison,
            },
            Review, ReviewRequest,
        },
        CertificateFile, RecordedCertificateSources, X509Snapshot,
    },
    RunId,
};
use serde_json::json;

pub const FIRST_RUN: usize = 8441;

pub fn comparison(aligned: bool) -> Comparison {
    let certificates = Certificates::decode(include_bytes!(
        "../../../../fixtures/x509-comparison-v1.json"
    ))
    .unwrap();
    let dates = ["2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z"];
    let ordinals = [[0, 1], [1, 0]];
    let sources = std::array::from_fn(|side| RecordedCertificateSources {
        bundle_page: None,
        capture: Capture {
            sequence: 17 + side as i64,
            completed_at: dates[side].into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 2,
        },
        files: vec![CertificateFile {
            ordinal: ordinals[side][1],
            certificates: (0..certificates.captures()[side].certificates().len() as u8).collect(),
        }],
    });
    let certificates = certificates.with_recorded_sources(sources.clone()).unwrap();
    let scan = ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
        .unwrap()
        .scan()
        .clone();
    let [earlier, later] = [0, 1].map(|side| {
        let format = FormatSnapshot::with_credential_values(
            dates[side],
            vec![
                (
                    [Format::JavaTlsArguments, Format::JavaTlsProperties][side],
                    Default::default(),
                ),
                (Format::JksKeystore, Default::default()),
            ],
            None,
        )
        .unwrap();
        let lineage = FormatLineage::from_java_tls_files(
            format,
            JavaTlsFiles {
                key_store: Some(FileReference::Selected { occurrence: 1 }),
                trust_store: None,
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: sources[side].capture.clone(),
            ordinals: ordinals[side].to_vec(),
        })
        .unwrap();
        let inventory = X509Snapshot::decode(&certificates.captures()[side].encode().unwrap())
            .unwrap()
            .with_java_tls_lineage(&lineage)
            .unwrap();
        let graph = inventory.graph().unwrap();
        let expected = [
            "synthetic.java-launcher-source.v1",
            "synthetic.java-properties-source.v1",
        ][side];
        assert!(graph
            .graph()
            .observations
            .iter()
            .any(|observation| observation.rule_id == expected));
        let ns = timestamp(dates[side])
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let workload = [11, 19][side];
        let refs = json!([{
            "workload": workload, "occurrence": ordinals[side][1],
            "observed_ns": ns, "valid_from_ns": ns,
        }]);
        let declarations =
            ScanLineage::from_reference_bytes(scan.clone(), refs.to_string().as_bytes())
                .unwrap()
                .into_references();
        Review::new(
            inventory,
            &ReviewRequest::new(None, None, None).unwrap(),
            [6, 9][side],
            Some(ReferenceReceipt {
                sequence: [3, 8][side],
                declarations,
            }),
        )
        .unwrap()
    });
    let alignment = if aligned {
        br#"{"workloads":[{"earlier":11,"later":19}],"files":[{"earlier":1,"later":0}]}"#.as_slice()
    } else {
        br#"{"workloads":[],"files":[]}"#.as_slice()
    };
    let records = [
        certificates.encode().unwrap(),
        earlier.encode().unwrap(),
        later.encode().unwrap(),
        alignment.to_vec(),
    ]
    .join(&b'\n');
    Comparison::from_records(&records).unwrap()
}

pub fn exercise<S: Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let aligned = comparison(true);
    let first = RunId::parse(&FIRST_RUN.to_string()).unwrap();
    assert!(store
        .read_java_tls_workload_comparison(&first)
        .unwrap()
        .is_none());
    store
        .put_java_tls_workload_comparison(&first, &aligned)
        .unwrap();
    store
        .put_java_tls_workload_comparison(&first, &aligned)
        .unwrap();
    assert!(store
        .put_java_tls_workload_comparison(&first, &comparison(false))
        .is_err());
    assert_eq!(
        store
            .read_java_tls_workload_comparison(&first)
            .unwrap()
            .as_ref(),
        Some(&aligned)
    );
    for offset in 1..=PAGE_SIZE {
        let run = RunId::parse(&(FIRST_RUN + offset).to_string()).unwrap();
        store
            .put_java_tls_workload_comparison(&run, &aligned)
            .unwrap();
    }

    let page = store.list_java_tls_workload_comparisons(None).unwrap();
    assert_eq!(page.runs.len(), PAGE_SIZE);
    let row = &page.runs[0];
    assert_eq!(row.run, first.as_str());
    assert_eq!(row.aligned_files, 1);
    assert_eq!(row.aligned_workloads, 1);
    assert_eq!(row.earlier.sequence, 17);
    assert_eq!(
        row.earlier.configuration_observed_at,
        "2026-03-01T00:00:00Z"
    );
    assert_eq!(row.earlier.references_through, 6);
    assert_eq!(row.earlier.reference_receipt, Some(3));
    assert_eq!(row.later.sequence, 18);
    assert_eq!(row.later.references_through, 9);
    assert_eq!(row.later.reference_receipt, Some(8));
    let cursor = RunId::parse(page.next_after.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.as_str(), (FIRST_RUN + PAGE_SIZE - 1).to_string());
    let page = store
        .list_java_tls_workload_comparisons(Some(&cursor))
        .unwrap();
    assert!(page.next_after.is_none());
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].run, (FIRST_RUN + PAGE_SIZE).to_string());
}
