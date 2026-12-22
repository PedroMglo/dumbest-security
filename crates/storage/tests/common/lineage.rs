//! Shared conformance cases for the two native lineage adapters.
use ds_domain::{
    scan_lineage::{
        capture::{CaptureLineage, Reader, Request, Writer},
        LineageStore, ScanLineage,
    },
    RunId,
};
use serde_json::json;

pub const FIXTURE: &[u8] = include_bytes!("../../../../fixtures/scan-lineage-v1.json");

pub fn competing(expected: &ScanLineage) -> ScanLineage {
    let mut value = serde_json::to_value(expected).unwrap();
    let last = value["references"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    last["workload"] = json!(last["workload"].as_u64().unwrap() + 1);
    ScanLineage::decode(&serde_json::to_vec(&value).unwrap()).unwrap()
}

pub fn exercise(
    store: &mut impl LineageStore<Error: std::fmt::Debug>,
    run: &RunId,
    expected: &ScanLineage,
) {
    assert!(store.read_lineage(run).unwrap().is_none());
    for _ in 0..2 {
        store.put_lineage(run, expected).unwrap();
        let actual = store.read_lineage(run).unwrap().unwrap();
        assert_eq!(&actual, expected);
        assert_eq!(
            actual.graph().unwrap().graph(),
            expected.graph().unwrap().graph()
        );
    }
    assert!(store.put_lineage(run, &competing(expected)).is_err());
    assert_eq!(&store.read_lineage(run).unwrap().unwrap(), expected);
}

pub fn capture_prefix(
    reader: &mut impl Reader<Error: std::fmt::Debug>,
    run: &RunId,
    through: Option<i64>,
) -> CaptureLineage {
    reader
        .read_capture_lineage(run, Request::new(through).unwrap())
        .unwrap()
        .unwrap()
}

pub fn exercise_capture(
    reader: &mut impl Reader<Error: std::fmt::Debug>,
    run: &RunId,
    expected: &ScanLineage,
    before: &CaptureLineage,
) -> CaptureLineage {
    assert_eq!(
        before.graph().unwrap().graph(),
        expected.scan().graph().unwrap().graph()
    );
    assert_eq!(before.source().references_through, 0);
    assert!(before.source().reference_coverage.receipt.is_none());
    let after = capture_prefix(reader, run, None);
    assert_eq!(after.source().references_through, 1);
    assert_eq!(after.source().reference_coverage.receipt, Some(1));
    assert_eq!(
        after.source().reference_coverage.declared,
        expected.references().len()
    );
    assert_eq!(
        after.graph().unwrap().graph(),
        expected.graph().unwrap().graph()
    );
    assert_eq!(&capture_prefix(reader, run, Some(0)), before);
    assert_eq!(capture_prefix(reader, run, Some(1)), after);
    assert!(reader
        .read_capture_lineage(run, Request::new(Some(2)).unwrap())
        .is_err());
    after
}

pub fn exercise_write_with_receipt(
    writer: &mut impl Writer<Error: std::fmt::Debug>,
    run: &RunId,
    expected: &ScanLineage,
    sequence: i64,
) {
    for _ in 0..2 {
        assert_eq!(
            writer.put_lineage_with_receipt(run, expected).unwrap(),
            sequence
        );
    }
    assert!(writer
        .put_lineage_with_receipt(run, &competing(expected))
        .is_err());
    let saved = capture_prefix(writer, run, Some(sequence));
    assert_eq!(saved.source().reference_coverage.receipt, Some(sequence));
    assert_eq!(
        saved.graph().unwrap().graph(),
        expected.graph().unwrap().graph()
    );
}
