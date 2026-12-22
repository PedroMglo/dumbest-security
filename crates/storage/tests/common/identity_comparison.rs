use ds_domain::{
    identity_lineage::snapshot::comparison::storage::{Store, StoredComparison},
    RunId,
};
use serde_json::{json, Value};

pub const FIXTURE: &[u8] = include_bytes!("../../../../fixtures/identity-comparison-v1.json");
pub const ATTACHMENTS: &[u8] = include_bytes!("../../../../fixtures/identity-comparison-v2.json");

pub fn exercise<S: Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let record = StoredComparison::decode(FIXTURE).unwrap();
    let with_formats = StoredComparison::decode(ATTACHMENTS).unwrap();
    let mut verified: Value = serde_json::from_slice(ATTACHMENTS).unwrap();
    verified["before"][0]["schema_version"] = json!(3);
    verified["before"][0]["formats"]["declarations"][0]["source_verification"] =
        json!("recorded_file_version");
    let with_verification =
        StoredComparison::decode(&serde_json::to_vec(&verified).unwrap()).unwrap();
    let encoded = record.encode().unwrap();
    assert!(StoredComparison::decode_stored(&encoded).is_some());
    assert!(StoredComparison::decode_stored(FIXTURE).is_none());
    let mut other: Value = serde_json::from_slice(FIXTURE).unwrap();
    other["before"][0]["context"]["asset"] = json!(8);
    other["after"][0]["context"]["asset"] = json!(8);
    let other = StoredComparison::decode(&serde_json::to_vec(&other).unwrap()).unwrap();

    let id = |n: u32| RunId::parse(&n.to_string()).unwrap();
    assert!(store.read_identity_comparison(&id(9100)).unwrap().is_none());
    for run in 9101..=9106 {
        let report = match run {
            9102 => &with_formats,
            9105 => &with_verification,
            _ => &record,
        };
        store.put_identity_comparison(&id(run), report).unwrap();
    }
    store.put_identity_comparison(&id(9101), &record).unwrap();
    assert!(store.put_identity_comparison(&id(9101), &other).is_err());
    store
        .put_identity_comparison(&id(9102), &with_formats)
        .unwrap();
    assert!(store.put_identity_comparison(&id(9102), &record).is_err());
    assert_eq!(
        store
            .read_identity_comparison(&id(9101))
            .unwrap()
            .unwrap()
            .encode()
            .unwrap(),
        encoded
    );
    let saved = store
        .read_identity_comparison(&id(9102))
        .unwrap()
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(saved, with_formats.encode().unwrap());
    assert!(StoredComparison::decode_stored(&saved).is_some());
    let saved = store
        .read_identity_comparison(&id(9105))
        .unwrap()
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(saved, with_verification.encode().unwrap());
    assert!(StoredComparison::decode_stored(&saved).is_some());
    let first = store.list_identity_comparisons(Some(&id(9100))).unwrap();
    assert_eq!(first.next_after.as_deref(), Some("9104"));
    assert_eq!(
        first
            .runs
            .iter()
            .map(|row| row.run.as_str())
            .collect::<Vec<_>>(),
        ["9101", "9102", "9103", "9104"]
    );
    assert_eq!(first.runs[0].asset, 7);
    assert_eq!(first.runs[0].earlier_ns, 1700000003000000000);
    assert_eq!(first.runs[0].later_ns, 1700000005000000000);
    assert_eq!(first.runs[0].through, 3);
    assert_eq!(first.runs[0].references_through, Some(1));
    assert_eq!(first.runs[0].formats_through, None);
    assert!(json!(first.runs[0]).get("formats_through").is_none());
    assert_eq!(first.runs[1].formats_through, Some(6));
    assert!(first.runs[0].membership_pages_complete);
    let last = store.list_identity_comparisons(Some(&id(9104))).unwrap();
    assert!(last.next_after.is_none());
    assert_eq!(last.runs[0].formats_through, Some(6));
    assert_eq!(last.runs[1].formats_through, None);
    assert_eq!(
        last.runs
            .iter()
            .map(|row| row.run.as_str())
            .collect::<Vec<_>>(),
        ["9105", "9106"]
    );
    assert!(store
        .list_identity_comparisons(Some(&id(9106)))
        .unwrap()
        .runs
        .is_empty());
}
