use ds_domain::{
    file_objects::history::Capture,
    keepass::{KeepassSnapshot, KeepassStore, RecordedKeepassSource, KEEPASS_PAGE_SIZE},
    RunId,
};

pub const INVENTORY: &[u8] = include_bytes!("../../../../fixtures/keepass-snapshot-v1.json");

pub fn exercise<S: KeepassStore>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let report = KeepassSnapshot::decode(INVENTORY).unwrap();
    let run = RunId::parse("7400").unwrap();
    assert!(store.read_keepass(&run).unwrap().is_none());
    store.put_keepass(&run, &report).unwrap();
    store.put_keepass(&run, &report).unwrap();
    let saved = store.read_keepass(&run).unwrap().unwrap();
    assert_eq!(saved, report);
    assert_eq!(
        saved.graph().unwrap().graph(),
        report.graph().unwrap().graph()
    );
    let page = store.list_keepass(None).unwrap();
    assert_eq!(page.schema_version, 1);
    assert_eq!(page.runs.len(), 1);
    assert!(page.next_after.is_none());
    assert_eq!(page.runs[0].groups, 2);
    assert_eq!(page.runs[0].entries, 1);
    assert_eq!(page.runs[0].historical_revisions, 2);
    assert_eq!(page.runs[0].attachments, 1);
    let mut other: serde_json::Value = serde_json::from_slice(INVENTORY).unwrap();
    other["inventory"]["attachments"] = serde_json::json!(0);
    let other = KeepassSnapshot::decode(&serde_json::to_vec(&other).unwrap()).unwrap();
    assert!(store.put_keepass(&run, &other).is_err());
    let mut legacy: serde_json::Value = serde_json::from_slice(INVENTORY).unwrap();
    legacy["schema_version"] = serde_json::json!(2);
    legacy["integrity"] = serde_json::json!("kdbx3_plaintext_hashes");
    let legacy = KeepassSnapshot::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
    let legacy_run = RunId::parse("7401").unwrap();
    store.put_keepass(&legacy_run, &legacy).unwrap();
    let saved = store.read_keepass(&legacy_run).unwrap().unwrap();
    assert_eq!(saved, legacy);
    assert_eq!(
        saved.graph().unwrap().graph(),
        legacy.graph().unwrap().graph()
    );
    let page = store.list_keepass(Some(&run)).unwrap();
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].snapshot_version, 2);

    for (number, version, inventory) in [("7402", 3, &report), ("7403", 4, &legacy)] {
        let selection = RecordedKeepassSource {
            capture: Capture {
                sequence: 14,
                completed_at: "2026-03-01T00:00:00Z".into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 3,
            },
            vault_ordinal: 2,
            key_file_ordinal: Some(0),
        };
        let recorded = KeepassSnapshot::decode(&inventory.encode().unwrap())
            .unwrap()
            .with_recorded_source(selection)
            .unwrap();
        let id = RunId::parse(number).unwrap();
        store.put_keepass(&id, &recorded).unwrap();
        store.put_keepass(&id, &recorded).unwrap();
        assert!(store.put_keepass(&id, inventory).is_err());
        assert_eq!(store.read_keepass(&id).unwrap(), Some(recorded));
        let page = store.list_keepass(Some(&legacy_run)).unwrap();
        assert_eq!(page.runs.last().unwrap().snapshot_version, version);
    }

    for number in 8001..=8101 {
        store
            .put_keepass(&RunId::parse(&number.to_string()).unwrap(), &report)
            .unwrap();
    }
    let page = store
        .list_keepass(Some(&RunId::parse("8000").unwrap()))
        .unwrap();
    assert_eq!(page.runs.len(), KEEPASS_PAGE_SIZE);
    let cursor = RunId::parse(page.next_after.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.as_str(), "8100");
    let next = store.list_keepass(Some(&cursor)).unwrap();
    assert_eq!(next.runs.len(), 1);
    assert_eq!(next.runs[0].run, "8101");
    assert!(next.next_after.is_none());
}
