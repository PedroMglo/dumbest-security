use ds_domain::{
    openpgp::{Encoding, OpenPgpSnapshot, OpenPgpStore, OPENPGP_PAGE_SIZE},
    RunId,
};

pub const KEYBOX: &[u8] = include_bytes!("../../../../fixtures/openpgp-snapshot-v1.json");

pub fn records() -> [OpenPgpSnapshot; 2] {
    [
        OpenPgpSnapshot::decode(KEYBOX).unwrap(),
        OpenPgpSnapshot::decode(
            br#"{"schema_version":2,"observed_at":"2026-03-02T00:00:00Z","encoding":"binary",
            "entries":[
                {"key":0,"packet":0,"role":"primary","version":6,"algorithm":"ed25519","created_unix_seconds":1700000000},
                {"key":1,"packet":1,"role":"subkey","version":6,"algorithm":"x25519","created_unix_seconds":1700000000}
            ],"verified_bindings":[{"primary":0,"subkey":1,"signature_packet":2,"created_unix_seconds":1700000000,"back_signature":false}]}"#,
        )
        .unwrap(),
    ]
}

pub fn exercise<S: OpenPgpStore>(store: &mut S, runs: [&RunId; 2])
where
    S::Error: std::fmt::Debug,
{
    let [keybox, binary] = records();
    for (run, report) in runs.into_iter().zip([&keybox, &binary]) {
        assert!(store.read_openpgp(run).unwrap().is_none());
        store.put_openpgp(run, report).unwrap();
        store.put_openpgp(run, report).unwrap();
        let saved = store.read_openpgp(run).unwrap().unwrap();
        assert_eq!(&saved, report);
        assert_eq!(
            saved.graph().unwrap().graph(),
            report.graph().unwrap().graph()
        );
    }
    assert!(store.put_openpgp(runs[0], &binary).is_err());
    assert!(store.put_openpgp(runs[1], &keybox).is_err());
    let page = store.list_openpgp(None).unwrap();
    assert_eq!(page.schema_version, 1);
    assert_eq!(page.next_after, None);
    assert_eq!(page.runs.len(), 2);
    assert_eq!(page.runs[0].run, runs[0].as_str());
    assert_eq!(page.runs[0].encoding, Encoding::Keybox);
    assert_eq!(page.runs[0].entries, 3);
    assert_eq!(page.runs[0].distinct_public_keys, 2);
    assert_eq!(
        page.runs[0].keybox_coverage.unwrap().skipped_deleted_blobs,
        1
    );
    assert_eq!(page.runs[1].run, runs[1].as_str());
    assert_eq!(page.runs[1].encoding, Encoding::Binary);
    assert_eq!(page.runs[1].snapshot_version, 2);
    assert_eq!(page.runs[1].entries, 2);
    assert_eq!(page.runs[1].verified_bindings, Some(1));
    assert_eq!(page.runs[1].keybox_coverage, None);
    assert_eq!(
        store.list_openpgp(Some(runs[0])).unwrap().runs,
        page.runs[1..]
    );
    assert!(store.list_openpgp(Some(runs[1])).unwrap().runs.is_empty());

    let paired = OpenPgpSnapshot::decode(include_bytes!(
        "../../../../fixtures/openpgp-paired-v3.json"
    ))
    .unwrap();
    let run = RunId::parse("4").unwrap();
    store.put_openpgp(&run, &paired).unwrap();
    store.put_openpgp(&run, &paired).unwrap();
    assert!(store.put_openpgp(&run, &keybox).is_err());
    let saved = store.read_openpgp(&run).unwrap().unwrap();
    assert_eq!(saved, paired);
    assert_eq!(saved.comparison().unwrap().both, ["key.00", "key.01"]);
    let summary = store.list_openpgp(None).unwrap();
    let paired = summary
        .runs
        .iter()
        .find(|row| row.run == run.as_str())
        .unwrap();
    assert_eq!(paired.snapshot_version, 3);
    assert_eq!(paired.encoding, Encoding::Keybox);
    assert_eq!(paired.later_encoding, Some(Encoding::Armor));
    assert_eq!(paired.verified_bindings, Some(1));

    let recorded = OpenPgpSnapshot::decode(include_bytes!(
        "../../../../fixtures/openpgp-recorded-snapshot-v4.json"
    ))
    .unwrap();
    let run = RunId::parse("64").unwrap();
    store.put_openpgp(&run, &recorded).unwrap();
    store.put_openpgp(&run, &recorded).unwrap();
    assert!(store.put_openpgp(&run, &keybox).is_err());
    let reopened = store.read_openpgp(&run).unwrap().unwrap();
    assert_eq!(reopened, recorded);
    assert_eq!(reopened.recorded_inventory().unwrap().capture.sequence, 17);
    let listed = store.list_openpgp(None).unwrap();
    let row = listed
        .runs
        .iter()
        .find(|row| row.run == run.as_str())
        .unwrap();
    assert_eq!(row.snapshot_version, 4);
    assert_eq!(row.recorded_files, Some(3));
    assert_eq!(row.entries, 5);
    assert_eq!(row.verified_bindings, Some(1));

    let recorded_pair = OpenPgpSnapshot::decode(include_bytes!(
        "../../../../fixtures/openpgp-recorded-pair-v5.json"
    ))
    .unwrap();
    let run = RunId::parse("65").unwrap();
    store.put_openpgp(&run, &recorded_pair).unwrap();
    store.put_openpgp(&run, &recorded_pair).unwrap();
    assert!(store.put_openpgp(&run, &recorded).is_err());
    let reopened = store.read_openpgp(&run).unwrap().unwrap();
    assert_eq!(reopened, recorded_pair);
    assert_eq!(
        reopened
            .recorded_pair_inventory()
            .unwrap()
            .later
            .capture
            .sequence,
        18
    );
    let listed = store.list_openpgp(None).unwrap();
    let row = listed
        .runs
        .iter()
        .find(|row| row.run == run.as_str())
        .unwrap();
    assert_eq!(row.snapshot_version, 5);
    assert_eq!(row.recorded_files, Some(3));
    assert_eq!(row.later_recorded_files, Some(2));
    assert_eq!(row.verified_bindings, Some(1));
}

pub fn exercise_paging<S: OpenPgpStore>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let [snapshot, _] = records();
    for number in 8001..=8101 {
        store
            .put_openpgp(&RunId::parse(&number.to_string()).unwrap(), &snapshot)
            .unwrap();
    }
    let first = store
        .list_openpgp(Some(&RunId::parse("8000").unwrap()))
        .unwrap();
    assert_eq!(first.runs.len(), OPENPGP_PAGE_SIZE);
    assert_eq!(first.next_after.as_deref(), Some("8100"));
    let cursor = RunId::parse(first.next_after.as_deref().unwrap()).unwrap();
    let tail = store.list_openpgp(Some(&cursor)).unwrap();
    assert_eq!(tail.runs.len(), 1);
    assert_eq!(tail.runs[0].run, "8101");
    assert_eq!(tail.next_after, None);
}
