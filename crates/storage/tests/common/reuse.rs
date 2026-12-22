use ds_domain::{
    credential_reuse::{
        CredentialKind, RecordedCapture, RecordedOrigins, ReuseSnapshot, ReuseStore,
        REUSE_PAGE_SIZE,
    },
    RunId,
};

pub fn recorded() -> ReuseSnapshot {
    ReuseSnapshot::recorded(
        "2026-03-02T00:00:00Z",
        ["2026-02-20T00:00:00Z", "2026-03-01T00:00:00Z"],
        RecordedOrigins {
            earlier: RecordedCapture {
                sequence: 35,
                candidates: 2,
                ordinals: vec![0],
            },
            later: RecordedCapture {
                sequence: 36,
                candidates: 2,
                ordinals: vec![1],
            },
        },
        &[CredentialKind::Token; 2],
        &[0, 0],
    )
    .unwrap()
}

pub fn exercise_recorded<S: ReuseStore>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let run = RunId::parse("89").unwrap();
    let report = recorded();
    assert!(store.read_reuse(&run).unwrap().is_none());
    store.put_reuse(&run, &report).unwrap();
    let saved = store.read_reuse(&run).unwrap().unwrap();
    assert_eq!(saved, report);
    assert_eq!(saved.graph().unwrap().graph().relationships.len(), 1);
    assert_eq!(saved.recorded_occurrence(1), Some((36, 1)));
}

pub fn records() -> [ReuseSnapshot; 2] {
    [
        ReuseSnapshot::decode(
            br#"{"schema_version":1,"observed_at":"2026-03-01T00:00:00Z","slots":[
            {"scope":0,"asset":0,"ordinal":1,"kind":"password","representative":0},
            {"scope":0,"asset":1,"ordinal":1,"kind":"password","representative":0},
            {"scope":0,"asset":0,"ordinal":2,"kind":"password","representative":0},
            {"scope":1,"asset":2,"ordinal":1,"kind":"password","representative":3},
            {"scope":0,"asset":3,"ordinal":1,"kind":"token","representative":4}
        ]}"#,
        )
        .unwrap(),
        ReuseSnapshot::decode(
            br#"{"schema_version":2,"observed_at":"2026-03-02T00:00:00Z","captures":{
            "earlier_observed_at":"2026-02-20T00:00:00Z",
            "later_observed_at":"2026-03-01T00:00:00Z",
            "first_later_slot":2
        },"slots":[
            {"scope":0,"asset":0,"ordinal":1,"kind":"token","representative":0},
            {"scope":0,"asset":1,"ordinal":1,"kind":"token","representative":0},
            {"scope":0,"asset":2,"ordinal":1,"kind":"token","representative":0},
            {"scope":0,"asset":3,"ordinal":1,"kind":"token","representative":3}
        ]}"#,
        )
        .unwrap(),
    ]
}

pub fn exercise<S: ReuseStore>(store: &mut S, runs: [&RunId; 2])
where
    S::Error: std::fmt::Debug,
{
    let [matched, paired] = records();
    for (run, snapshot) in runs.into_iter().zip([&matched, &paired]) {
        assert!(store.read_reuse(run).unwrap().is_none());
        store.put_reuse(run, snapshot).unwrap();
        store.put_reuse(run, snapshot).unwrap();
    }
    assert!(store.put_reuse(runs[0], &paired).is_err());
    assert!(store.put_reuse(runs[1], &matched).is_err());
    let page = store.list_reuse(None).unwrap();
    assert_eq!(page.schema_version, 1);
    assert_eq!(page.next_after, None);
    assert_eq!(page.runs.len(), 2);
    for (row, run) in page.runs.iter().zip(runs) {
        assert_eq!(row.run, run.as_str());
    }
    assert_eq!(page.runs[0].observed_at, "2026-03-01T00:00:00Z");
    assert_eq!(page.runs[0].snapshot_version, 1);
    assert_eq!(page.runs[0].specimens, 5);
    assert_eq!(page.runs[0].matched_pairs, 3);
    assert_eq!(page.runs[1].observed_at, "2026-03-02T00:00:00Z");
    assert_eq!(page.runs[1].snapshot_version, 2);
    assert_eq!(page.runs[1].specimens, 4);
    assert_eq!(page.runs[1].matched_pairs, 2);
    assert_eq!(
        store.list_reuse(Some(runs[0])).unwrap().runs,
        page.runs[1..]
    );
    assert!(store.list_reuse(Some(runs[1])).unwrap().runs.is_empty());
    for (run, expected) in runs.into_iter().zip([matched, paired]) {
        let saved = store.read_reuse(run).unwrap().unwrap();
        assert_eq!(saved, expected);
        let graph = saved.graph().unwrap();
        assert!(graph.has_incomplete_coverage());
        assert_eq!(graph.graph(), expected.graph().unwrap().graph());
    }
}

pub fn exercise_paging<S: ReuseStore>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let [snapshot, _] = records();
    for number in 8001..=8101 {
        store
            .put_reuse(&RunId::parse(&number.to_string()).unwrap(), &snapshot)
            .unwrap();
    }
    let first = store
        .list_reuse(Some(&RunId::parse("8000").unwrap()))
        .unwrap();
    assert_eq!(first.runs.len(), REUSE_PAGE_SIZE);
    assert_eq!(first.next_after.as_deref(), Some("8100"));
    for (number, summary) in (8001..=8100).zip(&first.runs) {
        assert_eq!(summary.run, number.to_string());
        assert_eq!(summary.matched_pairs, 3);
    }
    let cursor = RunId::parse(first.next_after.as_deref().unwrap()).unwrap();
    let tail = store.list_reuse(Some(&cursor)).unwrap();
    assert_eq!(tail.runs.len(), 1);
    assert_eq!(tail.runs[0].run, "8101");
    assert_eq!(tail.next_after, None);
}
