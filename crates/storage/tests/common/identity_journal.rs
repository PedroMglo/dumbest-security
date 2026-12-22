use ds_domain::{
    coverage::Summary,
    formats::{Format, FormatSnapshot, FormatStore},
    graph::ValidatedGraph,
    identity_lineage::{
        journal::{
            asset_history, asset_timeline, capture_comparison,
            formats::{Command, FormatJournal, Source},
            ComparisonQuery, DecisionQuery, Event, HistoryQuery, Journal, Query,
        },
        snapshot::{FormatChangeKind, IdentitySnapshot},
    },
    snapshot::{filename_graph, Snapshot, DOMAIN},
    Candidate, CandidateKind, Evidence, RunId, ScanReport, SkipReason,
};

pub const START: i64 = 1700000003000000000;
pub const LATER: i64 = 1700000005000000000;
pub const END: i64 = 1700000007000000000;

pub const HISTORY_ASSET: u32 = 97_087;
pub const TIMELINE_ASSET: u32 = 97_088;

pub fn exercise_asset_timeline<S: Journal>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    use asset_timeline::Change;
    let query = asset_timeline::Query {
        schema_version: 1,
        asset: TIMELINE_ASSET,
        start_ns: START,
        end_ns: END,
        through: None,
        after: None,
    };
    let first = Event {
        event: 501_001,
        run: 420,
        ordinal: 4,
        asset: TIMELINE_ASSET,
        ..assignment()
    };
    store.append(first).unwrap();
    let scheduled = Event {
        event: 501_002,
        prior: Some(first.event),
        version: 2,
        effective_ns: LATER + 20,
        ..first
    };
    let early_cutoff = store.append(scheduled).unwrap();
    for (event, prior, ordinal, asset, version, effective_ns) in [
        (501_003, Some(501_002), 4, TIMELINE_ASSET, 3, LATER),
        (501_004, Some(501_003), 4, 8, 1, LATER + 1),
        (501_005, Some(501_004), 4, TIMELINE_ASSET, 3, LATER + 2),
        (501_006, Some(501_005), 4, TIMELINE_ASSET, 3, LATER + 3),
        (501_007, Some(501_006), 4, 0, 0, END - 1),
        (501_008, Some(501_007), 4, TIMELINE_ASSET, 1, END),
        (502_001, None, 5, 8, 1, START),
        (502_002, Some(502_001), 5, TIMELINE_ASSET, 1, LATER + 1),
        (502_003, Some(502_002), 5, 8, 2, LATER + 1),
        (502_004, Some(502_003), 5, TIMELINE_ASSET, 1, LATER + 2),
        (503_001, None, 6, TIMELINE_ASSET, 1, END + 1),
        (504_001, None, 7, TIMELINE_ASSET, 1, START - 1),
        (504_002, Some(504_001), 7, 0, 0, LATER + 11),
    ] {
        store
            .append(Event {
                event,
                prior,
                ordinal,
                asset,
                version,
                effective_ns,
                ..first
            })
            .unwrap();
    }
    // The complete capture has event 400300 from the asset-history exercise.
    store
        .append(Event {
            event: 505_001,
            prior: Some(400_300),
            run: 940,
            ordinal: 0,
            effective_ns: START + 1,
            ..first
        })
        .unwrap();
    for ordinal in 8..44 {
        store
            .append(Event {
                event: 506_000 + ordinal,
                prior: None,
                ordinal,
                effective_ns: LATER + 10,
                ..first
            })
            .unwrap();
    }
    let early = store
        .asset_timeline(asset_timeline::Query {
            through: Some(early_cutoff),
            ..query
        })
        .unwrap();
    assert_eq!(early.items.len(), 1);
    assert_eq!(early.items[0].current.declaration.event, scheduled.event);
    assert_eq!(
        early.items[0].effective_change(TIMELINE_ASSET),
        Some(Change::VersionChanged)
    );
    let page = store.asset_timeline(query).unwrap();
    assert_eq!(page.items.len(), asset_timeline::PAGE_SIZE);
    let head: Vec<_> = page
        .items
        .iter()
        .take(5)
        .map(|item| item.current.declaration.event)
        .collect();
    assert_eq!(head, [505_001, 501_003, 501_004, 501_005, 502_004]);
    assert!(!page.items[0].incomplete_source_coverage);
    assert!(page.items[1].incomplete_source_coverage);
    assert_eq!(
        page.items[1].previous.unwrap().declaration.event,
        first.event
    );
    assert_eq!(
        page.items[1].current.declaration.prior,
        Some(scheduled.event)
    );
    assert_eq!(
        page.items[2].effective_change(TIMELINE_ASSET),
        Some(Change::ReassignedOut)
    );
    assert_eq!(page.items[4].previous.unwrap().declaration.event, 502_003);
    let cursor = page.next_after.unwrap();
    assert_eq!(cursor.effective_ns, LATER + 10);
    let pinned = asset_timeline::Query {
        through: Some(page.through),
        ..query
    };
    let next = asset_timeline::Query {
        after: Some(cursor),
        ..pinned
    };
    let tail = store.asset_timeline(next).unwrap();
    assert_eq!(tail.items.len(), 12);
    assert_eq!(
        tail.items[0].current.declaration.effective_ns,
        cursor.effective_ns
    );
    assert!(tail.items[0].current.sequence > cursor.sequence);
    assert_eq!(tail.next_after, None);
    assert_eq!(tail.items[10].previous.unwrap().declaration.event, 501_006);
    assert_eq!(
        tail.items[10].effective_change(TIMELINE_ASSET),
        Some(Change::Withdrawn)
    );
    assert_eq!(tail.items[11].current.declaration.effective_ns, END);
    assert_eq!(
        tail.items[11].effective_change(TIMELINE_ASSET),
        Some(Change::Restored)
    );

    let newer = store
        .append(Event {
            event: 501_009,
            prior: Some(501_008),
            asset: 8,
            effective_ns: START - 1,
            ..first
        })
        .unwrap();
    assert_eq!(store.asset_timeline(pinned).unwrap(), page);
    assert_eq!(store.asset_timeline(next).unwrap(), tail);
    let latest = store.asset_timeline(query).unwrap();
    assert_eq!(latest.through, newer);
    assert!(latest
        .items
        .iter()
        .all(|item| item.current.declaration.ordinal != 4));
    assert!(store
        .asset_timeline(asset_timeline::Query {
            after: Some(cursor),
            ..query
        })
        .is_err());
    assert!(store
        .asset_timeline(asset_timeline::Query {
            through: Some(newer + 1),
            ..query
        })
        .is_err());
    assert_eq!(
        asset_timeline::Page::decode(&serde_json::to_vec(&page).unwrap()),
        Some(page)
    );
}

pub fn exercise_asset_history<S: Journal>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let query = asset_history::Query {
        schema_version: 1,
        asset: HISTORY_ASSET,
        through: None,
        after: 0,
    };
    assert!(store.asset_history(query).unwrap().items.is_empty());
    // The complete capture has event 52001 from the capture comparison.
    let first = Event {
        event: 400_101,
        prior: Some(52_001),
        run: 940,
        ordinal: 0,
        asset: HISTORY_ASSET,
        effective_ns: END,
        ..assignment()
    };
    let second = Event {
        event: 400_102,
        prior: None,
        run: 420,
        ordinal: 110,
        effective_ns: LATER,
        ..first
    };
    let reassigned = Event {
        event: 400_103,
        prior: Some(first.event),
        asset: 8,
        effective_ns: START,
        ..first
    };
    let unrelated = Event {
        event: 400_104,
        prior: Some(reassigned.event),
        version: 2,
        ..reassigned
    };
    let returned = Event {
        event: 400_105,
        prior: Some(unrelated.event),
        ..first
    };
    let withdrawn = Event {
        event: 400_106,
        prior: Some(second.event),
        asset: 0,
        version: 0,
        ..second
    };
    for event in [first, second, reassigned, unrelated, returned, withdrawn] {
        store.append(event).unwrap();
    }
    let mut last = returned;
    for index in 0..28 {
        last = Event {
            event: 400_200 + index,
            prior: Some(last.event),
            version: 2 + index,
            ..last
        };
        store.append(last).unwrap();
    }
    let first_page = store.asset_history(query).unwrap();
    assert_eq!(first_page.items.len(), asset_history::PAGE_SIZE);
    let ids: Vec<_> = first_page
        .items
        .iter()
        .take(5)
        .map(|item| item.current.declaration.event)
        .collect();
    assert_eq!(
        ids,
        [
            first.event,
            second.event,
            reassigned.event,
            returned.event,
            withdrawn.event
        ]
    );
    let items = &first_page.items;
    assert_eq!(items[0].previous.unwrap().declaration.event, 52_001);
    assert!(!items[0].incomplete_source_coverage);
    assert!(items[1].incomplete_source_coverage);
    assert_ne!(
        items[0].current.declaration.run,
        items[1].current.declaration.run
    );
    assert_eq!(items[2].previous, Some(items[0].current));
    assert!(items[2].current.declaration.effective_ns < items[0].current.declaration.effective_ns);
    let first_capture = items[0].current.declaration.run;
    assert_eq!(
        items[3].previous.unwrap().declaration,
        Event {
            run: first_capture,
            ..unrelated
        }
    );
    assert_eq!(items[4].previous, Some(items[1].current));
    let cursor = first_page.next_after.unwrap();
    let pinned = asset_history::Query {
        through: Some(first_page.through),
        ..query
    };
    let next = asset_history::Query {
        after: cursor,
        ..pinned
    };
    let tail = store.asset_history(next).unwrap();
    assert_eq!(tail.items.len(), 1);
    assert_eq!(
        tail.items[0].current.declaration,
        Event {
            run: first_capture,
            ..last
        }
    );
    assert_eq!(tail.items[0].previous, Some(items.last().unwrap().current));
    assert_eq!(tail.next_after, None);

    let latest = Event {
        event: 400_300,
        prior: Some(last.event),
        effective_ns: START,
        ..last
    };
    let new_cutoff = store.append(latest).unwrap();
    assert_eq!(store.asset_history(pinned).unwrap(), first_page);
    assert_eq!(store.asset_history(next).unwrap(), tail);
    let unpinned = store.asset_history(query).unwrap();
    assert_eq!(unpinned.through, new_cutoff);
    assert!(store
        .asset_history(asset_history::Query {
            after: cursor,
            ..query
        })
        .is_err());
    assert!(store
        .asset_history(asset_history::Query {
            through: Some(new_cutoff + 1),
            ..query
        })
        .is_err());
    let reopened = asset_history::Page::decode(&serde_json::to_vec(&first_page).unwrap());
    assert_eq!(reopened, Some(first_page));
}

pub fn assignment() -> Event {
    Event {
        schema_version: 1,
        event: 101,
        prior: None,
        run: 36,
        ordinal: 0,
        asset: 7,
        version: 1,
        effective_ns: START,
    }
}

pub struct CaptureComparisonFixture {
    pub run: u32,
    pub report: ScanReport,
    pub graph: ValidatedGraph,
    pub snapshot: Snapshot,
}

pub fn capture_comparison_fixtures() -> [CaptureComparisonFixture; 2] {
    [(940, false), (420, true)].map(|(run, partial)| {
        let mut report = ScanReport {
            visited: 112 + u64::from(partial),
            regular_file_visits: 112,
            candidates: (0..112)
                .map(|index| Candidate {
                    path_hex: ds_domain::path_hex(
                        format!("/synthetic/CANARY-{index:04}.env").as_bytes(),
                    ),
                    kind: CandidateKind::ConfigurationCandidate,
                    profile_id: "dotenv".into(),
                    evidence: Evidence::FilenameOnly,
                    size_bytes: 0,
                })
                .collect(),
            ..Default::default()
        };
        if partial {
            report.skip(SkipReason::Symlink);
        }
        let summary = Summary::from_scan(&report).unwrap();
        let graph = filename_graph(
            &summary,
            DOMAIN,
            "2023-11-14T22:13:20+00:00",
            if partial {
                "2023-11-14T22:13:22+00:00"
            } else {
                "2023-11-14T22:13:21+00:00"
            },
            report
                .candidates
                .iter()
                .map(|candidate| candidate.profile_id.as_str()),
        )
        .unwrap();
        let snapshot = Snapshot::from_graph(summary, &graph).unwrap();
        CaptureComparisonFixture {
            run,
            report,
            graph,
            snapshot,
        }
    })
}

pub fn exercise_capture_comparison<S>(store: &mut S, location: Option<bool>)
where
    S: Journal + capture_comparison::Store<Error = <S as Journal>::Error>,
    <S as Journal>::Error: std::fmt::Debug,
{
    let query = capture_comparison::Query {
        schema_version: 1,
        first_run: 940,
        second_run: 420,
        effective_ns: LATER,
        through: Some(0),
        after: None,
    };
    let empty = store.compare_captures(query).unwrap();
    assert!(empty.first_complete && !empty.second_complete);
    assert!(empty.items.is_empty());
    let declare = |event, run, ordinal, asset, version| Event {
        schema_version: 1,
        event,
        prior: None,
        run,
        ordinal,
        asset,
        version,
        effective_ns: START,
    };
    let original = declare(50000, query.first_run, 0, 7, 1);
    let to_withdraw = declare(50011, query.first_run, 11, 9, 1);
    for event in [
        original,
        declare(51000, query.second_run, 0, 7, 2),
        declare(51001, query.second_run, 1, 8, 1),
        declare(51002, query.second_run, 2, 20, 1),
        to_withdraw,
    ] {
        store.append(event).unwrap();
    }
    for ordinal in 1..=10 {
        store
            .append(declare(50000 + ordinal, query.first_run, ordinal, 8, 1))
            .unwrap();
    }
    for offset in 0..100 {
        store
            .append(declare(
                50100 + offset,
                query.first_run,
                12 + offset,
                100 + offset,
                1,
            ))
            .unwrap();
    }
    let cutoff = store
        .append(Event {
            event: 52000,
            prior: Some(to_withdraw.event),
            asset: 0,
            version: 0,
            effective_ns: LATER,
            ..to_withdraw
        })
        .unwrap();
    let pinned = capture_comparison::Query {
        through: Some(cutoff),
        ..query
    };
    let first = store.compare_captures(pinned).unwrap();
    assert_eq!(first.through, cutoff);
    assert_eq!(first.items.len(), capture_comparison::PAGE_SIZE);
    assert_eq!(first.next_after, Some(196));
    let pair = first.items[0].unique_pair.as_ref().unwrap();
    assert_eq!(first.items[0].asset, 7);
    assert_eq!(first.items[0].first.examples[0].event, original.event);
    assert_eq!(pair.same_recorded_location, location);
    assert!(!pair.same_declared_version);
    let several = &first.items[1];
    assert_eq!(several.asset, 8);
    assert_eq!(several.first.total, 10);
    assert_eq!(
        several.first.examples.len(),
        capture_comparison::EXAMPLE_LIMIT
    );
    assert_eq!(
        several.first.examples.last().unwrap().occurrence,
        "occ.00008"
    );
    assert!(several.first.truncated && several.unique_pair.is_none());
    assert_eq!(first.items[2].asset, 20);
    assert_eq!(first.items[2].first.total, 0);
    assert_eq!(first.items[2].second.total, 1);

    let next = capture_comparison::Query {
        after: first.next_after,
        ..pinned
    };
    let tail = store.compare_captures(next).unwrap();
    let ids: Vec<_> = tail.items.iter().map(|item| item.asset).collect();
    assert_eq!(ids, [197, 198, 199]);
    assert_eq!(tail.through, cutoff);
    assert_eq!(tail.next_after, None);
    for invalid in [
        capture_comparison::Query {
            through: Some(cutoff + 1),
            ..pinned
        },
        capture_comparison::Query {
            second_run: 99999,
            ..pinned
        },
        capture_comparison::Query {
            after: Some(196),
            through: None,
            ..pinned
        },
    ] {
        assert!(store.compare_captures(invalid).is_err());
    }
    store
        .append(Event {
            event: 52001,
            prior: Some(original.event),
            version: 2,
            ..original
        })
        .unwrap();
    assert_eq!(store.compare_captures(pinned).unwrap(), first);
    assert_eq!(store.compare_captures(next).unwrap(), tail);
    let latest = store
        .compare_captures(capture_comparison::Query {
            through: None,
            ..query
        })
        .unwrap();
    assert_eq!(latest.through, cutoff + 1);
    assert!(
        latest.items[0]
            .unique_pair
            .as_ref()
            .unwrap()
            .same_declared_version
    );
    let earlier = store
        .compare_captures(capture_comparison::Query {
            effective_ns: START,
            ..pinned
        })
        .unwrap();
    assert_eq!(earlier.items[2].asset, 9);
}

pub fn query(at: i64, through: Option<i64>) -> Query {
    Query {
        schema_version: 1,
        asset: 7,
        effective_ns: at,
        through,
        after: 0,
        with_references: false,
        references_through: None,
        with_format_evidence: false,
        formats_through: None,
        with_verified_formats: false,
        verified_formats_through: None,
    }
}

pub fn comparison() -> ComparisonQuery {
    ComparisonQuery {
        schema_version: 1,
        asset: 7,
        earlier_ns: START,
        later_ns: LATER,
        through: Some(2),
        with_membership_decisions: false,
        with_references: false,
        references_through: None,
        with_format_evidence: false,
        formats_through: None,
        with_verified_formats: false,
        verified_formats_through: None,
    }
}

pub fn seed_comparison_decisions<S: Journal>(journal: &mut S) -> ComparisonQuery
where
    S::Error: std::fmt::Debug,
{
    const ASSET: u32 = 97_089;
    let mut through = 0;
    for (event, prior, run, ordinal, asset, version, effective_ns) in [
        (561_001, None, 420, 60, ASSET, 1, START),
        (561_002, Some(561_001), 420, 60, 0, 0, END),
        (561_003, None, 420, 61, 8, 2, START),
        (561_004, Some(561_003), 420, 61, ASSET, 2, END),
        (561_005, None, 420, 62, ASSET, 3, END),
        // The capture comparison fixture assigned the last position in run 940.
        (561_006, Some(50_199), 940, 111, ASSET, 1, START),
        (561_007, Some(561_006), 940, 111, 8, 4, END),
        (561_008, None, 420, 63, ASSET, 4, START),
    ] {
        through = journal
            .append(Event {
                schema_version: 1,
                event,
                prior,
                run,
                ordinal,
                asset,
                version,
                effective_ns,
            })
            .unwrap();
    }
    ComparisonQuery {
        asset: ASSET,
        earlier_ns: LATER,
        later_ns: END,
        through: Some(through),
        with_membership_decisions: true,
        ..comparison()
    }
}

pub fn assert_comparison_decisions(
    snapshot: &ds_domain::identity_lineage::snapshot::comparison::ComparisonSnapshot,
) {
    use ds_domain::identity_lineage::snapshot::comparison::AbsentAt;
    let decisions = snapshot
        .membership_decisions()
        .unwrap()
        .items
        .as_ref()
        .unwrap();
    assert_eq!(decisions.len(), 4);
    for (ordinal, side, receipt) in [
        (60, AbsentAt::Later, Some((561_002, 0, 0, END))),
        (61, AbsentAt::Earlier, Some((561_003, 8, 2, START))),
        (62, AbsentAt::Earlier, None),
        (111, AbsentAt::Later, Some((561_007, 8, 4, END))),
    ] {
        let item = decisions
            .iter()
            .find(|item| item.ordinal == ordinal)
            .unwrap();
        assert_eq!(item.absent_at, side);
        assert_eq!(
            item.receipt
                .map(|r| (r.event, r.asset, r.version, r.effective_ns)),
            receipt
        );
    }
}

pub fn forge_comparison_decision(bytes: &[u8]) -> Vec<u8> {
    let mut copy: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let items = copy["membership_decisions"]["items"]
        .as_array_mut()
        .unwrap();
    let changed = items
        .iter_mut()
        .find(|item| item["ordinal"] == 111)
        .unwrap();
    changed["receipt"]["asset"] = serde_json::json!(9);
    serde_json::to_vec(&copy).unwrap()
}

pub fn exercise_format_evidence<S>(journal: &mut S)
where
    S: FormatJournal + FormatStore<Error = <S as Journal>::Error>,
    <S as Journal>::Error: std::fmt::Debug,
{
    let first = Command {
        schema_version: 1,
        event: 101,
        prior: 0,
        effective_ns: START,
        source: Some(Source {
            run: 401,
            position: 0,
        }),
    };
    let correction = Command {
        prior: 1,
        effective_ns: LATER,
        source: Some(Source {
            run: 402,
            position: 0,
        }),
        ..first
    };
    let clear = Command {
        prior: 2,
        effective_ns: END,
        source: None,
        ..first
    };
    assert!(journal.declare_format(first).is_err());
    let original =
        FormatSnapshot::new(&first.effective_at(), vec![(Format::JsonObject, false)]).unwrap();
    let replacement =
        FormatSnapshot::new(&correction.effective_at(), vec![(Format::Yaml, false)]).unwrap();
    journal
        .put_format(&RunId::parse("401").unwrap(), &original)
        .unwrap();
    journal
        .put_format(&RunId::parse("402").unwrap(), &replacement)
        .unwrap();
    for bad in [
        Command {
            event: 104,
            effective_ns: END + 1,
            ..first
        },
        Command {
            event: 102,
            ..first
        },
        Command {
            event: 999,
            ..first
        },
        Command {
            source: correction.source,
            ..first
        },
        Command {
            source: Some(Source {
                run: 401,
                position: 1,
            }),
            ..first
        },
        Command {
            source: None,
            ..first
        },
    ] {
        assert!(journal.declare_format(bad).is_err());
    }
    assert_eq!(journal.declare_format(first).unwrap(), 1);
    assert_eq!(journal.declare_format(correction).unwrap(), 2);
    assert_eq!(journal.declare_format(first).unwrap(), 1);
    assert!(journal
        .declare_format(Command {
            source: first.source,
            ..correction
        })
        .is_err());
    assert!(journal.declare_format(clear).is_ok());

    let export = Query {
        with_format_evidence: true,
        ..query(END, Some(1))
    };
    let evidence = |query| {
        let snapshot = journal.membership(query).unwrap();
        let bytes = serde_json::to_vec(&snapshot).unwrap();
        IdentitySnapshot::decode_page(&bytes)
            .unwrap()
            .formats
            .unwrap()
    };
    let pinned = evidence(Query {
        formats_through: Some(1),
        ..export
    });
    assert_eq!(pinned.through, 1);
    assert_eq!(
        pinned.members.values().next().unwrap().sample,
        original.sample_evidence(0)
    );
    let cleared = evidence(export);
    assert_eq!(cleared.through, 3);
    assert_eq!(cleared.members.values().next().unwrap().sample, None);
    assert!(evidence(Query {
        through: Some(2),
        ..export
    })
    .members
    .is_empty());
    assert!(journal
        .membership(Query {
            formats_through: Some(4),
            ..export
        })
        .is_err());

    let pair = ComparisonQuery {
        with_format_evidence: true,
        through: Some(1),
        ..comparison()
    }
    .compare(|query| journal.membership(query))
    .unwrap()
    .unwrap();
    let changes = pair.format_changes().unwrap();
    assert_eq!(changes.through, 3);
    let changes = changes.changes.unwrap();
    assert_eq!(changes.len(), 1);
    assert!(matches!(changes[0].kind, FormatChangeKind::Updated));
    assert_eq!(
        changes[0].after.as_ref().unwrap().sample,
        replacement.sample_evidence(0)
    );
}

pub fn exercise_references<S: Journal>(journal: &S)
where
    S::Error: std::fmt::Debug,
{
    let before = Query {
        with_references: true,
        ..query(START, Some(2))
    };
    let after = Query {
        effective_ns: LATER,
        ..before
    };
    let earlier = journal.membership(before).unwrap();
    let cutoff = earlier.context().references_through.unwrap();
    assert!(cutoff > 0);
    let later = journal
        .membership(Query {
            references_through: Some(cutoff),
            ..after
        })
        .unwrap();
    let workload = |view: &ds_domain::identity_lineage::snapshot::IdentitySnapshot, number| {
        let prefix = format!(".{number}");
        view.graph()
            .unwrap()
            .graph()
            .nodes
            .iter()
            .any(|node| node.id().starts_with("workload.") && node.id().ends_with(&prefix))
    };
    assert!(workload(&earlier, 7));
    assert!(!workload(&earlier, 9));
    assert!(!workload(&later, 7));
    assert!(workload(&later, 9));

    let pinned = journal
        .membership(Query {
            references_through: Some(0),
            ..after
        })
        .unwrap();
    assert_eq!(pinned.context().references_through, Some(0));
    assert!(!workload(&pinned, 9));
    assert!(journal
        .membership(Query {
            references_through: Some(cutoff + 1),
            ..after
        })
        .is_err());
    let pair = ComparisonQuery {
        with_references: true,
        ..comparison()
    }
    .compare(|query| journal.membership(query))
    .unwrap()
    .unwrap();
    let [before, after] = pair.endpoints();
    assert_eq!(before[0].context().references_through, Some(cutoff));
    assert_eq!(after[0].context().references_through, Some(cutoff));
    assert!(workload(&before[0], 7));
    assert!(workload(&after[0], 9));
}

pub fn exercise<S: Journal>(journal: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let first = assignment();
    assert_eq!(
        journal
            .membership(query(START, None))
            .unwrap()
            .context()
            .through,
        0
    );
    for event in [
        Event {
            ordinal: 2,
            ..first
        },
        Event { run: 9999, ..first },
        Event { asset: 0, ..first },
    ] {
        assert!(journal.append(event).is_err());
    }
    assert_eq!(journal.append(first).unwrap(), 1);
    assert_eq!(journal.append(first).unwrap(), 1);
    assert!(journal
        .append(Event {
            version: 3,
            ..first
        })
        .is_err());
    let next = Event {
        event: 102,
        prior: Some(first.event),
        version: 2,
        effective_ns: LATER,
        ..first
    };
    assert!(journal
        .append(Event {
            prior: None,
            ..next
        })
        .is_err());
    assert!(journal.append(Event { ordinal: 1, ..next }).is_err());
    assert_eq!(journal.append(next).unwrap(), 2);

    for (at, through, version) in [
        (START, None, "version.7.1"),
        (LATER, Some(1), "version.7.1"),
        (LATER, None, "version.7.2"),
    ] {
        let page = journal.membership(query(at, through)).unwrap();
        assert!(page.graph().unwrap().node(version).is_some());
        assert_eq!(page.context().through, through.unwrap_or(2));
    }
    assert!(journal.membership(query(START, Some(3))).is_err());
    let pair = comparison()
        .compare(|query| journal.membership(query))
        .unwrap()
        .unwrap();
    let [before, after] = pair.endpoints();
    assert!(before[0].graph().unwrap().node("version.7.1").is_some());
    assert!(after[0].graph().unwrap().node("version.7.2").is_some());
    let moved = Event {
        event: 103,
        prior: Some(next.event),
        asset: 8,
        effective_ns: END,
        ..next
    };
    assert_eq!(journal.append(moved).unwrap(), 3);
    assert!(journal
        .membership(query(END, None))
        .unwrap()
        .graph()
        .unwrap()
        .graph()
        .nodes
        .is_empty());
    let other = Query {
        asset: 8,
        ..query(END, None)
    };
    assert!(journal
        .membership(other)
        .unwrap()
        .graph()
        .unwrap()
        .node("version.8.2")
        .is_some());
    let clear = Event {
        event: 104,
        prior: Some(moved.event),
        asset: 0,
        version: 0,
        effective_ns: END + 1,
        ..moved
    };
    assert_eq!(journal.append(clear).unwrap(), 4);
    assert!(journal
        .membership(Query {
            effective_ns: END + 1,
            ..other
        })
        .unwrap()
        .graph()
        .unwrap()
        .graph()
        .nodes
        .is_empty());
    assert_eq!(journal.append(first).unwrap(), 1);
    assert!(journal
        .membership(query(END + 1, Some(2)))
        .unwrap()
        .graph()
        .unwrap()
        .node("version.7.2")
        .is_some());

    let decision = DecisionQuery {
        schema_version: 1,
        run: first.run,
        ordinal: first.ordinal,
        effective_ns: END + 1,
        through: None,
    };
    for query in [
        DecisionQuery {
            effective_ns: START - 1,
            ..decision
        },
        DecisionQuery {
            ordinal: 1,
            ..decision
        },
        DecisionQuery {
            through: Some(0),
            ..decision
        },
    ] {
        assert!(journal.decision(query).unwrap().declaration.is_none());
    }
    let withdrawn = journal.decision(decision).unwrap();
    assert_eq!(withdrawn.through, 4);
    assert!(!withdrawn.incomplete_source_coverage);
    assert_eq!(withdrawn.declaration.unwrap().declaration, clear);
    for (through, expected) in [(1, first), (2, next), (3, moved)] {
        let earlier = journal
            .decision(DecisionQuery {
                through: Some(through),
                ..decision
            })
            .unwrap();
        assert_eq!(earlier.declaration.unwrap().declaration, expected);
    }
    assert!(journal
        .decision(DecisionQuery {
            through: Some(5),
            ..decision
        })
        .is_err());
    assert!(journal
        .decision(DecisionQuery {
            ordinal: 2,
            ..decision
        })
        .is_err());

    let history = HistoryQuery {
        schema_version: 1,
        run: first.run,
        ordinal: first.ordinal,
        through: None,
        after: 0,
    };
    let full = journal.occurrence_history(history).unwrap();
    assert_eq!(full.through, 4);
    assert_eq!(full.next_after, None);
    assert_eq!(full.previous_event, None);
    assert_eq!(
        full.items
            .iter()
            .map(|record| record.declaration)
            .collect::<Vec<_>>(),
        [first, next, moved, clear]
    );
    let resumed = journal
        .occurrence_history(HistoryQuery {
            through: Some(2),
            after: 1,
            ..history
        })
        .unwrap();
    assert_eq!(resumed.previous_event, Some(first.event));
    assert_eq!(resumed.items, full.items[1..2]);
    let empty = journal
        .occurrence_history(HistoryQuery {
            after: 4,
            ..history
        })
        .unwrap();
    assert_eq!(empty.previous_event, Some(clear.event));
    assert!(empty.items.is_empty());
    assert!(journal
        .occurrence_history(HistoryQuery {
            after: 5,
            ..history
        })
        .is_err());
    assert!(journal
        .occurrence_history(HistoryQuery {
            run: 9999,
            ..history
        })
        .is_err());
}
