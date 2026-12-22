use ds_domain::{
    formats::{
        comparison::{ComparisonSnapshot, RulePolicy, Store},
        credential_coverage::{Status, UnassessedReason},
        CredentialPattern, CredentialPatterns, CredentialValueKind, CredentialValueKinds, Format,
        FormatEvidence, FormatSnapshot, FormatStore, FormatTreeCoverage, FormatTreeSkips,
        FORMAT_PAGE_SIZE,
    },
    snapshot::Profile,
    RunId, PROFILE_REGISTRY_VERSION,
};

pub fn comparisons() -> [ComparisonSnapshot; 2] {
    let earlier = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![
            (Format::Opaque, Default::default()),
            (Format::JsonObject, CredentialValueKind::Literal.into()),
        ],
        None,
    )
    .unwrap();
    let later = FormatSnapshot::with_credential_values(
        "2026-03-02T00:00:00Z",
        vec![(Format::JsonObject, CredentialValueKind::Reference.into())],
        None,
    )
    .unwrap();
    [
        ComparisonSnapshot::from_snapshots(&earlier, &later, [1, 0]).unwrap(),
        ComparisonSnapshot::from_snapshots(&earlier, &later, [0, 0]).unwrap(),
    ]
}

pub fn exercise_comparisons<S: Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let [first, second] = comparisons();
    let first_run = RunId::parse("9001").unwrap();
    assert!(store.read_format_comparison(&first_run).unwrap().is_none());
    for number in 9001..=9102 {
        let run = RunId::parse(&number.to_string()).unwrap();
        let pair = if number <= 9100 { &first } else { &second };
        store.put_format_comparison(&run, pair).unwrap();
    }
    store.put_format_comparison(&first_run, &first).unwrap();
    assert!(store.put_format_comparison(&first_run, &second).is_err());
    assert_eq!(
        store.read_format_comparison(&first_run).unwrap().as_ref(),
        Some(&first)
    );
    let page = store.list_format_comparisons(None).unwrap();
    assert_eq!(page.schema_version, 1);
    assert_eq!(page.runs.len(), FORMAT_PAGE_SIZE);
    assert_eq!(page.next_after.as_deref(), Some("9100"));
    for (number, row) in (9001..=9100).zip(&page.runs) {
        assert_eq!(row.run, number.to_string());
        assert_eq!(row.earlier_at, "2026-03-01T00:00:00Z");
        assert_eq!(row.later_at, "2026-03-02T00:00:00Z");
        assert_eq!((row.earlier_position, row.later_position), (1, 0));
        assert_eq!((row.earlier_only, row.later_only), (Some(1), Some(1)));
    }
    let after = RunId::parse(&page.next_after.unwrap()).unwrap();
    let tail = store.list_format_comparisons(Some(&after)).unwrap();
    assert_eq!(
        tail.runs
            .iter()
            .map(|row| row.run.as_str())
            .collect::<Vec<_>>(),
        ["9101", "9102"]
    );
    assert_eq!(tail.runs[0].earlier_position, 0);
    assert_eq!(tail.next_after, None);
    let second_run = RunId::parse("9101").unwrap();
    let reopened = store.read_format_comparison(&second_run).unwrap().unwrap();
    let changes = reopened.changes().unwrap().credential_evidence_changes;
    assert_eq!(changes.len(), 2);
    for change in changes {
        assert_eq!(
            change.earlier,
            Status::Unassessed {
                reason: UnassessedReason::Opaque
            }
        );
        assert_eq!(change.later, Status::Observed);
    }

    let earlier: &[u8] = br#"{"schema_version":1,"rule_version":6,"observed_at":"2026-03-01T00:00:00Z","samples":[["json_object",true]]}"#;
    let later = FormatSnapshot::with_credential_values(
        "2026-03-02T00:00:00Z",
        vec![(Format::DocumentLimit, Default::default())],
        None,
    )
    .unwrap();
    let reports = [earlier, b"\n", &later.encode().unwrap(), b"\n"].concat();
    let mixed = ComparisonSnapshot::from_report_lines_with_policy(
        &reports,
        [0, 0],
        RulePolicy::AllowDifferent,
    )
    .unwrap();
    let mixed_run = RunId::parse("9103").unwrap();
    store.put_format_comparison(&mixed_run, &mixed).unwrap();
    store.put_format_comparison(&mixed_run, &mixed).unwrap();
    assert!(store.put_format_comparison(&mixed_run, &second).is_err());
    let reopened = store.read_format_comparison(&mixed_run).unwrap().unwrap();
    assert_eq!(reopened, mixed);
    assert!(reopened.changes().is_none());
    let page = store.list_format_comparisons(Some(&after)).unwrap();
    assert_eq!(page.schema_version, 2);
    assert_eq!(page.runs.len(), 3);
    let row = &page.runs[2];
    assert_eq!(row.run, "9103");
    assert_eq!(row.rule_version, None);
    assert_eq!(row.earlier_rule_version, Some(6));
    assert_eq!(
        row.later_rule_version,
        Some(ds_domain::formats::RULE_VERSION)
    );
    assert_eq!((row.earlier_only, row.later_only), (None, None));
    assert_eq!(page.next_after, None);
}

pub fn records() -> [FormatSnapshot; 2] {
    let at = "2026-03-01T00:00:00Z";
    [
        FormatSnapshot::with_prefix_samples(
            at,
            vec![
                (Format::Pgpass, CredentialValueKind::Literal.into()),
                (Format::Netrc, CredentialValueKind::Empty.into()),
                (Format::EncryptedPkcs8Der, CredentialValueKinds::default()),
                (Format::Pkcs12Der, CredentialValueKinds::default()),
                (Format::KdbxHeader, CredentialValueKinds::default()),
                (Format::DocumentLimit, CredentialValueKinds::default()),
                (Format::JksKeystore, CredentialValueKinds::default()),
                (
                    Format::CertificateWithEncryptedPkcs8KeyPem,
                    CredentialValueKinds::default(),
                ),
                (
                    Format::HttpCredentialUrlList,
                    CredentialValueKind::Literal.into(),
                ),
            ],
            Some(FormatTreeCoverage {
                entries_visited: 9,
                files_classified: 9,
                skipped_oversized: 0,
                skipped_sample_limit: 0,
            }),
            vec![4],
        )
        .unwrap()
        .with_filename_profiles(
            PROFILE_REGISTRY_VERSION,
            vec![
                Some(Profile::CredentialConfig),
                None,
                Some(Profile::KeyMaterial),
                None,
                None,
                None,
                None,
                None,
                None,
            ],
        )
        .unwrap(),
        FormatSnapshot::decode_stored(br#"{"schema_version":1,"rule_version":5,"observed_at":"2026-03-01T00:00:00Z","samples":[["yaml",false]]}"#).unwrap(),
    ]
}

pub fn exercise<S: FormatStore>(store: &mut S, run: [&RunId; 2])
where
    S::Error: std::fmt::Debug,
{
    let [tree, single] = records();
    for (id, snapshot) in run.into_iter().zip([&tree, &single]) {
        assert!(store.read_format(id).unwrap().is_none());
        store.put_format(id, snapshot).unwrap();
        store.put_format(id, snapshot).unwrap();
    }
    assert!(store.put_format(run[0], &single).is_err());
    assert!(store.put_format(run[1], &tree).is_err());
    let page = store.list_formats(None).unwrap();
    assert_eq!(page.schema_version, 1);
    assert_eq!(page.runs.len(), 2);
    assert_eq!(page.next_after, None);
    for (row, id) in page.runs.iter().zip(run) {
        assert_eq!(row.run, id.as_str());
        assert_eq!(row.observed_at, "2026-03-01T00:00:00Z");
    }
    assert_eq!(page.runs[0].snapshot_version, 4);
    assert_eq!(page.runs[0].rule_version, ds_domain::formats::RULE_VERSION);
    assert_eq!(page.runs[0].samples, 9);
    assert_eq!(page.runs[0].field_hints, 3);
    assert_eq!(page.runs[0].tree_coverage, tree.tree_coverage());
    assert_eq!(page.runs[0].prefix_samples, Some(1));
    let filename = page.runs[0].filename.as_ref().unwrap();
    assert_eq!(filename.profiled, 2);
    assert_eq!(filename.field_hints_without_profile, 2);
    assert_eq!(page.runs[1].snapshot_version, 1);
    assert_eq!(page.runs[1].rule_version, 5);
    assert_eq!(page.runs[1].samples, 1);
    assert_eq!(page.runs[1].field_hints, 0);
    assert!(page.runs[1].tree_coverage.is_none());
    assert!(page.runs[1].prefix_samples.is_none());
    assert!(page.runs[1].filename.is_none());
    let tail = store.list_formats(Some(run[0])).unwrap();
    assert_eq!(tail.runs, page.runs[1..]);
    assert!(store.list_formats(Some(run[1])).unwrap().runs.is_empty());
    for (id, expected) in run.into_iter().zip([tree, single]) {
        let saved = store.read_format(id).unwrap().unwrap();
        assert_eq!(saved, expected);
        let graph = saved.graph().unwrap();
        assert!(graph.has_incomplete_coverage());
        assert!(graph.graph().relationships.is_empty());
        assert_eq!(graph.graph(), expected.graph().unwrap().graph());
    }

    for (format, kind, current_rule, previous_rule, previous, run) in [
        (
            Format::Kubeconfig,
            CredentialValueKind::Reference,
            "format.v25.kubeconfig",
            "format.v24.kubeconfig",
            24,
            "69",
        ),
        (
            Format::NpmRegistryAuth,
            CredentialValueKind::Literal,
            "format.v26.npm-registry-auth",
            "format.v25.npm-registry-auth",
            25,
            "70",
        ),
        (
            Format::MavenSettings,
            CredentialValueKind::Reference,
            "format.v27.maven-settings",
            "format.v26.maven-settings",
            26,
            "66",
        ),
        (
            Format::Pypirc,
            CredentialValueKind::Reference,
            "format.v28.pypirc",
            "format.v27.pypirc",
            27,
            "67",
        ),
        (
            Format::PipIndexConfig,
            CredentialValueKind::Literal,
            "format.v28.pip-index-config",
            "format.v27.pip-index-config",
            27,
            "68",
        ),
        (
            Format::Htpasswd,
            CredentialValueKind::Unclassified,
            "format.v37.htpasswd",
            "format.v36.htpasswd",
            36,
            "65",
        ),
    ] {
        let samples = vec![(format, kind.into())];
        let at = "2026-03-01T00:00:00Z";
        let snapshot = FormatSnapshot::with_credential_values(at, samples.clone(), None).unwrap();
        assert!(FormatSnapshot::with_prefix_samples(at, samples, None, vec![0]).is_none());
        assert_eq!(
            FormatEvidence::from_rule_id(current_rule),
            Some(FormatEvidence::Detected(format))
        );
        assert!(FormatEvidence::from_rule_id(previous_rule).is_none());
        let mut earlier = serde_json::to_value(&snapshot).unwrap();
        earlier["rule_version"] = previous.into();
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&earlier).unwrap()).is_none());
        let run = RunId::parse(run).unwrap();
        store.put_format(&run, &snapshot).unwrap();
        assert_eq!(store.read_format(&run).unwrap(), Some(snapshot));
    }
}

pub fn exercise_paging<S: FormatStore>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let [tree, single] = records();
    for number in 8001..=8103 {
        let run = RunId::parse(&number.to_string()).unwrap();
        store.put_format(&run, &tree).unwrap();
    }
    let before = RunId::parse("8000").unwrap();
    let first = store.list_formats(Some(&before)).unwrap();
    assert_eq!(first.runs.len(), FORMAT_PAGE_SIZE);
    assert_eq!(first.next_after.as_deref(), Some("8100"));
    for (number, item) in (8001..=8100).zip(&first.runs) {
        assert_eq!(item.run, number.to_string());
    }

    for run in ["7999", "8104"] {
        store
            .put_format(&RunId::parse(run).unwrap(), &single)
            .unwrap();
    }
    let after = RunId::parse(first.next_after.as_ref().unwrap()).unwrap();
    let tail = store.list_formats(Some(&after)).unwrap();
    assert_eq!(
        tail.runs
            .iter()
            .map(|item| item.run.as_str())
            .collect::<Vec<_>>(),
        ["8101", "8102", "8103", "8104"]
    );
    assert_eq!(tail.next_after, None);
    assert!(store
        .list_formats(Some(&RunId::parse("8105").unwrap()))
        .unwrap()
        .runs
        .is_empty());
}

pub fn exercise_tree_window<S: FormatStore>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let run = RunId::parse("71").unwrap();
    let snapshot = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![(Format::OtherText, CredentialValueKinds::default()); 64],
        Some(FormatTreeCoverage {
            entries_visited: 137,
            files_classified: 64,
            skipped_oversized: 1,
            skipped_sample_limit: 4,
        }),
    )
    .unwrap()
    .with_tree_window(64)
    .unwrap();
    store.put_format(&run, &snapshot).unwrap();
    let saved = store.read_format(&run).unwrap().unwrap();
    assert_eq!(saved, snapshot);
    let before = RunId::parse("70").unwrap();
    let page = store.list_formats(Some(&before)).unwrap();
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].snapshot_version, 5);
    assert_eq!(page.runs[0].tree_window, snapshot.tree_window());
    assert_eq!(page.runs[0].tree_window.unwrap().next_after, Some(128));

    let mut shapes = vec![CredentialPatterns::default(); 64];
    shapes[0].insert(CredentialPattern::CompactJwt);
    shapes[0].insert(CredentialPattern::UriUserPassword);
    let observed = snapshot.with_credential_patterns(shapes).unwrap();
    let record = RunId::parse("72").unwrap();
    store.put_format(&record, &observed).unwrap();
    assert_eq!(
        store.read_format(&record).unwrap().as_ref(),
        Some(&observed)
    );
    let page = store.list_formats(Some(&run)).unwrap();
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].snapshot_version, 6);
    assert_eq!(page.runs[0].samples_with_credential_patterns, Some(1));
    assert_eq!(page.runs[0].tree_window, observed.tree_window());

    let skips = FormatTreeSkips {
        symlinks: 1,
        special: 1,
        hard_links: 1,
    };
    let mixed = observed.with_tree_skips(skips).unwrap();
    let mixed_run = RunId::parse("73").unwrap();
    store.put_format(&mixed_run, &mixed).unwrap();
    assert_eq!(
        store.read_format(&mixed_run).unwrap().as_ref(),
        Some(&mixed)
    );
    let page = store.list_formats(Some(&record)).unwrap();
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].snapshot_version, 7);
    assert_eq!(page.runs[0].tree_skips, Some(skips));
    assert_eq!(page.runs[0].tree_window, mixed.tree_window());

    let wide = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![(Format::OtherText, CredentialValueKinds::default()); 64],
        Some(FormatTreeCoverage {
            entries_visited: 1024,
            files_classified: 64,
            skipped_oversized: 0,
            skipped_sample_limit: 0,
        }),
    )
    .unwrap()
    .with_tree_window(960)
    .unwrap();
    let wide_run = RunId::parse("74").unwrap();
    store.put_format(&wide_run, &wide).unwrap();
    assert_eq!(store.read_format(&wide_run).unwrap().as_ref(), Some(&wide));
    let page = store.list_formats(Some(&mixed_run)).unwrap();
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].snapshot_version, 8);
    assert_eq!(page.runs[0].tree_coverage, wide.tree_coverage());
    assert_eq!(page.runs[0].tree_window, wide.tree_window());
}
