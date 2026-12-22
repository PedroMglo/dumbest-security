use super::*;
use ds_domain::{graph, path_hex, Candidate, CandidateKind, Evidence, ScanReport};
use serde_json::{json, Value};

fn catalog() -> SqliteGraphCatalog {
    let mut db = SqliteGraphCatalog::in_memory(DOMAIN, graph::ValidationMode::Catalog).unwrap();
    db.bind_test_domain();
    db.connection
        .execute_batch(include_str!(
            "../../../../../migrations/sqlite/0004_history.sql"
        ))
        .unwrap();
    db.connection
        .execute("INSERT INTO local_identity VALUES(1,?1)", [[1u8; 32]])
        .unwrap();
    db.connection
        .pragma_update(None, "user_version", 2)
        .unwrap();
    let migration = db.connection.transaction().unwrap();
    crate::graph::local::upgrade(&migration).unwrap();
    migration.commit().unwrap();
    db.persistent = true;
    db
}

#[test]
fn gnupg_review_requires_both_reports_to_bind_to_one_tracked_scan() {
    use ds_domain::{
        file_objects::{history::Capture, FileObject, FileObjectCapture},
        formats::{
            lineage::{
                gnupg_files::{Declaration, FileRole, GnuPgFiles},
                FileReference, FormatLineage, RecordedFormatSources, Store as _,
            },
            CredentialValueKind, Format, FormatSnapshot, FormatStore,
        },
        openpgp::{
            gnupg::{
                comparison::storage::{Request as ArchiveRequest, Store as _},
                Contents,
            },
            workloads::transfer::PairSource,
            OpenPgpSnapshot, OpenPgpStore,
        },
    };

    let mut db = catalog();
    let date = "2026-02-28T00:00:00Z";
    let observed = "2026-03-01T00:00:00Z";
    let born_seconds = graph::timestamp(date).unwrap().timestamp();
    let report = ScanReport {
        visited: 3,
        regular_file_visits: 3,
        candidates: [
            "/synthetic/config.env",
            "/synthetic/keybox.env",
            "/synthetic/untracked.env",
        ]
        .into_iter()
        .map(|path| Candidate {
            path_hex: path_hex(path.as_bytes()),
            kind: CandidateKind::ConfigurationCandidate,
            profile_id: "dotenv".into(),
            size_bytes: 0,
            evidence: Evidence::FilenameOnly,
        })
        .collect(),
        ..Default::default()
    };
    let tracked = |inode| {
        Some(FileObject {
            mount: 10,
            device: 12,
            inode,
            born_seconds,
            born_nanos: 0,
            modified: Some((born_seconds, 0)),
            changed: Some((born_seconds, 0)),
        })
    };
    let objects = FileObjectCapture {
        version_diagnostics: None,
        boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
        objects: vec![tracked(14), tracked(15), None],
    };
    let capture = |db: &mut SqliteGraphCatalog, name, sequence, date: &str| {
        let graph = ds_discovery::projection::snapshot(&report, DOMAIN, date, date).unwrap();
        let run = RunId::parse(name).unwrap();
        db.record_scan_with_file_objects(
            &run,
            &graph,
            &report,
            &["/synthetic".into()],
            true,
            Some(&objects),
        )
        .unwrap();
        let scan = db.snapshot_record(&run).unwrap().unwrap();
        Capture {
            sequence,
            completed_at: date.into(),
            complete: scan.summary().complete_within_requested_scope,
            profile_registry_version: scan.summary().profile_registry_version,
            candidates: 3,
        }
    };
    let selected = capture(&mut db, "capture", 1, date);
    let other = capture(&mut db, "another-capture", 2, "2026-03-01T04:00:00Z");
    let configuration = |observed, capture| {
        FormatLineage::from_gnupg_files(
            FormatSnapshot::with_credential_values(
                observed,
                vec![
                    (Format::GnuPgConfig, CredentialValueKind::Reference.into()),
                    (Format::GnuPgKeyboxHeader, Default::default()),
                ],
                None,
            )
            .unwrap(),
            GnuPgFiles {
                no_keyring: false,
                no_default_keyring: true,
                declarations: vec![Declaration {
                    role: FileRole::PrimaryKeyring,
                    file: FileReference::Selected { occurrence: 1 },
                }],
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture,
            ordinals: vec![0, 1],
        })
        .unwrap()
    };
    let format_run = RunId::parse("gnupg-config").unwrap();
    let later_run = RunId::parse("later-gnupg-config").unwrap();
    let later_at = "2026-03-02T00:00:00Z";
    for (run, report) in [
        (&format_run, configuration(observed, selected.clone())),
        (&later_run, configuration(later_at, other.clone())),
    ] {
        db.put_format(run, report.format()).unwrap();
        db.put_format_lineage(run, &report).unwrap();
    }
    let inventory = |capture, at, ordinal| {
        let mut snapshot: Value = serde_json::from_slice(include_bytes!(
            "../../../../../fixtures/openpgp-snapshot-v1.json"
        ))
        .unwrap();
        snapshot["observed_at"] = json!(at);
        let snapshot = OpenPgpSnapshot::decode(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
        OpenPgpSnapshot::from_recorded_files(capture, at, [(ordinal, snapshot, vec![0, 1])])
            .unwrap()
    };
    for (name, capture, ordinal) in [
        ("keys", selected.clone(), 1),
        ("untracked-keys", selected.clone(), 2),
        ("foreign-keys", other.clone(), 1),
    ] {
        let run = RunId::parse(name).unwrap();
        let at = if name == "foreign-keys" {
            later_at
        } else {
            observed
        };
        db.put_openpgp(&run, &inventory(capture, at, ordinal))
            .unwrap();
        let review = db.review_gnupg_keyrings(&format_run, &run);
        if name == "keys" {
            let review = review.unwrap();
            let report = review.report().unwrap();
            assert!(matches!(
                &report.keyrings[0].contents,
                Contents::Inventoried { inventory } if inventory.entries.len() == 3
            ));
        } else {
            assert!(matches!(review, Err(InvalidRecord)));
        }
    }
    for (name, ordinal) in [("key-pair", 1), ("untracked-key-pair", 2)] {
        let pair = OpenPgpSnapshot::between_recorded(
            inventory(selected.clone(), observed, 1),
            inventory(other.clone(), later_at, ordinal),
            later_at,
            vec![[0, 0], [1, 1]],
        )
        .unwrap();
        let run = RunId::parse(name).unwrap();
        db.put_openpgp(&run, &pair).unwrap();
        let comparison = db.compare_gnupg_keyrings(&format_run, &later_run, &run);
        if ordinal == 1 {
            let source = db.export_openpgp_pair_source(&run, [71, 72]).unwrap();
            let replayed = PairSource::decode(&source.encode().unwrap()).unwrap();
            assert_eq!(source, replayed);
            assert_eq!(source.pair(), &pair);
            let [earlier, later] = source.scans();
            assert_eq!(earlier.0, 71);
            assert_eq!(later.0, 72);
            for ((_, exported), name) in [(earlier, "capture"), (later, "another-capture")] {
                let run = RunId::parse(name).unwrap();
                assert_eq!(exported, &db.snapshot_record(&run).unwrap().unwrap());
            }
            assert!(matches!(
                db.export_openpgp_pair_source(&run, [71, 71]),
                Err(InvalidRecord)
            ));
            let comparison = comparison.unwrap();
            assert_eq!(
                comparison.report().unwrap().observed_in_both,
                ["key.00", "key.01"]
            );
            assert!(matches!(
                db.compare_gnupg_keyrings(&later_run, &format_run, &run),
                Err(InvalidRecord)
            ));
        } else {
            assert!(matches!(comparison, Err(InvalidRecord)));
            assert!(matches!(
                db.export_openpgp_pair_source(&run, [71, 72]),
                Err(InvalidRecord)
            ));
        }
    }
    let run = |id| RunId::parse(id).unwrap();
    let pair = db.read_openpgp(&run("key-pair")).unwrap().unwrap();
    db.put_openpgp(&run("equivalent-pair"), &pair).unwrap();
    let request =
        |pair| ArchiveRequest::new([format_run.clone(), later_run.clone(), run(pair)]).unwrap();
    let expected = db
        .compare_gnupg_keyrings(&format_run, &later_run, &run("key-pair"))
        .unwrap();
    let archive = run("review-1");

    db.connection
        .execute_batch("DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings; DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; DROP TABLE apache_tls_certificate_comparisons; DROP TABLE partition_capture_plans; DROP TABLE postgres_client_certificate_comparisons; DROP TABLE cargo_registry_workload_comparisons; DROP TABLE gradle_workload_comparisons; DROP TABLE gnupg_ownertrust_comparisons; DROP TABLE gnupg_ownertrust_reviews; DROP TABLE gnupg_keyring_comparisons; PRAGMA user_version=37;")
        .unwrap();
    assert!(db
        .read_gnupg_keyring_comparison(&archive)
        .unwrap()
        .is_none());
    assert!(matches!(
        db.save_gnupg_keyring_comparison(&archive, request("key-pair")),
        Err(InvalidRecord)
    ));
    let tx = db.connection.transaction().unwrap();
    crate::graph::local::upgrade(&tx).unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        db.save_gnupg_keyring_comparison(&archive, request("untracked-key-pair")),
        Err(InvalidRecord)
    ));
    for id in ["review-1", "review-2", "review-3", "review-4", "review-5"] {
        db.save_gnupg_keyring_comparison(&run(id), request("key-pair"))
            .unwrap();
    }
    db.save_gnupg_keyring_comparison(&archive, request("key-pair"))
        .unwrap();
    assert!(matches!(
        db.save_gnupg_keyring_comparison(&archive, request("equivalent-pair")),
        Err(Conflict)
    ));
    assert_eq!(
        db.read_gnupg_keyring_comparison(&archive).unwrap(),
        Some(expected)
    );
    let first = serde_json::to_value(db.list_gnupg_keyring_comparisons(None).unwrap()).unwrap();
    assert_eq!(first["runs"].as_array().unwrap().len(), 4);
    assert_eq!(first["next_after"], "review-4");
    let next = serde_json::to_value(
        db.list_gnupg_keyring_comparisons(Some(&run("review-4")))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(next["runs"].as_array().unwrap().len(), 1);
    db.verify().unwrap();
    let replace = "UPDATE gnupg_keyring_comparisons SET key_pair_id='equivalent-pair' WHERE run_id='review-5'";
    assert!(db.connection.execute(replace, []).is_err());
    db.connection
        .execute("DROP TRIGGER gnupg_keyring_comparison_no_update", [])
        .unwrap();
    db.connection.execute(replace, []).unwrap();
    assert!(matches!(
        db.read_gnupg_keyring_comparison(&run("review-5")),
        Err(Corrupt)
    ));
    assert!(matches!(
        db.list_gnupg_keyring_comparisons(None),
        Err(Corrupt)
    ));
    assert!(matches!(db.verify(), Err(Corrupt)));
}

#[test]
fn receipt_pages_keep_their_cutoff_and_refuse_a_damaged_lookahead() {
    let mut db = catalog();
    let date = "2026-03-01T00:00:00Z";
    let ns = graph::timestamp(date)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let report = ScanReport {
        visited: 1,
        regular_file_visits: 1,
        candidates: vec![Candidate {
            path_hex: path_hex(b"/synthetic/note.env"),
            kind: CandidateKind::ConfigurationCandidate,
            profile_id: "dotenv".into(),
            size_bytes: 0,
            evidence: Evidence::FilenameOnly,
        }],
        ..Default::default()
    };
    let graph = ds_discovery::projection::snapshot(&report, DOMAIN, date, date).unwrap();
    let runs = (1..=10)
        .map(|n| {
            let run = RunId::parse(&format!("private-run-{n}")).unwrap();
            db.record_scan(&run, &graph, &report, &["/synthetic".into()], true)
                .unwrap();
            run
        })
        .collect::<Vec<_>>();
    let references = serde_json::to_vec(&json!([
        {"workload":1,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns}
    ]))
    .unwrap();
    let lineage = ScanLineage::from_reference_bytes(
        db.snapshot_record(&runs[0]).unwrap().unwrap(),
        &references,
    )
    .unwrap();
    for (index, run) in runs[1..].iter().rev().enumerate() {
        assert_eq!(
            db.put_lineage_with_receipt(run, &lineage).unwrap(),
            index as i64 + 1
        );
    }
    let first = receipt_page::Query::decode(br#"{"schema_version":1}"#).unwrap();
    let page = db.workload_receipt_page(first).unwrap();
    let bytes = serde_json::to_vec(&page).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(receipt_page::Page::decode(&bytes).is_some());
    assert!(!std::str::from_utf8(&bytes).unwrap().contains("private-run"));
    assert_eq!(value["through"], 9);
    assert_eq!(value["next_after"], 8);
    assert_eq!(value["receipts"][0]["capture"], 10);

    assert_eq!(db.put_lineage_with_receipt(&runs[0], &lineage).unwrap(), 10);
    let next =
        receipt_page::Query::decode(br#"{"schema_version":1,"through":9,"after":8}"#).unwrap();
    let retained = serde_json::to_value(db.workload_receipt_page(next).unwrap()).unwrap();
    assert_eq!(retained["receipts"].as_array().unwrap().len(), 1);
    assert_eq!(retained["receipts"][0]["capture"], 2);
    assert!(retained["next_after"].is_null());

    db.connection
        .execute_batch(
            "DROP TRIGGER workload_lineage_receipt_no_delete;
         DELETE FROM workload_lineage_receipts WHERE sequence=9;",
        )
        .unwrap();
    assert!(matches!(db.workload_receipt_page(first), Err(Corrupt)));
}

#[test]
fn aws_review_resolves_the_recorded_capture_and_its_visible_receipt() {
    use ds_domain::{
        file_objects::{history::Capture, FileObject, FileObjectCapture},
        formats::{
            lineage::{
                aws_profile_workloads::ReviewRequest,
                aws_profiles::{AwsProfiles, ProfileSection},
                transfer::Source,
                FormatLineage, RecordedFormatSources, Store as _,
            },
            Format, FormatSnapshot, FormatStore,
        },
    };

    let mut db = catalog();
    let date = "2026-03-01T00:00:00Z";
    let observed = "2026-03-02T00:00:00Z";
    let at = graph::timestamp(date)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let run = RunId::parse("aws-capture").unwrap();
    let report = ScanReport {
        visited: 2,
        regular_file_visits: 2,
        candidates: ["/synthetic/other.env", "/synthetic/profiles.env"]
            .into_iter()
            .map(|path| Candidate {
                path_hex: path_hex(path.as_bytes()),
                kind: CandidateKind::ConfigurationCandidate,
                profile_id: "dotenv".into(),
                size_bytes: 0,
                evidence: Evidence::FilenameOnly,
            })
            .collect(),
        ..Default::default()
    };
    let graph = ds_discovery::projection::snapshot(&report, DOMAIN, date, date).unwrap();
    let objects = FileObjectCapture {
        version_diagnostics: None,
        boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
        objects: vec![
            None,
            Some(FileObject {
                mount: 10,
                device: 12,
                inode: 14,
                born_seconds: at / 1_000_000_000,
                born_nanos: 0,
                modified: Some((at / 1_000_000_000, 0)),
                changed: Some((at / 1_000_000_000, 0)),
            }),
        ],
    };
    db.record_scan_with_file_objects(
        &run,
        &graph,
        &report,
        &["/synthetic".into()],
        true,
        Some(&objects),
    )
    .unwrap();
    let scan = db.snapshot_record(&run).unwrap().unwrap();
    let capture = Capture {
        sequence: 1,
        completed_at: date.into(),
        complete: scan.summary().complete_within_requested_scope,
        profile_registry_version: scan.summary().profile_registry_version,
        candidates: 2,
    };
    let references = serde_json::to_vec(&json!([
        {"workload":21,"occurrence":0,"observed_ns":at,"valid_from_ns":at},
        {"workload":8,"occurrence":1,"observed_ns":at,"valid_from_ns":at}
    ]))
    .unwrap();
    let lineage = ScanLineage::from_reference_bytes(scan, &references).unwrap();
    let snapshot = |report, ordinal| {
        let lineage = FormatLineage::from_aws_profiles(
            FormatSnapshot::with_credential_values(
                observed,
                vec![(Format::AwsSharedProfile, Default::default())],
                None,
            )
            .unwrap(),
            AwsProfiles {
                sections: vec![ProfileSection {
                    file: 0,
                    source: None,
                }],
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: capture.clone(),
            ordinals: vec![ordinal],
        })
        .unwrap();
        (RunId::parse(report).unwrap(), lineage)
    };
    let (review_id, aws) = snapshot("aws-report", 1);
    db.put_format(&review_id, aws.format()).unwrap();
    db.put_format_lineage(&review_id, &aws).unwrap();
    assert_eq!(db.put_lineage_with_receipt(&run, &lineage).unwrap(), 1);
    let old = ReviewRequest::new(None, None, Some(0)).unwrap();
    let new = ReviewRequest::new(None, None, None).unwrap();
    let before = db.review_aws_profile_workloads(&review_id, &old).unwrap();
    assert_eq!(before.report().unwrap().reference_coverage.receipt, None);
    let review = db.review_aws_profile_workloads(&review_id, &new).unwrap();
    let report = review.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(1));
    assert_eq!(report.files[0].ordinal, 1);
    assert_eq!(report.files[0].declarations.active[0].workload(), 8);
    assert!(review
        .graph()
        .unwrap()
        .node("workload.consumer.21")
        .is_none());
    let exported = db.export_format_lineage_source(&review_id, 71).unwrap();
    assert_eq!(
        Source::decode(&exported.encode().unwrap())
            .unwrap()
            .lineage(),
        &aws
    );

    let (wrong_id, untracked) = snapshot("untracked-report", 0);
    db.put_format(&wrong_id, untracked.format()).unwrap();
    db.put_format_lineage(&wrong_id, &untracked).unwrap();
    assert!(matches!(
        db.review_aws_profile_workloads(&wrong_id, &new),
        Err(InvalidRecord)
    ));
}
