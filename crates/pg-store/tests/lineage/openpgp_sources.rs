use super::{broker_command, invoke, openpgp_pair_source, refused, result, Cluster};
use ds_domain::{
    graph::timestamp,
    openpgp::{
        workloads::{transfer::Source, Focus, Review},
        OpenPgpSnapshot,
    },
    scan_lineage::{ReferenceReceipt, ScanLineage},
    snapshot::Snapshot,
};
use serde_json::{json, Value};
use std::{fs, io::Write, process::Stdio};

const INVENTORY: &[u8] = include_bytes!("../../../../fixtures/openpgp-recorded-snapshot-v4.json");
const OBSERVED: &str = "2026-03-01T00:00:00Z";
const LATER: &str = "2026-03-02T00:00:00Z";

#[test]
fn archives_ownertrust_comparisons_against_both_named_postgres_scans() {
    use ds_domain::openpgp::gnupg::ownertrust::{
        comparison::{transfer::Source, Comparison},
        Assignment, Coverage, Level, RecordedSources, Review,
    };

    let (scans, _, pairs) = openpgp_pair_source::records();
    let paired = pairs.recorded_pair_inventory().unwrap();
    let review = |when: &str, level, disabled| {
        let inventory = include_str!("../../../../fixtures/openpgp-snapshot-v1.json")
            .replace("2026-03-01T00:00:00Z", when);
        Review::new(
            OpenPgpSnapshot::decode(inventory.as_bytes()).unwrap(),
            vec![Assignment {
                record: 0,
                key: 0,
                level,
                disabled,
            }],
            Coverage::default(),
        )
        .unwrap()
    };
    let bound = |numbers| {
        let comparison = Comparison::new(
            review(&paired.earlier.observed_at, Level::Ultimate, true),
            review(&paired.later.observed_at, Level::Full, false),
            &paired.compared_at,
            vec![[0, 0]],
        )
        .unwrap()
        .with_recorded_sources([
            RecordedSources {
                capture: paired.earlier.capture.clone(),
                keyring_ordinal: 0,
                export_ordinal: 1,
            },
            RecordedSources {
                capture: paired.later.capture.clone(),
                keyring_ordinal: 0,
                export_ordinal: 2,
            },
        ])
        .unwrap();
        Source::new(numbers, scans.clone(), comparison).unwrap()
    };
    let source = bound([71, 72]);
    let bytes = source.encode().unwrap();
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let receipt = json!({"stored":true});
    for (run, scan) in [("71", &scans[0]), ("72", &scans[1]), ("73", &scans[1])] {
        assert_eq!(
            result(invoke(
                &pg,
                "put-scan",
                run,
                &serde_json::to_vec(scan).unwrap()
            )),
            receipt
        );
    }
    let put = |body: &[u8]| invoke(&pg, "put-gnupg-ownertrust-comparison", "81", body);
    let get = || invoke(&pg, "get-gnupg-ownertrust-comparison", "81", b"");
    let list = |after| invoke(&pg, "list-gnupg-ownertrust-comparisons", after, b"");
    refused(put(&bytes));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0044_gnupg_ownertrust_comparison.sql"
    )));
    refused(put(&bound([72, 71]).encode().unwrap()));
    refused(get());
    for output in std::thread::scope(|scope| {
        let first = scope.spawn(|| put(&bytes));
        let second = scope.spawn(|| put(&bytes));
        [first.join().unwrap(), second.join().unwrap()]
    }) {
        assert_eq!(result(output), receipt);
    }
    refused(put(&bound([71, 73]).encode().unwrap()));
    let expected = serde_json::to_value(source.comparison()).unwrap();
    assert_eq!(result(get()), expected);
    for id in ["2", "7", "10", "104"] {
        assert_eq!(
            result(invoke(&pg, "put-gnupg-ownertrust-comparison", id, &bytes)),
            receipt
        );
    }
    let ids = |page: &Value| {
        Value::Array(
            page["runs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["run"].clone())
                .collect(),
        )
    };
    let first = result(list(""));
    assert_eq!(ids(&first), json!(["2", "7", "10", "81"]));
    assert_eq!(first["runs"][0]["changed"], 1);
    assert_eq!(first["next_after"], "81");
    let second = result(list("81"));
    assert_eq!(ids(&second), json!(["104"]));
    assert!(second["next_after"].is_null());
    assert_eq!(ids(&result(list("104"))), json!([]));
    refused(list("081"));
    assert!(pg.sql("UPDATE ds_private.gnupg_ownertrust_comparison_v1 SET later_scan_run_id=73 WHERE run_id=104"));
    assert_eq!(result(get()), expected);
    refused(list(""));
    assert!(pg.sql("UPDATE ds_private.gnupg_ownertrust_comparison_v1 SET later_scan_run_id=72 WHERE run_id=104"));
    assert!(pg.sql(
        "UPDATE ds_private.gnupg_ownertrust_comparison_v1 SET later_scan_run_id=73 WHERE run_id=81"
    ));
    refused(get());
    assert!(pg.sql(
        "UPDATE ds_private.gnupg_ownertrust_comparison_v1 SET later_scan_run_id=72 WHERE run_id=81"
    ));
    assert!(pg.sql("GRANT UPDATE(earlier_scan_run_id) ON ds_private.gnupg_ownertrust_comparison_v1 TO ds_coverage"));
    refused(get());
    refused(list(""));
    assert!(pg.sql("REVOKE UPDATE(earlier_scan_run_id) ON ds_private.gnupg_ownertrust_comparison_v1 FROM ds_coverage"));
    assert_eq!(result(get()), expected);
    assert!(pg.sql("ALTER TABLE ds_private.gnupg_ownertrust_comparison_v1 DROP CONSTRAINT gnupg_ownertrust_comparison_v1_later_scan_run_id_fkey"));
    refused(get());
}

#[test]
fn archives_ownertrust_against_the_exact_postgres_scan() {
    use ds_domain::{
        file_objects::history::Capture,
        openpgp::gnupg::ownertrust::{
            transfer::Source, Assignment, Coverage, Level, RecordedSources, Review,
        },
    };

    let scan = ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
        .unwrap()
        .scan()
        .clone();
    let review = |level| {
        let inventory = OpenPgpSnapshot::decode(include_bytes!(
            "../../../../fixtures/openpgp-snapshot-v1.json"
        ))
        .unwrap();
        Review::new(
            inventory,
            vec![Assignment {
                record: 0,
                key: 0,
                level,
                disabled: true,
            }],
            Coverage::default(),
        )
        .unwrap()
        .with_recorded_sources(RecordedSources {
            capture: Capture {
                sequence: 17,
                completed_at: scan.capture_run().completed_at.unwrap(),
                complete: true,
                profile_registry_version: 2,
                candidates: 2,
            },
            keyring_ordinal: 1,
            export_ordinal: 0,
        })
        .unwrap()
    };
    let source = |run, level| {
        Source::new(run, scan.clone(), review(level))
            .unwrap()
            .encode()
            .unwrap()
    };
    let bound = source(71, Level::Ultimate);
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let stored = json!({"stored":true});
    let scan_bytes = serde_json::to_vec(&scan).unwrap();
    for run in ["71", "72"] {
        assert_eq!(result(invoke(&pg, "put-scan", run, &scan_bytes)), stored);
    }
    let mut reordered = serde_json::to_value(&scan).unwrap();
    reordered["profiles"].as_array_mut().unwrap().swap(0, 1);
    assert_eq!(
        result(invoke(
            &pg,
            "put-scan",
            "73",
            &serde_json::to_vec(&reordered).unwrap()
        )),
        stored
    );
    let put = |bytes: &[u8]| invoke(&pg, "put-gnupg-ownertrust", "80", bytes);
    let get = || invoke(&pg, "get-gnupg-ownertrust", "80", b"");
    refused(put(&bound));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0043_gnupg_ownertrust.sql"
    )));
    refused(put(&source(73, Level::Ultimate)));
    refused(get());
    let writes = std::thread::scope(|scope| {
        let first = scope.spawn(|| put(&bound));
        let second = scope.spawn(|| put(&bound));
        [first.join().unwrap(), second.join().unwrap()]
    });
    for attempt in writes {
        assert_eq!(result(attempt), stored);
    }
    refused(put(&source(72, Level::Ultimate)));
    refused(put(&source(71, Level::Never)));
    let expected = review(Level::Ultimate);
    assert_eq!(result(get()), serde_json::to_value(&expected).unwrap());
    assert!(pg.sql("UPDATE ds_private.gnupg_ownertrust_v1 SET scan_run_id=72 WHERE run_id=80"));
    refused(get());
    assert!(pg.sql("UPDATE ds_private.gnupg_ownertrust_v1 SET scan_run_id=71 WHERE run_id=80"));
    assert!(pg.sql("UPDATE ds_private.scan_v1 SET projection=(SELECT projection FROM ds_private.scan_v1 WHERE run_id=73) WHERE run_id=71"));
    refused(get());
    assert!(pg.sql("UPDATE ds_private.scan_v1 SET projection=(SELECT projection FROM ds_private.scan_v1 WHERE run_id=72) WHERE run_id=71"));
    assert!(pg.sql("GRANT UPDATE(scan_run_id) ON ds_private.gnupg_ownertrust_v1 TO ds_coverage"));
    refused(get());
    assert!(pg.sql("REVOKE UPDATE(scan_run_id) ON ds_private.gnupg_ownertrust_v1 FROM ds_coverage"));
    assert_eq!(result(get()), serde_json::to_value(&expected).unwrap());
    assert!(pg.sql("ALTER TABLE ds_private.gnupg_ownertrust_v1 DROP CONSTRAINT gnupg_ownertrust_v1_scan_run_id_fkey"));
    refused(get());
}

#[test]
fn gnupg_comparison_requires_immutable_openpgp_pair_sources() {
    use ds_domain::{
        formats::lineage::{transfer::Source as ConfigurationSource, FormatLineage},
        openpgp::{gnupg::comparison::Comparison, workloads::transfer::PairSource},
    };

    let (scans, [earlier, later], pair) = openpgp_pair_source::records();
    let pair_bytes = pair.encode().unwrap();
    let source = |ids| {
        PairSource::new(
            ids,
            scans.clone(),
            OpenPgpSnapshot::decode(&pair_bytes).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let binding = source([71, 72]);
    let alternate = source([71, 73]);
    let expected = Comparison::new(
        FormatLineage::decode(&earlier.encode().unwrap()).unwrap(),
        FormatLineage::decode(&later.encode().unwrap()).unwrap(),
        OpenPgpSnapshot::decode(&pair_bytes).unwrap(),
    )
    .unwrap();

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../../migrations/postgres/0008_openpgp.sql"),
        include_str!("../../../../migrations/postgres/0021_format_lineage.sql"),
        include_str!("../../../../migrations/postgres/0032_format_lineage_source.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let stored = json!({"stored":true});
    for (run, scan) in [("71", &scans[0]), ("72", &scans[1]), ("73", &scans[1])] {
        let bytes = serde_json::to_vec(scan).unwrap();
        assert_eq!(result(invoke(&pg, "put-scan", run, &bytes)), stored);
    }
    let mut different = serde_json::to_value(&scans[1]).unwrap();
    different["profiles"][0] = json!("dotenv");
    let bytes = serde_json::to_vec(&different).unwrap();
    assert_eq!(result(invoke(&pg, "put-scan", "74", &bytes)), stored);

    let put = |body: &[u8]| invoke(&pg, "put-openpgp-pair-source", "601", body);
    let get = || invoke(&pg, "get-openpgp", "601", b"");
    refused(put(&binding));
    refused(get());
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0041_openpgp_pair_source.sql"
    )));
    refused(put(&source([71, 74])));
    refused(get());
    assert!(pg.sql("ALTER TABLE ds_private.openpgp_pair_source_v1 ADD CONSTRAINT fixture_limit CHECK (run_id <> 601)"));
    refused(put(&binding));
    refused(get());
    assert!(pg.sql("ALTER TABLE ds_private.openpgp_pair_source_v1 DROP CONSTRAINT fixture_limit"));
    for attempt in std::thread::scope(|scope| {
        let first = scope.spawn(|| put(&binding));
        let second = scope.spawn(|| put(&binding));
        [first.join().unwrap(), second.join().unwrap()]
    }) {
        assert_eq!(result(attempt), stored);
    }
    refused(put(&alternate));
    assert_eq!(
        result(invoke(&pg, "put-openpgp", "602", &pair_bytes)),
        stored
    );
    let later_copy = FormatLineage::decode(&later.encode().unwrap()).unwrap();
    for (report, run, scan, configuration) in [
        ("501", 71, &scans[0], earlier),
        ("502", 72, &scans[1], later),
        ("503", 73, &scans[1], later_copy),
    ] {
        let bound = ConfigurationSource::new(run, scan.clone(), configuration).unwrap();
        assert_eq!(
            result(invoke(
                &pg,
                "put-format-lineage-source",
                report,
                &bound.encode().unwrap()
            )),
            stored,
        );
    }

    let compare = |earlier, later, key_pair| {
        let request =
            json!({"schema_version":1,"later_configuration_run":later,"key_pair_run":key_pair});
        invoke(
            &pg,
            "compare-gnupg-keyrings",
            earlier,
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let output = compare("501", 502, 601);
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let actual = Comparison::decode(&output.stdout).unwrap();
    assert_eq!(actual, expected);
    assert_eq!(actual.report().unwrap().observed_in_both, ["key.00"]);
    refused(compare("501", 503, 601));
    refused(compare("501", 502, 602));
    refused(compare("502", 501, 601));

    let save = |run, body: &[u8]| invoke(&pg, "save-gnupg-keyring-comparison", run, body);
    let reopen = |run| invoke(&pg, "get-gnupg-keyring-comparison", run, b"");
    let list = || invoke(&pg, "list-gnupg-keyring-comparisons", "", b"");
    let archive_request = br#"{"schema_version":1,"earlier_configuration":"501","later_configuration":"502","key_pair":"601"}"#;
    refused(save("610", archive_request));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0042_gnupg_keyring_comparison.sql"
    )));
    assert_eq!(
        result(invoke(&pg, "put-openpgp-pair-source", "603", &binding)),
        stored
    );
    let equivalent = br#"{"schema_version":1,"earlier_configuration":"501","later_configuration":"502","key_pair":"603"}"#;
    for attempt in std::thread::scope(|scope| {
        let first = scope.spawn(|| save("610", archive_request));
        let second = scope.spawn(|| save("610", archive_request));
        [first.join().unwrap(), second.join().unwrap()]
    }) {
        assert_eq!(result(attempt), stored);
    }
    refused(save("610", equivalent));
    for run in ["611", "612", "613", "614"] {
        assert_eq!(result(save(run, archive_request)), stored);
    }
    let reopened = reopen("610");
    assert!(
        reopened.status.success() && reopened.stderr.is_empty(),
        "{reopened:?}"
    );
    assert_eq!(Comparison::decode(&reopened.stdout).unwrap(), actual);
    assert_eq!(result(list())["next_after"], "613");

    // Both sources still agree after this owner-only rewrite, but the archived
    // comparison is bound to the scan IDs that produced the original evidence.
    assert!(
        pg.sql("UPDATE ds_private.format_lineage_source_v1 SET scan_run_id=73 WHERE run_id=502")
    );
    assert!(pg
        .sql("UPDATE ds_private.openpgp_pair_source_v1 SET later_scan_run_id=73 WHERE run_id=601"));
    let same_comparison = compare("501", 502, 601);
    assert!(same_comparison.status.success(), "{same_comparison:?}");
    assert_eq!(Comparison::decode(&same_comparison.stdout).unwrap(), actual);
    refused(reopen("610"));
    refused(list());
    assert!(
        pg.sql("UPDATE ds_private.format_lineage_source_v1 SET scan_run_id=72 WHERE run_id=502")
    );
    assert!(pg
        .sql("UPDATE ds_private.openpgp_pair_source_v1 SET later_scan_run_id=72 WHERE run_id=601"));
    assert!(reopen("610").status.success());

    assert!(pg.sql(
        "GRANT UPDATE(later_scan_run_id) ON ds_private.openpgp_pair_source_v1 TO ds_coverage"
    ));
    refused(compare("501", 502, 601));
    assert!(pg.sql(
        "REVOKE UPDATE(later_scan_run_id) ON ds_private.openpgp_pair_source_v1 FROM ds_coverage"
    ));
    assert!(pg.sql("ALTER TABLE ds_private.openpgp_pair_source_v1 DROP CONSTRAINT openpgp_pair_source_v1_later_scan_run_id_fkey"));
    refused(compare("501", 502, 601));
}

#[test]
fn gnupg_review_requires_both_bindings_to_name_the_same_postgres_scan() {
    use ds_domain::{
        formats::{
            lineage::{
                gnupg_files::{Declaration, FileRole, GnuPgFiles},
                transfer::Source as FormatSource,
                FileReference, FormatLineage, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        openpgp::gnupg,
    };

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../../migrations/postgres/0008_openpgp.sql"),
        include_str!("../../../../migrations/postgres/0021_format_lineage.sql"),
        include_str!("../../../../migrations/postgres/0028_openpgp_source.sql"),
        include_str!("../../../../migrations/postgres/0032_format_lineage_source.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let scan = lineage().scan().clone();
    let scan_bytes = serde_json::to_vec(&scan).unwrap();
    let stored = json!({"stored":true});
    for run in ["71", "72"] {
        assert_eq!(result(invoke(&pg, "put-scan", run, &scan_bytes)), stored);
    }
    let capture = inventory().recorded_inventory().unwrap().capture;
    let configuration = FormatLineage::from_gnupg_files(
        FormatSnapshot::with_credential_values(
            OBSERVED,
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
                role: FileRole::Keyring,
                file: FileReference::Selected { occurrence: 1 },
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture,
        ordinals: vec![1, 0],
    })
    .unwrap();
    let source = FormatSource::new(71, scan.clone(), configuration).unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-format-lineage-source",
            "501",
            &source.encode().unwrap()
        )),
        stored
    );
    for (report, scan_run) in [("601", 71), ("602", 72)] {
        let source = Source::new(scan_run, scan.clone(), inventory()).unwrap();
        assert_eq!(
            result(invoke(
                &pg,
                "put-openpgp-source",
                report,
                &source.encode().unwrap()
            )),
            stored
        );
    }
    assert_eq!(result(invoke(&pg, "put-openpgp", "603", INVENTORY)), stored);
    let review = |inventory_run| {
        let request = json!({"schema_version":1,"inventory_run":inventory_run});
        invoke(
            &pg,
            "review-gnupg-keyrings",
            "501",
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let accepted = review(601);
    assert!(
        accepted.status.success() && accepted.stderr.is_empty(),
        "{accepted:?}"
    );
    let reviewed = gnupg::Review::decode(&accepted.stdout).unwrap();
    assert_eq!(reviewed.report().unwrap().keyrings.len(), 1);
    assert!(reviewed.graph().unwrap().node("entry.01").is_some());
    refused(review(602));
    refused(review(603));
}

#[test]
fn openpgp_workload_review_replays_bound_files_and_pinned_references() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0008_openpgp.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let lineage = lineage();
    let envelope = |scan_run| {
        Source::new(scan_run, lineage.scan().clone(), inventory())
            .unwrap()
            .encode()
            .unwrap()
    };
    let source = envelope(71);
    let stored = json!({"stored":true});
    let put = |bytes: &[u8]| invoke(&pg, "put-openpgp-source", "501", bytes);
    let get = || invoke(&pg, "get-openpgp", "501", b"");
    let query = |run, request: Value| {
        invoke(
            &pg,
            "review-openpgp-workloads",
            run,
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let review = |run, request| {
        let out = query(run, request);
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        Review::decode(&out.stdout).unwrap()
    };
    let current = || json!({"schema_version":1});
    let portable = serde_json::to_vec(&lineage).unwrap();
    assert_eq!(result(invoke(&pg, "put-lineage", "71", &portable)), stored);
    refused(put(&source));
    refused(get());
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0028_openpgp_source.sql"
    )));
    let mut other: Value = serde_json::from_slice(&portable).unwrap();
    other["scan"]["profiles"][1] = json!("dotenv");
    assert_eq!(
        result(invoke(
            &pg,
            "put-lineage",
            "72",
            &serde_json::to_vec(&other).unwrap()
        )),
        stored
    );
    refused(put(&envelope(72)));
    refused(put(&envelope(99)));
    refused(get());
    assert!(pg.sql("ALTER TABLE ds_private.openpgp_source_v1 ADD CONSTRAINT fixture_limit CHECK (scan_run_id <> 71)"));
    refused(put(&source));
    refused(get());
    assert!(pg.sql("ALTER TABLE ds_private.openpgp_source_v1 DROP CONSTRAINT fixture_limit"));
    assert_eq!(result(invoke(&pg, "put-openpgp", "502", INVENTORY)), stored);
    refused(query("502", current()));

    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| put(&source));
        let b = scope.spawn(|| put(&source));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(result(a), stored);
    assert_eq!(result(b), stored);
    assert_eq!(
        result(get()),
        serde_json::from_slice::<Value>(INVENTORY).unwrap()
    );
    assert_eq!(result(invoke(&pg, "put-lineage", "73", &portable)), stored);
    refused(put(&envelope(73)));
    let before = review("501", current());
    assert!(before.report().unwrap().active_workloads().is_empty());
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "71", b"")),
        json!({"sequence":1})
    );
    let expected = Review::new(
        inventory(),
        None,
        None,
        1,
        Some(ReferenceReceipt {
            sequence: 1,
            declarations: lineage.into_references(),
        }),
    )
    .unwrap();
    let reopened = review("501", current());
    assert_eq!(reopened, expected);
    let report = reopened.report().unwrap();
    assert_eq!(
        report.active_workloads().into_iter().collect::<Vec<_>>(),
        [7, 19, 41]
    );
    assert_eq!(
        report.potential_workloads_by_key["key.00"]
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [7, 19]
    );
    let empty = report.evidence(Focus::Workload(41)).unwrap();
    assert_eq!(empty[0].ordinal, 3);
    assert!(empty[0].entries.is_empty());
    assert_eq!(
        review("501", json!({"schema_version":1,"references_through":0})),
        before
    );
    let later = review(
        "501",
        json!({"schema_version":1,"effective_at":LATER,"known_at":LATER}),
    );
    let report = later.report().unwrap();
    assert_eq!(
        report.active_workloads().into_iter().collect::<Vec<_>>(),
        [19, 23, 41]
    );
    refused(query(
        "501",
        json!({"schema_version":1,"references_through":2}),
    ));
    refused(query(
        "501",
        json!({"schema_version":1,"known_at":"2026-02-28T00:00:00Z"}),
    ));
    refused(query(
        "501",
        json!({"schema_version":1,"effective_at":"synthetic-canary"}),
    ));
    refused(query(
        "501",
        json!({"schema_version":1,"path":"synthetic-canary"}),
    ));

    let file = pg.root.join("regular-openpgp-review-output");
    let mut regular = broker_command(&pg, "review-openpgp-workloads", "501")
        .stdin(Stdio::piped())
        .stdout(fs::File::create_new(&file).unwrap())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = regular
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"schema_version":1}"#);
    refused(regular.wait_with_output().unwrap());
    assert_eq!(fs::metadata(file).unwrap().len(), 0);

    for (break_contract, restore) in [
        ("GRANT UPDATE(scan_run_id) ON ds_private.openpgp_source_v1 TO ds_coverage", "REVOKE UPDATE(scan_run_id) ON ds_private.openpgp_source_v1 FROM ds_coverage"),
        ("ALTER TABLE ds_private.openpgp_source_v1 DROP CONSTRAINT openpgp_source_v1_scan_run_id_fkey", "ALTER TABLE ds_private.openpgp_source_v1 ADD FOREIGN KEY (scan_run_id) REFERENCES ds_private.scan_v1(run_id)"),
    ] {
        assert!(pg.sql(break_contract));
        refused(query("501", current()));
        assert!(pg.sql(restore));
        assert_eq!(review("501", current()), reopened);
    }
    assert!(pg.sql("UPDATE ds_private.openpgp_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=501"));
    refused(query("501", current()));
}

fn inventory() -> OpenPgpSnapshot {
    OpenPgpSnapshot::decode(INVENTORY).unwrap()
}

fn lineage() -> ScanLineage {
    let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let completed = ns("2026-02-28T00:00:00Z");
    let observed = ns(OBSERVED);
    let later = ns(LATER);
    let scan = json!({
        "schema_version": 1,
        "summary": {
            "schema_version": 2, "profile_registry_version": 4, "mode": "metadata_summary",
            "visited": 5, "regular_file_visits": 4, "unmatched_regular_file_visits": 0,
            "unique_candidates": 4, "unprofiled_candidates": 0, "skipped": {"symlink": 1},
            "complete_within_requested_scope": false, "content_examined": false
        },
        "started_ns": completed, "completed_ns": completed,
        "profiles": ["ssh-public", "ssh-public", "ssh-public", "ssh-public"]
    });
    let scan = Snapshot::decode(&serde_json::to_vec(&scan).unwrap()).unwrap();
    let declarations = json!([
        {"workload":7,"occurrence":0,"observed_ns":observed,"valid_from_ns":observed,"valid_to_ns":later},
        {"workload":19,"occurrence":2,"observed_ns":observed,"valid_from_ns":observed},
        {"workload":23,"occurrence":2,"observed_ns":later,"valid_from_ns":observed},
        {"workload":41,"occurrence":3,"observed_ns":observed,"valid_from_ns":observed},
    ]);
    ScanLineage::from_reference_bytes(scan, &serde_json::to_vec(&declarations).unwrap()).unwrap()
}
