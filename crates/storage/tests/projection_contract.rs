#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/formats.rs"]
mod formats;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/identity_comparison.rs"]
mod identity_comparison;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/identity_journal.rs"]
mod identity_journal;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/kubernetes.rs"]
mod kubernetes;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/lineage.rs"]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/move_review_archive.rs"]
mod move_review_archive;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/openpgp.rs"]
mod openpgp;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/openpgp_workload_archive.rs"]
mod openpgp_workload_archive;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/projection.rs"]
mod projection;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/reuse.rs"]
mod reuse;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/reuse_review_archive.rs"]
mod reuse_review_archive;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/ssh.rs"]
mod ssh;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "common/x509.rs"]
mod x509;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::{
        coverage::CoverageReader,
        credential_reuse::ReuseStore,
        formats::FormatStore,
        kubernetes::{comparison::Store as _, Store as _},
        openpgp::OpenPgpStore,
        scan_lineage::{LineageStore, ScanLineage},
        snapshot::{SnapshotReader, DOMAIN},
        ssh::SshStore,
        Candidate, CandidateKind, Evidence, RunId, ScanReport,
    };
    use ds_storage::{
        graph::{init_key, SqliteGraphCatalog as Db},
        StorageError,
    };
    use std::{fs, os::unix::fs::DirBuilderExt};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let root = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("ds-projection-{}", std::process::id()));
    let keys = root.join("keys");
    let db = root.join("catalog");
    for d in [&root, &keys, &db] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let journal_probe = root.join("synthetic-journal-mode-probe");
    {
        let probe = rusqlite::Connection::open(&journal_probe).unwrap();
        assert_eq!(
            probe
                .query_row("SELECT sqlite_compileoption_used('OMIT_WAL')", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            1
        );
        let mode: String = probe
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
        assert!(!root.join("synthetic-journal-mode-probe-wal").exists());
    }
    fs::remove_file(journal_probe).unwrap();
    init_key(&guard, &keys).unwrap();
    let mut store = Db::local(&guard, &db, &keys, DOMAIN, true).unwrap();
    formats::exercise(
        &mut store,
        [&RunId::parse("60").unwrap(), &RunId::parse("61").unwrap()],
    );
    formats::exercise_tree_window(&mut store);
    formats::exercise_paging(&mut store);
    formats::exercise_comparisons(&mut store);
    identity_comparison::exercise(&mut store);
    reuse::exercise(
        &mut store,
        [&RunId::parse("60").unwrap(), &RunId::parse("61").unwrap()],
    );
    reuse::exercise_paging(&mut store);
    reuse::exercise_recorded(&mut store);
    reuse_review_archive::exercise(&mut store);
    openpgp::exercise(
        &mut store,
        [&RunId::parse("60").unwrap(), &RunId::parse("61").unwrap()],
    );
    openpgp::exercise_paging(&mut store);
    openpgp_workload_archive::exercise(&mut store);
    move_review_archive::exercise(&mut store);
    ssh::exercise(&mut store);
    x509::exercise(&mut store);
    kubernetes::exercise(&mut store);
    kubernetes::exercise_concurrent(|run, [a, b]| {
        let mut first = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let mut second = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let outcomes = projection::concurrent(
            || first.put_kubernetes(run, a),
            || second.put_kubernetes(run, b),
        );
        let accepted = outcomes.map(|result| match result {
            Ok(()) => true,
            Err(StorageError::Conflict) => false,
            other => panic!("unexpected concurrent Kubernetes report result: {other:?}"),
        });
        let reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        (accepted, reader.read_kubernetes(run).unwrap().unwrap())
    });
    kubernetes::exercise_comparisons(&mut store);
    kubernetes::exercise_concurrent_comparisons(|run, [a, b]| {
        let mut first = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let mut second = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let outcomes = projection::concurrent(
            || first.put_kubernetes_comparison(run, a),
            || second.put_kubernetes_comparison(run, b),
        );
        let accepted = outcomes.map(|result| match result {
            Ok(()) => true,
            Err(StorageError::Conflict) => false,
            other => panic!("unexpected concurrent Kubernetes comparison result: {other:?}"),
        });
        let reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        (
            accepted,
            reader.read_kubernetes_comparison(run).unwrap().unwrap(),
        )
    });
    let [authorized, public] = ssh::records();
    for (id, second) in [("62", &authorized), ("63", &public)] {
        let run = RunId::parse(id).unwrap();
        let mut a = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let mut b = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let outcomes =
            projection::concurrent(|| a.put_ssh(&run, &authorized), || b.put_ssh(&run, second));
        let winner = match (outcomes, id) {
            ([Ok(()), Ok(())], "62") | ([Ok(()), Err(StorageError::Conflict)], "63") => &authorized,
            ([Err(StorageError::Conflict), Ok(())], "63") => &public,
            results => panic!("unexpected SSH retry results: {results:?}"),
        };
        let mut reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        assert_eq!(reader.read_ssh(&run).unwrap().as_ref(), Some(winner));
    }
    let [tree, single] = formats::records();
    for (id, second) in [("62", &tree), ("63", &single)] {
        let run = RunId::parse(id).unwrap();
        let mut a = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let mut b = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let [first_result, second_result] =
            projection::concurrent(|| a.put_format(&run, &tree), || b.put_format(&run, second));
        let winner = match (first_result, second_result, id) {
            (Ok(()), Ok(()), "62") | (Ok(()), Err(StorageError::Conflict), "63") => &tree,
            (Err(StorageError::Conflict), Ok(()), "63") => &single,
            results => panic!("unexpected format retry results: {results:?}"),
        };
        let mut reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        assert_eq!(reader.read_format(&run).unwrap().as_ref(), Some(winner));
    }
    let [matched, paired] = reuse::records();
    for (id, second) in [("62", &matched), ("63", &paired)] {
        let run = RunId::parse(id).unwrap();
        let mut a = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let mut b = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let [first_result, second_result] =
            projection::concurrent(|| a.put_reuse(&run, &matched), || b.put_reuse(&run, second));
        let winner = match (first_result, second_result, id) {
            (Ok(()), Ok(()), "62") | (Ok(()), Err(StorageError::Conflict), "63") => &matched,
            (Err(StorageError::Conflict), Ok(()), "63") => &paired,
            results => panic!("unexpected reuse retry results: {results:?}"),
        };
        let mut reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        assert_eq!(reader.read_reuse(&run).unwrap().as_ref(), Some(winner));
    }
    store.verify().unwrap();
    drop(store);
    let [keybox, binary] = openpgp::records();
    for (id, second) in [("62", &keybox), ("63", &binary)] {
        let run = RunId::parse(id).unwrap();
        let mut a = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let mut b = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let [first_result, second_result] = projection::concurrent(
            || a.put_openpgp(&run, &keybox),
            || b.put_openpgp(&run, second),
        );
        let winner = match (first_result, second_result, id) {
            (Ok(()), Ok(()), "62") | (Ok(()), Err(StorageError::Conflict), "63") => &keybox,
            (Err(StorageError::Conflict), Ok(()), "63") => &binary,
            results => panic!("unexpected OpenPGP retry results: {results:?}"),
        };
        let mut reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        assert_eq!(reader.read_openpgp(&run).unwrap().as_ref(), Some(winner));
    }
    projection::exercise(|run, report, graph, _| {
        let mut writer = Db::local(&guard, &db, &keys, DOMAIN, true).unwrap();
        writer
            .record_scan(run, graph, report, &["/synthetic".into()], true)
            .unwrap();
        drop(writer);
        let mut reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        (
            reader.coverage(run).unwrap().unwrap(),
            reader.read_snapshot(run).unwrap().unwrap(),
        )
    });
    projection::exercise_concurrent(|run, [a, b]| {
        // Open both writers before either transaction creates a journal.
        let mut first = Db::local(&guard, &db, &keys, DOMAIN, true).unwrap();
        let mut second = Db::local(&guard, &db, &keys, DOMAIN, true).unwrap();
        let scope = ["/synthetic".into()];
        let outcomes = projection::concurrent(
            || first.record_scan(run, &a.graph, &a.report, &scope, true),
            || second.record_scan(run, &b.graph, &b.report, &scope, true),
        );
        let accepted = outcomes.map(|result| match result {
            Ok(()) => true,
            Err(StorageError::Conflict) => false,
            other => panic!("unexpected concurrent SQLCipher result: {other:?}"),
        });
        let mut reader = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
        (
            accepted,
            reader.coverage(run).unwrap().unwrap(),
            reader.read_snapshot(run).unwrap().unwrap(),
        )
    });
    let expected = ScanLineage::decode(lineage::FIXTURE).unwrap();
    let report = ScanReport {
        profile_registry_version: expected.scan().summary().profile_registry_version,
        visited: 2,
        regular_file_visits: 2,
        candidates: [
            (
                b"/synthetic/.env".as_slice(),
                "dotenv",
                CandidateKind::ConfigurationCandidate,
            ),
            (
                b"/synthetic/key.pub".as_slice(),
                "ssh-public",
                CandidateKind::PublicKeyCandidate,
            ),
        ]
        .into_iter()
        .map(|(path, profile_id, kind)| Candidate {
            path_hex: ds_domain::path_hex(path),
            profile_id: profile_id.into(),
            kind,
            evidence: Evidence::FilenameOnly,
            size_bytes: 0,
        })
        .collect(),
        ..Default::default()
    };
    let graph = expected.scan().graph().unwrap();
    let scope = ["/synthetic".into()];
    let attach = RunId::parse("36").unwrap();
    let mut writer = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
    writer
        .record_scan(&attach, &graph, &report, &scope, true)
        .unwrap();
    let before = lineage::capture_prefix(&mut writer, &attach, None);
    lineage::exercise(&mut writer, &attach, &expected);
    let attached = lineage::exercise_capture(&mut writer, &attach, &expected, &before);
    lineage::exercise_write_with_receipt(&mut writer, &attach, &expected, 1);
    identity_journal::exercise(&mut writer);
    identity_journal::exercise_references(&writer);
    identity_journal::exercise_format_evidence(&mut writer);

    let competing = lineage::competing(&expected);
    use ds_domain::scan_lineage::capture::Writer as _;
    for (number, proposal, sequence) in [(37, &expected, 2), (38, &competing, 3)] {
        let run = RunId::parse(&number.to_string()).unwrap();
        writer
            .record_scan(&run, &graph, &report, &scope, true)
            .unwrap();
        let mut first = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let mut second = Db::edit_existing(&guard, &db, &keys, DOMAIN).unwrap();
        let outcomes = projection::concurrent(
            || first.put_lineage_with_receipt(&run, &expected),
            || second.put_lineage_with_receipt(&run, proposal),
        );
        let winner = match outcomes {
            [Ok(a), Ok(b)] if &expected == proposal && a == sequence && b == sequence => &expected,
            [Ok(a), Err(StorageError::Conflict)] if &expected != proposal && a == sequence => {
                &expected
            }
            [Err(StorageError::Conflict), Ok(b)] if &expected != proposal && b == sequence => {
                proposal
            }
            other => panic!("unexpected concurrent SQLCipher lineage result: {other:?}"),
        };
        assert_eq!(&writer.read_lineage(&run).unwrap().unwrap(), winner);
        lineage::exercise_write_with_receipt(&mut writer, &run, winner, sequence);
    }
    for fixture in identity_journal::capture_comparison_fixtures() {
        let run = RunId::parse(&fixture.run.to_string()).unwrap();
        assert_eq!(fixture.snapshot.summary().unique_candidates, 112);
        writer
            .record_scan(&run, &fixture.graph, &fixture.report, &scope, true)
            .unwrap();
    }
    identity_journal::exercise_capture_comparison(&mut writer, Some(true));
    identity_journal::exercise_asset_history(&mut writer);
    identity_journal::exercise_asset_timeline(&mut writer);
    {
        use ds_domain::identity_lineage::snapshot::comparison::storage::{Store, StoredComparison};
        use ds_storage::graph::identities::WorkloadReferences;
        let query = identity_journal::seed_comparison_decisions(&mut writer);
        let snapshot = {
            let reader = writer
                .identity_views(query.asset, query.through, WorkloadReferences::Omit)
                .unwrap();
            let pair = ds_domain::identity_lineage::journal::ComparisonQuery {
                with_membership_decisions: false,
                ..query
            }
            .compare(|query| reader.snapshot(&query.effective_at(), query.after))
            .unwrap()
            .unwrap();
            reader.bind_comparison_decisions(pair).unwrap()
        };
        identity_journal::assert_comparison_decisions(&snapshot);
        let bytes = serde_json::to_vec(&snapshot).unwrap();
        let run = RunId::parse("decision-comparison").unwrap();
        let archive = StoredComparison::decode(&bytes).unwrap();
        writer.put_identity_comparison(&run, &archive).unwrap();
        assert_eq!(
            writer
                .read_identity_comparison(&run)
                .unwrap()
                .unwrap()
                .encode()
                .unwrap(),
            bytes
        );
        let forged =
            StoredComparison::decode(&identity_journal::forge_comparison_decision(&bytes)).unwrap();
        assert!(writer
            .put_identity_comparison(&RunId::parse("forged-decision").unwrap(), &forged)
            .is_err());
    }
    assert!(
        lineage::capture_prefix(&mut writer, &attach, None)
            .source()
            .references_through
            > 1
    );
    assert_eq!(
        lineage::capture_prefix(&mut writer, &attach, Some(1)),
        attached
    );
    assert_eq!(
        lineage::capture_prefix(&mut writer, &attach, Some(0)),
        before
    );
    drop(writer);
    let store = Db::local(&guard, &db, &keys, DOMAIN, false).unwrap();
    store.verify().unwrap();
    assert_eq!(store.history(0).unwrap().len(), 11);
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
