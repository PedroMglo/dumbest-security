//! Archive ownertrust from two version-checked files in one local scan.
mod comparisons;

use super::{
    nanos,
    reuse::{check_capture_files, OccurrenceFileInput},
    review::recorded_source_run,
    version, SqliteGraphCatalog,
};
use crate::{
    graph::local::GNUPG_OWNERTRUST_VERSION,
    StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    openpgp::{
        gnupg::ownertrust::{
            transfer::Source, RecordedSources, Review, MAX_BYTES, MAX_EXPORT_BYTES,
        },
        MAX_INPUT_BYTES,
    },
    snapshot::DOMAIN,
    RunId,
};
use ds_isolation::FileVersion;
use rusqlite::{params, Connection, Row, Transaction, TransactionBehavior};

const COLUMNS: &str = "CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
    CASE WHEN length(snapshot_id) BETWEEN 1 AND 64 THEN snapshot_id END,
    keyring_ordinal, export_ordinal,
    CASE WHEN length(review) BETWEEN 1 AND ?1 THEN review END";

fn sources(
    db: &Connection,
    scan: &RunId,
    inputs: &[OccurrenceFileInput<'_>; 2],
    files: &[FileVersion; 2],
    at: &str,
) -> Result<RecordedSources, StorageError> {
    if !sizes_fit([&files[0], &files[1]]) {
        return Err(InvalidRecord);
    }
    recorded_source(check_capture_files(
        db,
        scan,
        inputs,
        files.iter(),
        nanos(at)?,
    )?)
}

fn sizes_fit([keyring, export]: [&FileVersion; 2]) -> bool {
    (1..=MAX_INPUT_BYTES as u64).contains(&keyring.size())
        && (1..=MAX_EXPORT_BYTES as u64).contains(&export.size())
}

fn pair_sizes_fit(files: &[&FileVersion]) -> bool {
    match files {
        [keyring, export] => sizes_fit([*keyring, *export]),
        _ => false,
    }
}

fn recorded_source(
    (capture, ordinals): (ds_domain::file_objects::history::Capture, Vec<u32>),
) -> Result<RecordedSources, StorageError> {
    let [keyring_ordinal, export_ordinal] = ordinals.try_into().map_err(|_| InvalidRecord)?;
    Ok(RecordedSources {
        capture,
        keyring_ordinal,
        export_ordinal,
    })
}

fn decode_review(db: &Connection, row: &Row<'_>) -> Result<(Review, RunId), StorageError> {
    let column = |index| row.get_ref(index).map_err(|_| Corrupt);
    let archive_id = column(0)?.as_str().map_err(|_| Corrupt)?;
    RunId::parse(archive_id).ok_or(Corrupt)?;
    let scan = column(1)?.as_str().map_err(|_| Corrupt)?;
    let ordinals = [
        row.get(2).map_err(|_| Corrupt)?,
        row.get(3).map_err(|_| Corrupt)?,
    ];
    let bytes = column(4)?.as_blob().map_err(|_| Corrupt)?;
    let review = Review::decode(bytes).ok_or(Corrupt)?;
    let sources = review.recorded_sources().ok_or(Corrupt)?;
    let run =
        recorded_source_run(db, &sources.capture, ordinals.into_iter()).map_err(|_| Corrupt)?;
    if sources.ordinals() != ordinals
        || run.as_str() != scan
        || review.encode().ok_or(Corrupt)? != bytes
    {
        return Err(Corrupt);
    }
    Ok((review, run))
}

fn read_review(db: &Connection, archive: &RunId) -> Result<Option<(Review, RunId)>, StorageError> {
    let sql = format!("SELECT {COLUMNS} FROM gnupg_ownertrust_reviews WHERE run_id=?2");
    let mut statement = db.prepare(&sql).map_err(|_| Corrupt)?;
    let mut rows = statement
        .query(params![MAX_BYTES, archive.as_str()])
        .map_err(|_| Corrupt)?;
    rows.next()
        .map_err(|_| Corrupt)?
        .map(|row| decode_review(db, row))
        .transpose()
}

impl SqliteGraphCatalog {
    pub fn check_occurrence_gnupg_ownertrust_pair(
        &self,
        selection: [(&RunId, &[OccurrenceFileInput<'_>; 2]); 2],
        files: &[&FileVersion; 4],
        observed_at: [&str; 2],
        require_archive: bool,
    ) -> Result<[RecordedSources; 2], StorageError> {
        if require_archive {
            self.require_gnupg_ownertrust_comparison_archive()?;
        }
        let [earlier, later] = self.check_occurrence_file_pair(
            selection.map(|(run, inputs)| (run, inputs.as_slice())),
            files,
            observed_at,
            pair_sizes_fit,
        )?;
        Ok([recorded_source(earlier)?, recorded_source(later)?])
    }

    fn check_ownertrust_catalog(&self) -> Result<(), StorageError> {
        if self.persistent
            && self.domain == DOMAIN
            && version(&self.connection)? >= GNUPG_OWNERTRUST_VERSION
        {
            Ok(())
        } else {
            Err(InvalidRecord)
        }
    }

    pub fn approve_gnupg_ownertrust(
        &self,
        scan: &RunId,
        inputs: &[OccurrenceFileInput<'_>; 2],
        files: &[FileVersion; 2],
        at: &str,
    ) -> Result<(), StorageError> {
        self.check_ownertrust_catalog()?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        sources(&tx, scan, inputs, files, at)?;
        Ok(())
    }

    pub fn record_gnupg_ownertrust(
        &mut self,
        archive: &RunId,
        scan: &RunId,
        inputs: &[OccurrenceFileInput<'_>; 2],
        files: &[FileVersion; 2],
        review: Review,
    ) -> Result<Review, StorageError> {
        self.check_ownertrust_catalog()?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let origins = sources(
            &tx,
            scan,
            inputs,
            files,
            review.observed_at().ok_or(InvalidRecord)?,
        )?;
        let review = review.with_recorded_sources(origins).ok_or(InvalidRecord)?;
        store_review(&tx, archive, scan, &review)?;
        tx.commit().map_err(|_| Unavailable)?;
        Ok(review)
    }

    pub fn read_gnupg_ownertrust(&self, archive: &RunId) -> Result<Option<Review>, StorageError> {
        if self.domain != DOMAIN || version(&self.connection)? < GNUPG_OWNERTRUST_VERSION {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        Ok(read_review(&tx, archive)?.map(|(review, _)| review))
    }

    pub fn export_gnupg_ownertrust_source(
        &self,
        archive: &RunId,
        scan_number: u32,
    ) -> Result<Source, StorageError> {
        self.check_ownertrust_catalog()?;
        if scan_number == 0 {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (review, run) = read_review(&tx, archive)?.ok_or(InvalidRecord)?;
        let scan = self.snapshot_record(&run)?.ok_or(Corrupt)?;
        Source::new(scan_number, scan, review).ok_or(Corrupt)
    }

    pub(in crate::graph) fn verify_gnupg_ownertrust(
        &self,
        db: &Connection,
    ) -> Result<(), StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM gnupg_ownertrust_reviews ORDER BY run_id");
        let mut statement = db.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = statement.query([MAX_BYTES]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            decode_review(db, row)?;
        }
        Ok(())
    }
}

fn store_review(
    db: &Connection,
    archive: &RunId,
    scan: &RunId,
    review: &Review,
) -> Result<(), StorageError> {
    if let Some((saved, saved_scan)) = read_review(db, archive)? {
        return (&saved == review && &saved_scan == scan)
            .then_some(())
            .ok_or(Conflict);
    }
    let [keyring, export] = review.recorded_sources().ok_or(InvalidRecord)?.ordinals();
    db.execute(
        "INSERT INTO gnupg_ownertrust_reviews(run_id,snapshot_id,keyring_ordinal,export_ordinal,review)
         VALUES (?1,?2,?3,?4,?5)",
        params![archive.as_str(), scan.as_str(), keyring, export, review.encode().ok_or(InvalidRecord)?],
    ).map_err(|_| Unavailable)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        file_objects::{history::Capture, FileObject, FileObjectCapture},
        graph::ValidationMode,
        openpgp::{
            gnupg::ownertrust::{Assignment, Coverage, Level},
            OpenPgpSnapshot,
        },
        path_hex, Candidate, CandidateKind, Evidence, ScanReport,
    };

    pub(super) fn catalog() -> SqliteGraphCatalog {
        let mut db = SqliteGraphCatalog::in_memory(DOMAIN, ValidationMode::Catalog).unwrap();
        db.bind_test_domain();
        db.connection
            .execute_batch(concat!(
                include_str!("../../../../../../../../migrations/sqlite/0004_history.sql"),
                "INSERT INTO local_identity VALUES (1,randomblob(32)); PRAGMA user_version=2;"
            ))
            .unwrap();
        let migration = db.connection.transaction().unwrap();
        crate::graph::local::upgrade(&migration).unwrap();
        migration.commit().unwrap();
        db.persistent = true;
        db
    }

    pub(super) fn tracked_scan(db: &mut SqliteGraphCatalog, scan: &RunId, at: &str) -> Capture {
        let report = ScanReport {
            visited: 3,
            regular_file_visits: 3,
            candidates: [
                "/synthetic/a.env",
                "/synthetic/b.env",
                "/synthetic/untracked.env",
            ]
            .into_iter()
            .map(|path| Candidate {
                path_hex: path_hex(path.as_bytes()),
                kind: CandidateKind::ConfigurationCandidate,
                profile_id: "dotenv".into(),
                evidence: Evidence::FilenameOnly,
                size_bytes: 32,
            })
            .collect(),
            ..Default::default()
        };
        let graph = ds_discovery::projection::snapshot(&report, DOMAIN, at, at).unwrap();
        let tracked = |inode| {
            Some(FileObject {
                mount: 10,
                device: 12,
                inode,
                born_seconds: 1_700_000_000,
                born_nanos: 0,
                modified: Some((1_700_000_000, 0)),
                changed: Some((1_700_000_000, 0)),
            })
        };
        let objects = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: vec![tracked(14), tracked(15), None],
        };
        db.record_scan_with_file_objects(
            scan,
            &graph,
            &report,
            &["/synthetic".into()],
            true,
            Some(&objects),
        )
        .unwrap();
        super::super::review::capture(&db.connection, scan)
            .unwrap()
            .0
    }

    pub(super) fn raw_review(observed_at: &str, level: Level, disabled: bool) -> Review {
        let inventory = include_str!("../../../../../../../../fixtures/openpgp-snapshot-v1.json")
            .replace("2026-03-01T00:00:00Z", observed_at);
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
    }

    #[test]
    fn archive_reopens_only_with_the_original_pair_of_tracked_positions() {
        let mut db = catalog();
        let scan = RunId::parse("tracked-ownertrust").unwrap();
        let capture = tracked_scan(&mut db, &scan, "2026-02-28T00:00:00Z");
        let saved_scan = db.snapshot_record(&scan).unwrap().unwrap();
        let review = |level, export_ordinal| {
            raw_review("2026-03-01T00:00:00Z", level, true)
                .with_recorded_sources(RecordedSources {
                    capture: capture.clone(),
                    keyring_ordinal: 0,
                    export_ordinal,
                })
                .unwrap()
        };
        let archive = RunId::parse("trust-review").unwrap();
        db.connection
            .execute_batch("DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings; DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; DROP TABLE apache_tls_certificate_comparisons; DROP TABLE partition_capture_plans; DROP TABLE postgres_client_certificate_comparisons; DROP TABLE cargo_registry_workload_comparisons; DROP TABLE gradle_workload_comparisons; DROP TABLE gnupg_ownertrust_comparisons; DROP TABLE gnupg_ownertrust_reviews; PRAGMA user_version=38")
            .unwrap();
        assert_eq!(db.read_gnupg_ownertrust(&archive).unwrap(), None);
        let migration = db.connection.transaction().unwrap();
        crate::graph::local::upgrade(&migration).unwrap();
        migration.commit().unwrap();

        let original = review(Level::Ultimate, 1);
        assert_eq!(
            store_review(&db.connection, &archive, &scan, &review(Level::Ultimate, 2)),
            Err(Unavailable)
        );
        store_review(&db.connection, &archive, &scan, &original).unwrap();
        store_review(&db.connection, &archive, &scan, &original).unwrap();
        assert_eq!(
            store_review(&db.connection, &archive, &scan, &review(Level::Never, 1)),
            Err(Conflict)
        );
        assert_eq!(
            db.read_gnupg_ownertrust(&archive).unwrap().as_ref(),
            Some(&original)
        );
        let export = db.export_gnupg_ownertrust_source(&archive, 71).unwrap();
        let restored = Source::decode(&export.encode().unwrap()).unwrap();
        assert_eq!(restored.scan_run(), 71);
        assert_eq!(restored.scan(), &saved_scan);
        assert_eq!(restored.review(), &original);
        assert!(matches!(
            db.export_gnupg_ownertrust_source(&archive, 0),
            Err(InvalidRecord)
        ));
        db.verify().unwrap();
        for sql in [
            "INSERT OR REPLACE INTO gnupg_ownertrust_reviews SELECT * FROM gnupg_ownertrust_reviews",
            "UPDATE gnupg_ownertrust_reviews SET export_ordinal=0",
            "DELETE FROM gnupg_ownertrust_reviews",
        ] {
            assert!(db.connection.execute(sql, []).is_err());
        }
        db.connection
            .execute_batch(
                "DROP TRIGGER gnupg_ownertrust_no_update;
             UPDATE gnupg_ownertrust_reviews SET keyring_ordinal=1, export_ordinal=0;",
            )
            .unwrap();
        assert_eq!(db.read_gnupg_ownertrust(&archive), Err(Corrupt));
        assert!(matches!(
            db.export_gnupg_ownertrust_source(&archive, 71),
            Err(Corrupt)
        ));
        assert_eq!(db.verify(), Err(Corrupt));
    }
}
