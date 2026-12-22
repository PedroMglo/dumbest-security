//! Preserve the comparison with the four exact file positions approved for it.
use super::super::reuse::check_capture_file_pair;
use super::{
    pair_sizes_fit, recorded_source, recorded_source_run, OccurrenceFileInput, SqliteGraphCatalog,
};
use crate::{
    graph::local::{version, GNUPG_OWNERTRUST_COMPARISON_VERSION},
    StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    openpgp::gnupg::ownertrust::{
        comparison::{
            archive::{Page, Summary, PAGE_SIZE},
            transfer::Source,
            Comparison, MAX_BYTES,
        },
        RecordedSources,
    },
    snapshot::DOMAIN,
    RunId,
};
use ds_isolation::FileVersion;
use rusqlite::{params, Connection, Row, Transaction, TransactionBehavior};

const COLUMNS: &str = "CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
    CASE WHEN length(earlier_snapshot_id) BETWEEN 1 AND 64 THEN earlier_snapshot_id END,
    earlier_keyring_ordinal, earlier_export_ordinal,
    CASE WHEN length(later_snapshot_id) BETWEEN 1 AND 64 THEN later_snapshot_id END,
    later_keyring_ordinal, later_export_ordinal,
    CASE WHEN length(comparison) BETWEEN 1 AND ?1 THEN comparison END";

type Selection<'a> = [(&'a RunId, &'a [OccurrenceFileInput<'a>; 2]); 2];

fn checked_binding(
    db: &Connection,
    row: &Row<'_>,
    column: usize,
    source: &RecordedSources,
) -> Result<RunId, StorageError> {
    let scan = row
        .get_ref(column)
        .map_err(|_| Corrupt)?
        .as_str()
        .map_err(|_| Corrupt)?;
    let positions = [
        row.get(column + 1).map_err(|_| Corrupt)?,
        row.get(column + 2).map_err(|_| Corrupt)?,
    ];
    if source.ordinals() != positions {
        return Err(Corrupt);
    }
    let run =
        recorded_source_run(db, &source.capture, positions.into_iter()).map_err(|_| Corrupt)?;
    (run.as_str() == scan).then_some(run).ok_or(Corrupt)
}

fn decode_archive(
    db: &Connection,
    row: &Row<'_>,
) -> Result<(RunId, Comparison, [RunId; 2]), StorageError> {
    let id = row
        .get_ref(0)
        .map_err(|_| Corrupt)?
        .as_str()
        .map_err(|_| Corrupt)?;
    let id = RunId::parse(id).ok_or(Corrupt)?;
    let bytes = row
        .get_ref(7)
        .map_err(|_| Corrupt)?
        .as_blob()
        .map_err(|_| Corrupt)?;
    let comparison = Comparison::decode(bytes).ok_or(Corrupt)?;
    let [earlier, later] = comparison.recorded_sources().ok_or(Corrupt)?;
    let runs = [
        checked_binding(db, row, 1, earlier)?,
        checked_binding(db, row, 4, later)?,
    ];
    (comparison.encode().ok_or(Corrupt)? == bytes)
        .then_some((id, comparison, runs))
        .ok_or(Corrupt)
}

fn read_archive(
    db: &Connection,
    archive: &RunId,
) -> Result<Option<(Comparison, [RunId; 2])>, StorageError> {
    let sql = format!("SELECT {COLUMNS} FROM gnupg_ownertrust_comparisons WHERE run_id=?2");
    let mut statement = db.prepare(&sql).map_err(|_| Corrupt)?;
    let mut rows = statement
        .query(params![MAX_BYTES, archive.as_str()])
        .map_err(|_| Corrupt)?;
    rows.next()
        .map_err(|_| Corrupt)?
        .map(|row| decode_archive(db, row).map(|(_, comparison, runs)| (comparison, runs)))
        .transpose()
}

fn store_archive(
    db: &Connection,
    archive: &RunId,
    scans: [&RunId; 2],
    comparison: &Comparison,
) -> Result<(), StorageError> {
    if let Some((saved, runs)) = read_archive(db, archive)? {
        return (&saved == comparison && runs.each_ref() == scans)
            .then_some(())
            .ok_or(Conflict);
    }
    let [earlier, later] = comparison.recorded_sources().ok_or(InvalidRecord)?;
    let [earlier_keyring, earlier_export] = earlier.ordinals();
    let [later_keyring, later_export] = later.ordinals();
    db.execute(
        "INSERT INTO gnupg_ownertrust_comparisons (
            run_id, earlier_snapshot_id, earlier_keyring_ordinal, earlier_export_ordinal,
            later_snapshot_id, later_keyring_ordinal, later_export_ordinal, comparison
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            archive.as_str(),
            scans[0].as_str(),
            earlier_keyring,
            earlier_export,
            scans[1].as_str(),
            later_keyring,
            later_export,
            comparison.encode().ok_or(InvalidRecord)?
        ],
    )
    .map_err(|_| Unavailable)?;
    Ok(())
}

impl SqliteGraphCatalog {
    pub(super) fn require_gnupg_ownertrust_comparison_archive(&self) -> Result<(), StorageError> {
        if self.persistent
            && self.domain == DOMAIN
            && version(&self.connection)? >= GNUPG_OWNERTRUST_COMPARISON_VERSION
        {
            Ok(())
        } else {
            Err(InvalidRecord)
        }
    }

    pub fn record_gnupg_ownertrust_comparison(
        &mut self,
        archive: &RunId,
        selection: Selection<'_>,
        files: &[&FileVersion; 4],
        comparison: Comparison,
    ) -> Result<Comparison, StorageError> {
        self.require_gnupg_ownertrust_comparison_archive()?;
        let [earlier_at, later_at, _] = comparison.dates().ok_or(InvalidRecord)?;
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let [earlier, later] = check_capture_file_pair(
            &tx,
            selection.map(|(run, inputs)| (run, inputs.as_slice())),
            files,
            [earlier_at, later_at],
            pair_sizes_fit,
        )?;
        let comparison = comparison
            .with_recorded_sources([recorded_source(earlier)?, recorded_source(later)?])
            .ok_or(InvalidRecord)?;
        store_archive(&tx, archive, selection.map(|(run, _)| run), &comparison)?;
        tx.commit().map_err(|_| Unavailable)?;
        Ok(comparison)
    }

    pub fn read_gnupg_ownertrust_comparison(
        &self,
        archive: &RunId,
    ) -> Result<Option<Comparison>, StorageError> {
        if self.domain != DOMAIN || version(&self.connection)? < GNUPG_OWNERTRUST_COMPARISON_VERSION
        {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        Ok(read_archive(&tx, archive)?.map(|(comparison, _)| comparison))
    }

    pub fn list_gnupg_ownertrust_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<Page, StorageError> {
        let mut window = Vec::new();
        if self.domain == DOMAIN
            && version(&self.connection)? >= GNUPG_OWNERTRUST_COMPARISON_VERSION
        {
            let tx = self
                .connection
                .unchecked_transaction()
                .map_err(|_| Corrupt)?;
            let sql = format!("SELECT {COLUMNS} FROM gnupg_ownertrust_comparisons WHERE run_id>?2 ORDER BY run_id LIMIT ?3");
            let mut statement = tx.prepare(&sql).map_err(|_| Corrupt)?;
            let mut last = after.map_or("", RunId::as_str).to_owned();
            let mut rows = statement
                .query(params![MAX_BYTES, last, PAGE_SIZE + 1])
                .map_err(|_| Corrupt)?;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                let (id, comparison, _) = decode_archive(&tx, row)?;
                if id.as_str() <= last.as_str() {
                    return Err(Corrupt);
                }
                window.push(Summary::new(&id, &comparison).ok_or(Corrupt)?);
                last = id.as_str().into();
            }
        }
        Page::from_window(window).ok_or(Corrupt)
    }

    pub fn export_gnupg_ownertrust_comparison_source(
        &self,
        archive: &RunId,
        scan_numbers: [u32; 2],
    ) -> Result<Source, StorageError> {
        self.require_gnupg_ownertrust_comparison_archive()?;
        if scan_numbers.contains(&0) || scan_numbers[0] == scan_numbers[1] {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (comparison, [earlier, later]) = read_archive(&tx, archive)?.ok_or(InvalidRecord)?;
        let scans = [
            self.snapshot_record(&earlier)?.ok_or(Corrupt)?,
            self.snapshot_record(&later)?.ok_or(Corrupt)?,
        ];
        Source::new(scan_numbers, scans, comparison).ok_or(Corrupt)
    }

    pub(in crate::graph) fn verify_gnupg_ownertrust_comparisons(
        &self,
        db: &Connection,
    ) -> Result<(), StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM gnupg_ownertrust_comparisons ORDER BY run_id");
        let mut statement = db.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = statement.query([MAX_BYTES]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            decode_archive(db, row)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{catalog, raw_review, tracked_scan};
    use super::*;
    use ds_domain::openpgp::gnupg::ownertrust::Level;

    #[test]
    fn archive_pins_both_captures_and_all_four_positions() {
        let mut db = catalog();
        let run = |value| RunId::parse(value).unwrap();
        let earlier = run("earlier");
        let later = run("later");
        let equivalent = run("equivalent-later");
        let earlier_at = "2026-03-01T00:00:00Z";
        let later_at = "2026-03-02T00:00:00Z";
        let captures = [
            tracked_scan(&mut db, &earlier, earlier_at),
            tracked_scan(&mut db, &later, later_at),
            tracked_scan(&mut db, &equivalent, later_at),
        ];
        let archive = run("ownertrust-comparison");
        db.connection
            .execute_batch("DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings; DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; DROP TABLE apache_tls_certificate_comparisons; DROP TABLE partition_capture_plans; DROP TABLE postgres_client_certificate_comparisons; DROP TABLE cargo_registry_workload_comparisons; DROP TABLE gradle_workload_comparisons; DROP TABLE gnupg_ownertrust_comparisons; PRAGMA user_version=39")
            .unwrap();
        assert_eq!(db.read_gnupg_ownertrust_comparison(&archive).unwrap(), None);
        let page = |db: &SqliteGraphCatalog, after: Option<&RunId>| {
            serde_json::to_value(db.list_gnupg_ownertrust_comparisons(after).unwrap()).unwrap()
        };
        assert_eq!(
            page(&db, None),
            serde_json::json!({"schema_version":1,"runs":[],"next_after":null})
        );
        assert_eq!(
            db.require_gnupg_ownertrust_comparison_archive(),
            Err(InvalidRecord)
        );
        let migration = db.connection.transaction().unwrap();
        crate::graph::local::upgrade(&migration).unwrap();
        migration.commit().unwrap();
        db.require_gnupg_ownertrust_comparison_archive().unwrap();
        let recorded = |later_capture: usize, later_export| {
            Comparison::new(
                raw_review(earlier_at, Level::Ultimate, true),
                raw_review(later_at, Level::Full, false),
                later_at,
                vec![[0, 0]],
            )
            .unwrap()
            .with_recorded_sources([
                RecordedSources {
                    capture: captures[0].clone(),
                    keyring_ordinal: 0,
                    export_ordinal: 1,
                },
                RecordedSources {
                    capture: captures[later_capture].clone(),
                    keyring_ordinal: 0,
                    export_ordinal: later_export,
                },
            ])
            .unwrap()
        };
        let scans = [&earlier, &later];
        let original = recorded(1, 1);
        let tx = db.connection.transaction().unwrap();
        assert_eq!(
            store_archive(&tx, &archive, scans, &recorded(1, 2)),
            Err(Unavailable)
        );
        assert!(read_archive(&tx, &archive).unwrap().is_none());
        store_archive(&tx, &archive, scans, &original).unwrap();
        store_archive(&tx, &archive, scans, &original).unwrap();
        assert_eq!(
            store_archive(&tx, &archive, [&earlier, &equivalent], &recorded(2, 1)),
            Err(Conflict)
        );
        for id in ["z", "a", "2", "B", "10"] {
            store_archive(&tx, &run(id), scans, &original).unwrap();
        }
        tx.commit().unwrap();
        let first = page(&db, None);
        let ids = |page: &serde_json::Value| {
            serde_json::Value::Array(
                page["runs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["run"].clone())
                    .collect(),
            )
        };
        assert_eq!(ids(&first), serde_json::json!(["10", "2", "B", "a"]));
        assert_eq!(first["runs"][0]["earlier_capture"], 1);
        assert_eq!(first["runs"][0]["later_capture"], 2);
        assert_eq!(first["runs"][0]["changed"], 1);
        assert_eq!(first["next_after"], "a");
        let second = page(&db, Some(&run("a")));
        assert_eq!(
            ids(&second),
            serde_json::json!(["ownertrust-comparison", "z"])
        );
        assert!(second["next_after"].is_null());
        assert_eq!(page(&db, Some(&run("z")))["runs"], serde_json::json!([]));
        let reopened = db
            .read_gnupg_ownertrust_comparison(&archive)
            .unwrap()
            .unwrap();
        assert_eq!(reopened, original);
        let export = db
            .export_gnupg_ownertrust_comparison_source(&archive, [71, 72])
            .unwrap();
        let replayed = Source::decode(&export.encode().unwrap()).unwrap();
        let [first, second] = replayed.scans();
        assert_eq!(first, (71, &db.snapshot_record(&earlier).unwrap().unwrap()));
        assert_eq!(second, (72, &db.snapshot_record(&later).unwrap().unwrap()));
        assert_eq!(replayed.comparison(), &original);
        assert!(matches!(
            db.export_gnupg_ownertrust_comparison_source(&archive, [71, 71]),
            Err(InvalidRecord)
        ));
        assert!(reopened
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .any(|edge| { edge.from_id == "later.ownertrust.000" && edge.to_id == "occ.2.00001" }));
        db.verify().unwrap();
        for sql in [
            "INSERT OR REPLACE INTO gnupg_ownertrust_comparisons SELECT * FROM gnupg_ownertrust_comparisons",
            "UPDATE gnupg_ownertrust_comparisons SET later_snapshot_id='equivalent-later'",
            "DELETE FROM gnupg_ownertrust_comparisons",
        ] {
            assert!(db.connection.execute(sql, []).is_err());
        }
        db.connection
            .execute_batch(
                "DROP TRIGGER gnupg_ownertrust_comparison_no_update;
             UPDATE gnupg_ownertrust_comparisons SET later_snapshot_id='equivalent-later'
             WHERE run_id='ownertrust-comparison';",
            )
            .unwrap();
        assert_eq!(db.read_gnupg_ownertrust_comparison(&archive), Err(Corrupt));
        assert!(matches!(
            db.list_gnupg_ownertrust_comparisons(None),
            Err(Corrupt)
        ));
        assert_eq!(ids(&page(&db, Some(&archive))), serde_json::json!(["z"]));
        assert!(matches!(
            db.export_gnupg_ownertrust_comparison_source(&archive, [71, 72]),
            Err(Corrupt)
        ));
        assert_eq!(db.verify(), Err(Corrupt));
        db.connection
            .execute_batch(
                "UPDATE gnupg_ownertrust_comparisons
             SET later_snapshot_id='later', earlier_keyring_ordinal=1, earlier_export_ordinal=0
             WHERE run_id='ownertrust-comparison';",
            )
            .unwrap();
        assert_eq!(db.read_gnupg_ownertrust_comparison(&archive), Err(Corrupt));
        assert_eq!(db.verify(), Err(Corrupt));
    }
}
