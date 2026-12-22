//! Read-only suggestions from protected, local filesystem metadata.

mod continuity;
mod history;
pub use history::HistoryOptions;

use super::{history::tag, reconcile::observation, SqliteGraphCatalog};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{
    file_objects::{FileObject, FileObjectCapture},
    snapshot::MAX_PROFILES,
    RunId,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Serialize;

pub(super) const FORMAT_VERSION: i64 = 13;

fn supported(db: &Connection) -> Result<bool, StorageError> {
    let version: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|_| Corrupt)?;
    Ok(version >= FORMAT_VERSION)
}

fn capture_epoch(db: &Connection, run: &RunId) -> Result<Option<[u8; 32]>, StorageError> {
    db.query_row(
        "SELECT epoch_tag FROM file_object_captures WHERE snapshot_id=?1",
        [run.as_str()],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| Corrupt)
}

pub(super) fn same_epoch(
    db: &Connection,
    first: &RunId,
    second: &RunId,
) -> Result<bool, StorageError> {
    let first = capture_epoch(db, first)?;
    Ok(first.is_some() && capture_epoch(db, second)? == first)
}

/// Check one candidate using the captured tags and the original run scopes.
/// Only the boolean result leaves this storage query.
pub(super) fn match_pair(
    db: &Connection,
    first: &RunId,
    first_ordinal: u32,
    second: &RunId,
    second_ordinal: u32,
) -> Result<bool, StorageError> {
    Ok(pair_at_same_location(db, first, first_ordinal, second, second_ordinal)? == Some(false))
}

/// Return the location equality for a unique pair of captured objects in one scope.
pub(super) fn pair_at_same_location(
    db: &Connection,
    first: &RunId,
    first_ordinal: u32,
    second: &RunId,
    second_ordinal: u32,
) -> Result<Option<bool>, StorageError> {
    if !same_epoch(db, first, second)? {
        return Ok(None);
    }
    db.query_row(
        "SELECT l.location_tag=r.location_tag FROM file_object_tags a
            JOIN file_object_tags b ON b.snapshot_id=?3 AND b.ordinal=?4 AND b.object_tag=a.object_tag
            JOIN locations l ON l.snapshot_id=a.snapshot_id AND l.ordinal=a.ordinal
            JOIN locations r ON r.snapshot_id=b.snapshot_id AND r.ordinal=b.ordinal
            JOIN history h ON h.snapshot_id=a.snapshot_id
            JOIN history j ON j.snapshot_id=b.snapshot_id
            WHERE a.snapshot_id=?1 AND a.ordinal=?2
              AND h.domain_id=j.domain_id AND h.scope=j.scope AND h.sequence<j.sequence
              AND NOT EXISTS(SELECT 1 FROM file_object_tags o WHERE o.snapshot_id=a.snapshot_id
                             AND o.object_tag=a.object_tag AND o.ordinal<>a.ordinal)
              AND NOT EXISTS(SELECT 1 FROM file_object_tags o WHERE o.snapshot_id=b.snapshot_id
                             AND o.object_tag=b.object_tag AND o.ordinal<>b.ordinal)",
        params![first.as_str(), first_ordinal, second.as_str(), second_ordinal],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| Corrupt)
}

pub(super) fn object_tag(
    key: &[u8],
    domain: &str,
    epoch: &[u8; 32],
    object: &FileObject,
) -> Result<[u8; 32], StorageError> {
    if object.mount == 0
        || object.born_nanos >= 1_000_000_000
        || (object.born_seconds, object.born_nanos) == (0, 0)
    {
        return Err(InvalidRecord);
    }
    let items: [&[u8]; 6] = [
        epoch,
        &object.mount.to_be_bytes(),
        &object.device.to_be_bytes(),
        &object.inode.to_be_bytes(),
        &object.born_seconds.to_be_bytes(),
        &object.born_nanos.to_be_bytes(),
    ];
    tag(key, b"ds.file-object.v1", domain, items.into_iter())
}

pub(super) fn modification_tag(
    key: &[u8],
    domain: &str,
    object: &[u8; 32],
    (seconds, nanos): (i64, u32),
) -> Result<[u8; 32], StorageError> {
    if nanos >= 1_000_000_000 {
        return Err(InvalidRecord);
    }
    tag(
        key,
        b"ds.file-object-modification.v1",
        domain,
        [
            object.as_slice(),
            &seconds.to_be_bytes(),
            &nanos.to_be_bytes(),
        ]
        .into_iter(),
    )
}

pub(super) fn epoch_tag(
    key: &[u8],
    domain: &str,
    scope: &[u8; 32],
    boot: &[u8; 36],
) -> Result<[u8; 32], StorageError> {
    tag(
        key,
        b"ds.file-object-epoch.v1",
        domain,
        [scope.as_slice(), boot.as_slice()].into_iter(),
    )
}

pub(super) fn change_tag(
    key: &[u8],
    domain: &str,
    modification: &[u8; 32],
    (seconds, nanos): (i64, u32),
) -> Result<[u8; 32], StorageError> {
    if nanos >= 1_000_000_000 {
        return Err(InvalidRecord);
    }
    tag(
        key,
        b"ds.file-object-change.v1",
        domain,
        [
            modification.as_slice(),
            &seconds.to_be_bytes(),
            &nanos.to_be_bytes(),
        ]
        .into_iter(),
    )
}

fn write_or_check_stamp(
    statement: &mut rusqlite::Statement<'_>,
    run: &RunId,
    ordinal: usize,
    expected: Option<[u8; 32]>,
    inserted: bool,
) -> Result<(), StorageError> {
    if inserted {
        if let Some(tag) = expected {
            statement
                .execute(params![run.as_str(), ordinal, tag])
                .map_err(|_| Unavailable)?;
        }
    } else {
        let saved: Option<[u8; 32]> = statement
            .query_row(params![run.as_str(), ordinal], |row| row.get(0))
            .optional()
            .map_err(|_| Corrupt)?;
        if saved.is_some() && saved != expected {
            return Err(Conflict);
        }
    }
    Ok(())
}

pub(super) fn record(
    tx: &Transaction<'_>,
    run: &RunId,
    key: &[u8],
    domain: &str,
    scope: &[u8; 32],
    capture: Option<&FileObjectCapture>,
    inserted: bool,
) -> Result<(), StorageError> {
    if inserted && capture.is_none() {
        return Ok(());
    }
    if !supported(tx)? {
        return if capture.is_some() {
            Err(InvalidRecord)
        } else {
            Ok(())
        };
    }
    let epoch = capture
        .map(|capture| epoch_tag(key, domain, scope, &capture.boot_id))
        .transpose()?;
    if inserted {
        tx.execute(
            "INSERT INTO file_object_captures(snapshot_id,epoch_tag) VALUES (?1,?2)",
            params![run.as_str(), epoch.ok_or(InvalidRecord)?],
        )
        .map_err(|_| Unavailable)?;
    } else if capture_epoch(tx, run)? != epoch {
        return Err(Conflict);
    }
    let (Some(capture), Some(epoch)) = (capture, epoch) else {
        return Ok(());
    };
    let mut statement = tx
        .prepare(if inserted {
            "INSERT INTO file_object_tags(snapshot_id,ordinal,object_tag) VALUES (?1,?2,?3)"
        } else {
            "SELECT object_tag FROM file_object_tags WHERE snapshot_id=?1 AND ordinal=?2"
        })
        .map_err(|_| Corrupt)?;
    let version = super::local::version(tx)?;
    let mut stamp = if version >= super::local::FILE_OBJECT_MODIFICATIONS_VERSION {
        Some(tx.prepare(if inserted {
            "INSERT INTO file_object_modifications(snapshot_id,ordinal,modification_tag) VALUES (?1,?2,?3)"
        } else {
            "SELECT modification_tag FROM file_object_modifications WHERE snapshot_id=?1 AND ordinal=?2"
        }).map_err(|_| Corrupt)?)
    } else {
        None
    };
    let mut change =
        if version >= super::local::VERIFIED_FORMAT_ORIGINS_VERSION {
            Some(tx.prepare(if inserted {
            "INSERT INTO file_object_changes(snapshot_id,ordinal,change_tag) VALUES (?1,?2,?3)"
        } else {
            "SELECT change_tag FROM file_object_changes WHERE snapshot_id=?1 AND ordinal=?2"
        }).map_err(|_| Corrupt)?)
        } else {
            None
        };
    for (ordinal, object) in capture.objects.iter().enumerate() {
        let expected = object
            .as_ref()
            .map(|object| object_tag(key, domain, &epoch, object))
            .transpose()?;
        if inserted {
            if let Some(tag) = expected {
                statement
                    .execute(params![run.as_str(), ordinal, tag])
                    .map_err(|_| Unavailable)?;
            }
        } else {
            let stored: Option<[u8; 32]> = statement
                .query_row(params![run.as_str(), ordinal], |row| row.get(0))
                .optional()
                .map_err(|_| Corrupt)?;
            if stored != expected {
                return Err(Conflict);
            }
        }
        if let Some(statement) = stamp.as_mut() {
            let modified = expected
                .zip(object.as_ref().and_then(|object| object.modified))
                .map(|(expected, time)| modification_tag(key, domain, &expected, time))
                .transpose()?;
            write_or_check_stamp(statement, run, ordinal, modified, inserted)?;
            if let Some(statement) = change.as_mut() {
                let expected = modified
                    .zip(object.as_ref().and_then(|object| object.changed))
                    .map(|(modified, time)| change_tag(key, domain, &modified, time))
                    .transpose()?;
                write_or_check_stamp(statement, run, ordinal, expected, inserted)?;
            }
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub struct CandidatePair {
    first: super::reconcile::Observation,
    second: super::reconcile::Observation,
    metadata_changed: bool,
}

#[derive(Serialize)]
pub struct MovePage {
    first_complete: bool,
    second_complete: bool,
    first_tagged: usize,
    second_tagged: usize,
    profile_registry_version: u32,
    evidence: &'static str,
    items: Vec<CandidatePair>,
    next_after: Option<usize>,
}

impl SqliteGraphCatalog {
    pub(super) fn verify_file_objects(&self) -> Result<(), StorageError> {
        let invalid: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM file_object_captures c
                LEFT JOIN history h USING(snapshot_id)
                WHERE h.snapshot_id IS NULL OR typeof(c.epoch_tag)<>'blob' OR length(c.epoch_tag)<>32)
             OR EXISTS(SELECT 1 FROM file_object_tags t
                LEFT JOIN file_object_captures c USING(snapshot_id)
                LEFT JOIN locations l ON l.snapshot_id=t.snapshot_id AND l.ordinal=t.ordinal
                WHERE c.snapshot_id IS NULL OR l.snapshot_id IS NULL
                   OR typeof(t.object_tag)<>'blob' OR length(t.object_tag)<>32)",
            [],
            |row| row.get(0),
        ).map_err(|_| Corrupt)?;
        if invalid {
            return Err(Corrupt);
        }
        if super::local::version(&self.connection)?
            >= super::local::FILE_OBJECT_MODIFICATIONS_VERSION
        {
            let invalid: bool = self
                .connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM file_object_modifications m
                    LEFT JOIN file_object_tags t USING(snapshot_id,ordinal)
                    WHERE t.snapshot_id IS NULL OR typeof(m.modification_tag)<>'blob'
                        OR length(m.modification_tag)<>32)",
                    [],
                    |row| row.get(0),
                )
                .map_err(|_| Corrupt)?;
            if invalid {
                return Err(Corrupt);
            }
        }
        if super::local::version(&self.connection)? >= super::local::VERIFIED_FORMAT_ORIGINS_VERSION
        {
            let invalid: bool = self.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM file_object_changes m
                    LEFT JOIN file_object_modifications t USING(snapshot_id,ordinal)
                    WHERE t.snapshot_id IS NULL OR typeof(m.change_tag)<>'blob' OR length(m.change_tag)<>32)",
                [], |row| row.get(0),
            ).map_err(|_| Corrupt)?;
            if invalid {
                return Err(Corrupt);
            }
        }
        Ok(())
    }

    pub fn move_candidates(
        &self,
        first: &RunId,
        second: &RunId,
        after: Option<usize>,
    ) -> Result<MovePage, StorageError> {
        if !self.persistent || after.is_some_and(|ordinal| ordinal >= MAX_PROFILES) {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        if !supported(&tx)? {
            return Err(InvalidRecord);
        }
        let [(a, _), (b, _)] = self.comparable_runs(&tx, first, second)?;
        if !same_epoch(&tx, first, second)? {
            return Err(InvalidRecord);
        }
        let count = |run: &RunId| {
            tx.query_row(
                "SELECT count(*) FROM file_object_tags WHERE snapshot_id=?1",
                [run.as_str()],
                |row| row.get::<_, usize>(0),
            )
            .map_err(|_| Corrupt)
        };
        let mut page = MovePage {
            first_complete: a.complete_within_requested_scope,
            second_complete: b.complete_within_requested_scope,
            first_tagged: count(first)?,
            second_tagged: count(second)?,
            profile_registry_version: a.profile_registry_version,
            evidence: "possible_move",
            items: Vec::new(),
            next_after: None,
        };
        if page.first_tagged as u64 > a.unique_candidates
            || page.second_tagged as u64 > b.unique_candidates
        {
            return Err(Corrupt);
        }
        // Require uniqueness within each run before applying the cursor.
        // The only equality key stays inside SQLite.
        let mut statement = tx
            .prepare(
                "WITH a AS (
                SELECT object_tag, min(ordinal) AS ordinal FROM file_object_tags
                WHERE snapshot_id=?1 GROUP BY object_tag HAVING count(*)=1
            ), b AS (
                SELECT object_tag, min(ordinal) AS ordinal FROM file_object_tags
                WHERE snapshot_id=?2 GROUP BY object_tag HAVING count(*)=1
            )
            SELECT l.ordinal,l.profile,r.ordinal,r.profile,
                l.size_bytes<>r.size_bytes OR l.profile<>r.profile
            FROM a JOIN b USING(object_tag)
            JOIN locations l ON l.snapshot_id=?1 AND l.ordinal=a.ordinal
            JOIN locations r ON r.snapshot_id=?2 AND r.ordinal=b.ordinal
            WHERE l.ordinal>?3 AND l.location_tag<>r.location_tag
            ORDER BY l.ordinal LIMIT 101",
            )
            .map_err(|_| Corrupt)?;
        let mut rows = statement
            .query(params![
                first.as_str(),
                second.as_str(),
                after.map_or(-1, |ordinal| ordinal as i64)
            ])
            .map_err(|_| Corrupt)?;
        let mut last = None;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let pair = CandidatePair {
                first: observation(row, 0, &a)?.ok_or(Corrupt)?,
                second: observation(row, 2, &b)?.ok_or(Corrupt)?,
                metadata_changed: row.get(4).map_err(|_| Corrupt)?,
            };
            if page.items.len() == 100 {
                page.next_after = last;
                break;
            }
            last = Some(row.get(0).map_err(|_| Corrupt)?);
            page.items.push(pair);
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        graph::ValidationMode, path_hex, Candidate, CandidateKind, Evidence, ScanReport,
    };

    fn capture(boot: u8, inodes: &[u64]) -> FileObjectCapture {
        let mut boot_id = *b"12345678-4321-1234-1234-123456789abc";
        boot_id[0] = boot;
        FileObjectCapture {
            version_diagnostics: None,
            boot_id,
            objects: inodes
                .iter()
                .map(|&inode| {
                    Some(FileObject {
                        mount: 10,
                        device: 12,
                        inode,
                        born_seconds: 42,
                        born_nanos: 0,
                        modified: None,
                        changed: None,
                    })
                })
                .collect(),
        }
    }

    #[test]
    fn move_candidates_require_unique_evidence_and_same_epoch() {
        use super::super::identities::{Declaration, MoveDeclaration, MOVE_REVIEW_FORMAT};
        use ds_domain::file_objects::history::{FileObservation, Unavailable};
        let domain = "domain.test";
        let mut db = SqliteGraphCatalog::in_memory(domain, ValidationMode::Catalog).unwrap();
        db.connection
            .execute_batch(include_str!(
                "../../../../migrations/sqlite/0004_history.sql"
            ))
            .unwrap();
        db.connection
            .execute_batch(include_str!(
                "../../../../migrations/sqlite/0006_identities.sql"
            ))
            .unwrap();
        db.connection
            .execute_batch(include_str!(
                "../../../../migrations/sqlite/0015_file_objects.sql"
            ))
            .unwrap();
        db.connection
            .pragma_update(None, "user_version", FORMAT_VERSION)
            .unwrap();
        db.connection
            .execute("INSERT INTO local_identity VALUES(1,?1)", [[1u8; 32]])
            .unwrap();
        db.persistent = true;
        let roots = ["/synthetic".into()];
        let first = RunId::parse("first").unwrap();
        let second = RunId::parse("second").unwrap();
        let other_boot = RunId::parse("another-boot").unwrap();
        let no_objects = RunId::parse("without-evidence").unwrap();
        let report = |names: &[&str]| ScanReport {
            visited: names.len() as u64,
            regular_file_visits: names.len() as u64,
            candidates: names
                .iter()
                .map(|name| Candidate {
                    path_hex: path_hex(name.as_bytes()),
                    kind: CandidateKind::ConfigurationCandidate,
                    profile_id: "dotenv".into(),
                    size_bytes: 0,
                    evidence: Evidence::FilenameOnly,
                })
                .collect(),
            ..Default::default()
        };
        let earlier = report(&["/synthetic/a.env", "/synthetic/b.env", "/synthetic/c.env"]);
        let later = report(&["/synthetic/new-a.env", "/synthetic/new-b.env"]);
        let at = "2026-03-01T00:00:00Z";
        let earlier_graph = ds_discovery::projection::snapshot(&earlier, domain, at, at).unwrap();
        let later_graph = ds_discovery::projection::snapshot(&later, domain, at, at).unwrap();
        let next_day = "2026-03-02T00:00:00Z";
        let observed_later =
            ds_discovery::projection::snapshot(&later, domain, next_day, next_day).unwrap();
        let save = |db: &mut SqliteGraphCatalog, run, boot, inodes: &[u64]| {
            db.record_scan_with_file_objects(
                run,
                &later_graph,
                &later,
                &roots,
                true,
                Some(&capture(boot, inodes)),
            )
        };
        db.record_scan_with_file_objects(
            &first,
            &earlier_graph,
            &earlier,
            &roots,
            true,
            Some(&capture(b'1', &[31, 32, 32])),
        )
        .unwrap();
        save(&mut db, &second, b'1', &[31, 32]).unwrap();
        save(&mut db, &second, b'1', &[31, 32]).unwrap();
        assert_eq!(save(&mut db, &second, b'1', &[99, 32]), Err(Conflict));
        assert_eq!(
            db.record_scan(&second, &later_graph, &later, &roots, true),
            Err(Conflict)
        );
        db.record_scan_with_file_objects(
            &other_boot,
            &observed_later,
            &later,
            &roots,
            true,
            Some(&capture(b'2', &[31, 32])),
        )
        .unwrap();
        db.record_scan(&no_objects, &observed_later, &later, &roots, true)
            .unwrap();
        for (name, inodes) in [("legacy-target", [31, 32]), ("ambiguous-target", [31, 31])] {
            db.record_scan_with_file_objects(
                &RunId::parse(name).unwrap(),
                &observed_later,
                &later,
                &roots,
                true,
                Some(&capture(b'1', &inodes)),
            )
            .unwrap();
        }

        let history = db.file_object_history(&first, 0, None, None).unwrap();
        for (item, expected) in history.items.iter().zip([
            Unavailable::TargetNotLater,
            Unavailable::DifferentBoot,
            Unavailable::TargetUntracked,
        ]) {
            assert_eq!(
                item.object,
                FileObservation::Unavailable { reason: expected }
            );
        }
        assert!(matches!(
            history.items[3].object,
            FileObservation::Matched {
                same_path: false,
                modified_time_changed: None,
                ..
            }
        ));
        assert_eq!(history.items[4].object, FileObservation::Ambiguous);
        assert_eq!(
            db.file_object_history(&first, 1, None, None).unwrap().items[3].object,
            FileObservation::Ambiguous
        );
        assert!(matches!(
            db.review_move((&first, 0), (&second, 0), None),
            Err(InvalidRecord)
        ));
        let confirmed = RunId::parse("destination").unwrap();
        let after = "2026-03-03T00:00:00Z";
        let graph = ds_discovery::projection::snapshot(&later, domain, after, after).unwrap();
        db.record_scan_with_file_objects(
            &confirmed,
            &graph,
            &later,
            &roots,
            true,
            Some(&capture(b'1', &[31, 32])),
        )
        .unwrap();
        let review = db.review_move((&first, 0), (&confirmed, 0), None).unwrap();
        assert_eq!(
            review.history.items[1].object,
            FileObservation::Unavailable {
                reason: Unavailable::DifferentBoot
            }
        );
        assert_eq!(review.history.items[4].object, FileObservation::Ambiguous);
        assert_eq!(
            review.report().assessment,
            ds_domain::file_objects::move_review::Assessment::GapsInRecordedEvidence
        );

        let page = db.move_candidates(&first, &second, None).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.first_tagged, 3);
        assert_eq!(page.second_tagged, 2);
        let pair = serde_json::to_value(&page.items[0]).unwrap();
        assert_eq!(pair["first"]["occurrence"], "occ.00000");
        assert_eq!(pair["second"]["occurrence"], "occ.00000");
        assert!(matches!(
            db.move_candidates(&first, &other_boot, None),
            Err(InvalidRecord)
        ));
        assert!(matches!(
            db.move_candidates(&first, &no_objects, None),
            Err(InvalidRecord)
        ));
        assert!(matches!(
            db.move_candidates(&second, &first, None),
            Err(InvalidRecord)
        ));

        for (occurrence, event) in [("occ.00000", 81), ("occ.00001", 82)] {
            db.declare_identity(
                &first,
                occurrence,
                Declaration {
                    event,
                    prior: None,
                    asset: 7,
                    version: 5,
                    effective: at,
                },
            )
            .unwrap();
        }
        let reviewed = || MoveDeclaration {
            event: 83,
            prior: None,
            source_event: 81,
            version: 8,
            effective: at,
        };
        assert_eq!(
            db.declare_reviewed_move(&second, "occ.00000", reviewed()),
            Err(InvalidRecord)
        );
        db.connection
            .execute_batch(include_str!(
                "../../../../migrations/sqlite/0016_identity_move_review.sql"
            ))
            .unwrap();
        db.connection
            .pragma_update(None, "user_version", MOVE_REVIEW_FORMAT)
            .unwrap();
        db.declare_reviewed_move(&second, "occ.00000", reviewed())
            .unwrap();
        db.verify_identities().unwrap();
        let replace = db.connection.execute(
            "INSERT OR REPLACE INTO identity_events(event_id,prior,snapshot_id,ordinal,asset,version,effective_ns,recorded_ns)
             SELECT event_id,NULL,'second',1,asset,version,effective_ns,recorded_ns FROM identity_events WHERE event_id=81",
            [],
        );
        assert!(replace.is_err());
        db.connection
            .execute_batch(
                "DROP TRIGGER identity_no_update;
            UPDATE identity_events SET move_source_event=82 WHERE event_id=83",
            )
            .unwrap();
        assert_eq!(db.verify_identities(), Err(Corrupt));
    }
}
