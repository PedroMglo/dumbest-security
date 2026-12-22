//! Ordered metadata diagnostics inside the local encrypted catalog.
use crate::{
    graph::local::{version, HARD_LINK_GROUPS_FORMAT, VERSION_REASON_POSITIONS_FORMAT},
    StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    coverage::{partition_review::HardLinkMembership, Summary},
    file_objects::{UntrackedReason, VersionDiagnostics, VersionTracking},
    snapshot::MAX_PROFILES,
    RunId,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::collections::BTreeMap;

const MAX_GROUP_BYTES: usize = 160_000;

#[derive(PartialEq, Eq)]
struct Stored {
    reasons: Vec<u8>,
    groups: Option<Vec<u8>>,
}

pub(crate) struct RecordedDiagnostics {
    pub reasons: Vec<Option<UntrackedReason>>,
    pub hard_links: BTreeMap<u32, HardLinkMembership>,
}

fn stored(
    db: &Connection,
    run: &RunId,
    groups_supported: bool,
) -> Result<Option<Stored>, StorageError> {
    db.query_row(
        if groups_supported {
            "SELECT reasons,hard_link_groups FROM file_version_reason_positions WHERE snapshot_id=?1"
        } else {
            "SELECT reasons,NULL FROM file_version_reason_positions WHERE snapshot_id=?1"
        },
        [run.as_str()],
        |row| {
            let reasons = row.get_ref(0)?.as_blob()?;
            let groups = row.get_ref(1)?.as_blob_or_null()?;
            if reasons.len() > MAX_PROFILES || groups.is_some_and(|groups| groups.len() > MAX_GROUP_BYTES) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok(Stored { reasons: reasons.to_vec(), groups: groups.map(<[u8]>::to_vec) })
        },
    )
    .optional()
    .map_err(|_| Corrupt)
}

pub(super) fn record(
    db: &Transaction<'_>,
    run: &RunId,
    diagnostics: Option<&VersionDiagnostics>,
    inserted: bool,
) -> Result<(), StorageError> {
    let format = version(db)?;
    if format < VERSION_REASON_POSITIONS_FORMAT {
        return Ok(());
    }
    let groups_supported = format >= HARD_LINK_GROUPS_FORMAT;
    let expected = diagnostics
        .map(|diagnostics| {
            if diagnostics.reasons.len() > MAX_PROFILES {
                return Err(InvalidRecord);
            }
            let reasons = diagnostics
                .reasons
                .iter()
                .map(|reason| match reason {
                    None => 0u8,
                    Some(UntrackedReason::MultipleHardLinks) => 1,
                    Some(UntrackedReason::AttributesUnavailable) => 2,
                    Some(UntrackedReason::VerificationInterrupted) => 3,
                })
                .collect::<Vec<_>>();
            let groups = if groups_supported && !diagnostics.hard_link_groups.is_empty() {
                let bytes =
                    serde_json::to_vec(&diagnostics.hard_link_groups).map_err(|_| InvalidRecord)?;
                if bytes.len() > MAX_GROUP_BYTES {
                    return Err(InvalidRecord);
                }
                Some(bytes)
            } else {
                None
            };
            Ok(Stored { reasons, groups })
        })
        .transpose()?;
    if inserted {
        if let Some(record) = expected {
            if groups_supported {
                db.execute(
                    "INSERT INTO file_version_reason_positions(snapshot_id,reasons,hard_link_groups) VALUES (?1,?2,?3)",
                    params![run.as_str(), record.reasons, record.groups],
                )
            } else {
                db.execute(
                    "INSERT INTO file_version_reason_positions(snapshot_id,reasons) VALUES (?1,?2)",
                    params![run.as_str(), record.reasons],
                )
            }.map_err(|_| Unavailable)?;
        }
    } else if stored(db, run, groups_supported)? != expected {
        return Err(Conflict);
    }
    Ok(())
}

pub(crate) fn read(
    db: &Connection,
    run: &RunId,
    summary: &Summary,
) -> Result<Option<RecordedDiagnostics>, StorageError> {
    let format = version(db)?;
    if format < VERSION_REASON_POSITIONS_FORMAT {
        return Ok(None);
    }
    let Some(Stored {
        reasons: bytes,
        groups,
    }) = stored(db, run, format >= HARD_LINK_GROUPS_FORMAT)?
    else {
        return Ok(None);
    };
    if bytes.len() as u64 != summary.unique_candidates {
        return Err(Corrupt);
    }
    let mut tracking = VersionTracking::default();
    let reasons = bytes
        .into_iter()
        .map(|code| {
            let reason = match code {
                0 => None,
                1 => Some(UntrackedReason::MultipleHardLinks),
                2 => Some(UntrackedReason::AttributesUnavailable),
                3 => Some(UntrackedReason::VerificationInterrupted),
                _ => return Err(Corrupt),
            };
            tracking.record(reason);
            Ok(reason)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if summary.version_tracking.as_ref() != Some(&tracking) {
        return Err(Corrupt);
    }
    let mut query = db
        .prepare("SELECT ordinal FROM file_object_changes WHERE snapshot_id=?1 ORDER BY ordinal")
        .map_err(|_| Corrupt)?;
    let mut rows = query.query([run.as_str()]).map_err(|_| Corrupt)?;
    for (ordinal, _) in reasons
        .iter()
        .enumerate()
        .filter(|(_, reason)| reason.is_none())
    {
        let row = rows.next().map_err(|_| Corrupt)?.ok_or(Corrupt)?;
        if row.get::<_, usize>(0).map_err(|_| Corrupt)? != ordinal {
            return Err(Corrupt);
        }
    }
    if rows.next().map_err(|_| Corrupt)?.is_some() {
        return Err(Corrupt);
    }
    let hard_links = match groups {
        Some(groups) => read_hard_links(db, run, &groups, &reasons)?,
        None => BTreeMap::new(),
    };
    Ok(Some(RecordedDiagnostics {
        reasons,
        hard_links,
    }))
}

fn read_hard_links(
    db: &Connection,
    run: &RunId,
    bytes: &[u8],
    reasons: &[Option<UntrackedReason>],
) -> Result<BTreeMap<u32, HardLinkMembership>, StorageError> {
    let groups: Vec<Vec<u32>> = serde_json::from_slice(bytes).map_err(|_| Corrupt)?;
    if groups.is_empty() || serde_json::to_vec(&groups).map_err(|_| Corrupt)? != bytes {
        return Err(Corrupt);
    }
    let mut membership = BTreeMap::new();
    let mut previous = None;
    for members in &groups {
        let first = *members.first().ok_or(Corrupt)?;
        if members.len() < 2
            || previous.is_some_and(|prior| prior >= first)
            || members.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Corrupt);
        }
        previous = Some(first);
        let group = HardLinkMembership {
            first_ordinal: first,
            observed_members: members.len() as u32,
        };
        for &ordinal in members {
            if reasons.get(ordinal as usize) != Some(&Some(UntrackedReason::MultipleHardLinks))
                || membership.insert(ordinal, group).is_some()
            {
                return Err(Corrupt);
            }
        }
    }
    let mut size_query = db
        .prepare("SELECT size_bytes FROM locations WHERE snapshot_id=?1 AND ordinal=?2")
        .map_err(|_| Corrupt)?;
    for group in groups {
        let mut size = None;
        for ordinal in group {
            let current: u64 = size_query
                .query_row(params![run.as_str(), ordinal], |row| row.get(0))
                .map_err(|_| Corrupt)?;
            if size
                .replace(current)
                .is_some_and(|previous| previous != current)
            {
                return Err(Corrupt);
            }
        }
    }
    Ok(membership)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::ScanReport;

    #[test]
    fn hard_link_groups_remain_disjoint_and_match_saved_occurrences() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE locations(snapshot_id TEXT, ordinal INTEGER, size_bytes INTEGER);
             INSERT INTO locations VALUES ('aliases',0,40), ('aliases',1,40), ('aliases',2,60);",
        )
        .unwrap();
        let run = RunId::parse("aliases").unwrap();
        let reasons = [Some(UntrackedReason::MultipleHardLinks); 3];
        let read = |bytes| read_hard_links(&db, &run, bytes, &reasons);
        let group = HardLinkMembership {
            first_ordinal: 0,
            observed_members: 2,
        };
        assert_eq!(read(b"[[0,1]]").unwrap(), [(0, group), (1, group)].into());
        for invalid in [
            b"[[0,1],[1,2]]".as_slice(),
            b"[[1,2]]",
            b"[[1,0]]",
            b"[[0,3]]",
        ] {
            assert!(matches!(read(invalid), Err(Corrupt)));
        }
        let reasons = [Some(UntrackedReason::MultipleHardLinks), None];
        assert!(matches!(
            read_hard_links(&db, &run, b"[[0,1]]", &reasons),
            Err(Corrupt)
        ));
    }

    #[test]
    fn reason_positions_match_the_recorded_versions_as_well_as_the_counts() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
             PRAGMA user_version=51;
             CREATE TABLE file_object_captures(snapshot_id TEXT PRIMARY KEY);
             CREATE TABLE file_object_changes(snapshot_id TEXT, ordinal INTEGER);
             INSERT INTO file_object_captures VALUES ('valid'), ('reordered'), ('legacy');
             INSERT INTO file_object_changes VALUES ('valid',0), ('reordered',0), ('legacy',0);",
        )
        .unwrap();
        db.execute_batch(include_str!(
            "../../../../../migrations/sqlite/0052_version_reason_positions.sql"
        ))
        .unwrap();
        db.execute_batch(
            "INSERT INTO file_version_reason_positions VALUES ('valid',x'0001'), ('reordered',x'0100');",
        )
        .unwrap();
        let reason = UntrackedReason::MultipleHardLinks;
        let scan = ScanReport {
            visited: 2,
            regular_file_visits: 2,
            version_tracking: Some(VersionTracking {
                tracked: 1,
                untracked: [(reason, 1)].into(),
            }),
            ..ScanReport::default()
        };
        let summary = Summary::from_counted_scan(&scan, 2, 0).unwrap();
        let reopen = |run| read(&db, &RunId::parse(run).unwrap(), &summary);
        assert_eq!(
            reopen("valid").unwrap().unwrap().reasons,
            vec![None, Some(reason)]
        );
        assert!(matches!(reopen("reordered"), Err(Corrupt)));
        assert!(reopen("legacy").unwrap().is_none());
        assert!(db
            .execute(
                "UPDATE file_version_reason_positions SET reasons=x'0100'",
                []
            )
            .is_err());
    }
}
