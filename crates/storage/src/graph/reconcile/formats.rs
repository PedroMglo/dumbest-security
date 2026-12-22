//! Read archived format origins only after equivalent capture scopes are checked.
use super::{position, SqliteGraphCatalog, Status, LOCATION_PAIRS};
use crate::{
    graph::moves::same_epoch,
    StorageError::{self, Corrupt, InvalidRecord},
};
use ds_domain::{
    coverage::Summary,
    file_objects::history::Capture,
    formats::reconciliation::{
        Endpoint, Entry, Filter, ObjectCoverage, ObjectEvidence, Page, Window, MAX_EXAMINED,
        PAGE_SIZE,
    },
    graph::timestamp,
    snapshot::MAX_PROFILES,
    RunId,
};
use rusqlite::{params, Transaction};

#[derive(Default)]
pub struct VerifiedFilter {
    pub through: Option<i64>,
    pub after: Option<u32>,
    pub filter: Filter,
    pub by_file_object: bool,
    pub moved_only: bool,
    pub references: Option<Option<i64>>,
}

// Group each capture first so ambiguous tags cannot pair, even when only
// one of their occurrences falls in the current window.
const OBJECT_PAIRS: &str = "WITH first_tags AS (
        SELECT object_tag,min(ordinal) AS ordinal,count(*) AS sightings
        FROM file_object_tags WHERE snapshot_id=?1 GROUP BY object_tag
     ), second_tags AS (
        SELECT object_tag,min(ordinal) AS ordinal,count(*) AS sightings
        FROM file_object_tags WHERE snapshot_id=?2 GROUP BY object_tag
     )
     SELECT l.ordinal,l.ordinal,l.profile,r.ordinal,r.profile,
        l.size_bytes<>r.size_bytes OR l.profile<>r.profile,
        CASE WHEN lt.object_tag IS NULL THEN 0
             WHEN a.sightings>1 OR b.sightings>1 THEN 1
             WHEN r.ordinal IS NULL THEN 2
             WHEN l.location_tag=r.location_tag THEN 3 ELSE 4 END
     FROM locations l
     LEFT JOIN file_object_tags lt ON lt.snapshot_id=l.snapshot_id AND lt.ordinal=l.ordinal
     LEFT JOIN first_tags a ON a.object_tag=lt.object_tag
     LEFT JOIN second_tags b ON b.object_tag=lt.object_tag
     LEFT JOIN locations r ON r.snapshot_id=?2 AND r.ordinal=b.ordinal
                           AND a.sightings=1 AND b.sightings=1
     WHERE l.snapshot_id=?1 AND l.ordinal>?3
     UNION ALL
     SELECT r.ordinal+?4,NULL,NULL,r.ordinal,r.profile,NULL,
        CASE WHEN rt.object_tag IS NULL THEN 0
             WHEN a.sightings>1 OR b.sightings>1 THEN 1 ELSE 2 END
     FROM locations r
     LEFT JOIN file_object_tags rt ON rt.snapshot_id=r.snapshot_id AND rt.ordinal=r.ordinal
     LEFT JOIN first_tags a ON a.object_tag=rt.object_tag
     LEFT JOIN second_tags b ON b.object_tag=rt.object_tag
     WHERE r.snapshot_id=?2 AND r.ordinal>?3-?4
       AND (coalesce(a.sightings,0)<>1 OR coalesce(b.sightings,0)<>1)
     ORDER BY 1 LIMIT ?5";

fn object_evidence(code: Option<u8>) -> Result<Option<ObjectEvidence>, StorageError> {
    code.map(|code| {
        Ok(match code {
            0 => ObjectEvidence::Untracked,
            1 => ObjectEvidence::AmbiguousTag,
            2 => ObjectEvidence::NoMatchingTag,
            3 => ObjectEvidence::MatchedAtSameLocation,
            4 => ObjectEvidence::MatchedAtDifferentLocation,
            _ => return Err(Corrupt),
        })
    })
    .transpose()
}

fn tagged(tx: &Transaction<'_>, run: &RunId) -> Result<u32, StorageError> {
    let (count, invalid): (u32, u32) = tx.query_row(
        "SELECT count(*),coalesce(sum(typeof(t.object_tag)<>'blob' OR length(t.object_tag)<>32 OR l.ordinal IS NULL),0)
         FROM file_object_tags t LEFT JOIN locations l ON l.snapshot_id=t.snapshot_id AND l.ordinal=t.ordinal
         WHERE t.snapshot_id=?1",
        [run.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).map_err(|_| Corrupt)?;
    (invalid == 0).then_some(count).ok_or(Corrupt)
}

fn capture(tx: &Transaction<'_>, run: &RunId, summary: &Summary) -> Result<Capture, StorageError> {
    let (sequence, completed_at) = tx
        .query_row(
            "SELECT sequence,completed_at FROM history WHERE snapshot_id=?1",
            [run.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| Corrupt)?;
    Ok(Capture {
        sequence,
        completed_at,
        complete: summary.complete_within_requested_scope,
        profile_registry_version: summary.profile_registry_version,
        candidates: u32::try_from(summary.unique_candidates).map_err(|_| Corrupt)?,
    })
}

impl SqliteGraphCatalog {
    pub fn reconcile_formats(
        &self,
        first: &RunId,
        second: &RunId,
        options: VerifiedFilter,
    ) -> Result<Page, StorageError> {
        let by_object = options.by_file_object || options.moved_only;
        if !self.persistent
            || !options.filter.supports_pairing(by_object)
            || options.after.is_some() && options.through.is_none()
            || options.after.is_some() && options.references == Some(None)
            || options
                .after
                .is_some_and(|after| after as usize >= 2 * MAX_PROFILES)
        {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(options.through)?;
        let references_through = options
            .references
            .map(|requested| self.workload_watermark(requested))
            .transpose()?;
        let [(a, first_graph), (b, second_graph)] = self.comparable_runs(&tx, first, second)?;
        let earlier = capture(&tx, first, &a)?;
        let later = capture(&tx, second, &b)?;
        let object_coverage = if by_object {
            let first_at = timestamp(&earlier.completed_at).map_err(|_| Corrupt)?;
            let second_at = timestamp(&later.completed_at).map_err(|_| Corrupt)?;
            if first_at >= second_at || !same_epoch(&tx, first, second)? {
                return Err(InvalidRecord);
            }
            Some(ObjectCoverage {
                first_tagged: tagged(&tx, first)?,
                second_tagged: tagged(&tx, second)?,
                moved_only: options.moved_only,
            })
        } else {
            None
        };
        let mut observations = self.occurrence_format_reader(through)?;
        let mut statement = tx
            .prepare(if by_object {
                OBJECT_PAIRS
            } else {
                LOCATION_PAIRS
            })
            .map_err(|_| Corrupt)?;
        let mut rows = statement
            .query(params![
                first.as_str(),
                second.as_str(),
                options.after.map_or(-1, i64::from),
                MAX_PROFILES,
                MAX_EXAMINED + 1,
            ])
            .map_err(|_| Corrupt)?;
        let mut window = Window {
            through,
            after: options.after,
            next_after: None,
            examined: 0,
            filter: options.filter,
        };
        let mut last = None;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            if items.len() == PAGE_SIZE || window.examined == MAX_EXAMINED {
                window.next_after = last;
                break;
            }
            last = Some(row.get(0).map_err(|_| Corrupt)?);
            window.examined += 1;
            let left = position(row, 1, &a)?;
            let right = position(row, 3, &b)?;
            let object_evidence = object_evidence(row.get(6).map_err(|_| Corrupt)?)?;
            if options.moved_only
                && object_evidence != Some(ObjectEvidence::MatchedAtDifferentLocation)
            {
                continue;
            }
            let status = if by_object && !(left.is_some() && right.is_some()) {
                None
            } else {
                Some(
                    Status::from_observations(
                        [left.is_some(), right.is_some()],
                        row.get(5).map_err(|_| Corrupt)?,
                        [earlier.complete, later.complete],
                    )
                    .ok_or(Corrupt)?,
                )
            };
            if !options.filter.includes_location([left, right], status) {
                continue;
            }
            let mut endpoint = |run, capture, position| {
                Ok(Endpoint {
                    position,
                    observation: observations.observe(run, capture, position)?,
                })
            };
            let entry = Entry {
                first: left
                    .map(|position| endpoint(first, &earlier, position))
                    .transpose()?,
                second: right
                    .map(|position| endpoint(second, &later, position))
                    .transpose()?,
                status,
                object_evidence,
            };
            if options.filter.includes_evidence(&entry) {
                items.push(entry);
            }
        }
        let page = Page::with_object_coverage(earlier, later, window, items, object_coverage)
            .ok_or(Corrupt)?;
        if let Some(through) = references_through {
            let first = self.reference_receipt_at(first, through, &first_graph)?;
            let second = self.reference_receipt_at(second, through, &second_graph)?;
            page.with_workload_references(through, [first, second])
                .ok_or(Corrupt)
        } else {
            Ok(page)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn ambiguous_object_tags_stay_unpaired_across_the_cursor() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE locations(snapshot_id TEXT,ordinal INTEGER,profile TEXT,
                                    size_bytes INTEGER,location_tag BLOB);
             CREATE TABLE file_object_tags(snapshot_id TEXT,ordinal INTEGER,object_tag BLOB);
             WITH sample(run,ordinal,place,object) AS (VALUES
                ('first',0,1,10),('first',1,2,10),('first',2,3,20),
                ('first',3,4,30),('first',4,5,NULL),
                ('second',0,1,10),('second',1,3,20),('second',2,6,20),
                ('second',3,7,30),('second',4,8,40),('second',5,9,NULL)
             )
             INSERT INTO locations
             SELECT run,ordinal,'dotenv',16,CAST(printf('%032d',place) AS BLOB) FROM sample;
             WITH sample(run,ordinal,object) AS (VALUES
                ('first',0,10),('first',1,10),('first',2,20),('first',3,30),
                ('second',0,10),('second',1,20),('second',2,20),
                ('second',3,30),('second',4,40)
             )
             INSERT INTO file_object_tags
             SELECT run,ordinal,CAST(printf('%032d',object) AS BLOB) FROM sample;",
        )
        .unwrap();
        let read = |after| {
            let mut statement = db.prepare(OBJECT_PAIRS).unwrap();
            statement
                .query_map(params!["first", "second", after, MAX_PROFILES, 40], |row| {
                    Ok((
                        row.get::<_, usize>(0)?,
                        row.get::<_, Option<u32>>(1)?,
                        row.get::<_, Option<u32>>(3)?,
                        row.get::<_, u8>(6)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let all = read(-1);
        assert_eq!(
            all,
            vec![
                (0, Some(0), None, 1),
                (1, Some(1), None, 1),
                (2, Some(2), None, 1),
                (3, Some(3), Some(3), 4),
                (4, Some(4), None, 0),
                (MAX_PROFILES, None, Some(0), 1),
                (MAX_PROFILES + 1, None, Some(1), 1),
                (MAX_PROFILES + 2, None, Some(2), 1),
                (MAX_PROFILES + 4, None, Some(4), 2),
                (MAX_PROFILES + 5, None, Some(5), 0),
            ]
        );
        assert_eq!(read(0), all[1..]);
        assert_eq!(read((MAX_PROFILES + 2) as i64), all[8..]);
    }
}
