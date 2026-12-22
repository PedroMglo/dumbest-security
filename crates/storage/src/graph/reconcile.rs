//! Read-only comparison of location observations in two immutable runs.
//! No path tags, filenames, byte counts or evidence of deletion leave storage.
mod formats;

use super::{GraphStoragePort, SqliteGraphCatalog};
use crate::StorageError::{self, Corrupt, InvalidRecord};
pub use ds_domain::formats::reconciliation::LocationStatus as Status;
use ds_domain::{
    coverage::Summary,
    file_objects::history::Position,
    graph::ValidatedGraph,
    snapshot::{Profile, MAX_PROFILES},
    RunId,
};
pub use formats::VerifiedFilter;
use rusqlite::{params, OptionalExtension, Transaction};
use serde::Serialize;

// First-run ordinals precede unmatched second-run ordinals. Never sort or
// paginate on a secret location tag.
const LOCATION_PAIRS: &str =
    "SELECT a.ordinal,a.ordinal,a.profile,b.ordinal,b.profile,
            a.size_bytes<>b.size_bytes OR a.profile<>b.profile,NULL
     FROM locations a LEFT JOIN locations b
       ON b.snapshot_id=?2 AND a.location_tag=b.location_tag
     WHERE a.snapshot_id=?1 AND a.ordinal>?3
     UNION ALL
     SELECT b.ordinal+?4,NULL,NULL,b.ordinal,b.profile,NULL,NULL
     FROM locations b WHERE b.snapshot_id=?2 AND b.ordinal+?4>?3
     AND NOT EXISTS(SELECT 1 FROM locations a WHERE a.snapshot_id=?1 AND a.location_tag=b.location_tag)
     ORDER BY 1 LIMIT ?5";

#[derive(Default)]
pub struct Filter {
    pub after: Option<usize>,
    pub status: Option<Status>,
    pub profile: Option<Profile>,
}
#[derive(Serialize)]
pub struct Observation {
    occurrence: String,
    profile: Profile,
}
#[derive(Serialize)]
pub struct Entry {
    first: Option<Observation>,
    second: Option<Observation>,
    status: Status,
}
#[derive(Serialize)]
pub struct Page {
    first_complete: bool,
    second_complete: bool,
    profile_registry_version: u32,
    same_path_only: bool,
    absence_is_not_proof: bool,
    items: Vec<Entry>,
    next_after: Option<usize>,
}

pub(super) fn observation(
    row: &rusqlite::Row<'_>,
    column: usize,
    run: &Summary,
) -> Result<Option<Observation>, StorageError> {
    Ok(position(row, column, run)?.map(|position| Observation {
        occurrence: format!("occ.{:05}", position.ordinal),
        profile: position.profile,
    }))
}

fn position(
    row: &rusqlite::Row<'_>,
    column: usize,
    run: &Summary,
) -> Result<Option<Position>, StorageError> {
    match (
        row.get::<_, Option<u32>>(column).map_err(|_| Corrupt)?,
        row.get::<_, Option<String>>(column + 1)
            .map_err(|_| Corrupt)?,
    ) {
        (None, None) => Ok(None),
        (Some(ordinal), Some(label)) if u64::from(ordinal) < run.unique_candidates => {
            Ok(Some(Position {
                ordinal,
                profile: Profile::parse(&label).ok_or(Corrupt)?,
            }))
        }
        _ => Err(Corrupt),
    }
}
impl SqliteGraphCatalog {
    pub(super) fn comparable_runs(
        &self,
        tx: &Transaction<'_>,
        first: &RunId,
        second: &RunId,
    ) -> Result<[(Summary, ValidatedGraph); 2], StorageError> {
        let (a, b): (Vec<u8>, Vec<u8>) = tx
            .query_row(
                "SELECT a.summary,b.summary FROM history a JOIN history b
             ON a.domain_id=b.domain_id AND a.scope=b.scope AND a.sequence<b.sequence
             WHERE a.snapshot_id=?1 AND b.snapshot_id=?2 AND a.domain_id=?3",
                params![first.as_str(), second.as_str(), self.domain],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| Corrupt)?
            .ok_or(InvalidRecord)?;
        let a = Summary::decode(&a).ok_or(Corrupt)?;
        let b = Summary::decode(&b).ok_or(Corrupt)?;
        if a.profile_registry_version != b.profile_registry_version {
            return Err(InvalidRecord);
        }
        let load = |run| self.load_graph(run)?.ok_or(Corrupt);
        Ok([(a, load(first)?), (b, load(second)?)])
    }

    pub fn reconcile(
        &self,
        first: &RunId,
        second: &RunId,
        filter: Filter,
    ) -> Result<Page, StorageError> {
        if !self.persistent || filter.after.is_some_and(|n| n >= 2 * MAX_PROFILES) {
            return Err(InvalidRecord);
        }
        // Scope, summaries and rows must come from the same SQLite view.
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let [(a, _), (b, _)] = self.comparable_runs(&tx, first, second)?;
        let mut page = Page {
            first_complete: a.complete_within_requested_scope,
            second_complete: b.complete_within_requested_scope,
            profile_registry_version: a.profile_registry_version,
            same_path_only: true,
            absence_is_not_proof: true,
            items: Vec::new(),
            next_after: None,
        };
        let mut stmt = tx.prepare(LOCATION_PAIRS).map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![
                first.as_str(),
                second.as_str(),
                filter.after.map_or(-1, |v| v as i64),
                MAX_PROFILES,
                -1,
            ])
            .map_err(|_| Corrupt)?;
        let mut last = None;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let first = observation(row, 1, &a)?;
            let second = observation(row, 3, &b)?;
            let changed: Option<bool> = row.get(5).map_err(|_| Corrupt)?;
            let status = Status::from_observations(
                [first.is_some(), second.is_some()],
                changed,
                [page.first_complete, page.second_complete],
            )
            .ok_or(Corrupt)?;
            if filter.status.is_some_and(|s| s != status)
                || filter.profile.is_some_and(|p| {
                    ![&first, &second]
                        .into_iter()
                        .flatten()
                        .any(|o| o.profile == p)
                })
            {
                continue;
            }
            if page.items.len() == 100 {
                page.next_after = last;
                break;
            }
            last = Some(row.get(0).map_err(|_| Corrupt)?);
            page.items.push(Entry {
                first,
                second,
                status,
            });
        }
        Ok(page)
    }
}
