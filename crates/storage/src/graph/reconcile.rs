//! Read-only comparison of location observations in two immutable runs.
//! No path tags, filenames, byte counts or evidence of deletion leave storage.
use super::{GraphStoragePort, SqliteGraphCatalog};
use crate::StorageError::{self, Corrupt, InvalidRecord};
use ds_domain::{
    coverage::Summary,
    snapshot::{Profile, MAX_PROFILES},
    RunId,
};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    MetadataChanged,
    MetadataEqual,
    OnlyInFirst,
    OnlyInSecond,
    UnknownInFirst,
    UnknownInSecond,
}
impl Status {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "metadata_changed" => Self::MetadataChanged,
            "metadata_equal" => Self::MetadataEqual,
            "only_in_first" => Self::OnlyInFirst,
            "only_in_second" => Self::OnlyInSecond,
            "unknown_in_first" => Self::UnknownInFirst,
            "unknown_in_second" => Self::UnknownInSecond,
            _ => return None,
        })
    }
}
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

fn observation(
    row: &rusqlite::Row<'_>,
    column: usize,
    run: &Summary,
) -> Result<Option<Observation>, StorageError> {
    match (
        row.get::<_, Option<u32>>(column).map_err(|_| Corrupt)?,
        row.get::<_, Option<String>>(column + 1)
            .map_err(|_| Corrupt)?,
    ) {
        (None, None) => Ok(None),
        (Some(n), Some(label)) if u64::from(n) < run.unique_candidates => Ok(Some(Observation {
            occurrence: format!("occ.{n:05}"),
            profile: Profile::parse(&label).ok_or(Corrupt)?,
        })),
        _ => Err(Corrupt),
    }
}
impl SqliteGraphCatalog {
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
        for run in [first, second] {
            self.load_graph(run)?.ok_or(Corrupt)?;
        }
        let mut page = Page {
            first_complete: a.complete_within_requested_scope,
            second_complete: b.complete_within_requested_scope,
            profile_registry_version: a.profile_registry_version,
            same_path_only: true,
            absence_is_not_proof: true,
            items: Vec::new(),
            next_after: None,
        };
        // First-run ordinals precede unmatched second-run ordinals. Never
        // sort or paginate on a secret location tag.
        let mut stmt=tx.prepare(
            "SELECT a.ordinal,a.ordinal,a.profile,b.ordinal,b.profile,
                    a.size_bytes<>b.size_bytes OR a.profile<>b.profile
             FROM locations a LEFT JOIN locations b
               ON b.snapshot_id=?2 AND a.location_tag=b.location_tag
             WHERE a.snapshot_id=?1 AND a.ordinal>?3
             UNION ALL
             SELECT b.ordinal+?4,NULL,NULL,b.ordinal,b.profile,NULL
             FROM locations b WHERE b.snapshot_id=?2 AND b.ordinal+?4>?3
             AND NOT EXISTS(SELECT 1 FROM locations a WHERE a.snapshot_id=?1 AND a.location_tag=b.location_tag)
             ORDER BY 1").map_err(|_|Corrupt)?;
        let mut rows = stmt
            .query(params![
                first.as_str(),
                second.as_str(),
                filter.after.map_or(-1, |v| v as i64),
                MAX_PROFILES
            ])
            .map_err(|_| Corrupt)?;
        let mut last = None;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let first = observation(row, 1, &a)?;
            let second = observation(row, 3, &b)?;
            let changed: Option<bool> = row.get(5).map_err(|_| Corrupt)?;
            let status = match (first.is_some(), second.is_some(), changed) {
                (true, true, Some(true)) => Status::MetadataChanged,
                (true, true, Some(false)) => Status::MetadataEqual,
                (true, false, None) if page.second_complete => Status::OnlyInFirst,
                (false, true, None) if page.first_complete => Status::OnlyInSecond,
                (true, false, None) => Status::UnknownInSecond,
                (false, true, None) => Status::UnknownInFirst,
                _ => return Err(Corrupt),
            };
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
