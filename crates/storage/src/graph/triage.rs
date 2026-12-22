//! Catalog review queue at fixed scan, identity and review watermarks.
use super::{
    reviews::{nanos, read_review_evidence, REVIEW_COLUMNS, REVIEW_JOIN},
    GraphStoragePort, SqliteGraphCatalog,
};
use crate::StorageError::{self, Corrupt, InvalidRecord};
use ds_domain::{
    coverage::Summary,
    snapshot::{Profile, MAX_PROFILES},
    triage::{Cursor, Cutoffs, Item, Membership, Page, MAX_CAPTURES_PER_PAGE, PAGE_SIZE},
    RunId,
};
use rusqlite::{params, Row};
use std::num::NonZeroU32;

#[derive(Default)]
pub struct Filter {
    pub scans_through: Option<i64>,
    pub identities_through: Option<i64>,
    pub reviews_through: Option<i64>,
    pub after: Option<Cursor>,
    pub profile: Option<Profile>,
}

fn membership(row: &Row<'_>) -> Result<Membership, StorageError> {
    let event: Option<u32> = row.get(8).map_err(|_| Corrupt)?;
    let asset: Option<u32> = row.get(9).map_err(|_| Corrupt)?;
    let version: Option<u32> = row.get(10).map_err(|_| Corrupt)?;
    match (event, asset, version) {
        (None, None, None) => Ok(Membership::Unassigned),
        (Some(event), Some(0), Some(0)) => Ok(Membership::Withdrawn {
            event: NonZeroU32::new(event).ok_or(Corrupt)?,
        }),
        (Some(event), Some(asset), Some(version)) => Ok(Membership::Declared {
            event: NonZeroU32::new(event).ok_or(Corrupt)?,
            asset: NonZeroU32::new(asset).ok_or(Corrupt)?,
            version: NonZeroU32::new(version).ok_or(Corrupt)?,
        }),
        _ => Err(Corrupt),
    }
}

impl SqliteGraphCatalog {
    pub fn triage(&self, at: &str, filter: Filter) -> Result<Page, StorageError> {
        if !self.persistent
            || self
                .connection
                .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .map_err(|_| Corrupt)?
                < 4
        {
            return Err(InvalidRecord);
        }
        let at = nanos(at)?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let scans = self.scan_watermark(filter.scans_through)?;
        if filter.after.is_some_and(|cursor| !cursor.valid_at(scans)) {
            return Err(InvalidRecord);
        }
        let cutoffs = Cutoffs {
            scans,
            identities: self.identity_watermark(filter.identities_through)?,
            reviews: self.review_watermark(filter.reviews_through)?,
        };
        let make_page = |items, next_after| {
            Page::new_filtered(at, cutoffs, filter.profile, filter.after, next_after, items)
                .ok_or(Corrupt)
        };

        // Select the latest capture under the scan watermark for every
        // normalized scope. Scope tags never leave this transaction.
        let mut latest = tx
            .prepare(
                "SELECT h.sequence,h.snapshot_id,h.summary FROM history h
             JOIN (SELECT max(sequence) AS sequence FROM history
                   WHERE domain_id=?1 AND sequence<=?2 GROUP BY scope) latest USING(sequence)
             WHERE h.sequence>=?3 ORDER BY h.sequence LIMIT ?4",
            )
            .map_err(|_| Corrupt)?;
        let mut captures = latest
            .query(params![
                self.domain,
                scans,
                filter.after.map_or(1, |cursor| cursor.scan),
                MAX_CAPTURES_PER_PAGE + 1
            ])
            .map_err(|_| Corrupt)?;
        let mut locations = tx
            .prepare(&format!(
                "{REVIEW_COLUMNS},i.event_id,i.asset,i.version,a.ordinal
             {REVIEW_JOIN}
             LEFT JOIN identity_events i ON i.sequence=(
               SELECT x.sequence FROM identity_events x WHERE x.snapshot_id=l.snapshot_id
               AND x.ordinal=l.ordinal AND x.sequence<=?6 AND x.effective_ns<=?4
               ORDER BY x.sequence DESC LIMIT 1)
             WHERE l.snapshot_id=?1 AND h.domain_id=?2 AND l.ordinal>?5
               AND (?7 IS NULL OR l.profile=?7)
             ORDER BY l.ordinal",
            ))
            .map_err(|_| Corrupt)?;
        let mut last_position = filter.after;
        let mut items = Vec::new();
        let mut checked_cursor = filter.after.is_none();
        for _ in 0..MAX_CAPTURES_PER_PAGE {
            let Some(row) = captures.next().map_err(|_| Corrupt)? else {
                break;
            };
            let sequence = row.get::<_, i64>(0).map_err(|_| Corrupt)?;
            let run =
                RunId::parse(&row.get::<_, String>(1).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            let summary =
                Summary::decode(&row.get::<_, Vec<u8>>(2).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            if summary.unique_candidates > MAX_PROFILES as u64 {
                return Err(Corrupt);
            }
            self.load_graph(&run)?.ok_or(Corrupt)?;
            let complete = summary.complete_within_requested_scope;
            let candidates = summary.unique_candidates as u32;
            let resume = if checked_cursor {
                0
            } else {
                let cursor = filter.after.ok_or(InvalidRecord)?;
                if cursor.scan != sequence || cursor.position > candidates {
                    return Err(InvalidRecord);
                }
                checked_cursor = true;
                cursor.position
            };
            let coverage = Cursor {
                scan: sequence,
                position: 0,
            };
            if !complete && Some(coverage) > filter.after {
                if items.len() == PAGE_SIZE {
                    return make_page(items, last_position);
                }
                items.push(Item::CoverageGap {
                    scan: sequence,
                    summary,
                });
                last_position = Some(coverage);
            }
            let mut rows = locations
                .query(params![
                    run.as_str(),
                    self.domain,
                    cutoffs.reviews,
                    at,
                    i64::from(resume) - 1,
                    cutoffs.identities,
                    filter.profile.map(Profile::label)
                ])
                .map_err(|_| Corrupt)?;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                let ordinal: u32 = row.get(0).map_err(|_| Corrupt)?;
                let profile = Profile::parse(&row.get::<_, String>(7).map_err(|_| Corrupt)?)
                    .ok_or(Corrupt)?;
                let membership = membership(row)?;
                let (review, _) = read_review_evidence(row)?;
                let anchor: Option<u32> = row.get(11).map_err(|_| Corrupt)?;
                if ordinal >= candidates || anchor.is_some() != review.event.is_some() {
                    return Err(Corrupt);
                }
                if review.requires_review(complete) || !membership.declared() {
                    if items.len() == PAGE_SIZE {
                        return make_page(items, last_position);
                    }
                    items.push(Item::Location {
                        scan: sequence,
                        ordinal,
                        profile,
                        coverage_complete: complete,
                        membership,
                        review,
                    });
                }
                last_position = Some(Cursor {
                    scan: sequence,
                    position: ordinal + 1,
                });
            }
            last_position = Some(Cursor {
                scan: sequence,
                position: candidates,
            });
        }
        if !checked_cursor {
            return Err(InvalidRecord);
        }
        let next = if captures.next().map_err(|_| Corrupt)?.is_some() {
            last_position
        } else {
            None
        };
        make_page(items, next)
    }
}
