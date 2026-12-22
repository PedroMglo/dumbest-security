//! Inspect a possible move against the intervening recorded captures.
use super::{
    history::{header, position},
    match_pair, supported, HistoryOptions, SqliteGraphCatalog,
};
use crate::StorageError::{self, Corrupt, InvalidRecord};
use ds_domain::{
    file_objects::{
        history::FileObservation,
        move_review::{Destination, RelativeLocation, Review},
    },
    graph::timestamp,
    RunId,
};
use rusqlite::params;

impl SqliteGraphCatalog {
    pub fn review_move(
        &self,
        first: (&RunId, u32),
        second: (&RunId, u32),
        after: Option<i64>,
    ) -> Result<Review, StorageError> {
        if !self.persistent {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        if !supported(&tx)? {
            return Err(InvalidRecord);
        }
        self.comparable_runs(&tx, first.0, second.0)?;
        if !match_pair(&tx, first.0, first.1, second.0, second.1)? {
            return Err(InvalidRecord);
        }
        let destination = {
            let mut query = tx
                .prepare(
                    "SELECT l.ordinal,l.profile,h.sequence,h.completed_at,h.summary
                 FROM history h JOIN locations l ON l.snapshot_id=h.snapshot_id
                 WHERE h.snapshot_id=?1 AND l.ordinal=?2",
                )
                .map_err(|_| Corrupt)?;
            let mut rows = query
                .query(params![second.0.as_str(), second.1])
                .map_err(|_| Corrupt)?;
            let row = rows.next().map_err(|_| Corrupt)?.ok_or(Corrupt)?;
            let capture = header(row, 2)?;
            let position = position(row, &capture)?;
            Destination { capture, position }
        };
        if after.is_some_and(|cursor| cursor >= destination.capture.sequence) {
            return Err(InvalidRecord);
        }
        let history = self.file_object_history_in(
            &tx,
            first.0,
            first.1,
            HistoryOptions {
                through: Some(destination.capture.sequence),
                after,
                ..HistoryOptions::default()
            },
        )?;
        if timestamp(&history.origin.completed_at).map_err(|_| Corrupt)?
            >= timestamp(&destination.capture.completed_at).map_err(|_| Corrupt)?
        {
            return Err(InvalidRecord);
        }
        let mut destination_match = tx
            .prepare(
                "SELECT l.location_tag=d.location_tag
             FROM history h JOIN locations l ON l.snapshot_id=h.snapshot_id AND l.ordinal=?2
             JOIN locations d ON d.snapshot_id=?3 AND d.ordinal=?4
             WHERE h.sequence=?1 AND h.domain_id=?5",
            )
            .map_err(|_| Corrupt)?;
        let matched_locations = history
            .items
            .iter()
            .map(|item| match item.object {
                FileObservation::Matched {
                    same_path: true, ..
                } => Ok(Some(RelativeLocation::Origin)),
                FileObservation::Matched { position, .. } => {
                    let at_destination: bool = destination_match
                        .query_row(
                            params![
                                item.capture.sequence,
                                position.ordinal,
                                second.0.as_str(),
                                second.1,
                                self.domain
                            ],
                            |row| row.get(0),
                        )
                        .map_err(|_| Corrupt)?;
                    Ok(Some(if at_destination {
                        RelativeLocation::Destination
                    } else {
                        RelativeLocation::Other
                    }))
                }
                _ => Ok(None),
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        Review::new(history, destination, matched_locations).ok_or(Corrupt)
    }
}
