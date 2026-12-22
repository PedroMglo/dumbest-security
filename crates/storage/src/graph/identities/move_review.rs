//! An explicit identity decision backed by a saved possible move.
use super::{nanos, ordinal, supports_move_review, EventWrite, SqliteGraphCatalog};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{coverage::Summary, RunId};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

pub struct MoveDeclaration<'a> {
    pub event: u32,
    pub prior: Option<u32>,
    pub source_event: u32,
    pub version: u32,
    pub effective: &'a str,
}

struct Source {
    event: u32,
    run: RunId,
    ordinal: u32,
    asset: u32,
}

impl Source {
    fn read(db: &Connection, event: u32) -> Result<Option<Self>, StorageError> {
        let row: Option<(String, u32, u32)> = db
            .query_row(
                "SELECT snapshot_id,ordinal,asset FROM identity_events WHERE event_id=?1",
                [event],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|_| Corrupt)?;
        row.map(|(run, ordinal, asset)| {
            Ok(Self {
                event,
                run: RunId::parse(&run).ok_or(Corrupt)?,
                ordinal,
                asset,
            })
        })
        .transpose()
    }

    fn active_at(
        &self,
        db: &Connection,
        effective: i64,
        through: i64,
    ) -> Result<bool, StorageError> {
        let selected: Option<u32> = db
            .query_row(
                "SELECT event_id FROM identity_events
             WHERE snapshot_id=?1 AND ordinal=?2 AND effective_ns<=?3 AND sequence<=?4
             ORDER BY sequence DESC LIMIT 1",
                params![self.run.as_str(), self.ordinal, effective, through],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Corrupt)?;
        Ok(selected == Some(self.event))
    }
}

fn check_captures(
    db: &Connection,
    source: &Source,
    event: &EventWrite<'_>,
) -> Result<bool, StorageError> {
    let runs = |id: &RunId| -> Result<(i64, u32), StorageError> {
        let (completed_at, summary): (String, Vec<u8>) = db
            .query_row(
                "SELECT completed_at,summary FROM history WHERE snapshot_id=?1",
                [id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| Corrupt)?;
        Ok((
            nanos(&completed_at).map_err(|_| Corrupt)?,
            Summary::decode(&summary)
                .ok_or(Corrupt)?
                .profile_registry_version,
        ))
    };
    let (source_at, source_registry) = runs(&source.run)?;
    let (target_at, target_registry) = runs(event.run)?;
    if source_registry != target_registry || event.effective < source_at.max(target_at) {
        return Ok(false);
    }
    super::super::moves::match_pair(db, &source.run, source.ordinal, event.run, event.ordinal)
}

impl SqliteGraphCatalog {
    pub fn declare_reviewed_move(
        &mut self,
        run: &RunId,
        occurrence: &str,
        declaration: MoveDeclaration<'_>,
    ) -> Result<i64, StorageError> {
        if !self.persistent
            || declaration.source_event == 0
            || declaration.source_event == declaration.event
            || declaration.version == 0
        {
            return Err(InvalidRecord);
        }
        let target_ordinal = ordinal(occurrence)?;
        let effective = nanos(declaration.effective)?;
        // Check the source and append the decision under the same write lock.
        // Graph validation reads from this same connection and transaction.
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        if !supports_move_review(&tx)? {
            return Err(InvalidRecord);
        }
        let source = Source::read(&tx, declaration.source_event)?.ok_or(InvalidRecord)?;
        if source.asset == 0 {
            return Err(InvalidRecord);
        }
        let event = EventWrite {
            run,
            ordinal: target_ordinal,
            event: declaration.event,
            prior: declaration.prior,
            asset: source.asset,
            version: declaration.version,
            effective,
            source_event: Some(source.event),
        };
        event.validate()?;
        if let Some(sequence) = event.retry(&tx)? {
            return Ok(sequence);
        }
        self.comparable_runs(&tx, &source.run, run)?;
        if !check_captures(&tx, &source, &event)? {
            return Err(InvalidRecord);
        }
        if !source.active_at(&tx, effective, i64::MAX)? {
            return Err(Conflict);
        }
        event.append(tx)
    }

    pub(super) fn verify_move_reviews(&self) -> Result<(), StorageError> {
        let db = &self.connection;
        let mut statement = db.prepare(
            "SELECT sequence,event_id,prior,snapshot_id,ordinal,asset,version,effective_ns,move_source_event
             FROM identity_events WHERE move_source_event IS NOT NULL ORDER BY sequence",
        ).map_err(|_| Corrupt)?;
        let mut rows = statement.query([]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let sequence: i64 = row.get(0).map_err(|_| Corrupt)?;
            let run =
                RunId::parse(&row.get::<_, String>(3).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            let source_id = row.get(8).map_err(|_| Corrupt)?;
            let source = Source::read(db, source_id)?.ok_or(Corrupt)?;
            let event = EventWrite {
                run: &run,
                event: row.get(1).map_err(|_| Corrupt)?,
                prior: row.get(2).map_err(|_| Corrupt)?,
                ordinal: row.get(4).map_err(|_| Corrupt)?,
                asset: row.get(5).map_err(|_| Corrupt)?,
                version: row.get(6).map_err(|_| Corrupt)?,
                effective: row.get(7).map_err(|_| Corrupt)?,
                source_event: Some(source_id),
            };
            event.validate().map_err(|_| Corrupt)?;
            if source.asset == 0
                || source.asset != event.asset
                || event.version == 0
                || sequence <= 0
                || !check_captures(db, &source, &event)?
                || !source.active_at(db, event.effective, sequence - 1)?
            {
                return Err(Corrupt);
            }
        }
        Ok(())
    }
}
