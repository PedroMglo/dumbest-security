//! Explicit, reversible, domain-local declarations. Never merge by path or
//! rewrite scan evidence. Each correction supersedes one occurrence only.
use super::{
    reviews::{nanos, ordinal},
    GraphStoragePort, SqliteGraphCatalog,
};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{coverage::Summary, RunId};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::Serialize;

pub struct Declaration<'a> {
    pub event: u32,
    pub prior: Option<u32>,
    pub asset: u32,
    pub version: u32,
    pub effective: &'a str,
}
#[derive(Serialize)]
pub struct Entry {
    sequence: i64,
    event: u32,
    prior: Option<u32>,
    run: String,
    occurrence: String,
    asset: Option<u32>,
    version: Option<u32>,
    effective_ns: i64,
    recorded_ns: i64,
    incomplete_coverage: bool,
}
#[derive(Serialize)]
pub struct Page {
    pub items: Vec<Entry>,
    pub through: i64,
    pub next_after: Option<i64>,
    declarations_only: bool,
    absence_is_not_proof: bool,
}

impl SqliteGraphCatalog {
    pub fn declare_identity(
        &mut self,
        run: &RunId,
        occurrence: &str,
        event: Declaration<'_>,
    ) -> Result<i64, StorageError> {
        if !self.persistent
            || event.event == 0
            || event.prior == Some(0)
            || event.prior == Some(event.event)
            || (event.asset == 0) != (event.version == 0)
            || (event.asset == 0 && event.prior.is_none())
        {
            return Err(InvalidRecord);
        }
        let index = ordinal(occurrence)?;
        let effective = nanos(event.effective)?;
        let graph = self.load_graph(run)?.ok_or(InvalidRecord)?;
        if index as usize >= graph.graph().observations.len() {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let old=tx.query_row("SELECT sequence,prior IS ?2 AND snapshot_id=?3 AND ordinal=?4 AND asset=?5 AND version=?6 AND effective_ns=?7
            FROM identity_events WHERE event_id=?1",params![event.event,event.prior,run.as_str(),index,event.asset,event.version,effective],
            |r|Ok((r.get::<_,i64>(0)?,r.get::<_,bool>(1)?))).optional().map_err(|_|Corrupt)?;
        if let Some((seq, same)) = old {
            return if same { Ok(seq) } else { Err(Conflict) };
        }
        let head=tx.query_row("SELECT event_id FROM identity_events WHERE snapshot_id=?1 AND ordinal=?2 ORDER BY sequence DESC LIMIT 1",
            params![run.as_str(),index],|r|r.get::<_,u32>(0)).optional().map_err(|_|Corrupt)?;
        if head != event.prior {
            return Err(Conflict);
        }
        let recorded = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Unavailable)?
                .as_nanos(),
        )
        .map_err(|_| Unavailable)?;
        tx.execute("INSERT INTO identity_events(event_id,prior,snapshot_id,ordinal,asset,version,effective_ns,recorded_ns)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![event.event,event.prior,run.as_str(),index,event.asset,event.version,effective,recorded]).map_err(|_|Unavailable)?;
        let seq = tx.last_insert_rowid();
        tx.commit().map_err(|_| Unavailable)?;
        Ok(seq)
    }

    /// With no asset, return the append-only journal including withdrawals.
    /// Filter the latest effective decision *before* selecting its asset.
    pub fn identity_page(
        &self,
        membership: Option<(u32, &str)>,
        through: Option<i64>,
        after: i64,
    ) -> Result<Page, StorageError> {
        if !self.persistent || after < 0 || membership.is_some_and(|(id, _)| id == 0) {
            return Err(InvalidRecord);
        }
        let (asset, at) = match membership {
            Some((id, t)) => (Some(id), nanos(t)?),
            None => (None, 0),
        };
        let last = self
            .connection
            .query_row(
                "SELECT coalesce(max(sequence),0) FROM identity_events",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|_| Corrupt)?;
        let through = through.unwrap_or(last);
        if through > last || after > through {
            return Err(InvalidRecord);
        }
        let mut stmt=self.connection.prepare(
            "SELECT e.sequence,e.event_id,e.prior,e.snapshot_id,e.ordinal,e.asset,e.version,e.effective_ns,e.recorded_ns,h.summary
            FROM identity_events e JOIN history h USING(snapshot_id)
            WHERE h.domain_id=?1 AND e.sequence>?2 AND e.sequence<=?3
            AND (?4 IS NULL OR (e.asset=?4 AND e.effective_ns<=?5 AND NOT EXISTS (
                 SELECT 1 FROM identity_events n WHERE n.snapshot_id=e.snapshot_id AND n.ordinal=e.ordinal
                 AND n.sequence>e.sequence AND n.sequence<=?3 AND n.effective_ns<=?5)))
            ORDER BY e.sequence LIMIT 101").map_err(|_|Corrupt)?;
        let mut rows = stmt
            .query(params![self.domain, after, through, asset, at])
            .map_err(|_| Corrupt)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let run: String = row.get(3).map_err(|_| Corrupt)?;
            RunId::parse(&run).ok_or(Corrupt)?;
            let index: u32 = row.get(4).map_err(|_| Corrupt)?;
            let id: u32 = row.get(5).map_err(|_| Corrupt)?;
            let version: u32 = row.get(6).map_err(|_| Corrupt)?;
            let summary =
                Summary::decode(&row.get::<_, Vec<u8>>(9).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            if u64::from(index) >= summary.unique_candidates || (id == 0) != (version == 0) {
                return Err(Corrupt);
            }
            items.push(Entry {
                sequence: row.get(0).map_err(|_| Corrupt)?,
                event: row.get(1).map_err(|_| Corrupt)?,
                prior: row.get(2).map_err(|_| Corrupt)?,
                run,
                occurrence: format!("occ.{index:05}"),
                asset: (id > 0).then_some(id),
                version: (version > 0).then_some(version),
                effective_ns: row.get(7).map_err(|_| Corrupt)?,
                recorded_ns: row.get(8).map_err(|_| Corrupt)?,
                incomplete_coverage: !summary.complete_within_requested_scope,
            });
        }
        let next_after = (items.len() > 100).then(|| items[99].sequence);
        items.truncate(100);
        Ok(Page {
            items,
            through,
            next_after,
            declarations_only: true,
            absence_is_not_proof: true,
        })
    }

    pub(super) fn verify_identities(&self) -> Result<(), StorageError> {
        let invalid:bool=self.connection.query_row("SELECT EXISTS(SELECT 1 FROM identity_events e WHERE e.prior IS NOT
            (SELECT p.event_id FROM identity_events p WHERE p.snapshot_id=e.snapshot_id AND p.ordinal=e.ordinal
             AND p.sequence<e.sequence ORDER BY p.sequence DESC LIMIT 1))",[],|r|r.get(0)).map_err(|_|Corrupt)?;
        if invalid {
            Err(Corrupt)
        } else {
            Ok(())
        }
    }
}
