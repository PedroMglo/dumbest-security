//! Append-only local annotations for a scoped location. No arbitrary text,
//! global location handles or automatic evidence promotion.
use super::{GraphStoragePort, SqliteGraphCatalog};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::snapshot::Profile;
use ds_domain::{coverage::CoverageReader, graph, RunId};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::Serialize;

macro_rules! labels {
    ($name:ident,$($variant:ident => $text:literal),+) => {
        #[derive(Clone,Copy,Debug,Serialize,PartialEq,Eq)]
        #[serde(rename_all="snake_case")]
        pub enum $name { $($variant),+ }
        impl $name{
            pub fn parse(label:&str)->Option<Self>{
                match label { $($text=>Some(Self::$variant),)+ _=>None }
            }
            fn label(self)->&'static str{
                match self { $(Self::$variant=>$text,)+ }
            }
        }
    }
}
labels!(Purpose,Unknown=>"unknown",Personal=>"personal",Test=>"test",Backup=>"backup",Service=>"service");
labels!(State,Pending=>"pending",Investigate=>"investigate",Reviewed=>"reviewed");

pub(super) fn nanos(s: &str) -> Result<i64, StorageError> {
    graph::timestamp(s)
        .ok()
        .and_then(|d| d.timestamp_nanos_opt())
        .filter(|n| *n >= 0)
        .ok_or(InvalidRecord)
}
pub(super) fn ordinal(s: &str) -> Result<u32, StorageError> {
    let n = s
        .strip_prefix("occ.")
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(InvalidRecord)?;
    if n >= 19999 || s != format!("occ.{n:05}") {
        return Err(InvalidRecord);
    }
    Ok(n)
}

pub struct Annotation<'a> {
    pub event_id: u32,
    pub prior: Option<u32>,
    pub owner: u32,
    pub purpose: Purpose,
    pub state: State,
    pub effective: &'a str,
}

#[derive(Serialize)]
pub struct Event {
    sequence: i64,
    event_id: u32,
    prior: Option<u32>,
    run: String,
    occurrence: String,
    owner: u32,
    purpose: Purpose,
    state: State,
    effective_ns: i64,
    recorded_ns: i64,
}

#[derive(Default)]
pub struct Filter {
    pub through: Option<i64>,
    pub after: Option<u32>,
    pub owner: Option<u32>,
    pub state: Option<State>,
    pub profile: Option<Profile>,
    pub purpose: Option<Purpose>,
    pub requires_review: Option<bool>,
}
#[derive(Serialize)]
pub struct Entry {
    occurrence: String,
    profile: Profile,
    event_id: Option<u32>,
    owner: u32,
    purpose: Purpose,
    state: State,
    carried_from_another_scan: bool,
    size_or_profile_changed: bool,
    requires_review: bool,
}
#[derive(Serialize)]
pub struct Page {
    items: Vec<Entry>,
    through: i64,
    next_after: Option<u32>,
    incomplete_source_coverage: bool,
    same_path_only: bool,
}

impl SqliteGraphCatalog {
    pub fn annotate(
        &mut self,
        run: &RunId,
        occurrence: &str,
        event: Annotation<'_>,
    ) -> Result<i64, StorageError> {
        if event.event_id == 0 || event.prior == Some(0) || event.prior == Some(event.event_id) {
            return Err(InvalidRecord);
        }
        let index = ordinal(occurrence)?;
        let effective = nanos(event.effective)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let (scope, tag): ([u8; 32], [u8; 32]) = tx
            .query_row(
                "SELECT h.scope,l.location_tag FROM history h JOIN locations l USING(snapshot_id)
            WHERE h.domain_id=?1 AND h.snapshot_id=?2 AND l.ordinal=?3",
                params![self.domain, run.as_str(), index],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| Corrupt)?
            .ok_or(InvalidRecord)?;
        let old = tx
            .query_row(
                "SELECT sequence,prior IS ?2 AND snapshot_id=?3 AND location_tag=?4
            AND owner=?5 AND purpose=?6 AND state=?7 AND effective_ns=?8 AND scope=?9
            FROM review_events WHERE event_id=?1",
                params![
                    event.event_id,
                    event.prior,
                    run.as_str(),
                    tag,
                    event.owner,
                    event.purpose.label(),
                    event.state.label(),
                    effective,
                    scope
                ],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional()
            .map_err(|_| Corrupt)?;
        if let Some((seq, same)) = old {
            return if same { Ok(seq) } else { Err(Conflict) };
        }
        let head=tx.query_row(
            "SELECT event_id FROM review_events WHERE scope=?1 AND location_tag=?2 ORDER BY sequence DESC LIMIT 1",
            params![scope,tag],|r|r.get::<_,u32>(0)
        ).optional().map_err(|_|Corrupt)?;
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
        tx.execute(
            "INSERT INTO review_events(event_id,prior,snapshot_id,scope,location_tag,owner,purpose,state,effective_ns,recorded_ns)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![event.event_id,event.prior,run.as_str(),scope,tag,event.owner,event.purpose.label(),event.state.label(),effective,recorded]
        ).map_err(|_|Unavailable)?;
        let sequence = tx.last_insert_rowid();
        tx.commit().map_err(|_| Unavailable)?;
        Ok(sequence)
    }

    pub fn events(&self, after: i64) -> Result<Vec<Event>, StorageError> {
        if after < 0 {
            return Err(InvalidRecord);
        }
        let mut stmt=self.connection.prepare(
            "SELECT e.sequence,e.event_id,e.prior,e.snapshot_id,l.ordinal,e.owner,e.purpose,e.state,e.effective_ns,e.recorded_ns
            FROM review_events e JOIN locations l USING(snapshot_id,location_tag)
            JOIN history h USING(snapshot_id,scope)
            WHERE e.sequence>?1 AND h.domain_id=?2 ORDER BY e.sequence LIMIT 100"
        ).map_err(|_|Corrupt)?;
        let mut rows = stmt
            .query(params![after, self.domain])
            .map_err(|_| Corrupt)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let run: String = row.get(3).map_err(|_| Corrupt)?;
            RunId::parse(&run).ok_or(Corrupt)?;
            out.push(Event {
                sequence: row.get(0).map_err(|_| Corrupt)?,
                event_id: row.get(1).map_err(|_| Corrupt)?,
                prior: row.get(2).map_err(|_| Corrupt)?,
                run,
                occurrence: format!("occ.{:05}", row.get::<_, u32>(4).map_err(|_| Corrupt)?),
                owner: row.get(5).map_err(|_| Corrupt)?,
                purpose: Purpose::parse(&row.get::<_, String>(6).map_err(|_| Corrupt)?)
                    .ok_or(Corrupt)?,
                state: State::parse(&row.get::<_, String>(7).map_err(|_| Corrupt)?)
                    .ok_or(Corrupt)?,
                effective_ns: row.get(8).map_err(|_| Corrupt)?,
                recorded_ns: row.get(9).map_err(|_| Corrupt)?,
            });
        }
        Ok(out)
    }

    /// Replay assertions in commit order, considering only those effective
    /// at the requested instant and known by the supplied sequence watermark.
    pub fn reviews(&mut self, run: &RunId, at: &str, filter: Filter) -> Result<Page, StorageError> {
        let at = nanos(at)?;
        let coverage = self.coverage(run)?.ok_or(InvalidRecord)?;
        self.load_graph(run)?.ok_or(Corrupt)?;
        let last: i64 = self
            .connection
            .query_row(
                "SELECT coalesce(max(sequence),0) FROM review_events",
                [],
                |r| r.get(0),
            )
            .map_err(|_| Corrupt)?;
        let through = filter.through.unwrap_or(last);
        if !(0..=last).contains(&through) || filter.after.is_some_and(|n| n >= 19999) {
            return Err(InvalidRecord);
        }
        let mut stmt=self.connection.prepare(
            "SELECT l.ordinal,e.event_id,coalesce(e.owner,0),coalesce(e.purpose,'unknown'),coalesce(e.state,'pending'),
                    coalesce(e.snapshot_id<>l.snapshot_id,0),coalesce(a.size_bytes<>l.size_bytes OR a.profile<>l.profile,0),l.profile
             FROM locations l JOIN history h USING(snapshot_id)
             LEFT JOIN review_events e ON e.sequence=(
                SELECT x.sequence FROM review_events x
                WHERE x.scope=h.scope AND x.location_tag=l.location_tag AND x.sequence<=?3 AND x.effective_ns<=?4
                ORDER BY x.sequence DESC LIMIT 1)
             LEFT JOIN locations a ON a.snapshot_id=e.snapshot_id AND a.location_tag=e.location_tag
             WHERE l.snapshot_id=?1 AND h.domain_id=?2 AND l.ordinal>?5
               AND (?6 IS NULL OR coalesce(e.owner,0)=?6)
               AND (?7 IS NULL OR coalesce(e.state,'pending')=?7)
               AND (?8 IS NULL OR l.profile=?8)
               AND (?9 IS NULL OR coalesce(e.purpose,'unknown')=?9)
             ORDER BY l.ordinal"
        ).map_err(|_|Corrupt)?;
        let mut rows = stmt
            .query(params![
                run.as_str(),
                self.domain,
                through,
                at,
                filter.after.map(i64::from).unwrap_or(-1),
                filter.owner,
                filter.state.map(State::label),
                filter.profile.map(Profile::label),
                filter.purpose.map(Purpose::label)
            ])
            .map_err(|_| Corrupt)?;
        let mut items = Vec::new();
        let mut next_after = None;
        let mut previous = None;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let n: u32 = row.get(0).map_err(|_| Corrupt)?;
            let owner = row.get(2).map_err(|_| Corrupt)?;
            let state =
                State::parse(&row.get::<_, String>(4).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            let carried = row.get(5).map_err(|_| Corrupt)?;
            let changed = row.get(6).map_err(|_| Corrupt)?;
            let requires_review = state != State::Reviewed
                || owner == 0
                || carried
                || changed
                || !coverage.complete_within_requested_scope;
            if filter
                .requires_review
                .is_some_and(|expected| expected != requires_review)
            {
                continue;
            }
            if items.len() == 100 {
                next_after = previous;
                break;
            }
            previous = Some(n);
            items.push(Entry {
                profile: Profile::parse(&row.get::<_, String>(7).map_err(|_| Corrupt)?)
                    .ok_or(Corrupt)?,
                occurrence: format!("occ.{n:05}"),
                event_id: row.get(1).map_err(|_| Corrupt)?,
                owner,
                purpose: Purpose::parse(&row.get::<_, String>(3).map_err(|_| Corrupt)?)
                    .ok_or(Corrupt)?,
                state,
                carried_from_another_scan: carried,
                size_or_profile_changed: changed,
                requires_review,
            });
        }
        Ok(Page {
            items,
            through,
            next_after,
            incomplete_source_coverage: !coverage.complete_within_requested_scope,
            same_path_only: true,
        })
    }

    pub(super) fn verify_reviews(&self) -> Result<(), StorageError> {
        let inconsistent:bool=self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM review_events e WHERE e.prior IS NOT
             (SELECT p.event_id FROM review_events p WHERE p.scope=e.scope AND p.location_tag=e.location_tag
             AND p.sequence<e.sequence ORDER BY p.sequence DESC LIMIT 1))",[],|r|r.get(0)
        ).map_err(|_|Corrupt)?;
        if inconsistent {
            return Err(Corrupt);
        }
        Ok(())
    }
}
