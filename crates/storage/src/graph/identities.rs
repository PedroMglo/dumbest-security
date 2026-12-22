//! Explicit, reversible, domain-local declarations. Never merge by path or
//! rewrite scan evidence. Each correction supersedes one occurrence only.
mod asset_history;
mod compare;
mod format_evidence;
mod lineage;
mod move_review;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod reuse_review;
pub use compare::{CompareFilter, ComparisonPage};
pub use format_evidence::{
    OccurrenceFileInput, OccurrenceFormatEvidence, OccurrenceFormatPage, OccurrenceFormatRequest,
    OccurrenceLocation, OccurrenceReuseInput, PendingFormatPlan, PendingFormatRoute,
    PendingFormatSelection, PendingFormatUnresolved, ResolvedPendingFormat, ResolvedPendingFormats,
    VerifiedFormatRequest, VerifiedReuseSelection, MAX_VERIFIED_FORMAT_BATCH,
};
pub use lineage::{IdentityView, IdentityViewContext, IdentityViewReader, WorkloadReferences};
pub use move_review::MoveDeclaration;
pub(super) const MOVE_REVIEW_FORMAT: i64 = 14;

use super::{
    reviews::{nanos, ordinal},
    GraphStoragePort, SqliteGraphCatalog,
};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{
    coverage::Summary,
    identity_lineage::{
        journal::{self, occurrence_comparison, occurrence_snapshot, Journal},
        snapshot::IdentitySnapshot,
    },
    snapshot::DOMAIN,
    RunId,
};
use rusqlite::{
    params, Connection, OptionalExtension, Statement, Transaction, TransactionBehavior,
};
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
    #[serde(skip_serializing_if = "Option::is_none")]
    move_basis: Option<MoveBasis>,
}

#[derive(Serialize)]
struct MoveBasis {
    source_event: u32,
    source_run: String,
    source_occurrence: String,
}
#[derive(Serialize)]
pub struct Page {
    pub items: Vec<Entry>,
    pub through: i64,
    pub next_after: Option<i64>,
    declarations_only: bool,
    absence_is_not_proof: bool,
}

#[derive(Serialize)]
pub struct IdentityDecision {
    occurrence: String,
    effective_ns: i64,
    through: i64,
    incomplete_source_coverage: bool,
    declaration: Option<Entry>,
}

impl Entry {
    fn portable(self, capture: u32) -> Result<journal::RecordedEvent, StorageError> {
        let ordinal = ordinal(&self.occurrence).map_err(|_| Corrupt)?;
        let record = journal::RecordedEvent {
            sequence: self.sequence,
            recorded_ns: self.recorded_ns,
            declaration: journal::Event {
                schema_version: 1,
                event: self.event,
                prior: self.prior,
                run: capture,
                ordinal,
                asset: self.asset.unwrap_or(0),
                version: self.version.unwrap_or(0),
                effective_ns: self.effective_ns,
            },
        };
        record.valid().then_some(record).ok_or(Corrupt)
    }
}

pub(super) struct EffectiveDecisions<'a> {
    statement: Statement<'a>,
    domain: &'a str,
    through: i64,
    effective_ns: i64,
}

impl<'a> EffectiveDecisions<'a> {
    pub(super) fn prepare(
        db: &'a Connection,
        domain: &'a str,
        through: i64,
        effective_ns: i64,
    ) -> Result<Self, StorageError> {
        let select = select_entries(db)?;
        let statement = db
            .prepare(&format!(
                "{select}
             WHERE h.domain_id=?1 AND e.snapshot_id=?2 AND e.ordinal=?3
                 AND e.sequence<=?4 AND e.effective_ns<=?5
             ORDER BY e.sequence DESC LIMIT 1"
            ))
            .map_err(|_| Corrupt)?;
        Ok(Self {
            statement,
            domain,
            through,
            effective_ns,
        })
    }

    fn read(&mut self, run: &RunId, ordinal: u32) -> Result<Option<Entry>, StorageError> {
        let mut rows = self
            .statement
            .query(params![
                self.domain,
                run.as_str(),
                ordinal,
                self.through,
                self.effective_ns
            ])
            .map_err(|_| Corrupt)?;
        rows.next()
            .map_err(|_| Corrupt)?
            .map(read_entry)
            .transpose()
    }

    pub(super) fn portable(
        &mut self,
        run: &RunId,
        capture: i64,
        ordinal: u32,
        incomplete: bool,
    ) -> Result<journal::Decision, StorageError> {
        let capture = u32::try_from(capture).map_err(|_| InvalidRecord)?;
        let declaration = self
            .read(run, ordinal)?
            .map(|entry| entry.portable(capture))
            .transpose()?;
        journal::Decision::new(
            journal::DecisionQuery {
                schema_version: 1,
                run: capture,
                ordinal,
                effective_ns: self.effective_ns,
                through: Some(self.through),
            },
            self.through,
            incomplete,
            declaration,
        )
        .ok_or(Corrupt)
    }
}

fn read_entry(row: &rusqlite::Row<'_>) -> Result<Entry, StorageError> {
    let run: String = row.get(3).map_err(|_| Corrupt)?;
    RunId::parse(&run).ok_or(Corrupt)?;
    let index: u32 = row.get(4).map_err(|_| Corrupt)?;
    let asset: u32 = row.get(5).map_err(|_| Corrupt)?;
    let version: u32 = row.get(6).map_err(|_| Corrupt)?;
    let summary =
        Summary::decode(&row.get::<_, Vec<u8>>(9).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
    if u64::from(index) >= summary.unique_candidates || (asset == 0) != (version == 0) {
        return Err(Corrupt);
    }
    let move_basis = match row.get::<_, Option<u32>>(10).map_err(|_| Corrupt)? {
        None => None,
        Some(source_event) => {
            let source_run: String = row.get(11).map_err(|_| Corrupt)?;
            let source_ordinal: u32 = row.get(12).map_err(|_| Corrupt)?;
            RunId::parse(&source_run).ok_or(Corrupt)?;
            if source_event == 0
                || asset == 0
                || source_ordinal as usize >= ds_domain::snapshot::MAX_PROFILES
            {
                return Err(Corrupt);
            }
            Some(MoveBasis {
                source_event,
                source_run,
                source_occurrence: format!("occ.{source_ordinal:05}"),
            })
        }
    };
    Ok(Entry {
        sequence: row.get(0).map_err(|_| Corrupt)?,
        event: row.get(1).map_err(|_| Corrupt)?,
        prior: row.get(2).map_err(|_| Corrupt)?,
        run,
        occurrence: format!("occ.{index:05}"),
        asset: (asset > 0).then_some(asset),
        version: (version > 0).then_some(version),
        effective_ns: row.get(7).map_err(|_| Corrupt)?,
        recorded_ns: row.get(8).map_err(|_| Corrupt)?,
        incomplete_coverage: !summary.complete_within_requested_scope,
        move_basis,
    })
}

fn supports_move_review(db: &Connection) -> Result<bool, StorageError> {
    let format: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|_| Corrupt)?;
    Ok(format >= MOVE_REVIEW_FORMAT)
}

fn basis_column(db: &Connection) -> Result<&'static str, StorageError> {
    Ok(if supports_move_review(db)? {
        "e.move_source_event"
    } else {
        "NULL"
    })
}

fn select_entries(db: &Connection) -> Result<String, StorageError> {
    let basis = basis_column(db)?;
    Ok(format!(
        "SELECT e.sequence,e.event_id,e.prior,e.snapshot_id,e.ordinal,e.asset,e.version,e.effective_ns,e.recorded_ns,h.summary,
                {basis},src.snapshot_id,src.ordinal
         FROM identity_events e JOIN history h USING(snapshot_id)
         LEFT JOIN identity_events src ON src.event_id={basis}"
    ))
}

struct EventWrite<'a> {
    run: &'a RunId,
    ordinal: u32,
    event: u32,
    prior: Option<u32>,
    asset: u32,
    version: u32,
    effective: i64,
    source_event: Option<u32>,
}

impl EventWrite<'_> {
    fn validate(&self) -> Result<(), StorageError> {
        if !journal::valid_assignment(self.event, self.prior, self.asset, self.version) {
            return Err(InvalidRecord);
        }
        Ok(())
    }

    fn retry(&self, tx: &Transaction<'_>) -> Result<Option<i64>, StorageError> {
        let basis = basis_column(tx)?;
        let sql = format!(
            "SELECT sequence,prior IS ?2 AND snapshot_id=?3 AND ordinal=?4
             AND asset=?5 AND version=?6 AND effective_ns=?7 AND {basis} IS ?8
             FROM identity_events e WHERE event_id=?1"
        );
        let old = tx
            .query_row(
                &sql,
                params![
                    self.event,
                    self.prior,
                    self.run.as_str(),
                    self.ordinal,
                    self.asset,
                    self.version,
                    self.effective,
                    self.source_event
                ],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional()
            .map_err(|_| Corrupt)?;
        match old {
            Some((sequence, true)) => Ok(Some(sequence)),
            Some((_, false)) => Err(Conflict),
            None => Ok(None),
        }
    }

    fn append(&self, tx: Transaction<'_>) -> Result<i64, StorageError> {
        let head = tx.query_row(
            "SELECT event_id FROM identity_events WHERE snapshot_id=?1 AND ordinal=?2 ORDER BY sequence DESC LIMIT 1",
            params![self.run.as_str(), self.ordinal],
            |r| r.get::<_, u32>(0),
        ).optional().map_err(|_| Corrupt)?;
        if head != self.prior {
            return Err(Conflict);
        }
        let recorded = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Unavailable)?
                .as_nanos(),
        )
        .map_err(|_| Unavailable)?;
        if let Some(source) = self.source_event {
            tx.execute(
                "INSERT INTO identity_events(event_id,prior,snapshot_id,ordinal,asset,version,effective_ns,recorded_ns,move_source_event)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![self.event,self.prior,self.run.as_str(),self.ordinal,self.asset,self.version,self.effective,recorded,source],
            )
        } else {
            tx.execute(
                "INSERT INTO identity_events(event_id,prior,snapshot_id,ordinal,asset,version,effective_ns,recorded_ns)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![self.event,self.prior,self.run.as_str(),self.ordinal,self.asset,self.version,self.effective,recorded],
            )
        }.map_err(|_| Unavailable)?;
        let sequence = tx.last_insert_rowid();
        tx.commit().map_err(|_| Unavailable)?;
        Ok(sequence)
    }
}

impl Journal for SqliteGraphCatalog {
    type Error = StorageError;

    fn append(&mut self, event: journal::Event) -> Result<i64, StorageError> {
        if self.domain != DOMAIN || !event.valid() {
            return Err(InvalidRecord);
        }
        let run = RunId::parse(&event.run.to_string()).ok_or(InvalidRecord)?;
        let occurrence = format!("occ.{:05}", event.ordinal);
        let effective = event.effective_at();
        self.declare_identity(
            &run,
            &occurrence,
            Declaration {
                event: event.event,
                prior: event.prior,
                asset: event.asset,
                version: event.version,
                effective: &effective,
            },
        )
    }

    fn membership(&self, query: journal::Query) -> Result<IdentitySnapshot, StorageError> {
        if self.domain != DOMAIN || !query.valid() {
            return Err(InvalidRecord);
        }
        let at = query.effective_at();
        let references = if query.includes_references() {
            WorkloadReferences::Through(query.references_through)
        } else {
            WorkloadReferences::Omit
        };
        let mut view = self.identity_views(query.asset, query.through, references)?;
        if query.includes_formats() {
            view = view.with_format_evidence(query.formats_through)?;
        }
        if query.includes_verified_formats() {
            view = view.with_verified_formats(query.verified_formats_through)?;
        }
        view.snapshot(&at, query.after)
    }

    fn decision(&self, query: journal::DecisionQuery) -> Result<journal::Decision, StorageError> {
        let run = RunId::parse(&query.run.to_string()).ok_or(InvalidRecord)?;
        self.project_decision(&run, query)
    }

    fn occurrence_history(
        &self,
        query: journal::HistoryQuery,
    ) -> Result<journal::History, StorageError> {
        let run = RunId::parse(&query.run.to_string()).ok_or(InvalidRecord)?;
        self.project_occurrence_history(&run, query)
    }

    fn asset_history(
        &self,
        query: journal::asset_history::Query,
    ) -> Result<journal::asset_history::Page, StorageError> {
        self.project_asset_history(query)
    }

    fn asset_timeline(
        &self,
        query: journal::asset_timeline::Query,
    ) -> Result<journal::asset_timeline::Page, StorageError> {
        self.project_asset_timeline(query)
    }
}

impl SqliteGraphCatalog {
    /// Export the decision and history under the catalog-local capture number.
    pub fn occurrence_snapshot(
        &self,
        run: &RunId,
        occurrence: &str,
        at: &str,
        through: Option<i64>,
        after: i64,
    ) -> Result<occurrence_snapshot::Snapshot, StorageError> {
        occurrence_snapshot::Query {
            schema_version: 1,
            run: self.portable_capture(run)?,
            ordinal: ordinal(occurrence)?,
            effective_ns: nanos(at)?,
            through,
            after,
        }
        .project(
            |query| self.project_decision(run, query),
            |query| self.project_occurrence_history(run, query),
        )?
        .ok_or(InvalidRecord)
    }

    pub fn occurrence_comparison(
        &self,
        run: &RunId,
        occurrence: &str,
        earlier: &str,
        later: &str,
        through: Option<i64>,
        after: i64,
    ) -> Result<occurrence_comparison::Comparison, StorageError> {
        occurrence_comparison::Query {
            schema_version: 1,
            run: self.portable_capture(run)?,
            ordinal: ordinal(occurrence)?,
            earlier_ns: nanos(earlier)?,
            later_ns: nanos(later)?,
            through,
            after,
        }
        .project(
            |query| self.project_decision(run, query),
            |query| self.project_occurrence_history(run, query),
        )?
        .ok_or(InvalidRecord)
    }

    fn portable_capture(&self, run: &RunId) -> Result<u32, StorageError> {
        if self.domain != DOMAIN || !self.persistent {
            return Err(InvalidRecord);
        }
        self.connection
            .query_row(
                "SELECT sequence FROM history WHERE snapshot_id=?1 AND domain_id=?2",
                params![run.as_str(), self.domain],
                |row| row.get::<_, u32>(0),
            )
            .optional()
            .map_err(|_| Corrupt)?
            .ok_or(InvalidRecord)
    }

    fn project_decision(
        &self,
        run: &RunId,
        query: journal::DecisionQuery,
    ) -> Result<journal::Decision, StorageError> {
        if self.domain != DOMAIN || !query.valid() {
            return Err(InvalidRecord);
        }
        let occurrence = format!("occ.{:05}", query.ordinal);
        let decision = self.identity_at(run, &occurrence, &query.effective_at(), query.through)?;
        let declaration = decision
            .declaration
            .map(|entry| entry.portable(query.run))
            .transpose()?;
        journal::Decision::new(
            query,
            decision.through,
            decision.incomplete_source_coverage,
            declaration,
        )
        .ok_or(Corrupt)
    }

    fn project_occurrence_history(
        &self,
        run: &RunId,
        query: journal::HistoryQuery,
    ) -> Result<journal::History, StorageError> {
        if self.domain != DOMAIN || !self.persistent || !query.valid() {
            return Err(InvalidRecord);
        }
        let occurrence = format!("occ.{:05}", query.ordinal);
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let incomplete = self.occurrence_incomplete(run, &occurrence)?;
        let through = self.identity_watermark(query.through)?;
        if query.after > through {
            return Err(InvalidRecord);
        }
        let previous = tx.query_row(
            "SELECT event_id FROM identity_events WHERE snapshot_id=?1 AND ordinal=?2 AND sequence<=?3
             ORDER BY sequence DESC LIMIT 1",
            params![run.as_str(), query.ordinal, query.after],
            |row| row.get::<_, u32>(0),
        ).optional().map_err(|_| Corrupt)?;
        let select = select_entries(&tx)?;
        let mut stmt = tx
            .prepare(&format!(
                "{select} WHERE h.domain_id=?1 AND e.snapshot_id=?2 AND e.ordinal=?3
             AND e.sequence>?4 AND e.sequence<=?5 ORDER BY e.sequence LIMIT ?6"
            ))
            .map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![
                self.domain,
                run.as_str(),
                query.ordinal,
                query.after,
                through,
                journal::HISTORY_PAGE_SIZE + 1
            ])
            .map_err(|_| Corrupt)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            items.push(read_entry(row)?.portable(query.run)?);
        }
        journal::History::from_window(query, through, incomplete, previous, items).ok_or(Corrupt)
    }
    pub fn declare_identity(
        &mut self,
        run: &RunId,
        occurrence: &str,
        event: Declaration<'_>,
    ) -> Result<i64, StorageError> {
        if !self.persistent {
            return Err(InvalidRecord);
        }
        let index = ordinal(occurrence)?;
        let event = EventWrite {
            run,
            ordinal: index,
            event: event.event,
            prior: event.prior,
            asset: event.asset,
            version: event.version,
            effective: nanos(event.effective)?,
            source_event: None,
        };
        event.validate()?;
        let graph = self.load_graph(run)?.ok_or(InvalidRecord)?;
        if index as usize >= graph.graph().observations.len() {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        if let Some(sequence) = event.retry(&tx)? {
            return Ok(sequence);
        }
        event.append(tx)
    }

    /// Resolve one immutable occurrence to its effective local declaration.
    /// Retain a withdrawal as evidence distinct from an absent declaration.
    pub fn identity_at(
        &self,
        run: &RunId,
        occurrence: &str,
        at: &str,
        through: Option<i64>,
    ) -> Result<IdentityDecision, StorageError> {
        if !self.persistent {
            return Err(InvalidRecord);
        }
        let index = ordinal(occurrence)?;
        let effective_ns = nanos(at)?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let incomplete_source_coverage = self.occurrence_incomplete(run, occurrence)?;
        let through = self.identity_watermark(through)?;
        let declaration = EffectiveDecisions::prepare(&tx, &self.domain, through, effective_ns)?
            .read(run, index)?;
        Ok(IdentityDecision {
            occurrence: occurrence.into(),
            effective_ns,
            through,
            incomplete_source_coverage,
            declaration,
        })
    }

    fn occurrence_incomplete(&self, run: &RunId, occurrence: &str) -> Result<bool, StorageError> {
        let graph = self.load_graph(run)?.ok_or(InvalidRecord)?;
        graph.node(occurrence).ok_or(InvalidRecord)?;
        Ok(graph.has_incomplete_coverage())
    }

    /// With no asset, return the append-only journal including withdrawals.
    /// Filter the latest effective decision *before* selecting its asset.
    pub fn identity_page(
        &self,
        membership: Option<(u32, &str)>,
        through: Option<i64>,
        after: i64,
    ) -> Result<Page, StorageError> {
        self.read_identity_page(membership, through, after, 100)
    }

    fn read_identity_page(
        &self,
        membership: Option<(u32, &str)>,
        through: Option<i64>,
        after: i64,
        limit: usize,
    ) -> Result<Page, StorageError> {
        if !self.persistent || after < 0 || membership.is_some_and(|(id, _)| id == 0) {
            return Err(InvalidRecord);
        }
        let (asset, at) = match membership {
            Some((id, t)) => (Some(id), nanos(t)?),
            None => (None, 0),
        };
        let through = self.identity_watermark(through)?;
        if after > through {
            return Err(InvalidRecord);
        }
        let select = select_entries(&self.connection)?;
        let mut stmt=self.connection.prepare(&format!(
            "{select}
            WHERE h.domain_id=?1 AND e.sequence>?2 AND e.sequence<=?3
            AND (?4 IS NULL OR (e.asset=?4 AND e.effective_ns<=?5 AND NOT EXISTS (
                 SELECT 1 FROM identity_events n WHERE n.snapshot_id=e.snapshot_id AND n.ordinal=e.ordinal
                 AND n.sequence>e.sequence AND n.sequence<=?3 AND n.effective_ns<=?5)))
            ORDER BY e.sequence LIMIT ?6")).map_err(|_|Corrupt)?;
        let mut rows = stmt
            .query(params![self.domain, after, through, asset, at, limit + 1])
            .map_err(|_| Corrupt)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            items.push(read_entry(row)?);
        }
        let next_after = (items.len() > limit).then(|| items[limit - 1].sequence);
        items.truncate(limit);
        Ok(Page {
            items,
            through,
            next_after,
            declarations_only: true,
            absence_is_not_proof: true,
        })
    }

    pub(super) fn identity_watermark(&self, through: Option<i64>) -> Result<i64, StorageError> {
        let last: i64 = self
            .connection
            .query_row(
                "SELECT coalesce(max(sequence),0) FROM identity_events",
                [],
                |r| r.get(0),
            )
            .map_err(|_| Corrupt)?;
        let through = through.unwrap_or(last);
        if !(0..=last).contains(&through) {
            return Err(InvalidRecord);
        }
        Ok(through)
    }

    pub(super) fn verify_identities(&self) -> Result<(), StorageError> {
        let invalid:bool=self.connection.query_row("SELECT EXISTS(SELECT 1 FROM identity_events e WHERE e.prior IS NOT
            (SELECT p.event_id FROM identity_events p WHERE p.snapshot_id=e.snapshot_id AND p.ordinal=e.ordinal
             AND p.sequence<e.sequence ORDER BY p.sequence DESC LIMIT 1))",[],|r|r.get(0)).map_err(|_|Corrupt)?;
        if invalid {
            return Err(Corrupt);
        }
        if supports_move_review(&self.connection)? {
            self.verify_move_reviews()?;
        }
        Ok(())
    }
}
