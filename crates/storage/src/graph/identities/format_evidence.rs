//! Local declarations connecting a saved sample to one immutable identity event.
#[cfg(test)]
#[path = "format_evidence/local_tests.rs"]
mod local_tests;
mod verified;

use super::{nanos, SqliteGraphCatalog};
use crate::{
    graph::{
        local::{version, IDENTITY_FORMAT_EVIDENCE_VERSION},
        reports::ReportTable,
    },
    StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    formats::{FormatSnapshot, SampleEvidence, MAX_SAMPLES},
    graph::Confidence,
    identity_lineage::{
        journal::{
            formats::{Command, FormatJournal},
            Decision,
        },
        snapshot::{FormatDeclaration, FormatSourceVerification},
    },
    snapshot::DOMAIN,
    RunId,
};
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use serde::Serialize;
pub use verified::{
    OccurrenceFileInput, OccurrenceFormatEvidence, OccurrenceFormatPage, OccurrenceFormatRequest,
    OccurrenceLocation, OccurrenceReuseInput, PendingFormatPlan, PendingFormatRoute,
    PendingFormatSelection, PendingFormatUnresolved, ResolvedPendingFormat, ResolvedPendingFormats,
    VerifiedFormatRequest, VerifiedReuseSelection, MAX_VERIFIED_FORMAT_BATCH,
};

#[derive(Serialize)]
pub(super) struct DeclaredFormatEvidence {
    sequence: i64,
    effective_ns: i64,
    confidence: Confidence,
    synthetic: bool,
    format_run: Option<String>,
    sample: Option<SampleEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_verification: Option<FormatSourceVerification>,
}

impl DeclaredFormatEvidence {
    pub(super) fn project(&self, membership_sequence: i64) -> FormatDeclaration {
        FormatDeclaration {
            membership_sequence,
            sequence: self.sequence,
            effective_ns: self.effective_ns,
            sample: self.sample.clone(),
            source_verification: self.source_verification,
        }
    }
}

struct Receipt {
    sequence: i64,
    event: u32,
    effective_ns: i64,
    format_run: Option<String>,
    position: Option<u8>,
}

impl Receipt {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            sequence: row.get(0)?,
            event: row.get(1)?,
            effective_ns: row.get(2)?,
            format_run: row.get(3)?,
            position: row.get(4)?,
        })
    }

    fn project(self, db: &Connection) -> Result<DeclaredFormatEvidence, StorageError> {
        let source = match (self.format_run.as_deref(), self.position) {
            (Some(run), Some(position)) => Some((RunId::parse(run).ok_or(Corrupt)?, position)),
            (None, None) => None,
            _ => return Err(Corrupt),
        };
        let validated = validate_source(
            db,
            self.event,
            self.effective_ns,
            source.as_ref().map(|(run, position)| (run, *position)),
        )
        .map_err(|_| Corrupt)?;
        Ok(DeclaredFormatEvidence {
            sequence: self.sequence,
            effective_ns: self.effective_ns,
            confidence: Confidence::Declared,
            synthetic: verified::catalog_domain(db)? == DOMAIN,
            format_run: self.format_run,
            source_verification: validated.as_ref().and_then(|source| source.verification),
            sample: validated.map(|source| source.sample),
        })
    }
}

struct ValidatedSource {
    sample: SampleEvidence,
    verification: Option<FormatSourceVerification>,
}

fn validate_source(
    db: &Connection,
    event: u32,
    effective_ns: i64,
    source: Option<(&RunId, u8)>,
) -> Result<Option<ValidatedSource>, StorageError> {
    let domain = verified::catalog_domain(db)?;
    let active = db
        .query_row(
            "SELECT e.asset>0 AND e.version>0 AND e.effective_ns<=?2
         FROM identity_events e JOIN history h USING(snapshot_id)
         WHERE e.event_id=?1 AND h.domain_id=?3",
            params![event, effective_ns, domain],
            |row| row.get::<_, bool>(0),
        )
        .optional()
        .map_err(|_| Corrupt)?;
    if active != Some(true) {
        return Err(InvalidRecord);
    }
    let Some((run, position)) = source else {
        return Ok(None);
    };
    if usize::from(position) >= MAX_SAMPLES {
        return Err(InvalidRecord);
    }
    let bytes = ReportTable::Formats.stored(db, run)?.ok_or(InvalidRecord)?;
    let snapshot = FormatSnapshot::decode_stored(&bytes).ok_or(Corrupt)?;
    let sample = snapshot.sample_evidence(position).ok_or(InvalidRecord)?;
    if nanos(&sample.observed_at)? > effective_ns {
        return Err(InvalidRecord);
    }
    let verification = verified::report_origin(db, run, event, position, &snapshot)?;
    if domain != DOMAIN && verification.is_none() {
        return Err(InvalidRecord);
    }
    Ok(Some(ValidatedSource {
        sample,
        verification,
    }))
}

fn head(db: &Connection, event: u32, through: i64) -> Result<i64, StorageError> {
    db.query_row(
        "SELECT coalesce(max(sequence),0) FROM identity_format_evidence
         WHERE identity_event_id=?1 AND sequence<=?2",
        params![event, through],
        |row| row.get(0),
    )
    .map_err(|_| Corrupt)
}

fn append(
    tx: &rusqlite::Transaction<'_>,
    event: u32,
    prior: i64,
    effective_ns: i64,
    source: Option<(&RunId, u8)>,
) -> Result<i64, StorageError> {
    let run = source.map(|(run, _)| run.as_str());
    let position = source.map(|(_, position)| position);
    validate_source(tx, event, effective_ns, source)?;
    let retry = tx
        .query_row(
            "SELECT sequence,format_run_id IS ?3 AND sample_position IS ?4 AND effective_ns=?5
             FROM identity_format_evidence WHERE identity_event_id=?1 AND prior_sequence=?2",
            params![event, prior, run, position, effective_ns],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()
        .map_err(|_| Corrupt)?;
    match retry {
        Some((sequence, true)) => return Ok(sequence),
        Some((_, false)) => return Err(Conflict),
        None => {}
    }
    if head(tx, event, i64::MAX)? != prior {
        return Err(Conflict);
    }
    tx.execute(
        "INSERT INTO identity_format_evidence(identity_event_id,prior_sequence,format_run_id,sample_position,effective_ns)
         VALUES(?1,?2,?3,?4,?5)",
        params![event,prior,run,position,effective_ns],
    ).map_err(|_| Unavailable)?;
    Ok(tx.last_insert_rowid())
}

impl FormatJournal for SqliteGraphCatalog {
    fn declare_format(&mut self, command: Command) -> Result<i64, StorageError> {
        if !command.valid() {
            return Err(InvalidRecord);
        }
        let source = command
            .source
            .map(|source| {
                let run = RunId::parse(&source.run.to_string()).ok_or(InvalidRecord)?;
                Ok((run, source.position))
            })
            .transpose()?;
        self.declare_identity_format(
            command.event,
            command.prior,
            &command.effective_at(),
            source.as_ref().map(|(run, position)| (run, *position)),
        )
    }
}

impl SqliteGraphCatalog {
    fn require_identity_formats(&self) -> Result<(), StorageError> {
        if !self.persistent || version(&self.connection)? < IDENTITY_FORMAT_EVIDENCE_VERSION {
            return Err(InvalidRecord);
        }
        Ok(())
    }

    /// Append a format observation or clear the previous link for this exact event.
    pub fn declare_identity_format(
        &mut self,
        event: u32,
        prior: i64,
        effective: &str,
        source: Option<(&RunId, u8)>,
    ) -> Result<i64, StorageError> {
        self.require_identity_formats()?;
        if event == 0 || prior < 0 || (prior == 0 && source.is_none()) {
            return Err(InvalidRecord);
        }
        let effective_ns = nanos(effective)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let sequence = append(&tx, event, prior, effective_ns, source)?;
        tx.commit().map_err(|_| Unavailable)?;
        Ok(sequence)
    }

    pub(in crate::graph) fn format_evidence_watermark(
        &self,
        through: Option<i64>,
    ) -> Result<i64, StorageError> {
        self.require_identity_formats()?;
        let last = self
            .connection
            .query_row(
                "SELECT coalesce(max(sequence),0) FROM identity_format_evidence",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|_| Corrupt)?;
        let through = through.unwrap_or(last);
        (0..=last)
            .contains(&through)
            .then_some(through)
            .ok_or(InvalidRecord)
    }

    pub(super) fn effective_format_evidence(
        &self,
        event: u32,
        through: i64,
        effective_ns: i64,
    ) -> Result<Option<DeclaredFormatEvidence>, StorageError> {
        let receipt = self.connection.query_row(
            "SELECT sequence,identity_event_id,effective_ns,format_run_id,sample_position
             FROM identity_format_evidence WHERE identity_event_id=?1 AND sequence<=?2 AND effective_ns<=?3
             ORDER BY sequence DESC LIMIT 1",
            params![event,through,effective_ns], Receipt::read,
        ).optional().map_err(|_| Corrupt)?;
        receipt
            .map(|receipt| receipt.project(&self.connection))
            .transpose()
    }

    pub(in crate::graph) fn format_for_decision(
        &self,
        decision: &Decision,
        through: i64,
    ) -> Result<Option<FormatDeclaration>, StorageError> {
        let Some(receipt) = decision
            .declaration
            .filter(|record| record.declaration.asset > 0)
        else {
            return Ok(None);
        };
        Ok(self
            .effective_format_evidence(receipt.declaration.event, through, decision.effective_ns)?
            .map(|format| format.project(receipt.sequence)))
    }

    pub(super) fn format_evidence_head(
        &self,
        event: u32,
        through: i64,
    ) -> Result<i64, StorageError> {
        head(&self.connection, event, through)
    }

    pub(in crate::graph) fn verify_identity_format_evidence(&self) -> Result<(), StorageError> {
        let bad_chain: bool = self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM identity_format_evidence e WHERE e.prior_sequence <> coalesce((
                SELECT p.sequence FROM identity_format_evidence p
                WHERE p.identity_event_id=e.identity_event_id AND p.sequence<e.sequence
                ORDER BY p.sequence DESC LIMIT 1),0))",
            [], |row| row.get(0),
        ).map_err(|_| Corrupt)?;
        if bad_chain {
            return Err(Corrupt);
        }
        let mut statement = self
            .connection
            .prepare(
                "SELECT sequence,identity_event_id,effective_ns,format_run_id,sample_position
             FROM identity_format_evidence ORDER BY sequence",
            )
            .map_err(|_| Corrupt)?;
        let rows = statement
            .query_map([], Receipt::read)
            .map_err(|_| Corrupt)?;
        for row in rows {
            row.map_err(|_| Corrupt)?.project(&self.connection)?;
        }
        verified::verify_origins(&self.connection)?;
        Ok(())
    }
}
