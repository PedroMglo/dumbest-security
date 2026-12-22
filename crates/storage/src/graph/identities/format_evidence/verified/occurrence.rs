//! Verified content evidence for a tracked occurrence before identity assignment.
mod coverage;
mod gnupg_ownertrust;
mod impact;
mod kubernetes_archive;
mod planning;
mod request_archive;
mod reuse;
mod review;
mod transfer;
pub use planning::{
    OccurrenceLocation, PendingFormatPlan, PendingFormatRoute, PendingFormatSelection,
    PendingFormatUnresolved, ResolvedPendingFormat, ResolvedPendingFormats,
};
pub use reuse::{OccurrenceFileInput, OccurrenceReuseInput, VerifiedReuseSelection};

use super::{
    check_version, encode_sample, extended_sample, load_verified_sample, nanos, observed_prefix,
    origin_event, prefix_only_size, source_verification, tracked_source, validate_selection,
    verify_reports, version, SqliteGraphCatalog,
};
use crate::{
    graph::{
        local::{
            EXTENDED_TERRAFORM_READ_VERSION, OCCURRENCE_FORMAT_VERSION, OCCURRENCE_HEADER_VERSION,
        },
        reports::ReportTable,
        reviews::ordinal,
    },
    StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    file_objects::history::{Capture, Position, VerifiedFormatObservation},
    formats::{
        occurrence_review::transfer::history::PAGE_SIZE, FormatSnapshot, SampleEvidence,
        MAX_TERRAFORM_STATE_BATCH, MAX_TERRAFORM_STATE_BYTES,
    },
    identity_lineage::snapshot::FormatSourceVerification,
    snapshot::Profile,
    RunId,
};
use ds_isolation::FileVersion;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;
use std::path::Path;

pub struct OccurrenceFormatRequest<'a> {
    pub scan: &'a RunId,
    pub occurrence: &'a str,
    pub run: &'a RunId,
    pub observed_at: &'a str,
    pub path: &'a Path,
}

#[derive(Serialize)]
pub struct OccurrenceFormatEvidence {
    pub sequence: i64,
    pub format_run: String,
    pub sample: SampleEvidence,
    pub source_verification: FormatSourceVerification,
}

#[derive(Serialize)]
pub struct OccurrenceFormatPage {
    pub items: Vec<OccurrenceFormatEvidence>,
    pub next_after: Option<i64>,
}

pub(super) struct Origin {
    pub sequence: i64,
    pub scan: RunId,
    pub ordinal: u32,
    pub extended: bool,
}

// Older read-only catalogs have no extension journal.
fn extended_read_column(db: &Connection) -> Result<&'static str, StorageError> {
    Ok(if version(db)? >= EXTENDED_TERRAFORM_READ_VERSION {
        "EXISTS(SELECT 1 FROM extended_terraform_reads e WHERE e.sequence=v.sequence)"
    } else {
        "0"
    })
}

pub(in crate::graph) struct OccurrenceFormatReader<'a> {
    db: &'a Connection,
    statement: rusqlite::Statement<'a>,
    through: i64,
    allows_prefix: bool,
}

impl OccurrenceFormatReader<'_> {
    pub(in crate::graph) fn observe(
        &mut self,
        scan: &RunId,
        capture: &Capture,
        position: Position,
    ) -> Result<Option<VerifiedFormatObservation>, StorageError> {
        self.observe_occurrence(
            scan,
            capture.sequence,
            &capture.completed_at,
            position.ordinal,
        )
    }

    pub(in crate::graph) fn observe_occurrence(
        &mut self,
        scan: &RunId,
        capture: i64,
        completed_at: &str,
        ordinal: u32,
    ) -> Result<Option<VerifiedFormatObservation>, StorageError> {
        self.observe_at(scan, capture, completed_at, ordinal, None)
    }

    fn observe_at(
        &mut self,
        scan: &RunId,
        capture: i64,
        completed_at: &str,
        ordinal: u32,
        exact: Option<i64>,
    ) -> Result<Option<VerifiedFormatObservation>, StorageError> {
        if exact.is_some_and(|sequence| !(1..=self.through).contains(&sequence)) {
            return Ok(None);
        }
        let entry: Option<(i64, String, u64, bool, bool)> = self
            .statement
            .query_row(
                params![scan.as_str(), ordinal, exact.unwrap_or(self.through)],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| Corrupt)?;
        entry
            .filter(|(sequence, ..)| exact.is_none_or(|exact| *sequence == exact))
            .map(|(sequence, run, size, tracked, extended)| {
                if !tracked {
                    return Err(Corrupt);
                }
                let prefix_only = observed_prefix(size, extended, self.allows_prefix)?;
                let evidence =
                    read_evidence(self.db, completed_at, sequence, run, prefix_only, extended)?;
                Ok(VerifiedFormatObservation {
                    sequence,
                    capture,
                    ordinal,
                    sample: evidence.sample,
                })
            })
            .transpose()
    }
}

pub(super) fn origin(db: &Connection, run: &RunId) -> Result<Option<Origin>, StorageError> {
    if version(db)? < OCCURRENCE_FORMAT_VERSION {
        return Ok(None);
    }
    let extended = extended_read_column(db)?;
    let anchor: Option<(i64, String, u32, bool)> = db.query_row(
        &format!("SELECT v.sequence,v.snapshot_id,v.ordinal,{extended} FROM verified_occurrence_formats v WHERE v.format_run_id=?1"),
        [run.as_str()], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(|_| Corrupt)?;
    anchor
        .map(|(sequence, scan, ordinal, extended)| {
            if sequence <= 0 || ordinal as usize >= ds_domain::snapshot::MAX_PROFILES {
                return Err(Corrupt);
            }
            Ok(Origin {
                sequence,
                scan: RunId::parse(&scan).ok_or(Corrupt)?,
                ordinal,
                extended,
            })
        })
        .transpose()
}

fn validate(
    db: &Connection,
    request: &OccurrenceFormatRequest<'_>,
    file: &FileVersion,
    profile: Option<Profile>,
) -> Result<u32, StorageError> {
    if prefix_only_size(file.size()) && version(db)? < OCCURRENCE_HEADER_VERSION {
        return Err(InvalidRecord);
    }
    let position = ordinal(request.occurrence)?;
    check_version(
        db,
        request.scan.as_str(),
        position,
        request.path,
        nanos(request.observed_at)?,
        file,
        profile,
    )?;
    Ok(position)
}

fn selection(
    requests: &[OccurrenceFormatRequest<'_>],
    files: &[FileVersion],
) -> Result<(), StorageError> {
    validate_selection(
        requests.iter().map(|request| {
            (
                (request.scan.as_str(), request.occurrence),
                request.run,
                request.path,
            )
        }),
        files,
    )
}

fn record(
    tx: &Transaction<'_>,
    request: &OccurrenceFormatRequest<'_>,
    file: &FileVersion,
    snapshot: &FormatSnapshot,
    pending_only: bool,
    profile: Option<Profile>,
    extended: bool,
) -> Result<i64, StorageError> {
    if extended != extended_sample(snapshot) {
        return Err(InvalidRecord);
    }
    let bytes = encode_sample(
        snapshot,
        request.observed_at,
        prefix_only_size(file.size()) && !extended,
    )?;
    let position = validate(tx, request, file, profile)?;
    let table = ReportTable::Formats;
    let previous = origin(tx, request.run)?;
    if origin_event(tx, request.run)?.is_some() {
        return if previous.is_some() {
            Err(Corrupt)
        } else {
            Err(Conflict)
        };
    }
    match (table.stored(tx, request.run)?, previous) {
        (None, None) => {
            if pending_only && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM verified_occurrence_formats WHERE snapshot_id=?1 AND ordinal=?2)",
                params![request.scan.as_str(), position], |row| row.get::<_, bool>(0),
            ).map_err(|_| Corrupt)? {
                return Err(Conflict);
            }
            table.write(tx, request.run, &bytes)?;
            tx.execute(
                "INSERT INTO verified_occurrence_formats(format_run_id,snapshot_id,ordinal) VALUES(?1,?2,?3)",
                params![request.run.as_str(), request.scan.as_str(), position],
            ).map_err(|_| Unavailable)?;
            let sequence = tx.last_insert_rowid();
            if extended {
                tx.execute(
                    "INSERT INTO extended_terraform_reads(sequence) VALUES(?1)",
                    [sequence],
                )
                .map_err(|_| Unavailable)?;
            }
            Ok(sequence)
        }
        (Some(saved), Some(owner))
            if &owner.scan == request.scan
                && owner.ordinal == position
                && owner.extended == extended
                && saved == bytes =>
        {
            Ok(owner.sequence)
        }
        _ => Err(Conflict),
    }
}

impl SqliteGraphCatalog {
    /// Check support before recording a scan intended for format observation.
    pub fn require_occurrence_formats(&self) -> Result<(), StorageError> {
        self.require_identity_formats()?;
        if version(&self.connection)? < OCCURRENCE_FORMAT_VERSION {
            return Err(InvalidRecord);
        }
        Ok(())
    }

    pub fn require_occurrence_headers(&self) -> Result<(), StorageError> {
        self.require_occurrence_formats()?;
        (version(&self.connection)? >= OCCURRENCE_HEADER_VERSION)
            .then_some(())
            .ok_or(InvalidRecord)
    }

    pub(in crate::graph) fn occurrence_format_watermark(
        &self,
        through: Option<i64>,
    ) -> Result<i64, StorageError> {
        self.require_occurrence_formats()?;
        let last = self
            .connection
            .query_row(
                "SELECT coalesce(max(sequence),0) FROM verified_occurrence_formats",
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

    pub(in crate::graph) fn occurrence_format_reader(
        &self,
        through: i64,
    ) -> Result<OccurrenceFormatReader<'_>, StorageError> {
        let allows_prefix = version(&self.connection)? >= OCCURRENCE_HEADER_VERSION;
        let extended = extended_read_column(&self.connection)?;
        let statement = self
            .connection
            .prepare(&format!(
                "SELECT v.sequence,v.format_run_id,l.size_bytes,c.ordinal IS NOT NULL,{extended}
             FROM verified_occurrence_formats v
             LEFT JOIN locations l ON l.snapshot_id=v.snapshot_id AND l.ordinal=v.ordinal
             LEFT JOIN file_object_changes c ON c.snapshot_id=v.snapshot_id AND c.ordinal=v.ordinal
             WHERE v.snapshot_id=?1 AND v.ordinal=?2 AND v.sequence<=?3
             ORDER BY v.sequence DESC LIMIT 1"
            ))
            .map_err(|_| Corrupt)?;
        Ok(OccurrenceFormatReader {
            db: &self.connection,
            statement,
            through,
            allows_prefix,
        })
    }

    pub fn check_occurrence_format_inputs(
        &self,
        requests: &[OccurrenceFormatRequest<'_>],
        files: &[FileVersion],
    ) -> Result<(), StorageError> {
        self.check_occurrence_format_inputs_for_profile(requests, files, None)
    }

    pub fn check_occurrence_format_inputs_for_profile(
        &self,
        requests: &[OccurrenceFormatRequest<'_>],
        files: &[FileVersion],
        profile: Option<Profile>,
    ) -> Result<(), StorageError> {
        self.require_occurrence_formats()?;
        selection(requests, files)?;
        for (request, file) in requests.iter().zip(files) {
            validate(&self.connection, request, file, profile)?;
        }
        Ok(())
    }

    pub fn record_occurrence_formats(
        &mut self,
        requests: &[OccurrenceFormatRequest<'_>],
        files: &[FileVersion],
        snapshots: &[FormatSnapshot],
    ) -> Result<Vec<i64>, StorageError> {
        self.record_occurrence_format_selection(requests, files, snapshots, false, None, false)
    }

    pub fn check_occurrence_terraform_inputs(
        &self,
        requests: &[OccurrenceFormatRequest<'_>],
        files: &[FileVersion],
    ) -> Result<(), StorageError> {
        if version(&self.connection)? < EXTENDED_TERRAFORM_READ_VERSION
            || requests.len() > MAX_TERRAFORM_STATE_BATCH
            || files
                .iter()
                .any(|file| file.size() > MAX_TERRAFORM_STATE_BYTES as u64)
        {
            return Err(InvalidRecord);
        }
        self.check_occurrence_format_inputs(requests, files)
    }

    pub fn record_occurrence_terraform_states(
        &mut self,
        requests: &[OccurrenceFormatRequest<'_>],
        files: &[FileVersion],
        snapshots: &[FormatSnapshot],
    ) -> Result<Vec<i64>, StorageError> {
        self.check_occurrence_terraform_inputs(requests, files)?;
        self.record_occurrence_format_selection(requests, files, snapshots, false, None, true)
    }

    /// Only add a first observation per occurrence, with exact retries allowed.
    pub fn record_pending_occurrence_formats(
        &mut self,
        requests: &[OccurrenceFormatRequest<'_>],
        files: &[FileVersion],
        snapshots: &[FormatSnapshot],
    ) -> Result<Vec<i64>, StorageError> {
        self.record_pending_occurrence_formats_for_profile(requests, files, snapshots, None)
    }

    pub fn record_pending_occurrence_formats_for_profile(
        &mut self,
        requests: &[OccurrenceFormatRequest<'_>],
        files: &[FileVersion],
        snapshots: &[FormatSnapshot],
        profile: Option<Profile>,
    ) -> Result<Vec<i64>, StorageError> {
        self.record_occurrence_format_selection(requests, files, snapshots, true, profile, false)
    }

    fn record_occurrence_format_selection(
        &mut self,
        requests: &[OccurrenceFormatRequest<'_>],
        files: &[FileVersion],
        snapshots: &[FormatSnapshot],
        pending_only: bool,
        profile: Option<Profile>,
        extended: bool,
    ) -> Result<Vec<i64>, StorageError> {
        self.require_occurrence_formats()?;
        selection(requests, files)?;
        if requests.len() != snapshots.len() {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let sequences = requests
            .iter()
            .zip(files)
            .zip(snapshots)
            .map(|((request, file), snapshot)| {
                record(
                    &tx,
                    request,
                    file,
                    snapshot,
                    pending_only,
                    profile,
                    extended,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(|_| Unavailable)?;
        Ok(sequences)
    }

    pub fn occurrence_formats(
        &self,
        scan: &RunId,
        occurrence: &str,
        after: i64,
    ) -> Result<OccurrenceFormatPage, StorageError> {
        self.require_occurrence_formats()?;
        if after < 0 {
            return Err(InvalidRecord);
        }
        let position = ordinal(occurrence)?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let mut items = read_occurrence_history(&tx, scan, position, [after, i64::MAX], true)?;
        let next_after = if items.len() > PAGE_SIZE {
            items.pop();
            items.last().map(|item| item.sequence)
        } else {
            None
        };
        Ok(OccurrenceFormatPage { items, next_after })
    }
}

fn read_occurrence_history(
    db: &Connection,
    scan: &RunId,
    position: u32,
    [after, through]: [i64; 2],
    require_tracked: bool,
) -> Result<Vec<OccurrenceFormatEvidence>, StorageError> {
    let source = tracked_source(db, scan.as_str(), position)?;
    if require_tracked && source.is_none() {
        return Err(InvalidRecord);
    }
    let allows_prefix = version(db)? >= OCCURRENCE_HEADER_VERSION;
    let extended = extended_read_column(db)?;
    let mut statement = db
        .prepare(&format!(
            "SELECT sequence,format_run_id,{extended} FROM verified_occurrence_formats v
         WHERE snapshot_id=?1 AND ordinal=?2 AND sequence>?3 AND sequence<=?4
         ORDER BY sequence LIMIT ?5"
        ))
        .map_err(|_| Corrupt)?;
    let mut rows = statement
        .query(params![
            scan.as_str(),
            position,
            after,
            through,
            PAGE_SIZE + 1
        ])
        .map_err(|_| Corrupt)?;
    let mut items = Vec::new();
    while let Some(row) = rows.next().map_err(|_| Corrupt)? {
        let (completed, size) = source.as_ref().ok_or(Corrupt)?;
        let extended = row.get(2).map_err(|_| Corrupt)?;
        let prefix_only = observed_prefix(*size, extended, allows_prefix)?;
        items.push(read_evidence(
            db,
            completed,
            row.get(0).map_err(|_| Corrupt)?,
            row.get(1).map_err(|_| Corrupt)?,
            prefix_only,
            extended,
        )?);
    }
    Ok(items)
}

fn read_evidence(
    db: &Connection,
    completed: &str,
    sequence: i64,
    format_run: String,
    prefix_only: bool,
    extended: bool,
) -> Result<OccurrenceFormatEvidence, StorageError> {
    let run = RunId::parse(&format_run).ok_or(Corrupt)?;
    if sequence <= 0 || origin_event(db, &run)?.is_some() {
        return Err(Corrupt);
    }
    let sample = load_verified_sample(db, &run, completed, prefix_only, extended)?
        .sample_evidence(0)
        .ok_or(Corrupt)?;
    Ok(OccurrenceFormatEvidence {
        sequence,
        format_run,
        sample,
        source_verification: source_verification(prefix_only),
    })
}

pub(super) fn verify_origins(db: &Connection) -> Result<(), StorageError> {
    let format = version(db)?;
    if format < OCCURRENCE_FORMAT_VERSION {
        return Ok(());
    }
    let extended = extended_read_column(db)?;
    verify_reports(
        db,
        &format!("SELECT v.format_run_id,h.completed_at,l.size_bytes,{extended} FROM verified_occurrence_formats v
         JOIN file_object_changes c ON c.snapshot_id=v.snapshot_id AND c.ordinal=v.ordinal
         JOIN history h ON h.snapshot_id=v.snapshot_id
         JOIN locations l ON l.snapshot_id=v.snapshot_id AND l.ordinal=v.ordinal
         WHERE h.domain_id=?1 AND NOT EXISTS (
            SELECT 1 FROM verified_format_origins e WHERE e.run_id=v.format_run_id
         )"),
        "SELECT count(*) FROM verified_occurrence_formats",
        format >= OCCURRENCE_HEADER_VERSION,
    )
}
