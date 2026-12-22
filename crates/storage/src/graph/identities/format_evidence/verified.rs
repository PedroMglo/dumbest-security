//! Bind sealed format evidence to an immutable local file observation.
mod occurrence;

use super::{append, nanos, version, SqliteGraphCatalog};
use crate::{
    graph::{
        history::tag,
        local::{OCCURRENCE_HEADER_VERSION, VERIFIED_FORMAT_ORIGINS_VERSION},
        moves::{change_tag, epoch_tag, modification_tag, object_tag},
        reports::ReportTable,
    },
    StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    file_objects::FileObject,
    formats::{FormatSnapshot, MAX_FORMAT_INPUT_BYTES, MAX_TERRAFORM_STATE_BYTES},
    identity_lineage::snapshot::FormatSourceVerification,
    path_hex,
    snapshot::Profile,
    RunId,
};
use ds_isolation::FileVersion;
pub use occurrence::{
    OccurrenceFileInput, OccurrenceFormatEvidence, OccurrenceFormatPage, OccurrenceFormatRequest,
    OccurrenceLocation, OccurrenceReuseInput, PendingFormatPlan, PendingFormatRoute,
    PendingFormatSelection, PendingFormatUnresolved, ResolvedPendingFormat, ResolvedPendingFormats,
    VerifiedReuseSelection,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{collections::BTreeSet, os::unix::ffi::OsStrExt, path::Path};
use zeroize::Zeroizing;

pub const MAX_VERIFIED_FORMAT_BATCH: usize = ds_domain::formats::MAX_SAMPLES;

pub struct VerifiedFormatRequest<'a> {
    pub event: u32,
    pub prior: i64,
    pub run: &'a RunId,
    pub observed_at: &'a str,
    pub effective_at: &'a str,
    pub path: &'a Path,
}

// The catalog constructor has authenticated this domain against the caller's
// selection. Derive version bindings from that persisted domain, never from a
// fixture namespace or a domain supplied by a content worker.
pub(super) fn catalog_domain(db: &Connection) -> Result<String, StorageError> {
    db.query_row(
        "SELECT domain_id FROM catalog_domain WHERE singleton=1",
        [],
        |row| row.get(0),
    )
    .map_err(|_| Corrupt)
}

fn check_input(
    db: &Connection,
    request: &VerifiedFormatRequest<'_>,
    file: &FileVersion,
) -> Result<i64, StorageError> {
    let observed = nanos(request.observed_at)?;
    let effective = nanos(request.effective_at)?;
    if request.event == 0
        || request.prior < 0
        || observed > effective
        || prefix_only_size(file.size())
        || version(db)? < VERIFIED_FORMAT_ORIGINS_VERSION
    {
        return Err(InvalidRecord);
    }
    let (scan, ordinal): (String, u32) = db
        .query_row(
            "SELECT snapshot_id,ordinal FROM identity_events i
         WHERE i.event_id=?1 AND i.asset>0 AND i.effective_ns<=?2
           AND NOT EXISTS(SELECT 1 FROM identity_events later
                WHERE later.snapshot_id=i.snapshot_id AND later.ordinal=i.ordinal
                  AND later.sequence>i.sequence AND later.effective_ns<=?2)",
            params![request.event, effective],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| Corrupt)?
        .ok_or(InvalidRecord)?;
    check_version(db, &scan, ordinal, request.path, observed, file, None)?;
    Ok(effective)
}

fn check_version(
    db: &Connection,
    scan: &str,
    ordinal: u32,
    path: &Path,
    observed: i64,
    file: &FileVersion,
    profile: Option<Profile>,
) -> Result<(), StorageError> {
    if !path.is_absolute() {
        return Err(InvalidRecord);
    }
    let domain = catalog_domain(db)?;
    let secret = Zeroizing::new(
        db.query_row(
            "SELECT key_bytes FROM local_identity WHERE singleton=1",
            [],
            |row| row.get::<_, [u8; 32]>(0),
        )
        .map_err(|_| Corrupt)?,
    );
    let path = path_hex(path.as_os_str().as_bytes());
    let location = tag(
        &secret[..],
        b"ds.location.v1",
        &domain,
        std::iter::once(path.as_bytes()),
    )?;
    let (completed, tags): (String, [[u8; 32]; 5]) = db
        .query_row(
            "SELECT h.completed_at,h.scope,e.epoch_tag,o.object_tag,m.modification_tag,c.change_tag
         FROM history h JOIN locations l USING(snapshot_id)
         JOIN file_object_captures e ON e.snapshot_id=l.snapshot_id
         JOIN file_object_tags o ON o.snapshot_id=l.snapshot_id AND o.ordinal=l.ordinal
         JOIN file_object_modifications m ON m.snapshot_id=l.snapshot_id AND m.ordinal=l.ordinal
         JOIN file_object_changes c ON c.snapshot_id=l.snapshot_id AND c.ordinal=l.ordinal
         WHERE l.snapshot_id=?1 AND l.ordinal=?2 AND h.domain_id=?3
           AND l.location_tag=?4 AND l.size_bytes=?5
           AND (?6 IS NULL OR l.profile=?6)",
            params![
                scan,
                ordinal,
                &domain,
                location,
                file.size(),
                profile.map(Profile::label)
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    [
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ],
                ))
            },
        )
        .optional()
        .map_err(|_| Corrupt)?
        .ok_or(InvalidRecord)?;
    if nanos(&completed)? > observed {
        return Err(InvalidRecord);
    }
    let [scope, recorded_epoch, recorded_object, recorded_modified, recorded_changed] = tags;
    let epoch = epoch_tag(&secret[..], &domain, &scope, file.boot())?;
    let (born_seconds, born_nanos) = file.born();
    let file = FileObject {
        mount: file.mount(),
        device: file.device(),
        inode: file.inode(),
        born_seconds,
        born_nanos,
        modified: Some(file.modified()),
        changed: Some(file.changed()),
    };
    if epoch != recorded_epoch
        || file_tags(&secret[..], &domain, &epoch, &file)?
            != Some([recorded_object, recorded_modified, recorded_changed])
    {
        return Err(InvalidRecord);
    }
    Ok(())
}

fn file_tags(
    secret: &[u8],
    domain: &str,
    epoch: &[u8; 32],
    file: &FileObject,
) -> Result<Option<[[u8; 32]; 3]>, StorageError> {
    let (Some(modified), Some(changed)) = (file.modified, file.changed) else {
        return Ok(None);
    };
    let object = object_tag(secret, domain, epoch, file)?;
    let modified = modification_tag(secret, domain, &object, modified)?;
    let changed = change_tag(secret, domain, &modified, changed)?;
    Ok(Some([object, modified, changed]))
}

fn origin_event(db: &Connection, run: &RunId) -> Result<Option<u32>, StorageError> {
    if version(db)? < VERIFIED_FORMAT_ORIGINS_VERSION {
        return Ok(None);
    }
    db.query_row(
        "SELECT identity_event_id FROM verified_format_origins WHERE run_id=?1",
        [run.as_str()],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| Corrupt)
}

fn prefix_only_size(size: u64) -> bool {
    size > MAX_FORMAT_INPUT_BYTES as u64
}

fn observed_prefix(size: u64, extended: bool, allows_prefix: bool) -> Result<bool, StorageError> {
    let prefix = prefix_only_size(size) && !extended;
    if (extended && size > MAX_TERRAFORM_STATE_BYTES as u64) || (prefix && !allows_prefix) {
        return Err(Corrupt);
    }
    Ok(prefix)
}

fn extended_sample(snapshot: &FormatSnapshot) -> bool {
    snapshot
        .sample_evidence(0)
        .is_some_and(|sample| sample.allows_extended_state_read())
}

fn source_verification(prefix_only: bool) -> FormatSourceVerification {
    if prefix_only {
        FormatSourceVerification::RecordedFilePrefix
    } else {
        FormatSourceVerification::RecordedFileVersion
    }
}

fn single_sample(snapshot: &FormatSnapshot, prefix_only: bool) -> bool {
    snapshot.tree_coverage().is_none()
        && snapshot
            .sample_evidence(0)
            .is_some_and(|sample| sample.prefix_only == prefix_only)
        && snapshot.sample_evidence(1).is_none()
}

fn check_sample_date(
    snapshot: &FormatSnapshot,
    completed: &str,
    prefix_only: bool,
) -> Result<(), StorageError> {
    if !single_sample(snapshot, prefix_only) || nanos(snapshot.observed_at())? < nanos(completed)? {
        return Err(Corrupt);
    }
    Ok(())
}

pub(super) fn report_origin(
    db: &Connection,
    run: &RunId,
    event: u32,
    position: u8,
    snapshot: &FormatSnapshot,
) -> Result<Option<FormatSourceVerification>, StorageError> {
    let event_origin = origin_event(db, run)?;
    let occurrence_origin = occurrence::origin(db, run)?;
    if event_origin.is_none() && occurrence_origin.is_none() {
        return Ok(None);
    }
    if event_origin.is_some() && occurrence_origin.is_some() {
        return Err(Corrupt);
    }
    if event_origin.is_some_and(|owner| owner != event) || position != 0 {
        return Err(InvalidRecord);
    }
    let anchor: (String, u32) = db
        .query_row(
            "SELECT snapshot_id,ordinal FROM identity_events WHERE event_id=?1",
            [event],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| Corrupt)?;
    if occurrence_origin
        .as_ref()
        .is_some_and(|owner| (owner.scan.as_str(), owner.ordinal) != (anchor.0.as_str(), anchor.1))
    {
        return Err(InvalidRecord);
    }
    let (completed, size) = tracked_source(db, &anchor.0, anchor.1)?.ok_or(Corrupt)?;
    let extended = occurrence_origin.is_some_and(|owner| owner.extended);
    let allows_prefix = event_origin.is_none() && version(db)? >= OCCURRENCE_HEADER_VERSION;
    let prefix_only = observed_prefix(size, extended, allows_prefix)?;
    if extended != extended_sample(snapshot) {
        return Err(Corrupt);
    }
    check_sample_date(snapshot, &completed, prefix_only)?;
    Ok(Some(source_verification(prefix_only)))
}

fn tracked_source(
    db: &Connection,
    scan: &str,
    ordinal: u32,
) -> Result<Option<(String, u64)>, StorageError> {
    db.query_row(
        "SELECT h.completed_at,l.size_bytes FROM file_object_changes c
         JOIN history h USING(snapshot_id)
         JOIN locations l ON l.snapshot_id=c.snapshot_id AND l.ordinal=c.ordinal
         WHERE c.snapshot_id=?1 AND c.ordinal=?2 AND h.domain_id=?3",
        params![scan, ordinal, catalog_domain(db)?],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(|_| Corrupt)
}

fn validate_selection<'a, K: Ord>(
    mut requests: impl ExactSizeIterator<Item = (K, &'a RunId, &'a Path)>,
    files: &[FileVersion],
) -> Result<(), StorageError> {
    let mut events = BTreeSet::new();
    let mut runs = BTreeSet::new();
    let mut paths = BTreeSet::new();
    if requests.len() != files.len()
        || !(1..=MAX_VERIFIED_FORMAT_BATCH).contains(&requests.len())
        || !requests.all(|(anchor, run, path)| {
            events.insert(anchor) && runs.insert(run.as_str()) && paths.insert(path)
        })
    {
        return Err(InvalidRecord);
    }
    Ok(())
}

fn record(
    tx: &Transaction<'_>,
    request: &VerifiedFormatRequest<'_>,
    file: &FileVersion,
    snapshot: &FormatSnapshot,
) -> Result<i64, StorageError> {
    if extended_sample(snapshot) {
        return Err(InvalidRecord);
    }
    let bytes = encode_sample(snapshot, request.observed_at, false)?;
    let effective = check_input(tx, request, file)?;
    let table = ReportTable::Formats;
    match (
        table.stored(tx, request.run)?,
        origin_event(tx, request.run)?,
    ) {
        (None, None) => {
            table.write(tx, request.run, &bytes)?;
            tx.execute(
                "INSERT INTO verified_format_origins(run_id,identity_event_id) VALUES(?1,?2)",
                params![request.run.as_str(), request.event],
            )
            .map_err(|_| Unavailable)?;
        }
        (Some(saved), Some(owner)) if owner == request.event && saved == bytes => {}
        _ => return Err(Conflict),
    }
    append(
        tx,
        request.event,
        request.prior,
        effective,
        Some((request.run, 0)),
    )
}

fn encode_sample(
    snapshot: &FormatSnapshot,
    observed_at: &str,
    prefix_only: bool,
) -> Result<Vec<u8>, StorageError> {
    if snapshot.observed_at() != observed_at || !single_sample(snapshot, prefix_only) {
        return Err(InvalidRecord);
    }
    snapshot.encode().ok_or(InvalidRecord)
}

impl SqliteGraphCatalog {
    /// Validate metadata before authorizing the worker to read the selected bytes.
    pub fn check_verified_format_input(
        &self,
        request: &VerifiedFormatRequest<'_>,
        file: &FileVersion,
    ) -> Result<(), StorageError> {
        self.check_verified_format_inputs(std::slice::from_ref(request), std::slice::from_ref(file))
    }

    pub fn check_verified_format_inputs(
        &self,
        requests: &[VerifiedFormatRequest<'_>],
        files: &[FileVersion],
    ) -> Result<(), StorageError> {
        self.require_identity_formats()?;
        validate_selection(
            requests
                .iter()
                .map(|request| (request.event, request.run, request.path)),
            files,
        )?;
        for (request, file) in requests.iter().zip(files) {
            check_input(&self.connection, request, file)?;
        }
        Ok(())
    }

    /// Commit the report, verified origin and journal entry together.
    pub fn record_verified_format(
        &mut self,
        request: &VerifiedFormatRequest<'_>,
        file: &FileVersion,
        snapshot: &FormatSnapshot,
    ) -> Result<i64, StorageError> {
        self.record_verified_formats(
            std::slice::from_ref(request),
            std::slice::from_ref(file),
            std::slice::from_ref(snapshot),
        )?
        .into_iter()
        .next()
        .ok_or(Corrupt)
    }

    /// Recheck every anchor and commit the entire selection in one transaction.
    pub fn record_verified_formats(
        &mut self,
        requests: &[VerifiedFormatRequest<'_>],
        files: &[FileVersion],
        snapshots: &[FormatSnapshot],
    ) -> Result<Vec<i64>, StorageError> {
        self.require_identity_formats()?;
        validate_selection(
            requests
                .iter()
                .map(|request| (request.event, request.run, request.path)),
            files,
        )?;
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
            .map(|((request, file), snapshot)| record(&tx, request, file, snapshot))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(|_| Unavailable)?;
        Ok(sequences)
    }
}

pub(super) fn verify_origins(db: &Connection) -> Result<(), StorageError> {
    if version(db)? < VERIFIED_FORMAT_ORIGINS_VERSION {
        return Ok(());
    }
    verify_reports(
        db,
        "SELECT v.run_id,h.completed_at,l.size_bytes,0 FROM verified_format_origins v
         JOIN identity_events i ON i.event_id=v.identity_event_id
         JOIN history h USING(snapshot_id)
         JOIN locations l ON l.snapshot_id=i.snapshot_id AND l.ordinal=i.ordinal
         LEFT JOIN file_object_changes c ON c.snapshot_id=i.snapshot_id AND c.ordinal=i.ordinal
         WHERE h.domain_id=?1 AND c.ordinal IS NOT NULL AND EXISTS(
             SELECT 1 FROM identity_format_evidence f WHERE f.format_run_id=v.run_id
                  AND f.identity_event_id=v.identity_event_id AND f.sample_position=0
         )",
        "SELECT count(*) FROM verified_format_origins",
        false,
    )?;
    occurrence::verify_origins(db)
}

fn verify_reports(
    db: &Connection,
    select: &str,
    count: &str,
    allow_prefixes: bool,
) -> Result<(), StorageError> {
    let mut statement = db.prepare(select).map_err(|_| Corrupt)?;
    let mut rows = statement
        .query([catalog_domain(db)?])
        .map_err(|_| Corrupt)?;
    let mut verified = 0i64;
    while let Some(row) = rows.next().map_err(|_| Corrupt)? {
        let run = RunId::parse(&row.get::<_, String>(0).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
        let completed: String = row.get(1).map_err(|_| Corrupt)?;
        let size = row.get(2).map_err(|_| Corrupt)?;
        let extended = row.get(3).map_err(|_| Corrupt)?;
        let prefix_only = observed_prefix(size, extended, allow_prefixes)?;
        load_verified_sample(db, &run, &completed, prefix_only, extended)?;
        verified += 1;
    }
    let total: i64 = db
        .query_row(count, [], |row| row.get(0))
        .map_err(|_| Corrupt)?;
    (verified == total).then_some(()).ok_or(Corrupt)
}

fn load_verified_sample(
    db: &Connection,
    run: &RunId,
    completed: &str,
    prefix_only: bool,
    extended: bool,
) -> Result<FormatSnapshot, StorageError> {
    let bytes = ReportTable::Formats.stored(db, run)?.ok_or(Corrupt)?;
    let snapshot = FormatSnapshot::decode_stored(&bytes).ok_or(Corrupt)?;
    check_sample_date(&snapshot, completed, prefix_only)?;
    if extended != extended_sample(&snapshot) {
        return Err(Corrupt);
    }
    Ok(snapshot)
}
