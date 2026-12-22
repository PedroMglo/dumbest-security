//! Bind an ordered plan to a resumable local capture namespace.
use super::{
    history::{check_version_tracking, scope_tag, tag},
    identities::WorkloadReferences,
    local, SqliteGraphCatalog,
};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{
    coverage::{ScanScope, Summary, MAX_PLAN_BYTES, MAX_PLAN_STREAM_BYTES},
    formats::occurrence_review::capture_impact::set::MAX_CAPTURES,
    snapshot::{Profile, DOMAIN},
    RunId, DEFAULT_PROFILE_REGISTRY_VERSION, PROFILE_REGISTRY_VERSION,
};
use rusqlite::{
    blob::Blob, params, Connection, OptionalExtension, Row, TransactionBehavior, MAIN_DB,
};
use std::{collections::BTreeMap, path::PathBuf};
use zeroize::Zeroizing;

pub const MAX_PREFIX: usize = 45;

pub enum TrackedPartition {
    Missing,
    Saved(Summary),
    Conflict,
}

pub struct PartitionReviewCutoffs {
    pub scans: i64,
    pub observations: i64,
    pub references: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct PartitionBinding<'a> {
    pub prefix: &'a RunId,
    pub canonical_plan: &'a [u8],
    pub profile_registry: Option<u32>,
    pub stream: bool,
    pub metadata_only: bool,
    pub with_headers: bool,
}

impl SqliteGraphCatalog {
    /// Pin the metadata journal without requiring the format observation journal.
    pub fn tracked_partition_watermark(&self, through: Option<i64>) -> Result<i64, StorageError> {
        self.require_partition_metadata()?;
        self.scan_watermark(through)
    }

    /// Pin the metadata, observation and requested reference journals in one read view.
    pub fn partition_review_cutoffs(
        &self,
        scans: Option<i64>,
        observations: Option<i64>,
        references: &WorkloadReferences,
    ) -> Result<PartitionReviewCutoffs, StorageError> {
        self.require_occurrence_formats()?;
        let _tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let scans = self.scan_watermark(scans)?;
        let observations = self.occurrence_format_watermark(observations)?;
        let references = match references {
            WorkloadReferences::Omit => None,
            WorkloadReferences::Through(through) => Some(self.workload_watermark(*through)?),
        };
        Ok(PartitionReviewCutoffs {
            scans,
            observations,
            references,
        })
    }

    /// Read saved coverage only if the capture has the requested tracked scope.
    pub fn tracked_partition_coverage(
        &self,
        scan: &RunId,
        roots: &[PathBuf],
        scope: ScanScope,
    ) -> Result<Option<Summary>, StorageError> {
        match self
            .tracked_partition_page(std::iter::once((scan, roots, scope)))?
            .pop()
        {
            Some(TrackedPartition::Saved(summary)) => Ok(Some(summary)),
            Some(TrackedPartition::Missing) => Ok(None),
            Some(TrackedPartition::Conflict) => Err(Conflict),
            None => Err(Corrupt),
        }
    }

    /// Validate one ordered page of tracked scopes in a single catalog view.
    pub fn tracked_partition_page<'a>(
        &self,
        scans: impl ExactSizeIterator<Item = (&'a RunId, &'a [PathBuf], ScanScope)>,
    ) -> Result<Vec<TrackedPartition>, StorageError> {
        self.tracked_partition_page_at(scans, None)
    }

    /// A partition saved after the pinned history sequence is missing in this view.
    pub fn tracked_partition_page_at<'a>(
        &self,
        scans: impl ExactSizeIterator<Item = (&'a RunId, &'a [PathBuf], ScanScope)>,
        through: Option<i64>,
    ) -> Result<Vec<TrackedPartition>, StorageError> {
        if scans.len() > MAX_CAPTURES {
            return Err(InvalidRecord);
        }
        if self.domain == DOMAIN {
            self.require_occurrence_formats()?;
        } else {
            self.require_partition_metadata()?;
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.scan_watermark(through)?;
        let secret = identity_key(&tx)?;
        let mut query = tx
            .prepare(
                "SELECT h.summary, h.scope=?3 AND e.snapshot_id IS NOT NULL,
                        (SELECT count(*) FROM locations WHERE snapshot_id=?1)
                 FROM history h LEFT JOIN file_object_captures e USING(snapshot_id)
                 WHERE h.snapshot_id=?1 AND h.domain_id=?2 AND h.sequence<=?4",
            )
            .map_err(|_| Corrupt)?;
        scans
            .map(|(scan, roots, scope)| {
                let scope = scope_tag(&secret[..], &self.domain, roots, scope)?;
                let stored = query
                    .query_row(params![scan.as_str(), self.domain, scope, through], |row| {
                        Ok((
                            row.get::<_, Vec<u8>>(0)?,
                            row.get::<_, bool>(1)?,
                            row.get::<_, u64>(2)?,
                        ))
                    })
                    .optional()
                    .map_err(|_| Corrupt)?;
                match stored {
                    Some((bytes, true, count)) => {
                        let summary = Summary::decode(&bytes)
                            .filter(|summary| summary.unique_candidates == count)
                            .ok_or(Corrupt)?;
                        check_version_tracking(&tx, scan, &summary)?;
                        Ok(TrackedPartition::Saved(summary))
                    }
                    Some((_, false, _)) => Ok(TrackedPartition::Conflict),
                    None => Ok(TrackedPartition::Missing),
                }
            })
            .collect()
    }

    /// Count filename profiles for an already reviewed page of immutable captures.
    /// The caller supplies only the summaries whose scopes and registries matched.
    pub fn tracked_partition_profile_counts<'a>(
        &self,
        scans: impl ExactSizeIterator<Item = (&'a RunId, &'a Summary)>,
        through: i64,
    ) -> Result<BTreeMap<&'static str, u64>, StorageError> {
        if scans.len() > MAX_CAPTURES {
            return Err(InvalidRecord);
        }
        self.require_partition_metadata()?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let mut query = tx
            .prepare(
                "SELECT l.profile, count(l.ordinal)
                 FROM history h LEFT JOIN locations l USING(snapshot_id)
                 WHERE h.snapshot_id=?1 AND h.domain_id=?2 AND h.sequence<=?3
                 GROUP BY l.profile",
            )
            .map_err(|_| Corrupt)?;
        let mut profiles = BTreeMap::new();
        for (scan, summary) in scans {
            let mut rows = query
                .query(params![scan.as_str(), self.domain, through])
                .map_err(|_| Corrupt)?;
            let mut total = 0u64;
            let mut unprofiled = 0;
            let mut found = false;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                found = true;
                let count: u64 = row.get(1).map_err(|_| Corrupt)?;
                let Some(label) = row.get::<_, Option<String>>(0).map_err(|_| Corrupt)? else {
                    if count != 0 {
                        return Err(Corrupt);
                    }
                    continue;
                };
                let profile = Profile::parse(&label)
                    .filter(|profile| profile.available_in(summary.profile_registry_version))
                    .ok_or(Corrupt)?;
                total = total
                    .checked_add(count)
                    .filter(|&value| value <= summary.unique_candidates)
                    .ok_or(Corrupt)?;
                if profile == Profile::UnprofiledFile {
                    unprofiled = count;
                }
                *profiles.entry(profile.label()).or_default() += count;
            }
            if !found
                || total != summary.unique_candidates
                || unprofiled != summary.unprofiled_candidates.unwrap_or(0)
            {
                return Err(Corrupt);
            }
        }
        Ok(profiles)
    }

    /// Keep a keyed binding in SQLCipher. Never store or return the plan bytes.
    pub fn bind_partition_capture(
        &mut self,
        prefix: &RunId,
        canonical_plan: &[u8],
        profile_registry: u32,
        with_headers: bool,
    ) -> Result<(), StorageError> {
        self.bind_partition_registry(PartitionBinding {
            prefix,
            canonical_plan,
            profile_registry: Some(profile_registry),
            stream: false,
            metadata_only: false,
            with_headers,
        })
        .map(|_| ())
    }

    pub fn bind_metadata_partition_capture(
        &mut self,
        prefix: &RunId,
        canonical_plan: &[u8],
        profile_registry: u32,
    ) -> Result<(), StorageError> {
        self.bind_partition_registry(PartitionBinding {
            prefix,
            canonical_plan,
            profile_registry: Some(profile_registry),
            stream: false,
            metadata_only: true,
            with_headers: false,
        })
        .map(|_| ())
    }

    pub fn bind_partition_stream_capture(
        &mut self,
        prefix: &RunId,
        canonical_stream: &[u8],
        profile_registry: u32,
        metadata_only: bool,
        with_headers: bool,
    ) -> Result<(), StorageError> {
        self.bind_partition_registry(PartitionBinding {
            prefix,
            canonical_plan: canonical_stream,
            profile_registry: Some(profile_registry),
            stream: true,
            metadata_only,
            with_headers,
        })
        .map(|_| ())
    }

    /// Confirm the supplied plan against an existing binding without reserving it.
    pub fn require_partition_capture_binding(
        &self,
        prefix: &RunId,
        canonical_plan: &[u8],
        profile_registry: u32,
        stream: bool,
        metadata_only: bool,
        with_headers: bool,
    ) -> Result<(), StorageError> {
        self.bound_partition_registry(PartitionBinding {
            prefix,
            canonical_plan,
            profile_registry: Some(profile_registry),
            stream,
            metadata_only,
            with_headers,
        })
        .map(|_| ())
    }

    /// Authenticate a saved plan and return its existing registry.
    pub fn bound_partition_registry(
        &self,
        request: PartitionBinding<'_>,
    ) -> Result<u32, StorageError> {
        self.check_partition_binding_catalog(request.prefix, request.metadata_only)?;
        let policy = request.policy()?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let previous = stored_binding(&tx, request.prefix)?.ok_or(InvalidRecord)?;
        request.authenticated_registry(&identity_key(&tx)?[..], &self.domain, policy, previous)
    }

    fn require_partition_metadata(&self) -> Result<(), StorageError> {
        if !self.persistent || local::version(&self.connection)? < local::PARTITION_CAPTURE_VERSION
        {
            return Err(InvalidRecord);
        }
        Ok(())
    }

    fn check_partition_binding_catalog(
        &self,
        prefix: &RunId,
        metadata_only: bool,
    ) -> Result<(), StorageError> {
        self.require_partition_metadata()?;
        if !metadata_only {
            self.require_occurrence_formats()?;
        }
        if prefix.as_str().len() > MAX_PREFIX {
            return Err(InvalidRecord);
        }
        Ok(())
    }

    /// Resume the authenticated binding or reserve a new one with the selected registry.
    pub fn bind_partition_registry(
        &mut self,
        request: PartitionBinding<'_>,
    ) -> Result<u32, StorageError> {
        self.bind_partition(request, false)
    }

    /// Archive metadata-only selections inside SQLCipher after binding their exact plan.
    pub fn archive_partition_plan(
        &mut self,
        request: PartitionBinding<'_>,
    ) -> Result<u32, StorageError> {
        if !request.metadata_only
            || !plan_size_valid(request.stream, request.canonical_plan.len())
            || local::version(&self.connection)? < local::PARTITION_PLAN_ARCHIVE_FORMAT
        {
            return Err(InvalidRecord);
        }
        self.bind_partition(request, true)
    }

    fn bind_partition(
        &mut self,
        request: PartitionBinding<'_>,
        archive: bool,
    ) -> Result<u32, StorageError> {
        self.check_partition_binding_catalog(request.prefix, request.metadata_only)?;
        let policy = request.policy()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let secret = identity_key(&tx)?;
        let profile_registry = if let Some(previous) = stored_binding(&tx, request.prefix)? {
            let registry =
                request.authenticated_registry(&secret[..], &self.domain, policy, previous)?;
            if !archive {
                return Ok(registry);
            }
            registry
        } else {
            // A separate scan already using this namespace cannot serve as this batch's journal.
            let pattern = format!("{}-scan-[0-9][0-9][0-9][0-9][0-9]", request.prefix.as_str());
            if tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM graph_snapshots
                 WHERE domain_id=?1 AND evidence_mode='catalog' AND snapshot_id GLOB ?2)",
                    params![self.domain, pattern],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(|_| Corrupt)?
            {
                return Err(Conflict);
            }
            let registry = request
                .profile_registry
                .unwrap_or(DEFAULT_PROFILE_REGISTRY_VERSION);
            let binding = request.tag(&secret[..], &self.domain, policy, registry)?;
            tx.execute(
                "INSERT INTO partition_capture_plans (prefix,binding) VALUES (?1,?2)",
                params![request.prefix.as_str(), binding],
            )
            .map_err(|_| Unavailable)?;
            registry
        };
        if archive {
            if let Some(saved) = find_archive(&tx, request.prefix)? {
                if saved.stream != request.stream || saved.registry != profile_registry {
                    return Err(Corrupt);
                }
                // The binding already authenticated the supplied bytes. Compare
                // the retained plan incrementally before accepting the retry.
                saved.check_bytes(&tx, request.canonical_plan)?;
            } else {
                tx.execute(
                    "INSERT INTO partition_plan_archives (prefix,stream,registry,canonical_plan)
                         VALUES (?1,?2,?3,?4)",
                    params![
                        request.prefix.as_str(),
                        request.stream,
                        profile_registry,
                        request.canonical_plan
                    ],
                )
                .map_err(|_| Unavailable)?;
            }
        }
        tx.commit().map_err(|_| Unavailable)?;
        Ok(profile_registry)
    }

    /// Reopen a plan for a local metadata worker. No portable archive is emitted.
    pub fn read_archived_partition_plan(
        &self,
        prefix: &RunId,
        stream: bool,
        profile_registry: Option<u32>,
    ) -> Result<(u32, Vec<u8>), StorageError> {
        self.check_partition_binding_catalog(prefix, true)?;
        if local::version(&self.connection)? < local::PARTITION_PLAN_ARCHIVE_FORMAT {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let secret = identity_key(&tx)?;
        let plan = find_archive(&tx, prefix)?.ok_or(InvalidRecord)?;
        if plan.stream != stream || profile_registry.is_some_and(|version| version != plan.registry)
        {
            return Err(Conflict);
        }
        let mut bytes = plan.read(&tx, prefix, &secret[..], &self.domain)?;
        Ok((plan.registry, std::mem::take(&mut *bytes)))
    }

    pub(super) fn verify_partition_plan_archives(
        &self,
        db: &Connection,
    ) -> Result<(), StorageError> {
        let secret = identity_key(db)?;
        let mut query = db.prepare(ARCHIVED_PLANS).map_err(|_| Corrupt)?;
        let mut rows = query.query([]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let value = row.get_ref(0).map_err(|_| Corrupt)?;
            let prefix = RunId::parse(value.as_str().map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            archive_metadata(row)?.read(db, &prefix, &secret[..], &self.domain)?;
        }
        Ok(())
    }
}

const ARCHIVED_PLANS: &str = "SELECT a.prefix,a.rowid,a.stream,a.registry,b.binding
     FROM partition_plan_archives a
     LEFT JOIN partition_capture_plans b ON b.prefix=a.prefix";

fn plan_size_valid(stream: bool, len: usize) -> bool {
    let max = if stream {
        MAX_PLAN_STREAM_BYTES
    } else {
        MAX_PLAN_BYTES
    };
    (1..=max).contains(&len)
}

struct ArchivedPlan {
    row_id: i64,
    stream: bool,
    registry: u32,
    binding: [u8; 32],
}

fn find_archive(db: &Connection, prefix: &RunId) -> Result<Option<ArchivedPlan>, StorageError> {
    let mut query = db
        .prepare(&format!("{ARCHIVED_PLANS} WHERE a.prefix=?1"))
        .map_err(|_| Corrupt)?;
    let mut rows = query.query([prefix.as_str()]).map_err(|_| Corrupt)?;
    rows.next()
        .map_err(|_| Corrupt)?
        .map(archive_metadata)
        .transpose()
}

fn archive_metadata(row: &Row<'_>) -> Result<ArchivedPlan, StorageError> {
    let stream = match row.get::<_, u8>(2).map_err(|_| Corrupt)? {
        0 => false,
        1 => true,
        _ => return Err(Corrupt),
    };
    Ok(ArchivedPlan {
        row_id: row.get(1).map_err(|_| Corrupt)?,
        stream,
        registry: row.get(3).map_err(|_| Corrupt)?,
        binding: row.get(4).map_err(|_| Corrupt)?,
    })
}

impl ArchivedPlan {
    fn open_blob<'a>(&self, db: &'a Connection) -> Result<Blob<'a>, StorageError> {
        db.blob_open(
            MAIN_DB,
            "partition_plan_archives",
            "canonical_plan",
            self.row_id,
            true,
        )
        .map_err(|_| Corrupt)
    }

    fn check_bytes(&self, db: &Connection, expected: &[u8]) -> Result<(), StorageError> {
        let blob = self.open_blob(db)?;
        if blob.len() != expected.len() {
            return Err(Corrupt);
        }
        let mut buffer = Zeroizing::new([0u8; 32 * 1024]);
        let mut offset = 0;
        for expected_chunk in expected.chunks(buffer.len()) {
            let actual_chunk = &mut buffer[..expected_chunk.len()];
            blob.read_at_exact(actual_chunk, offset)
                .map_err(|_| Corrupt)?;
            if actual_chunk != expected_chunk {
                return Err(Corrupt);
            }
            offset += expected_chunk.len();
        }
        blob.close().map_err(|_| Corrupt)
    }

    fn read(
        &self,
        db: &Connection,
        prefix: &RunId,
        secret: &[u8],
        domain: &str,
    ) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        // Check the size through the BLOB handle before loading the plan.
        let blob = self.open_blob(db)?;
        let len = blob.len();
        if prefix.as_str().len() > MAX_PREFIX || !plan_size_valid(self.stream, len) {
            return Err(Corrupt);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(len).map_err(|_| Unavailable)?;
        bytes.resize(len, 0);
        blob.read_at_exact(&mut bytes, 0).map_err(|_| Corrupt)?;
        blob.close().map_err(|_| Corrupt)?;
        let request = PartitionBinding {
            prefix,
            canonical_plan: &bytes,
            profile_registry: Some(self.registry),
            stream: self.stream,
            metadata_only: true,
            with_headers: false,
        };
        request
            .authenticated_registry(
                secret,
                domain,
                request.policy().map_err(|_| Corrupt)?,
                self.binding,
            )
            .map_err(|_| Corrupt)?;
        Ok(bytes)
    }
}

impl PartitionBinding<'_> {
    fn policy(self) -> Result<u8, StorageError> {
        if (self.metadata_only && self.with_headers)
            || self
                .profile_registry
                .is_some_and(|version| !(1..=PROFILE_REGISTRY_VERSION).contains(&version))
        {
            return Err(InvalidRecord);
        }
        // Keep the bytes stored in existing single-plan and stream bindings.
        let mode = if self.metadata_only {
            2
        } else {
            u8::from(self.with_headers)
        };
        Ok(mode + if self.stream { 3 } else { 0 })
    }

    fn authenticated_registry(
        self,
        secret: &[u8],
        domain: &str,
        policy: u8,
        previous: [u8; 32],
    ) -> Result<u32, StorageError> {
        // Version 1 archives are readable, but new scans cannot run its classifier.
        let versions = self
            .profile_registry
            .map_or(2..=PROFILE_REGISTRY_VERSION, |version| version..=version);
        for version in versions.rev() {
            if self.tag(secret, domain, policy, version)? == previous {
                return Ok(version);
            }
        }
        Err(Conflict)
    }

    fn tag(
        self,
        secret: &[u8],
        domain: &str,
        policy: u8,
        profile_registry: u32,
    ) -> Result<[u8; 32], StorageError> {
        let registry = profile_registry.to_be_bytes();
        let policy = [policy];
        tag(
            secret,
            b"ds.partition.capture.v1",
            domain,
            [
                self.prefix.as_str().as_bytes(),
                &registry,
                &policy,
                self.canonical_plan,
            ]
            .into_iter(),
        )
    }
}

fn stored_binding(db: &Connection, prefix: &RunId) -> Result<Option<[u8; 32]>, StorageError> {
    db.query_row(
        "SELECT binding FROM partition_capture_plans WHERE prefix=?1",
        [prefix.as_str()],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| Corrupt)
}

fn identity_key(db: &Connection) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    db.query_row(
        "SELECT key_bytes FROM local_identity WHERE singleton=1",
        [],
        |row| row.get(0),
    )
    .map(Zeroizing::new)
    .map_err(|_| Corrupt)
}
