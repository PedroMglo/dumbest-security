//! Catalog-only coverage at one observation cutoff, without reading samples.
use super::{
    extended_read_column,
    review::{capture_in_domain, capture_summary_in_domain},
    version, SqliteGraphCatalog, OCCURRENCE_HEADER_VERSION,
};
use crate::graph::{
    history::version_reasons, local::FILE_OBJECT_MODIFICATIONS_VERSION, GraphStoragePort,
};
use crate::StorageError::{self, Corrupt, InvalidRecord};
use ds_domain::{
    coverage::partition_review::{
        readiness_summary::ProfileReadiness, OccurrencePage, ReadinessClass, ReadinessCounts,
        SavedOccurrence, OCCURRENCE_PAGE_SIZE,
    },
    file_objects::history::Capture,
    formats::{
        occurrence_review::{
            capture_coverage::{CaptureCoverage, ReadCoverage, Snapshot},
            capture_impact::set::MAX_CAPTURES,
        },
        MAX_FORMAT_INPUT_BYTES, MAX_TERRAFORM_STATE_BYTES,
    },
    snapshot::{Profile, DOMAIN},
    RunId,
};
use rusqlite::params;
use std::collections::BTreeSet;

impl SqliteGraphCatalog {
    /// Project saved occurrence positions and readiness without opening sources or observations.
    pub fn readiness_occurrences(
        &self,
        scan: &RunId,
        scans_through: i64,
        partition: usize,
        profile: Option<Profile>,
        class_filter: Option<ReadinessClass>,
        after: Option<u32>,
    ) -> Result<OccurrencePage, StorageError> {
        if !self.persistent {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (capture, summary) = capture_summary_in_domain(&tx, scan, &self.domain)?;
        if capture.sequence > scans_through
            || profile
                .is_some_and(|profile| !profile.available_in(capture.profile_registry_version))
            || after.is_some_and(|ordinal| ordinal >= capture.candidates)
        {
            return Err(InvalidRecord);
        }
        let version_reasons = version_reasons::read(&tx, scan, &summary)?;
        let mut query = tx
            .prepare(
                "SELECT l.ordinal, l.profile, c.ordinal IS NOT NULL, l.size_bytes<=?2
             FROM locations l
             LEFT JOIN file_object_changes c ON c.snapshot_id=l.snapshot_id AND c.ordinal=l.ordinal
             WHERE l.snapshot_id=?1
             ORDER BY l.ordinal",
            )
            .map_err(|_| Corrupt)?;
        let mut rows = query
            .query(params![scan.as_str(), MAX_FORMAT_INPUT_BYTES])
            .map_err(|_| Corrupt)?;
        let mut count = 0;
        let mut page = OccurrencePage {
            partition,
            class_filter,
            after,
            next_after: None,
            matches_before: 0,
            matching_occurrences: 0,
            version_reasons_recorded: version_reasons.is_some(),
            items: Vec::with_capacity(OCCURRENCE_PAGE_SIZE),
        };
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let ordinal: u32 = row.get(0).map_err(|_| Corrupt)?;
            if ordinal != count || count >= capture.candidates {
                return Err(Corrupt);
            }
            count += 1;
            let filename_profile = row
                .get_ref(1)
                .ok()
                .and_then(|label| label.as_str().ok())
                .and_then(Profile::parse)
                .filter(|profile| profile.available_in(capture.profile_registry_version))
                .ok_or(Corrupt)?;
            let readiness = ReadinessClass::from_metadata(
                row.get(2).map_err(|_| Corrupt)?,
                row.get(3).map_err(|_| Corrupt)?,
            );
            if profile.is_some_and(|profile| profile != filename_profile)
                || class_filter.is_some_and(|class| class != readiness)
            {
                continue;
            }
            page.matching_occurrences += 1;
            if after.is_some_and(|after| ordinal <= after) {
                page.matches_before += 1;
            } else if page.items.len() < OCCURRENCE_PAGE_SIZE {
                page.items.push(SavedOccurrence {
                    ordinal,
                    profile: filename_profile,
                    readiness,
                    untracked_reason: version_reasons
                        .as_ref()
                        .and_then(|diagnostics| diagnostics.reasons[ordinal as usize]),
                    hard_link_group: version_reasons
                        .as_ref()
                        .and_then(|diagnostics| diagnostics.hard_links.get(&ordinal).copied()),
                });
            }
        }
        if count != capture.candidates {
            return Err(Corrupt);
        }
        if page.matching_occurrences - page.matches_before > OCCURRENCE_PAGE_SIZE as u32 {
            page.next_after = page.items.last().map(|item| item.ordinal);
        }
        Ok(page)
    }

    pub fn capture_format_coverage(
        &self,
        scans: &[RunId],
        through: Option<i64>,
    ) -> Result<Snapshot, StorageError> {
        self.capture_format_coverage_with_profile(scans, through, None)
    }

    pub fn capture_format_coverage_with_profile(
        &self,
        scans: &[RunId],
        through: Option<i64>,
        profile: Option<Profile>,
    ) -> Result<Snapshot, StorageError> {
        self.read_capture_format_coverage(scans, through, profile, self.domain != DOMAIN)
    }

    /// Count saved file versions and sizes without consulting format observations.
    pub fn capture_format_readiness(
        &self,
        scans: &[RunId],
        profile: Option<Profile>,
    ) -> Result<Snapshot, StorageError> {
        self.read_capture_format_coverage(scans, None, profile, true)
    }

    /// Group saved readiness by filename profile without reading the observation journal.
    pub fn capture_readiness_by_profile(
        &self,
        scans: &[RunId],
        scans_through: i64,
    ) -> Result<Vec<(Capture, ProfileReadiness)>, StorageError> {
        if !self.persistent
            || !(1..=MAX_CAPTURES).contains(&scans.len())
            || scans
                .iter()
                .map(RunId::as_str)
                .collect::<BTreeSet<_>>()
                .len()
                != scans.len()
        {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        if version(&tx)? < FILE_OBJECT_MODIFICATIONS_VERSION {
            return Err(InvalidRecord);
        }
        let mut query = tx
            .prepare(
                "SELECT l.profile, c.ordinal IS NOT NULL, l.size_bytes<=?2, count(*)
             FROM locations l
             LEFT JOIN file_object_changes c ON c.snapshot_id=l.snapshot_id AND c.ordinal=l.ordinal
             WHERE l.snapshot_id=?1
             GROUP BY 1,2,3",
            )
            .map_err(|_| Corrupt)?;
        let mut result = Vec::with_capacity(scans.len());
        for scan in scans {
            let (capture, unprofiled) = capture_in_domain(&tx, scan, &self.domain)?;
            if capture.sequence > scans_through {
                return Err(InvalidRecord);
            }
            self.load_graph(scan)?.ok_or(Corrupt)?;
            let mut rows = query
                .query(params![scan.as_str(), MAX_FORMAT_INPUT_BYTES])
                .map_err(|_| Corrupt)?;
            let mut profiles = ProfileReadiness::default();
            let mut total = 0u64;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                let profile = row
                    .get_ref(0)
                    .ok()
                    .and_then(|label| label.as_str().ok())
                    .and_then(Profile::parse)
                    .filter(|profile| profile.available_in(capture.profile_registry_version))
                    .ok_or(Corrupt)?;
                let class = ReadinessClass::from_metadata(
                    row.get(1).map_err(|_| Corrupt)?,
                    row.get(2).map_err(|_| Corrupt)?,
                );
                let count: u32 = row.get(3).map_err(|_| Corrupt)?;
                total += u64::from(count);
                if total > u64::from(capture.candidates) {
                    return Err(Corrupt);
                }
                let mut counts = ReadinessCounts::default();
                match class {
                    ReadinessClass::WithinReadLimit => counts.within_read_limit = count,
                    ReadinessClass::AboveReadLimit => counts.above_read_limit = count,
                    ReadinessClass::Untracked => counts.untracked = count,
                }
                profiles.add(profile, counts).ok_or(Corrupt)?;
            }
            if total != u64::from(capture.candidates)
                || profiles.counts(Profile::UnprofiledFile).total() != unprofiled
            {
                return Err(Corrupt);
            }
            result.push((capture, profiles));
        }
        Ok(result)
    }

    fn read_capture_format_coverage(
        &self,
        scans: &[RunId],
        through: Option<i64>,
        profile: Option<Profile>,
        metadata_only: bool,
    ) -> Result<Snapshot, StorageError> {
        if !self.persistent
            || !(1..=MAX_CAPTURES).contains(&scans.len())
            || scans
                .iter()
                .map(RunId::as_str)
                .collect::<BTreeSet<_>>()
                .len()
                != scans.len()
        {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let version = version(&tx)?;
        if version < 4 {
            return Err(InvalidRecord);
        }
        let through = if metadata_only {
            if through.is_some_and(|through| through != 0) {
                return Err(InvalidRecord);
            }
            0
        } else {
            self.occurrence_format_watermark(through)?
        };
        let (tracked, tracked_join) = if version >= FILE_OBJECT_MODIFICATIONS_VERSION {
            (
                "c.ordinal IS NOT NULL",
                "LEFT JOIN file_object_changes c ON c.snapshot_id=l.snapshot_id AND c.ordinal=l.ordinal",
            )
        } else {
            ("0", "")
        };
        let allows_prefix = !metadata_only && version >= OCCURRENCE_HEADER_VERSION;
        let (observed, extended, observation_join) = if metadata_only {
            ("0", "0", "")
        } else {
            (
                "v.sequence IS NOT NULL",
                extended_read_column(&tx)?,
                "LEFT JOIN verified_occurrence_formats v ON v.sequence=(
                    SELECT sequence FROM verified_occurrence_formats
                    WHERE snapshot_id=l.snapshot_id AND ordinal=l.ordinal AND sequence<=?2
                    ORDER BY sequence DESC LIMIT 1)",
            )
        };
        let mut counts = tx
            .prepare(&format!(
                "SELECT {tracked}, l.size_bytes<=?3, {observed}, ({extended}),
                    (?4 IS NOT NULL AND l.profile=?4), l.size_bytes<=?5, count(*)
                 FROM locations l
                 {tracked_join}
                 {observation_join}
                 WHERE l.snapshot_id=?1
                 GROUP BY 1,2,3,4,5,6"
            ))
            .map_err(|_| Corrupt)?;
        let mut captures = Vec::with_capacity(scans.len());
        let mut profile_reads = Vec::new();
        for scan in scans {
            let (capture, _) = capture_in_domain(&tx, scan, &self.domain)?;
            if metadata_only {
                self.load_graph(scan)?.ok_or(Corrupt)?;
            }
            if profile
                .is_some_and(|profile| !profile.available_in(capture.profile_registry_version))
            {
                return Err(InvalidRecord);
            }
            let mut rows = counts
                .query(params![
                    scan.as_str(),
                    through,
                    MAX_FORMAT_INPUT_BYTES,
                    profile.map(Profile::label),
                    MAX_TERRAFORM_STATE_BYTES,
                ])
                .map_err(|_| Corrupt)?;
            let mut all = ReadCoverage::default();
            let mut selected = ReadCoverage::default();
            let mut total = 0u64;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                let tracked: bool = row.get(0).map_err(|_| Corrupt)?;
                let within_limit: bool = row.get(1).map_err(|_| Corrupt)?;
                let observed: bool = row.get(2).map_err(|_| Corrupt)?;
                let extended: bool = row.get(3).map_err(|_| Corrupt)?;
                let matches_profile: bool = row.get(4).map_err(|_| Corrupt)?;
                let within_extended_bound: bool = row.get(5).map_err(|_| Corrupt)?;
                let count: u32 = row.get(6).map_err(|_| Corrupt)?;
                total += u64::from(count);
                if total > u64::from(capture.candidates) || (extended && !within_extended_bound) {
                    return Err(Corrupt);
                }
                for reads in
                    std::iter::once(&mut all).chain(matches_profile.then_some(&mut selected))
                {
                    match (observed, tracked, within_limit) {
                        (true, true, _) if within_limit || extended => {
                            reads.coverage.observed += count
                        }
                        (true, true, false) if allows_prefix => {
                            reads.coverage.observed += count;
                            reads.prefix_observed += count;
                        }
                        (true, _, _) => return Err(Corrupt),
                        (false, false, _) => reads.coverage.untracked += count,
                        (false, true, false) => reads.coverage.above_read_limit += count,
                        (false, true, true) => reads.coverage.awaiting_observation += count,
                    }
                }
            }
            captures.push(CaptureCoverage {
                capture,
                coverage: all.coverage,
                prefix_observed: all.prefix_observed,
            });
            if profile.is_some() {
                profile_reads.push(selected);
            }
        }
        let mut snapshot = Snapshot::new(through, captures).ok_or(Corrupt)?;
        if metadata_only {
            snapshot = snapshot.with_local_metadata().ok_or(Corrupt)?;
        }
        match profile {
            Some(profile) => snapshot.with_profile(profile, profile_reads).ok_or(Corrupt),
            None => Ok(snapshot),
        }
    }
}
