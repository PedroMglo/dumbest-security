//! Reacquire pending occurrences from an explicitly repeated metadata scope.
use super::{
    super::{epoch_tag, file_tags, tag},
    SqliteGraphCatalog,
};
use crate::{
    graph::{history::scope_tag, local::VERIFIED_FORMAT_ORIGINS_VERSION},
    StorageError::{self, Corrupt, InvalidRecord},
};
use ds_domain::{
    coverage::{ScanScope, Summary},
    file_objects::FileObjectCapture,
    formats::{
        occurrence_review::{transfer::ReviewRequest, Filter, Page},
        MAX_FORMAT_INPUT_BYTES,
    },
    snapshot::{Profile, MAX_PROFILES},
    RunId, ScanReport,
};
use rusqlite::{params, OptionalExtension, Row, Transaction};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};
use zeroize::Zeroizing;

pub struct PendingFormatSelection {
    pub include_headers: bool,
    pub profile: Option<Profile>,
    pub after: Option<u32>,
    pub limit: usize,
}

pub type PendingFormatPlan = RecordedVersionPlan;

/// Internal, ephemeral selection of exact recorded file versions.
pub struct RecordedVersionPlan {
    capture: RecordedScope,
    anchors: Vec<Anchor>,
    next_after: Option<u32>,
}

struct RecordedScope {
    secret: Zeroizing<[u8; 32]>,
    domain: String,
    scope: [u8; 32],
    epoch: Option<[u8; 32]>,
    summary: Summary,
}

struct Anchor {
    ordinal: u32,
    location: [u8; 32],
    size: u64,
    profile: String,
    tags: Option<[[u8; 32]; 3]>,
}

impl Anchor {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            ordinal: row.get(0)?,
            location: row.get(1)?,
            size: row.get(2)?,
            profile: row.get(3)?,
            tags: match [row.get(4)?, row.get(5)?, row.get(6)?] {
                [Some(object), Some(modification), Some(change)] => {
                    Some([object, modification, change])
                }
                _ => None,
            },
        })
    }
}

impl RecordedScope {
    fn read(
        tx: &Transaction<'_>,
        domain: &str,
        scan: &RunId,
        roots: &[PathBuf],
        scope: ScanScope,
    ) -> Result<Self, StorageError> {
        if roots.is_empty()
            || roots.len() > 1024
            || roots.iter().any(|root| !root.is_absolute())
            || roots.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(InvalidRecord);
        }
        let secret = Zeroizing::new(
            tx.query_row(
                "SELECT key_bytes FROM local_identity WHERE singleton=1",
                [],
                |row| row.get::<_, [u8; 32]>(0),
            )
            .map_err(|_| Corrupt)?,
        );
        let scope = scope_tag(&secret[..], domain, roots, scope)?;
        let (bytes, epoch): (Vec<u8>, Option<[u8; 32]>) = tx.query_row(
            "SELECT h.summary,e.epoch_tag FROM history h LEFT JOIN file_object_captures e USING(snapshot_id)
             WHERE h.snapshot_id=?1 AND h.domain_id=?2 AND h.scope=?3",
            params![scan.as_str(), domain, scope], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().map_err(|_| Corrupt)?.ok_or(InvalidRecord)?;
        Ok(Self {
            secret,
            domain: domain.to_owned(),
            scope,
            epoch,
            summary: Summary::decode(&bytes).ok_or(Corrupt)?,
        })
    }
}

/// Private routing record for the launcher, never part of a public receipt.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedPendingFormat {
    pub ordinal: u32,
    pub route: PendingFormatRoute,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PendingFormatRoute {
    Matched { path_hex: String },
    Unresolved(PendingFormatUnresolved),
}

impl PendingFormatRoute {
    pub fn path_hex(&self) -> Option<&str> {
        match self {
            Self::Matched { path_hex } => Some(path_hex),
            Self::Unresolved(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingFormatUnresolved {
    LocationNotObserved,
    CaptureEpochMismatch,
    VersionEvidenceUnavailable,
    VersionMismatch,
}

struct CurrentLocation<'a> {
    path_hex: &'a str,
    unresolved: Option<PendingFormatUnresolved>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedPendingFormats {
    pub metadata_complete: Option<bool>,
    pub next_after: Option<u32>,
    pub items: Vec<ResolvedPendingFormat>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OccurrenceLocation {
    VersionMatched(String),
    LocationOnly(String),
    Unresolved,
    Untracked,
}

impl RecordedVersionPlan {
    pub fn registry_version(&self) -> u32 {
        self.capture.summary.profile_registry_version
    }

    /// There are no recorded versions to recheck.
    pub fn is_empty(&self) -> bool {
        self.anchors.iter().all(|anchor| anchor.tags.is_none())
    }

    pub fn has_locations(&self) -> bool {
        !self.anchors.is_empty()
    }

    /// Current traversal order can differ from the original occurrence order.
    /// Match by keyed location and change evidence, then emit original order.
    pub fn resolve(
        self,
        report: &ScanReport,
        current: &FileObjectCapture,
    ) -> Result<ResolvedPendingFormats, StorageError> {
        let mut found = self.find_paths(report, current, true)?;
        Ok(ResolvedPendingFormats {
            metadata_complete: Some(report.complete_within_requested_scope),
            next_after: self.next_after,
            items: self
                .anchors
                .into_iter()
                .filter(|anchor| anchor.tags.is_some())
                .map(|anchor| ResolvedPendingFormat {
                    ordinal: anchor.ordinal,
                    route: match found.remove(&anchor.ordinal) {
                        Some(CurrentLocation {
                            path_hex,
                            unresolved: None,
                        }) => PendingFormatRoute::Matched {
                            path_hex: path_hex.to_owned(),
                        },
                        Some(CurrentLocation {
                            unresolved: Some(reason),
                            ..
                        }) => PendingFormatRoute::Unresolved(reason),
                        None => PendingFormatRoute::Unresolved(
                            PendingFormatUnresolved::LocationNotObserved,
                        ),
                    },
                })
                .collect(),
        })
    }

    /// Resolve terminal-only paths without promoting a location to a version claim.
    pub fn locate(
        self,
        report: &ScanReport,
        current: &FileObjectCapture,
        include_location_only: bool,
    ) -> Result<BTreeMap<u32, OccurrenceLocation>, StorageError> {
        let mut found: BTreeMap<_, _> = self
            .find_paths(report, current, include_location_only)?
            .into_iter()
            .map(|(ordinal, location)| {
                let path_hex = location.path_hex.to_owned();
                let location = if location.unresolved.is_none() {
                    OccurrenceLocation::VersionMatched(path_hex)
                } else {
                    OccurrenceLocation::LocationOnly(path_hex)
                };
                (ordinal, location)
            })
            .collect();
        for anchor in self.anchors {
            found
                .entry(anchor.ordinal)
                .or_insert(if anchor.tags.is_some() {
                    OccurrenceLocation::Unresolved
                } else {
                    OccurrenceLocation::Untracked
                });
        }
        Ok(found)
    }

    fn find_paths<'a>(
        &self,
        report: &'a ScanReport,
        current: &FileObjectCapture,
        include_unmatched: bool,
    ) -> Result<BTreeMap<u32, CurrentLocation<'a>>, StorageError> {
        use PendingFormatUnresolved::*;

        if !report.structurally_valid()
            || report.profile_registry_version != self.registry_version()
            || report.candidates.len() != current.objects.len()
        {
            return Err(InvalidRecord);
        }
        let secret = &self.capture.secret[..];
        let domain = &self.capture.domain;
        let epoch = epoch_tag(secret, domain, &self.capture.scope, &current.boot_id)?;
        let same_epoch = Some(epoch) == self.capture.epoch;
        let mut found = BTreeMap::new();
        if !same_epoch && !include_unmatched {
            return Ok(found);
        }
        let by_location: BTreeMap<_, _> = self
            .anchors
            .iter()
            .map(|anchor| (anchor.location, anchor))
            .collect();
        if by_location.len() != self.anchors.len() {
            return Err(Corrupt);
        }
        for (candidate, file) in report.candidates.iter().zip(&current.objects) {
            if file.is_none() && !include_unmatched {
                continue;
            }
            let location = tag(
                secret,
                b"ds.location.v1",
                domain,
                std::iter::once(candidate.path_hex.as_bytes()),
            )?;
            let Some(anchor) = by_location.get(&location) else {
                continue;
            };
            let unresolved = match (same_epoch, file, anchor.tags) {
                (false, _, _) => Some(CaptureEpochMismatch),
                (true, Some(file), Some(tags)) => match file_tags(secret, domain, &epoch, file)? {
                    None => Some(VersionEvidenceUnavailable),
                    Some(current_tags)
                        if current_tags == tags
                            && candidate.size_bytes == anchor.size
                            && candidate.profile_id == anchor.profile =>
                    {
                        None
                    }
                    Some(_) => Some(VersionMismatch),
                },
                _ => Some(VersionEvidenceUnavailable),
            };
            if unresolved.is_some() && !include_unmatched {
                continue;
            }
            let location = CurrentLocation {
                path_hex: &candidate.path_hex,
                unresolved,
            };
            if found.insert(anchor.ordinal, location).is_some() {
                return Err(Corrupt);
            }
        }
        Ok(found)
    }
}

impl SqliteGraphCatalog {
    pub fn plan_pending_formats(
        &self,
        scan: &RunId,
        roots: &[PathBuf],
        scope: impl Into<ScanScope>,
        include_headers: bool,
        after: Option<u32>,
        limit: usize,
    ) -> Result<PendingFormatPlan, StorageError> {
        self.plan_pending_format_selection(
            scan,
            roots,
            scope,
            PendingFormatSelection {
                include_headers,
                profile: None,
                after,
                limit,
            },
        )
    }

    pub fn plan_pending_format_selection(
        &self,
        scan: &RunId,
        roots: &[PathBuf],
        scope: impl Into<ScanScope>,
        selection: PendingFormatSelection,
    ) -> Result<PendingFormatPlan, StorageError> {
        let PendingFormatSelection {
            include_headers,
            profile,
            after,
            limit,
        } = selection;
        self.require_occurrence_formats()?;
        if include_headers {
            self.require_occurrence_headers()?;
        }
        if !(1..=MAX_PROFILES).contains(&limit) {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let capture = RecordedScope::read(&tx, &self.domain, scan, roots, scope.into())?;
        if capture.epoch.is_none()
            || after.is_some_and(|ordinal| u64::from(ordinal) >= capture.summary.unique_candidates)
            || profile.is_some_and(|profile| {
                !profile.available_in(capture.summary.profile_registry_version)
            })
        {
            return Err(InvalidRecord);
        }
        let mut stmt = tx.prepare(
            "SELECT l.ordinal,l.location_tag,l.size_bytes,l.profile,o.object_tag,m.modification_tag,c.change_tag
             FROM locations l
             JOIN file_object_tags o ON o.snapshot_id=l.snapshot_id AND o.ordinal=l.ordinal
             JOIN file_object_modifications m ON m.snapshot_id=l.snapshot_id AND m.ordinal=l.ordinal
             JOIN file_object_changes c ON c.snapshot_id=l.snapshot_id AND c.ordinal=l.ordinal
             WHERE l.snapshot_id=?1 AND l.ordinal>?2 AND (l.size_bytes<=?3 OR ?5)
               AND (?6 IS NULL OR l.profile=?6)
               AND NOT EXISTS(SELECT 1 FROM verified_occurrence_formats r
                   WHERE r.snapshot_id=l.snapshot_id AND r.ordinal=l.ordinal)
             ORDER BY l.ordinal LIMIT ?4",
        ).map_err(|_| Corrupt)?;
        let mut anchors = stmt
            .query_map(
                params![
                    scan.as_str(),
                    after.map_or(-1, i64::from),
                    MAX_FORMAT_INPUT_BYTES,
                    limit + 1,
                    include_headers,
                    profile.map(Profile::label),
                ],
                Anchor::read,
            )
            .map_err(|_| Corrupt)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Corrupt)?;
        let next_after = if anchors.len() > limit {
            anchors.pop();
            anchors.last().map(|anchor| anchor.ordinal)
        } else {
            None
        };
        Ok(RecordedVersionPlan {
            capture,
            anchors,
            next_after,
        })
    }

    /// Select saved locations and any tracked versions for explicit, sorted positions.
    pub fn plan_recorded_versions(
        &self,
        scan: &RunId,
        roots: &[PathBuf],
        scope: ScanScope,
        ordinals: &[u32],
    ) -> Result<RecordedVersionPlan, StorageError> {
        if super::version(&self.connection)? < VERIFIED_FORMAT_ORIGINS_VERSION {
            return Err(InvalidRecord);
        }
        if !(1..=super::super::MAX_VERIFIED_FORMAT_BATCH).contains(&ordinals.len())
            || ordinals.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let capture = RecordedScope::read(&tx, &self.domain, scan, roots, scope)?;
        Self::select_recorded_versions(&tx, scan, capture, ordinals)
    }

    /// Resolve a page of evidence and its recorded file anchors at one catalog snapshot.
    pub fn plan_recorded_evidence(
        &self,
        scan: &RunId,
        roots: &[PathBuf],
        scope: ScanScope,
        through: Option<i64>,
        after: Option<u32>,
        filter: Filter,
    ) -> Result<(RecordedVersionPlan, Page), StorageError> {
        if !filter.is_evidence() {
            return Err(InvalidRecord);
        }
        self.plan_recorded_filtered_versions(scan, roots, scope, through, after, filter)
    }

    /// Select one page of saved evidence or read gaps and its file anchors together.
    pub fn plan_recorded_filtered_versions(
        &self,
        scan: &RunId,
        roots: &[PathBuf],
        scope: ScanScope,
        through: Option<i64>,
        after: Option<u32>,
        filter: Filter,
    ) -> Result<(RecordedVersionPlan, Page), StorageError> {
        let request = ReviewRequest {
            through,
            after,
            filter,
            count_matches: filter.is_evidence(),
            ..Default::default()
        };
        if !request.valid() || (!filter.is_evidence() && filter.read_gap().is_none()) {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let capture = RecordedScope::read(&tx, &self.domain, scan, roots, scope)?;
        let page = self.review_occurrence_transaction(&tx, scan, request)?;
        let ordinals: Vec<_> = page
            .items
            .iter()
            .map(|entry| entry.position.ordinal)
            .collect();
        let plan = Self::select_recorded_versions(&tx, scan, capture, &ordinals)?;
        Ok((plan, page))
    }

    fn select_recorded_versions(
        tx: &Transaction<'_>,
        scan: &RunId,
        capture: RecordedScope,
        ordinals: &[u32],
    ) -> Result<RecordedVersionPlan, StorageError> {
        if ordinals
            .last()
            .is_some_and(|last| u64::from(*last) >= capture.summary.unique_candidates)
        {
            return Err(InvalidRecord);
        }
        let mut stmt = tx.prepare(
            "SELECT l.ordinal,l.location_tag,l.size_bytes,l.profile,o.object_tag,m.modification_tag,c.change_tag
             FROM locations l
             LEFT JOIN file_object_tags o ON o.snapshot_id=l.snapshot_id AND o.ordinal=l.ordinal
             LEFT JOIN file_object_modifications m ON m.snapshot_id=l.snapshot_id AND m.ordinal=l.ordinal
             LEFT JOIN file_object_changes c ON c.snapshot_id=l.snapshot_id AND c.ordinal=l.ordinal
             WHERE l.snapshot_id=?1 AND l.ordinal=?2",
        ).map_err(|_| Corrupt)?;
        let mut anchors = Vec::with_capacity(ordinals.len());
        for ordinal in ordinals {
            if let Some(anchor) = stmt
                .query_row(params![scan.as_str(), ordinal], Anchor::read)
                .optional()
                .map_err(|_| Corrupt)?
            {
                anchors.push(anchor);
            }
        }
        if capture.epoch.is_none() && anchors.iter().any(|anchor| anchor.tags.is_some()) {
            return Err(Corrupt);
        }
        Ok(RecordedVersionPlan {
            capture,
            anchors,
            next_after: None,
        })
    }
}
