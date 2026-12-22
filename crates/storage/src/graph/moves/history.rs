use super::{capture_epoch, supported, SqliteGraphCatalog};
use crate::{
    graph::{identities::EffectiveDecisions, reviews::nanos, GraphStoragePort as _},
    StorageError::{self, Corrupt, InvalidRecord},
};
use ds_domain::{
    coverage::Summary,
    file_objects::history::{
        Annotations, AtPath, Capture, Entry, FileObservation, FormatHistory, Location, Membership,
        Page, Position, RecordedFormats, Unavailable, VerifiedFormatHistory, VerifiedFormats,
        PAGE_SIZE,
    },
    graph::timestamp,
    identity_lineage::journal::Decision,
    snapshot::{Profile, MAX_PROFILES},
    RunId,
};
use rusqlite::{params, Connection, Row};

const PLACE: &str = "SELECT b.ordinal,b.profile,
    a.size_bytes<>b.size_bytes OR a.profile<>b.profile, x.object_tag=y.object_tag
    FROM locations a JOIN locations b ON b.snapshot_id=?3 AND b.location_tag=a.location_tag
    LEFT JOIN file_object_tags x ON x.snapshot_id=a.snapshot_id AND x.ordinal=a.ordinal
    LEFT JOIN file_object_tags y ON y.snapshot_id=b.snapshot_id AND y.ordinal=b.ordinal
    WHERE a.snapshot_id=?1 AND a.ordinal=?2";

#[derive(Default)]
pub struct HistoryOptions<'a> {
    pub through: Option<i64>,
    pub after: Option<i64>,
    pub membership: Option<(&'a str, Option<i64>)>,
    pub formats: Option<Option<i64>>,
    pub verified_formats: Option<Option<i64>>,
    pub compare_versions: bool,
}

pub(super) fn header(row: &Row<'_>, column: usize) -> Result<Capture, StorageError> {
    let bytes: Vec<u8> = row.get(column + 2).map_err(|_| Corrupt)?;
    let summary = Summary::decode(&bytes).ok_or(Corrupt)?;
    Ok(Capture {
        sequence: row.get(column).map_err(|_| Corrupt)?,
        completed_at: row.get(column + 1).map_err(|_| Corrupt)?,
        complete: summary.complete_within_requested_scope,
        profile_registry_version: summary.profile_registry_version,
        candidates: u32::try_from(summary.unique_candidates).map_err(|_| Corrupt)?,
    })
}

pub(super) fn position(row: &Row<'_>, capture: &Capture) -> Result<Position, StorageError> {
    let ordinal = row.get(0).map_err(|_| Corrupt)?;
    if ordinal >= capture.candidates {
        return Err(Corrupt);
    }
    let label: String = row.get(1).map_err(|_| Corrupt)?;
    let profile = Profile::parse(&label).ok_or(Corrupt)?;
    Ok(Position { ordinal, profile })
}

impl SqliteGraphCatalog {
    pub fn file_object_history(
        &self,
        origin: &RunId,
        ordinal: u32,
        through: Option<i64>,
        after: Option<i64>,
    ) -> Result<Page, StorageError> {
        self.file_object_history_with_membership(origin, ordinal, through, after, None)
    }

    pub fn file_object_history_with_membership(
        &self,
        origin: &RunId,
        ordinal: u32,
        through: Option<i64>,
        after: Option<i64>,
        membership: Option<(&str, Option<i64>)>,
    ) -> Result<Page, StorageError> {
        self.file_object_history_with_evidence(origin, ordinal, through, after, membership, None)
    }

    pub fn file_object_history_with_evidence(
        &self,
        origin: &RunId,
        ordinal: u32,
        through: Option<i64>,
        after: Option<i64>,
        membership: Option<(&str, Option<i64>)>,
        formats: Option<Option<i64>>,
    ) -> Result<Page, StorageError> {
        self.file_object_history_page(
            origin,
            ordinal,
            HistoryOptions {
                through,
                after,
                membership,
                formats,
                ..HistoryOptions::default()
            },
        )
    }

    pub fn file_object_history_page(
        &self,
        origin: &RunId,
        ordinal: u32,
        options: HistoryOptions<'_>,
    ) -> Result<Page, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.file_object_history_in(&tx, origin, ordinal, options)
    }

    pub(in crate::graph) fn file_object_history_in(
        &self,
        tx: &Connection,
        origin: &RunId,
        ordinal: u32,
        options: HistoryOptions<'_>,
    ) -> Result<Page, StorageError> {
        let HistoryOptions {
            through,
            after,
            membership,
            formats,
            verified_formats,
            compare_versions,
        } = options;
        if !self.persistent
            || ordinal as usize >= MAX_PROFILES
            || after.is_some()
                && membership.is_some_and(|(_, cutoff)| through.is_none() || cutoff.is_none())
            || formats.is_some() && membership.is_none()
            || after.is_some() && formats == Some(None)
            || after.is_some()
                && verified_formats.is_some_and(|cutoff| through.is_none() || cutoff.is_none())
        {
            return Err(InvalidRecord);
        }
        if !supported(tx)? {
            return Err(InvalidRecord);
        }
        self.load_graph(origin)?.ok_or(InvalidRecord)?;
        let anchor = {
            let mut statement = tx
                .prepare(
                    "SELECT h.sequence,h.completed_at,h.summary,l.profile
                 FROM history h JOIN locations l ON l.snapshot_id=h.snapshot_id
                 WHERE h.snapshot_id=?1 AND h.domain_id=?2 AND l.ordinal=?3",
                )
                .map_err(|_| Corrupt)?;
            let mut rows = statement
                .query(params![origin.as_str(), self.domain, ordinal])
                .map_err(|_| Corrupt)?;
            let row = rows.next().map_err(|_| Corrupt)?.ok_or(InvalidRecord)?;
            let header = header(row, 0)?;
            let profile: String = row.get(3).map_err(|_| Corrupt)?;
            let profile = Profile::parse(&profile).ok_or(Corrupt)?;
            (header, Position { ordinal, profile })
        };
        let last = tx
            .query_row(
                "SELECT coalesce(max(sequence),0) FROM history WHERE domain_id=?1",
                [&self.domain],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|_| Corrupt)?;
        let through = through.unwrap_or(last);
        let after = after.unwrap_or(anchor.0.sequence);
        if !(anchor.0.sequence <= after && after <= through && through <= last) {
            return Err(InvalidRecord);
        }
        let mut decisions = match membership {
            Some((effective_at, identity_through)) => Some(EffectiveDecisions::prepare(
                tx,
                &self.domain,
                self.identity_watermark(identity_through)?,
                nanos(effective_at)?,
            )?),
            None => None,
        };
        let origin_decision = decisions
            .as_mut()
            .map(|decisions| {
                decisions.portable(origin, anchor.0.sequence, ordinal, !anchor.0.complete)
            })
            .transpose()?;
        let mut formats = formats
            .map(|through| {
                let through = self.format_evidence_watermark(through)?;
                let decision = origin_decision.as_ref().ok_or(InvalidRecord)?;
                Ok(FormatHistory {
                    through,
                    origin: self.format_for_decision(decision, through)?,
                    items: Vec::new(),
                })
            })
            .transpose()?;
        let mut verified_formats = verified_formats
            .map(|cutoff| {
                let through = self.occurrence_format_watermark(cutoff)?;
                let mut reader = self.occurrence_format_reader(through)?;
                let history = VerifiedFormatHistory {
                    through,
                    origin: reader.observe(origin, &anchor.0, anchor.1)?,
                    items: Vec::new(),
                };
                Ok((reader, history))
            })
            .transpose()?;
        let epoch = capture_epoch(tx, origin)?;
        let origin_tag_matches: u32 = tx
            .query_row(
                "SELECT count(*) FROM file_object_tags a JOIN file_object_tags b
                ON b.snapshot_id=a.snapshot_id AND b.object_tag=a.object_tag
             WHERE a.snapshot_id=?1 AND a.ordinal=?2",
                params![origin.as_str(), ordinal],
                |row| row.get(0),
            )
            .map_err(|_| Corrupt)?;
        let anchor_date = timestamp(&anchor.0.completed_at).map_err(|_| Corrupt)?;
        let mut captures = tx
            .prepare(
                "SELECT h.snapshot_id,h.sequence,h.completed_at,h.summary
             FROM history a JOIN history h ON h.domain_id=a.domain_id AND h.scope=a.scope
             WHERE a.snapshot_id=?1 AND h.sequence>?2 AND h.sequence<=?3
             ORDER BY h.sequence LIMIT ?4",
            )
            .map_err(|_| Corrupt)?;
        let mut places = tx.prepare(PLACE).map_err(|_| Corrupt)?;
        let version = super::super::local::version(tx)?;
        let with_modifications = version >= super::super::local::FILE_OBJECT_MODIFICATIONS_VERSION;
        let (modified, modification_joins) = if with_modifications {
            ("CASE WHEN (m.modification_tag IS NOT NULL AND
                  (typeof(m.modification_tag)<>'blob' OR length(m.modification_tag)<>32))
                   OR (n.modification_tag IS NOT NULL AND
                  (typeof(n.modification_tag)<>'blob' OR length(n.modification_tag)<>32))
               THEN 'invalid' ELSE m.modification_tag<>n.modification_tag END",
                "LEFT JOIN file_object_modifications m ON m.snapshot_id=x.snapshot_id AND m.ordinal=x.ordinal
                 LEFT JOIN file_object_modifications n ON n.snapshot_id=y.snapshot_id AND n.ordinal=y.ordinal")
        } else {
            ("NULL", "")
        };
        let with_versions =
            compare_versions && version >= super::super::local::VERIFIED_FORMAT_ORIGINS_VERSION;
        let (version_changed, version_joins) = if with_versions {
            ("CASE WHEN (v.change_tag IS NOT NULL AND
                  (typeof(v.change_tag)<>'blob' OR length(v.change_tag)<>32 OR m.modification_tag IS NULL))
                   OR (w.change_tag IS NOT NULL AND
                  (typeof(w.change_tag)<>'blob' OR length(w.change_tag)<>32 OR n.modification_tag IS NULL))
               THEN 'invalid' ELSE v.change_tag<>w.change_tag END",
                "LEFT JOIN file_object_changes v ON v.snapshot_id=x.snapshot_id AND v.ordinal=x.ordinal
                 LEFT JOIN file_object_changes w ON w.snapshot_id=y.snapshot_id AND w.ordinal=y.ordinal")
        } else {
            ("NULL", "")
        };
        let object_query = format!(
            "SELECT b.ordinal,b.profile,a.location_tag=b.location_tag,
                a.size_bytes<>b.size_bytes OR a.profile<>b.profile,{modified},{version_changed}
             FROM file_object_tags x JOIN file_object_tags y ON y.object_tag=x.object_tag AND y.snapshot_id=?3
             JOIN locations a ON a.snapshot_id=x.snapshot_id AND a.ordinal=x.ordinal
             JOIN locations b ON b.snapshot_id=y.snapshot_id AND b.ordinal=y.ordinal
             {modification_joins}
             {version_joins}
             WHERE x.snapshot_id=?1 AND x.ordinal=?2 LIMIT 2"
        );
        let mut objects = tx.prepare(&object_query).map_err(|_| Corrupt)?;
        let mut rows = captures
            .query(params![origin.as_str(), after, through, PAGE_SIZE + 1])
            .map_err(|_| Corrupt)?;
        let mut page = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let target =
                RunId::parse(&row.get::<_, String>(0).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            self.load_graph(&target)?.ok_or(Corrupt)?;
            let capture = header(row, 1)?;
            let same_registry =
                capture.profile_registry_version == anchor.0.profile_registry_version;
            let target_epoch = capture_epoch(tx, &target)?;
            let args = params![origin.as_str(), ordinal, target.as_str()];
            let unavailable =
                if timestamp(&capture.completed_at).map_err(|_| Corrupt)? <= anchor_date {
                    Some(Unavailable::TargetNotLater)
                } else if !same_registry {
                    Some(Unavailable::DifferentProfileRegistry)
                } else if epoch.is_none() {
                    Some(Unavailable::OriginUntracked)
                } else if target_epoch.is_none() {
                    Some(Unavailable::TargetUntracked)
                } else if epoch != target_epoch {
                    Some(Unavailable::DifferentBoot)
                } else if origin_tag_matches == 0 {
                    Some(Unavailable::OriginUntagged)
                } else {
                    None
                };
            let object = match unavailable {
                Some(reason) => FileObservation::Unavailable { reason },
                None if origin_tag_matches > 1 => FileObservation::Ambiguous,
                None => {
                    let mut matches = objects.query(args).map_err(|_| Corrupt)?;
                    if let Some(row) = matches.next().map_err(|_| Corrupt)? {
                        let evidence = FileObservation::Matched {
                            position: position(row, &capture)?,
                            same_path: row.get(2).map_err(|_| Corrupt)?,
                            metadata_changed: row.get(3).map_err(|_| Corrupt)?,
                            modified_time_changed: row.get(4).map_err(|_| Corrupt)?,
                            version_metadata_changed: row.get(5).map_err(|_| Corrupt)?,
                        };
                        if matches.next().map_err(|_| Corrupt)?.is_some() {
                            FileObservation::Ambiguous
                        } else {
                            evidence
                        }
                    } else {
                        FileObservation::NoTagMatch
                    }
                }
            };
            let mut at_path = places.query(args).map_err(|_| Corrupt)?;
            let location = if let Some(row) = at_path.next().map_err(|_| Corrupt)? {
                let position = position(row, &capture)?;
                let metadata_changed = row.get(2).map_err(|_| Corrupt)?;
                let same_tag: Option<bool> = row.get(3).map_err(|_| Corrupt)?;
                let object_at_path = match (&object, same_tag) {
                    (FileObservation::Unavailable { .. } | FileObservation::Ambiguous, _)
                    | (_, None) => AtPath::Unknown,
                    (_, Some(true)) => AtPath::SameTag,
                    (_, Some(false)) => AtPath::DifferentTag,
                };
                if at_path.next().map_err(|_| Corrupt)?.is_some() {
                    return Err(Corrupt);
                }
                Some(Location {
                    position,
                    metadata_changed: same_registry.then_some(metadata_changed),
                    object: object_at_path,
                })
            } else {
                None
            };
            let mut entry = Entry {
                capture,
                location,
                object,
                membership: None,
            };
            if let Some(decisions) = &mut decisions {
                let mut decision = |position: Position| {
                    decisions.portable(
                        &target,
                        entry.capture.sequence,
                        position.ordinal,
                        !entry.capture.complete,
                    )
                };
                entry.membership = Some(Membership {
                    original_location: entry
                        .location
                        .as_ref()
                        .map(|location| decision(location.position))
                        .transpose()?,
                    moved_object: entry.moved_position().map(decision).transpose()?,
                });
            }
            if let Some(history) = &mut formats {
                let membership = entry.membership.as_ref().ok_or(Corrupt)?;
                let annotation = |decision: Option<&Decision>| {
                    decision
                        .map(|decision| self.format_for_decision(decision, history.through))
                        .transpose()
                        .map(Option::flatten)
                };
                history.items.push(RecordedFormats {
                    original_location: annotation(membership.original_location.as_ref())?,
                    moved_object: annotation(membership.moved_object.as_ref())?,
                });
            }
            if let Some((reader, history)) = &mut verified_formats {
                let mut observe = |position| reader.observe(&target, &entry.capture, position);
                history.items.push(VerifiedFormats {
                    original_location: entry
                        .location
                        .as_ref()
                        .map(|location| observe(location.position))
                        .transpose()?
                        .flatten(),
                    moved_object: entry.moved_position().map(observe).transpose()?.flatten(),
                });
            }
            page.push(entry);
        }
        Page::from_window_with_annotations(
            anchor.0,
            anchor.1,
            through,
            after,
            page,
            Annotations {
                origin_decision,
                format_evidence: formats,
                verified_formats: verified_formats.map(|(_, history)| history),
            },
        )
        .ok_or(Corrupt)
    }
}
