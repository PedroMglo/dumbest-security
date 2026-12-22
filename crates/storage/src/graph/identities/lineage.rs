//! Compose the same bounded effective membership page used by `members`.
mod locations;
mod recorded_comparisons;
mod workload_reviews;

use super::format_evidence::DeclaredFormatEvidence;
use super::{nanos, ordinal, GraphStoragePort, MoveBasis, SqliteGraphCatalog};
use crate::graph::reviews::LocationReview;
use crate::StorageError::{self, Corrupt, InvalidRecord};
use ds_domain::{
    graph::ValidatedGraph,
    identity_lineage::{
        self,
        snapshot::{
            Context, FormatChanges, FormatDeclarations, IdentitySnapshot, VerifiedOccurrences,
            VisibleFormatEvidence,
        },
        Capture, CaptureReferences, Member,
    },
    snapshot::{Profile, DOMAIN},
    RunId,
};
use locations::{LocationComparison, LocationStatus};
use rusqlite::{params, Transaction};
use serde::Serialize;
use std::collections::BTreeMap;

pub struct IdentityView {
    pub graph: ValidatedGraph,
    pub context: IdentityViewContext,
}

struct IdentityProjection {
    context: IdentityViewContext,
    captures: Vec<Capture>,
    references: Vec<CaptureReferences>,
}

#[derive(Serialize)]
pub struct IdentityViewContext {
    asset: u32,
    effective_ns: i64,
    through: i64,
    #[serde(skip)]
    after: i64,
    next_after: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    references_through: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reviews_through: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    formats_through: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_formats: Option<VerifiedOccurrences>,
    #[serde(skip_serializing_if = "Option::is_none")]
    location_comparison: Option<LocationComparison>,
    members: Vec<ViewMember>,
}

impl IdentityViewContext {
    pub fn next_after(&self) -> Option<i64> {
        self.next_after
    }

    pub fn page_context(&self) -> Context {
        Context {
            asset: self.asset,
            effective_ns: self.effective_ns,
            through: self.through,
            after: self.after,
            next_after: self.next_after,
            references_through: self.references_through,
        }
    }

    pub fn format_evidence(&self) -> Option<VisibleFormatEvidence> {
        Some(VisibleFormatEvidence {
            through: self.formats_through?,
            members: self
                .members
                .iter()
                .filter_map(|member| {
                    let declaration = member.format_evidence.as_ref()?;
                    Some((member.node.clone(), declaration.project(member.sequence)))
                })
                .collect(),
        })
    }

    pub fn verified_formats(&self) -> Option<&VerifiedOccurrences> {
        self.verified_formats.as_ref()
    }

    pub fn format_changes(&self, later: &Self) -> Option<FormatChanges> {
        let through = self.formats_through?;
        if later.formats_through != Some(through) || !self.comparable_with(later) {
            return None;
        }
        let endpoints = if self.next_after.is_none() && later.next_after.is_none() {
            Some([
                self.format_evidence()?.members,
                later.format_evidence()?.members,
            ])
        } else {
            None
        };
        Some(FormatChanges::between(through, endpoints))
    }

    fn comparable_with(&self, later: &Self) -> bool {
        self.asset == later.asset
            && self.through == later.through
            && self.references_through == later.references_through
            && self.effective_ns < later.effective_ns
            && self.after == 0
            && later.after == 0
    }

    /// Compare reviews on occurrences present at both complete endpoints.
    pub fn changed_reviews<'a>(&'a self, later: &Self) -> Option<Vec<&'a str>> {
        let through = self.reviews_through?;
        if later.reviews_through != Some(through)
            || !self.comparable_with(later)
            || self.next_after.is_some()
            || later.next_after.is_some()
        {
            return None;
        }
        let after: BTreeMap<_, _> = later
            .members
            .iter()
            .map(|member| (member.node.as_str(), &member.review))
            .collect();
        let mut changed: Vec<_> = self
            .members
            .iter()
            .filter_map(|member| {
                let id = member.node.as_str();
                (after
                    .get(id)
                    .is_some_and(|review| *review != &member.review))
                .then_some(id)
            })
            .collect();
        changed.sort_unstable();
        Some(changed)
    }

    pub fn append_page(&mut self, next: Self) -> Result<(), StorageError> {
        if self.next_after != Some(next.after)
            || self.asset != next.asset
            || self.effective_ns != next.effective_ns
            || self.through != next.through
            || self.references_through != next.references_through
            || self.reviews_through != next.reviews_through
            || self.formats_through != next.formats_through
            || self.verified_formats.is_some()
            || next.verified_formats.is_some()
            || self.location_comparison != next.location_comparison
            || next.members.is_empty()
        {
            return Err(InvalidRecord);
        }
        self.members.extend(next.members);
        self.next_after = next.next_after;
        Ok(())
    }
}

/// Read effective membership pages with fixed cutoffs for the identity
/// journal, optional workload attachments and optional location reviews.
pub struct IdentityViewReader<'a> {
    _tx: Transaction<'a>,
    catalog: &'a SqliteGraphCatalog,
    asset: u32,
    through: i64,
    references_through: Option<i64>,
    reviews_through: Option<i64>,
    formats_through: Option<i64>,
    verified_formats_through: Option<i64>,
}

impl IdentityViewReader<'_> {
    pub fn with_reviews(mut self, through: Option<i64>) -> Result<Self, StorageError> {
        self.reviews_through = Some(self.catalog.review_watermark(through)?);
        Ok(self)
    }

    pub fn with_format_evidence(mut self, through: Option<i64>) -> Result<Self, StorageError> {
        self.formats_through = Some(self.catalog.format_evidence_watermark(through)?);
        Ok(self)
    }

    pub fn with_verified_formats(mut self, through: Option<i64>) -> Result<Self, StorageError> {
        self.verified_formats_through = Some(self.catalog.occurrence_format_watermark(through)?);
        Ok(self)
    }

    pub fn page(&self, at: &str, after: i64) -> Result<IdentityView, StorageError> {
        let IdentityProjection {
            context,
            captures,
            references,
        } = self.projection(at, after)?;
        let graph = if self.references_through.is_some() {
            identity_lineage::project_with_references(
                &self.catalog.domain,
                self.asset,
                captures,
                references,
                context.effective_ns,
            )
        } else {
            identity_lineage::project(&self.catalog.domain, self.asset, captures)
        }
        .map_err(|_| Corrupt)?;
        let mut view = IdentityView { graph, context };
        if let Some(through) = self.reviews_through {
            let mut statement = self.catalog.prepare_location_review()?;
            for member in &mut view.context.members {
                let position = ordinal(&member.occurrence).map_err(|_| Corrupt)?;
                let mut rows = statement
                    .query(params![
                        member.run,
                        self.catalog.domain,
                        through,
                        view.context.effective_ns,
                        position,
                    ])
                    .map_err(|_| Corrupt)?;
                let row = rows.next().map_err(|_| Corrupt)?.ok_or(Corrupt)?;
                member.review = Some(LocationReview::read(row, member.complete)?);
            }
            view.context.reviews_through = Some(through);
        }
        if let Some(through) = self.formats_through {
            for member in &mut view.context.members {
                member.format_evidence_head =
                    Some(self.catalog.format_evidence_head(member.event, through)?);
                member.format_evidence = self.catalog.effective_format_evidence(
                    member.event,
                    through,
                    view.context.effective_ns,
                )?;
            }
            view.context.formats_through = Some(through);
        }
        Ok(view)
    }

    pub fn snapshot(&self, at: &str, after: i64) -> Result<IdentitySnapshot, StorageError> {
        if self.reviews_through.is_some()
            || (self.catalog.domain != DOMAIN && self.references_through.is_some())
        {
            return Err(InvalidRecord);
        }
        self.catalog
            .snapshot_from_projection(self.projection(at, after)?, self.formats_through)
    }

    fn projection(&self, at: &str, after: i64) -> Result<IdentityProjection, StorageError> {
        self.catalog.read_identity_projection(
            self.asset,
            at,
            Some(self.through),
            after,
            self.references_through,
            self.verified_formats_through,
        )
    }
}

pub enum WorkloadReferences {
    Omit,
    Through(Option<i64>),
}

#[derive(Serialize)]
struct ViewMember {
    node: String,
    run: String,
    occurrence: String,
    event: u32,
    sequence: i64,
    version: u32,
    #[serde(skip)]
    registry_version: u32,
    #[serde(skip)]
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    move_basis: Option<MoveBasis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<LocationStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    review: Option<LocationReview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format_evidence: Option<DeclaredFormatEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format_evidence_head: Option<i64>,
}

impl SqliteGraphCatalog {
    fn snapshot_from_projection(
        &self,
        projection: IdentityProjection,
        formats_through: Option<i64>,
    ) -> Result<IdentitySnapshot, StorageError> {
        let IdentityProjection {
            context,
            captures,
            references,
        } = projection;
        let mut snapshot =
            IdentitySnapshot::new(context.page_context(), captures, references).ok_or(Corrupt)?;
        if let Some(through) = formats_through {
            let mut declarations = Vec::new();
            for member in &context.members {
                if let Some(evidence) =
                    self.effective_format_evidence(member.event, through, context.effective_ns)?
                {
                    declarations.push(evidence.project(member.sequence));
                }
            }
            snapshot = snapshot
                .with_formats(FormatDeclarations {
                    through,
                    declarations,
                })
                .ok_or(Corrupt)?;
        }
        if let Some(formats) = context.verified_formats {
            snapshot = snapshot.with_verified_formats(formats).ok_or(Corrupt)?;
        }
        if self.domain != DOMAIN {
            snapshot = snapshot.with_local_catalog().ok_or(Corrupt)?;
        }
        Ok(snapshot)
    }

    pub fn identity_view(
        &self,
        asset: u32,
        at: &str,
        through: Option<i64>,
        after: i64,
    ) -> Result<IdentityView, StorageError> {
        self.identity_views(asset, through, WorkloadReferences::Omit)?
            .page(at, after)
    }

    pub fn identity_view_with_references(
        &self,
        asset: u32,
        at: &str,
        through: Option<i64>,
        after: i64,
        references_through: Option<i64>,
    ) -> Result<IdentityView, StorageError> {
        self.identity_views(
            asset,
            through,
            WorkloadReferences::Through(references_through),
        )?
        .page(at, after)
    }

    /// Resolve both effective instants against one read transaction and the
    /// same journal and attachment cutoffs. The contexts expose any page limit.
    pub fn identity_view_pair(
        &self,
        asset: u32,
        start: &str,
        end: &str,
        through: Option<i64>,
        references: WorkloadReferences,
    ) -> Result<[IdentityView; 2], StorageError> {
        if nanos(start)? >= nanos(end)? {
            return Err(InvalidRecord);
        }
        let reader = self.identity_views(asset, through, references)?;
        Ok([reader.page(start, 0)?, reader.page(end, 0)?])
    }

    pub fn identity_views(
        &self,
        asset: u32,
        through: Option<i64>,
        references: WorkloadReferences,
    ) -> Result<IdentityViewReader<'_>, StorageError> {
        if !self.persistent || asset == 0 {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.identity_watermark(through)?;
        let references_through = match references {
            WorkloadReferences::Omit => None,
            WorkloadReferences::Through(cutoff) => Some(self.workload_watermark(cutoff)?),
        };
        Ok(IdentityViewReader {
            _tx: tx,
            catalog: self,
            asset,
            through,
            references_through,
            reviews_through: None,
            formats_through: None,
            verified_formats_through: None,
        })
    }

    // The reader holds a read transaction on this connection.
    fn read_identity_projection(
        &self,
        asset: u32,
        at: &str,
        through: Option<i64>,
        after: i64,
        references_through: Option<i64>,
        verified_formats_through: Option<i64>,
    ) -> Result<IdentityProjection, StorageError> {
        let effective_ns = nanos(at)?;
        let page = if references_through.is_some() {
            self.read_identity_page(
                Some((asset, at)),
                through,
                after,
                identity_lineage::MAX_REFERENCED_MEMBERS,
            )?
        } else {
            self.identity_page(Some((asset, at)), through, after)?
        };
        let mut by_run = BTreeMap::<String, Vec<_>>::new();
        for entry in page.items {
            by_run.entry(entry.run.clone()).or_default().push(entry);
        }
        let mut captures = Vec::with_capacity(by_run.len());
        let mut reference_batches = Vec::new();
        let mut members = Vec::new();
        let mut observed = Vec::new();
        let mut format_reader = verified_formats_through
            .map(|through| self.occurrence_format_reader(through))
            .transpose()?;
        for (run, entries) in by_run {
            let run = RunId::parse(&run).ok_or(Corrupt)?;
            let capture_sequence = self
                .connection
                .query_row(
                    "SELECT sequence FROM history WHERE snapshot_id=?1 AND domain_id=?2",
                    [run.as_str(), self.domain.as_str()],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(|_| Corrupt)?;
            let saved = self.load_graph(&run)?.ok_or(Corrupt)?;
            if let Some(through) = references_through {
                let declarations = self.references_at(&run, through, &saved)?;
                if !declarations.is_empty() {
                    reference_batches.push(CaptureReferences {
                        sequence: capture_sequence,
                        declarations,
                    });
                }
            }
            let mut capture = Capture {
                sequence: capture_sequence,
                run: saved.graph().scan_runs.first().ok_or(Corrupt)?.clone(),
                members: Vec::with_capacity(entries.len()),
            };
            let complete = !saved.has_incomplete_coverage();
            let completed_at = capture.run.completed_at.as_deref().ok_or(Corrupt)?;
            for entry in entries {
                let ordinal = ordinal(&entry.occurrence).map_err(|_| Corrupt)?;
                let observation = saved
                    .graph()
                    .observations
                    .get(ordinal as usize)
                    .ok_or(Corrupt)?;
                if observation.subject_id != entry.occurrence || entry.asset != Some(asset) {
                    return Err(Corrupt);
                }
                let version = entry.version.ok_or(Corrupt)?;
                let (registry, label) = observation
                    .rule_id
                    .strip_prefix("profile.v")
                    .and_then(|rule| rule.split_once('.'))
                    .ok_or(Corrupt)?;
                let registry_version = registry.parse().map_err(|_| Corrupt)?;
                let profile = Profile::parse(label).ok_or(Corrupt)?;
                if observation.method != profile.method() || !profile.available_in(registry_version)
                {
                    return Err(Corrupt);
                }
                if let Some(reader) = &mut format_reader {
                    if let Some(report) =
                        reader.observe_occurrence(&run, capture_sequence, completed_at, ordinal)?
                    {
                        observed.push(report);
                    }
                }
                capture.members.push(Member {
                    ordinal,
                    sequence: entry.sequence,
                    version,
                    recorded_ns: entry.recorded_ns,
                    effective_ns: entry.effective_ns,
                    registry_version,
                    profile,
                    reviewed_move: entry.move_basis.is_some(),
                });
                members.push(ViewMember {
                    node: identity_lineage::occurrence_id(capture_sequence, ordinal),
                    run: entry.run,
                    occurrence: entry.occurrence,
                    event: entry.event,
                    sequence: entry.sequence,
                    version,
                    registry_version,
                    complete,
                    move_basis: entry.move_basis,
                    location: None,
                    review: None,
                    format_evidence: None,
                    format_evidence_head: None,
                });
            }
            captures.push(capture);
        }
        members.sort_unstable_by_key(|member| member.sequence);
        let verified_formats = match verified_formats_through {
            Some(through) => Some(VerifiedOccurrences::new(through, observed).ok_or(Corrupt)?),
            None => None,
        };
        Ok(IdentityProjection {
            captures,
            references: reference_batches,
            context: IdentityViewContext {
                asset,
                effective_ns,
                through: page.through,
                after,
                next_after: page.next_after,
                references_through,
                reviews_through: None,
                formats_through: None,
                verified_formats,
                location_comparison: None,
                members,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        graph::ValidationMode, path_hex, Candidate, CandidateKind, Evidence, ScanReport,
    };
    use rusqlite::params;

    #[test]
    fn identity_view_replays_pages_at_the_original_watermark() {
        let domain = ds_domain::snapshot::DOMAIN;
        let at = "2026-03-01T00:00:00Z";
        let time = nanos(at).unwrap();
        let mut db = SqliteGraphCatalog::in_memory(domain, ValidationMode::Catalog).unwrap();
        db.connection
            .execute_batch(include_str!(
                "../../../../../migrations/sqlite/0004_history.sql"
            ))
            .unwrap();
        db.connection
            .execute_batch(include_str!(
                "../../../../../migrations/sqlite/0006_identities.sql"
            ))
            .unwrap();
        db.connection
            .pragma_update(None, "user_version", 4)
            .unwrap();
        db.connection
            .execute("INSERT INTO local_identity VALUES(1,?1)", [[1u8; 32]])
            .unwrap();
        db.persistent = true;
        let report = ScanReport {
            visited: 103,
            regular_file_visits: 103,
            candidates: (0..103)
                .map(|id| Candidate {
                    path_hex: path_hex(format!("/synthetic/{id:03}.env").as_bytes()),
                    kind: CandidateKind::ConfigurationCandidate,
                    profile_id: "dotenv".into(),
                    size_bytes: 0,
                    evidence: Evidence::FilenameOnly,
                })
                .collect(),
            ..Default::default()
        };
        let run = RunId::parse("test-run").unwrap();
        let graph = ds_discovery::projection::snapshot(&report, domain, at, at).unwrap();
        db.record_scan(&run, &graph, &report, &["/synthetic".into()], true)
            .unwrap();
        let mut insert = db.connection.prepare(
            "INSERT INTO identity_events(event_id,snapshot_id,ordinal,asset,version,effective_ns,recorded_ns)
             VALUES(?1,?2,?3,7,5,?4,?4)"
        ).unwrap();
        for ordinal in 0..103 {
            insert
                .execute(params![ordinal + 1, run.as_str(), ordinal, time])
                .unwrap();
        }
        drop(insert);
        let first = db.identity_view(7, at, None, 0).unwrap();
        assert_eq!(first.context.next_after, Some(100));
        assert_eq!(first.context.through, 103);
        assert_eq!(first.context.members.len(), 100);
        assert_eq!(first.context.members[0].node, "occ.1.00000");
        assert_eq!(first.graph.graph().relationships.len(), 200);
        assert!(first.graph.has_incomplete_coverage());
        db.connection.execute(
            "INSERT INTO identity_events(event_id,prior,snapshot_id,ordinal,asset,version,effective_ns,recorded_ns)
             VALUES(104,101,?1,100,0,0,?2,?2)",
            params![run.as_str(), time],
        ).unwrap();
        let pinned = db
            .identity_view(7, at, Some(first.context.through), 100)
            .unwrap();
        assert_eq!(pinned.context.members.len(), 3);
        assert_eq!(pinned.context.members[0].node, "occ.1.00100");
        assert!(pinned.context.next_after.is_none());
        let latest = db.identity_view(7, at, None, 100).unwrap();
        assert_eq!(latest.context.members.len(), 2);
        assert_eq!(latest.context.members[0].node, "occ.1.00101");
        assert!(db.identity_view(7, at, Some(103), 104).is_err());
        assert!(db
            .identity_view(999, at, None, 0)
            .unwrap()
            .graph
            .graph()
            .nodes
            .is_empty());

        let migration = db.connection.transaction().unwrap();
        crate::graph::local::upgrade(&migration).unwrap();
        migration.commit().unwrap();
        let reader = db
            .identity_views(7, Some(103), WorkloadReferences::Through(None))
            .unwrap();
        let mut refs_first = reader.page(at, 0).unwrap();
        assert_eq!(refs_first.context.members.len(), 32);
        assert_eq!(refs_first.context.next_after, Some(32));
        assert_eq!(refs_first.context.references_through, Some(0));
        let skipped = reader.page(at, 33).unwrap();
        assert!(refs_first.context.append_page(skipped.context).is_err());
        assert_eq!(refs_first.context.next_after(), Some(32));
        let refs_second = reader.page(at, 32).unwrap();
        assert_eq!(refs_second.context.members[0].sequence, 33);
        assert_eq!(refs_second.context.next_after, Some(64));
        assert_eq!(refs_second.graph.mode(), ValidationMode::Synthetic);
        refs_first.context.append_page(refs_second.context).unwrap();
        assert_eq!(refs_first.context.members.len(), 64);
        assert_eq!(refs_first.context.next_after(), Some(64));
    }
}
