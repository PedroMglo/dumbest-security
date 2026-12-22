//! Join historical memberships to path observations from one explicit scan.
use super::{ordinal, GraphStoragePort, IdentityView, IdentityViewReader, RunId};
use crate::{
    graph::reconcile::{observation, Observation},
    StorageError::{self, Corrupt, InvalidRecord},
};
use ds_domain::{coverage::Summary, graph::timestamp};
use rusqlite::params;
use serde::Serialize;

#[derive(PartialEq, Eq, Serialize)]
pub(super) struct LocationComparison {
    run: String,
    sequence: i64,
    completed_at: String,
    complete: bool,
    profile_registry_version: u32,
    same_path_only: bool,
    absence_is_not_proof: bool,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum LocationStatus {
    Reobserved {
        observation: Observation,
        same_scope: bool,
        metadata_changed: Option<bool>,
    },
    NotObserved,
    UnknownPartialCoverage,
    DifferentScope,
    DifferentProfileRegistry,
    TargetNotLater,
}

impl IdentityViewReader<'_> {
    pub fn page_with_locations(
        &self,
        at: &str,
        after: i64,
        run: &RunId,
    ) -> Result<IdentityView, StorageError> {
        let db = self.catalog;
        // load_graph checks the saved observations against the target index.
        db.load_graph(run)?.ok_or(InvalidRecord)?;
        let (sequence, completed_at, bytes): (i64, String, Vec<u8>) = db.connection.query_row(
            "SELECT sequence,completed_at,summary FROM history WHERE snapshot_id=?1 AND domain_id=?2",
            params![run.as_str(), db.domain],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).map_err(|_| Corrupt)?;
        let completed = timestamp(&completed_at).map_err(|_| Corrupt)?;
        let summary = Summary::decode(&bytes).ok_or(Corrupt)?;
        let mut view = self.page(at, after)?;

        // Compare location tags in SQL and return only the validated profile
        // labels and occurrence ordinals.
        let mut matches = db.connection.prepare(
            "SELECT origin.sequence,origin.completed_at,origin.scope=target.scope,
                    b.ordinal,b.profile,a.size_bytes<>b.size_bytes OR a.profile<>b.profile
             FROM history origin JOIN history target ON origin.domain_id=target.domain_id
             JOIN locations a ON a.snapshot_id=origin.snapshot_id AND a.ordinal=?3
             LEFT JOIN locations b ON b.snapshot_id=target.snapshot_id AND b.location_tag=a.location_tag
             WHERE origin.snapshot_id=?1 AND target.snapshot_id=?2 AND origin.domain_id=?4",
        ).map_err(|_| Corrupt)?;
        for member in &mut view.context.members {
            let position = ordinal(&member.occurrence).map_err(|_| Corrupt)?;
            let mut rows = matches
                .query(params![member.run, run.as_str(), position, db.domain])
                .map_err(|_| Corrupt)?;
            let row = rows.next().map_err(|_| Corrupt)?.ok_or(Corrupt)?;
            let anchor_sequence: i64 = row.get(0).map_err(|_| Corrupt)?;
            let anchor_time: String = row.get(1).map_err(|_| Corrupt)?;
            let anchor_time = timestamp(&anchor_time).map_err(|_| Corrupt)?;
            let same_scope: bool = row.get(2).map_err(|_| Corrupt)?;
            let observed = observation(row, 3, &summary)?;
            let changed: Option<bool> = row.get(5).map_err(|_| Corrupt)?;
            let same_registry = member.registry_version == summary.profile_registry_version;
            member.location = Some(if anchor_sequence >= sequence || anchor_time >= completed {
                LocationStatus::TargetNotLater
            } else {
                match (observed, changed) {
                    (Some(observation), Some(changed)) => LocationStatus::Reobserved {
                        observation,
                        same_scope,
                        metadata_changed: same_registry.then_some(changed),
                    },
                    (None, None) if !same_scope => LocationStatus::DifferentScope,
                    (None, None) if !same_registry => LocationStatus::DifferentProfileRegistry,
                    (None, None) if !summary.complete_within_requested_scope => {
                        LocationStatus::UnknownPartialCoverage
                    }
                    (None, None) => LocationStatus::NotObserved,
                    _ => return Err(Corrupt),
                }
            });
        }
        view.context.location_comparison = Some(LocationComparison {
            run: run.as_str().into(),
            sequence,
            completed_at,
            complete: summary.complete_within_requested_scope,
            profile_registry_version: summary.profile_registry_version,
            same_path_only: true,
            absence_is_not_proof: true,
        });
        Ok(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{identities::WorkloadReferences, SqliteGraphCatalog};
    use ds_domain::{
        graph::ValidationMode, path_hex, Candidate, CandidateKind, Evidence, ScanReport,
    };

    #[test]
    fn location_comparison_checks_registry_observation_order_and_target_integrity() {
        let domain = "domain.test";
        let mut db = SqliteGraphCatalog::in_memory(domain, ValidationMode::Catalog).unwrap();
        for migration in [
            include_str!("../../../../../../migrations/sqlite/0004_history.sql"),
            include_str!("../../../../../../migrations/sqlite/0006_identities.sql"),
        ] {
            db.connection.execute_batch(migration).unwrap();
        }
        db.connection
            .pragma_update(None, "user_version", 4)
            .unwrap();
        db.connection
            .execute("INSERT INTO local_identity VALUES(1,?1)", [[1u8; 32]])
            .unwrap();
        db.persistent = true;
        let source = RunId::parse("source").unwrap();
        let newer = RunId::parse("newer").unwrap();
        let overlapping = RunId::parse("overlapping").unwrap();
        let at = "2026-03-01T00:00:00Z";
        let report = |names: &[&str], size, registry| ScanReport {
            visited: names.len() as u64,
            regular_file_visits: names.len() as u64,
            profile_registry_version: registry,
            complete_within_requested_scope: true,
            candidates: names
                .iter()
                .map(|name| Candidate {
                    path_hex: path_hex(name.as_bytes()),
                    kind: CandidateKind::ConfigurationCandidate,
                    profile_id: "dotenv".into(),
                    size_bytes: size,
                    evidence: Evidence::FilenameOnly,
                })
                .collect(),
            ..Default::default()
        };
        let original = report(&["/synthetic/a.env", "/synthetic/b.env"], 0, 1);
        let recent = report(&["/synthetic/a.env"], 1, 2);
        for (run, scan, completed) in [
            (&source, &original, at),
            (&newer, &recent, "2026-03-01T00:00:01Z"),
            (&overlapping, &recent, at),
        ] {
            let summary = Summary::from_scan(scan).unwrap();
            let graph = ds_domain::snapshot::filename_graph(
                &summary,
                domain,
                completed,
                completed,
                scan.candidates
                    .iter()
                    .map(|candidate| candidate.profile_id.as_str()),
            )
            .unwrap();
            db.record_scan(run, &graph, scan, &["/synthetic".into()], true)
                .unwrap();
        }
        let time = ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        for ordinal in 0..2 {
            db.connection.execute(
                "INSERT INTO identity_events(event_id,snapshot_id,ordinal,asset,version,effective_ns,recorded_ns)
                 VALUES(?1,?2,?3,7,5,?4,?4)",
                params![ordinal + 1, source.as_str(), ordinal, time],
            ).unwrap();
        }
        let reader = db
            .identity_views(7, None, WorkloadReferences::Omit)
            .unwrap();
        let view = reader.page_with_locations(at, 0, &newer).unwrap();
        assert!(matches!(
            view.context.members[0].location,
            Some(LocationStatus::Reobserved {
                same_scope: true,
                metadata_changed: None,
                ..
            })
        ));
        assert!(matches!(
            view.context.members[1].location,
            Some(LocationStatus::DifferentProfileRegistry)
        ));
        let view = reader.page_with_locations(at, 0, &overlapping).unwrap();
        assert!(view
            .context
            .members
            .iter()
            .all(|member| matches!(member.location, Some(LocationStatus::TargetNotLater))));
        drop(reader);
        db.connection
            .execute(
                "UPDATE locations SET profile=?2 WHERE snapshot_id=?1",
                params![
                    newer.as_str(),
                    ds_domain::snapshot::Profile::StructuredConfig.label()
                ],
            )
            .unwrap();
        let reader = db
            .identity_views(7, None, WorkloadReferences::Omit)
            .unwrap();
        assert!(matches!(
            reader.page_with_locations(at, 0, &newer),
            Err(Corrupt)
        ));
    }
}
