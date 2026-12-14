//! Immutable scan history. Link only identical path bytes within one
//! encrypted catalog. A path is neither file identity nor credential identity.
use super::{insert_on, GraphStoragePort, SqliteGraphCatalog};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::snapshot::{filename_graph, Profile, Snapshot, SnapshotReader};
use ds_domain::{
    coverage::{CoverageReader, Summary},
    graph::{self, Method, ValidatedGraph, ValidationMode},
    RunId, ScanReport,
};
use hmac::{Hmac, Mac};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use sha2::Sha256;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Serialize)]
pub struct HistoryItem {
    sequence: i64,
    run: String,
    completed_at: String,
    summary: Summary,
}
#[derive(Serialize)]
pub struct Difference {
    pub both_complete: bool,
    pub shared_locations: u64,
    pub changed_size_or_profile: u64,
    pub only_in_first: u64,
    pub only_in_second: u64,
    pub absence_is_not_proof: bool,
}

#[derive(Serialize)]
pub struct LocationObservation {
    sequence: i64,
    run: String,
    complete: bool,
    occurrence: Option<String>,
    changed_size_or_profile_from_anchor: Option<bool>,
}
fn tag<'a>(
    key: &[u8],
    purpose: &'a [u8],
    domain: &'a str,
    items: impl Iterator<Item = &'a [u8]>,
) -> Result<[u8; 32], StorageError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Unavailable)?;
    for v in [purpose, domain.as_bytes()].into_iter().chain(items) {
        mac.update(&(v.len() as u64).to_be_bytes());
        mac.update(v);
    }
    Ok(mac.finalize().into_bytes().into())
}

impl SqliteGraphCatalog {
    /// Verify the join between an immutable graph and its local history.
    /// No path bytes are needed to check the observation-to-index mapping.
    pub(super) fn check_history(
        &self,
        run: &RunId,
        graph: &ValidatedGraph,
    ) -> Result<(), StorageError> {
        let g = graph.graph();
        let row:Option<(String, Vec<u8>)> = self.connection.query_row(
            "SELECT completed_at,summary FROM history WHERE snapshot_id=?1 AND domain_id=?2 AND sequence>0",
            params![run.as_str(),self.domain],|r|Ok((r.get(0)?,r.get(1)?))
        ).optional().map_err(|_|Corrupt)?;
        let (completed, bytes) = row.ok_or(Corrupt)?;
        let summary = Summary::decode(&bytes).ok_or(Corrupt)?;
        if g.scan_runs.len() != 1
            || g.scan_runs[0].completed_at.as_deref() != Some(&completed)
            || summary.unique_candidates != g.observations.len() as u64
            || g.nodes.len() != g.observations.len() + 1
            || !g.relationships.is_empty()
            || summary.complete_within_requested_scope == graph.has_incomplete_coverage()
        {
            return Err(Corrupt);
        }
        let mut stmt = self
            .connection
            .prepare("SELECT ordinal,profile FROM locations WHERE snapshot_id=?1 ORDER BY ordinal")
            .map_err(|_| Corrupt)?;
        let mut rows = stmt.query([run.as_str()]).map_err(|_| Corrupt)?;
        let mut profiles = Vec::with_capacity(g.observations.len());
        for (i, o) in g.observations.iter().enumerate() {
            let row = rows.next().map_err(|_| Corrupt)?.ok_or(Corrupt)?;
            let ordinal: usize = row.get(0).map_err(|_| Corrupt)?;
            let profile: String = row.get(1).map_err(|_| Corrupt)?;
            profiles.push(Profile::parse(&profile).ok_or(Corrupt)?.label());
            if ordinal != i
                || o.subject_id != format!("occ.{i:05}")
                || o.method != Method::Filename
                || o.observed_at != completed
                || o.rule_id != format!("profile.v{}.{}", summary.profile_registry_version, profile)
            {
                return Err(Corrupt);
            }
        }
        if rows.next().map_err(|_| Corrupt)?.is_some()
            || filename_graph(
                &summary,
                &self.domain,
                &g.scan_runs[0].started_at,
                &completed,
                profiles.into_iter(),
            )
            .map_err(|_| Corrupt)?
            .graph()
                != g
        {
            return Err(Corrupt);
        }
        Ok(())
    }

    pub fn record_scan(
        &mut self,
        run: &RunId,
        graph: &ValidatedGraph,
        report: &ScanReport,
        roots: &[PathBuf],
        recursive: bool,
    ) -> Result<(), StorageError> {
        let summary = Summary::from_scan(report).ok_or(InvalidRecord)?;
        let g = graph.graph();
        if self.domain != graph.domain()
            || self.mode != ValidationMode::Catalog
            || graph.mode() != self.mode
            || g.scan_runs.len() != 1
            || g.observations.len() != report.candidates.len()
            || g.nodes.len() != report.candidates.len() + 1
            || !g.relationships.is_empty()
            || graph.has_incomplete_coverage() == summary.complete_within_requested_scope
            || roots.is_empty()
            || roots.len() > 1024
        {
            return Err(InvalidRecord);
        }
        let completed = g.scan_runs[0]
            .completed_at
            .as_deref()
            .ok_or(InvalidRecord)?;
        let expected = filename_graph(
            &summary,
            &self.domain,
            &g.scan_runs[0].started_at,
            completed,
            report.candidates.iter().map(|c| c.profile_id.as_str()),
        )
        .map_err(|_| InvalidRecord)?;
        if expected.graph() != g {
            return Err(InvalidRecord);
        }
        drop(expected);
        let secret = Zeroizing::new(
            self.connection
                .query_row(
                    "SELECT key_bytes FROM local_identity WHERE singleton=1",
                    [],
                    |r| r.get::<_, [u8; 32]>(0),
                )
                .map_err(|_| Corrupt)?,
        );
        let scope = tag(
            &secret[..],
            if recursive {
                b"ds.scope.tree.v1"
            } else {
                b"ds.scope.shallow.v1"
            },
            &self.domain,
            roots.iter().map(|p| p.as_os_str().as_encoded_bytes()),
        )?;
        let bytes = serde_json::to_vec(&summary).map_err(|_| InvalidRecord)?;
        let tx = self.connection.transaction().map_err(|_| Unavailable)?;
        let inserted = insert_on(&tx, run, graph)?;
        if inserted {
            tx.execute("INSERT INTO history(snapshot_id,domain_id,evidence_mode,scope,summary,completed_at) VALUES(?1,?2,'catalog',?3,?4,?5)",
                params![run.as_str(),self.domain,scope,bytes,completed]).map_err(|_|Unavailable)?;
        } else {
            let same = tx
                .query_row(
                    "SELECT count(*) FROM history WHERE snapshot_id=?1 AND scope=?2 AND summary=?3",
                    params![run.as_str(), scope, bytes],
                    |r| r.get::<_, u32>(0),
                )
                .map_err(|_| Corrupt)?;
            if same != 1 {
                return Err(Conflict);
            }
        }
        {
            let mut statement=tx.prepare(if inserted {
                "INSERT INTO locations(snapshot_id,location_tag,ordinal,size_bytes,profile) VALUES(?1,?2,?3,?4,?5)"
            }else{
                "SELECT 1 FROM locations WHERE snapshot_id=?1 AND location_tag=?2 AND ordinal=?3 AND size_bytes=?4 AND profile=?5"
            }).map_err(|_|Unavailable)?;
            for (i, (c, o)) in report.candidates.iter().zip(&g.observations).enumerate() {
                if o.subject_id != format!("occ.{i:05}")
                    || o.method != Method::Filename
                    || o.rule_id
                        != format!(
                            "profile.v{}.{}",
                            report.profile_registry_version, c.profile_id
                        )
                {
                    return Err(InvalidRecord);
                }
                let location = tag(
                    &secret[..],
                    b"ds.location.v1",
                    &self.domain,
                    std::iter::once(c.path_hex.as_bytes()),
                )?;
                let values = params![run.as_str(), location, i as i64, c.size_bytes, c.profile_id];
                if inserted {
                    statement.execute(values).map_err(|_| Unavailable)?;
                } else if !statement.exists(values).map_err(|_| Corrupt)? {
                    return Err(Conflict);
                }
            }
        }
        tx.commit().map_err(|_| Unavailable)
    }

    /// Stable commit order, independent of the wall clock or scan start time.
    pub fn history(&self, after: i64) -> Result<Vec<HistoryItem>, StorageError> {
        if after < 0 {
            return Err(InvalidRecord);
        }
        let mut stmt=self.connection.prepare("SELECT sequence,snapshot_id,completed_at,summary FROM history WHERE sequence>?1 AND domain_id=?2 ORDER BY sequence LIMIT 100").map_err(|_|Corrupt)?;
        let mut rows = stmt
            .query(params![after, self.domain])
            .map_err(|_| Corrupt)?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let run: String = row.get(1).map_err(|_| Corrupt)?;
            RunId::parse(&run).ok_or(Corrupt)?;
            let completed_at: String = row.get(2).map_err(|_| Corrupt)?;
            graph::timestamp(&completed_at).map_err(|_| Corrupt)?;
            result.push(HistoryItem {
                sequence: row.get(0).map_err(|_| Corrupt)?,
                run,
                completed_at,
                summary: Summary::decode(&row.get::<_, Vec<u8>>(3).map_err(|_| Corrupt)?)
                    .ok_or(Corrupt)?,
            });
        }
        Ok(result)
    }

    /// One location across comparable scopes. No raw path or stable tag
    /// leaves storage. A missing row is not a deletion or a version event.
    pub fn trace(
        &mut self,
        anchor: &RunId,
        occurrence: &str,
        after: i64,
    ) -> Result<Vec<LocationObservation>, StorageError> {
        let ordinal = occurrence
            .strip_prefix("occ.")
            .and_then(|v| v.parse::<u32>().ok())
            .ok_or(InvalidRecord)?;
        if after < 0 || ordinal >= 19999 || occurrence != format!("occ.{ordinal:05}") {
            return Err(InvalidRecord);
        }
        let base = self.coverage(anchor)?.ok_or(InvalidRecord)?;
        if u64::from(ordinal) >= base.unique_candidates {
            return Err(InvalidRecord);
        }
        let mut stmt = self
            .connection
            .prepare(
                "SELECT h.sequence,h.snapshot_id,h.summary,b.ordinal,
                a.size_bytes<>b.size_bytes OR a.profile<>b.profile
             FROM history origin JOIN locations a ON a.snapshot_id=origin.snapshot_id
             JOIN history h ON h.scope=origin.scope AND h.domain_id=origin.domain_id
             LEFT JOIN locations b ON b.snapshot_id=h.snapshot_id AND b.location_tag=a.location_tag
             WHERE origin.snapshot_id=?1 AND origin.domain_id=?2 AND a.ordinal=?3 AND h.sequence>?4
             ORDER BY h.sequence LIMIT 100",
            )
            .map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![anchor.as_str(), self.domain, ordinal, after])
            .map_err(|_| Corrupt)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let run: String = row.get(1).map_err(|_| Corrupt)?;
            RunId::parse(&run).ok_or(Corrupt)?;
            let s =
                Summary::decode(&row.get::<_, Vec<u8>>(2).map_err(|_| Corrupt)?).ok_or(Corrupt)?;
            let same = s.profile_registry_version == base.profile_registry_version;
            let position: Option<u32> = row.get(3).map_err(|_| Corrupt)?;
            if position.is_some_and(|p| u64::from(p) >= s.unique_candidates) {
                return Err(Corrupt);
            }
            out.push(LocationObservation {
                sequence: row.get(0).map_err(|_| Corrupt)?,
                run,
                complete: s.complete_within_requested_scope,
                occurrence: position.map(|p| format!("occ.{p:05}")),
                changed_size_or_profile_from_anchor: if same {
                    row.get(4).map_err(|_| Corrupt)?
                } else {
                    None
                },
            });
        }
        Ok(out)
    }

    pub fn difference(
        &mut self,
        first: &RunId,
        second: &RunId,
    ) -> Result<Difference, StorageError> {
        let a = self.coverage(first)?.ok_or(InvalidRecord)?;
        let b = self.coverage(second)?.ok_or(InvalidRecord)?;
        let comparable=self.connection.query_row("SELECT a.scope=b.scope FROM history a,history b WHERE a.snapshot_id=?1 AND b.snapshot_id=?2",params![first.as_str(),second.as_str()],|r|r.get::<_,bool>(0)).map_err(|_|Corrupt)?;
        if !comparable || a.profile_registry_version != b.profile_registry_version {
            return Err(InvalidRecord);
        }
        let (shared,changed):(u64,u64)=self.connection.query_row(
            "SELECT count(*),coalesce(sum(a.size_bytes<>b.size_bytes OR a.profile<>b.profile),0)
             FROM locations a JOIN locations b USING(location_tag) WHERE a.snapshot_id=?1 AND b.snapshot_id=?2",
             params![first.as_str(),second.as_str()],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|Corrupt)?;
        Ok(Difference {
            both_complete: a.complete_within_requested_scope && b.complete_within_requested_scope,
            shared_locations: shared,
            changed_size_or_profile: changed,
            only_in_first: a.unique_candidates.checked_sub(shared).ok_or(Corrupt)?,
            only_in_second: b.unique_candidates.checked_sub(shared).ok_or(Corrupt)?,
            absence_is_not_proof: true,
        })
    }
}
impl SnapshotReader for SqliteGraphCatalog {
    type Error = StorageError;
    fn read_snapshot(&mut self, run: &RunId) -> Result<Option<Snapshot>, StorageError> {
        if self.domain != ds_domain::snapshot::DOMAIN {
            return Err(InvalidRecord);
        }
        let Some(graph) = self.load_graph(run)? else {
            return Ok(None);
        };
        let summary = self.coverage(run)?.ok_or(Corrupt)?;
        Ok(Some(Snapshot::from_graph(summary, &graph).ok_or(Corrupt)?))
    }
}
impl CoverageReader for SqliteGraphCatalog {
    type Error = StorageError;
    fn coverage(&mut self, run: &RunId) -> Result<Option<Summary>, StorageError> {
        let row:Option<(Vec<u8>,u64)>=self.connection.query_row("SELECT summary,(SELECT count(*) FROM locations WHERE snapshot_id=?1) FROM history WHERE snapshot_id=?1 AND domain_id=?2",params![run.as_str(),self.domain],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|Corrupt)?;
        row.map(|(bytes, count)| {
            Summary::decode(&bytes)
                .filter(|s| s.unique_candidates == count)
                .ok_or(Corrupt)
        })
        .transpose()
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use super::*;
    #[test]
    fn rejects_valid_sql_with_history_inconsistent_with_graph() {
        let mut db = SqliteGraphCatalog::in_memory("domain.test", ValidationMode::Catalog).unwrap();
        db.connection
            .execute_batch(include_str!(
                "../../../../migrations/sqlite/0004_history.sql"
            ))
            .unwrap();
        db.connection
            .execute("INSERT INTO local_identity VALUES(1,?1)", [[1u8; 32]])
            .unwrap();
        let run = RunId::parse("one").unwrap();
        let report = ScanReport {
            visited: 1,
            ..Default::default()
        };
        let at = "2026-01-01T00:00:00Z";
        let graph = ds_discovery::projection::snapshot(&report, "domain.test", at, at).unwrap();
        db.record_scan(&run, &graph, &report, &["/synthetic".into()], false)
            .unwrap();
        db.check_history(&run, &graph).unwrap();
        let mut unrelated = graph.graph().clone();
        if let graph::Node::Source { source_type, .. } = &mut unrelated.nodes[0] {
            *source_type = graph::SourceType::Vault;
        }
        let unrelated = graph::validate(unrelated, graph.domain(), graph.mode()).unwrap();
        assert_eq!(db.check_history(&run, &unrelated), Err(Corrupt));
        let other = RunId::parse("other").unwrap();
        assert_eq!(
            db.record_scan(&other, &unrelated, &report, &["/synthetic".into()], false),
            Err(InvalidRecord)
        );
        assert!(db.load_graph(&other).unwrap().is_none());
        db.connection
            .execute(
                "INSERT INTO locations VALUES ('one',zeroblob(32),0,0,'dotenv')",
                [],
            )
            .unwrap();
        assert_eq!(db.check_history(&run, &graph), Err(Corrupt));
        db.connection
            .execute_batch(
                "DELETE FROM locations; UPDATE history SET completed_at='2026-01-01T00:00:01Z'",
            )
            .unwrap();
        assert_eq!(db.check_history(&run, &graph), Err(Corrupt));
    }
}
