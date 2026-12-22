//! Read-time graph of explicit identity journal membership.
pub mod journal;
pub mod snapshot;

use crate::graph::{
    timestamp, validate, Confidence, Coverage, Graph, GraphError, Method, Node, Observation,
    Relation, Relationship, ScanRun, SourceType, ValidatedGraph, ValidationMode,
};
use crate::{
    scan_lineage::{Declaration, ReferenceAnchor, MAX_REFERENCES},
    snapshot::{Profile, DOMAIN},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const JOURNAL: &str = "source.identity-journal";
const JOURNAL_RUN: &str = "scan.identity-journal";
pub const MAX_MEMBERS: usize = 100;
/// Bound the graph even when each selected scan has a full reference set.
pub const MAX_REFERENCED_MEMBERS: usize = 32;

pub struct Capture {
    pub sequence: i64,
    pub run: ScanRun,
    pub members: Vec<Member>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub ordinal: u32,
    pub sequence: i64,
    pub version: u32,
    pub effective_ns: i64,
    pub recorded_ns: i64,
    pub profile: Profile,
    pub registry_version: u32,
    pub reviewed_move: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureReferences {
    pub sequence: i64,
    #[serde(deserialize_with = "crate::wire::records")]
    pub declarations: Vec<Declaration>,
}

pub fn occurrence_id(capture_sequence: i64, ordinal: u32) -> String {
    format!("occ.{capture_sequence}.{ordinal:05}")
}

pub fn project(
    domain: &str,
    asset: u32,
    captures: Vec<Capture>,
) -> Result<ValidatedGraph, GraphError> {
    let graph = membership_graph(domain, asset, &captures, MAX_MEMBERS)?;
    validate(graph, domain, ValidationMode::Catalog)
}

fn membership_graph(
    domain: &str,
    asset: u32,
    captures: &[Capture],
    member_limit: usize,
) -> Result<Graph, GraphError> {
    if asset == 0 {
        return Err(GraphError::InvalidEvidence);
    }
    if captures
        .iter()
        .try_fold(0usize, |count, capture| {
            count
                .checked_add(capture.members.len())
                .filter(|&n| n <= member_limit)
        })
        .is_none()
    {
        return Err(GraphError::Limit);
    }
    let mut graph = Graph {
        schema_version: 1,
        nodes: Vec::new(),
        scan_runs: Vec::new(),
        observations: Vec::new(),
        relationships: Vec::new(),
    };
    if captures.is_empty() {
        return Ok(graph);
    }
    let asset_id = format!("asset.{asset}");
    graph.nodes.push(Node::Asset {
        id: asset_id.clone(),
        asset_type: "unclassified".into(),
        domain_id: domain.into(),
    });
    graph.nodes.push(Node::Source {
        id: JOURNAL.into(),
        source_type: SourceType::Other,
        domain_id: domain.into(),
    });
    let mut versions = BTreeSet::new();
    let mut first_record = i64::MAX;
    let mut last_record = 0;
    let date = |ns| chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339();
    for capture in captures {
        if capture.sequence <= 0 || capture.members.is_empty() {
            return Err(GraphError::InvalidEvidence);
        }
        let completed = capture
            .run
            .completed_at
            .as_ref()
            .ok_or(GraphError::InvalidEvidence)?;
        let source = format!("source.{}", capture.sequence);
        let run = format!("scan.{}", capture.sequence);
        graph.nodes.push(Node::Source {
            id: source.clone(),
            source_type: SourceType::Filesystem,
            domain_id: domain.into(),
        });
        graph.scan_runs.push(ScanRun {
            id: run.clone(),
            source_id: source.clone(),
            started_at: capture.run.started_at.clone(),
            completed_at: Some(completed.clone()),
            coverage: capture.run.coverage,
        });
        for member in &capture.members {
            if member.sequence <= 0
                || member.effective_ns < 0
                || member.recorded_ns < 0
                || !member.profile.available_in(member.registry_version)
            {
                return Err(GraphError::InvalidEvidence);
            }
            first_record = first_record.min(member.recorded_ns);
            last_record = last_record.max(member.recorded_ns);
            let version = format!("version.{asset}.{}", member.version);
            if versions.insert(member.version) {
                graph.nodes.push(Node::Version {
                    id: version.clone(),
                    asset_id: asset_id.clone(),
                    ordinal: u64::from(member.version),
                    valid_from: None,
                    valid_to: None,
                });
            }
            let occurrence = occurrence_id(capture.sequence, member.ordinal);
            graph.nodes.push(Node::Occurrence {
                id: occurrence.clone(),
                source_id: source.clone(),
                locator_id: occurrence.clone(),
                version_id: Some(version.clone()),
            });
            graph.observations.push(Observation {
                id: format!("filename.{}.{}", capture.sequence, member.ordinal),
                scan_run_id: run.clone(),
                observed_at: completed.clone(),
                method: member.profile.method(),
                subject_id: occurrence.clone(),
                rule_id: format!(
                    "profile.v{}.{}",
                    member.registry_version,
                    member.profile.label()
                ),
            });
            let observed = date(member.recorded_ns);
            let effective = date(member.effective_ns);
            let rule = if member.reviewed_move {
                "identity.reviewed-move.v1"
            } else {
                "identity.membership.v1"
            };
            for (name, from, to, relation) in [
                (
                    "occurrence",
                    occurrence,
                    version.clone(),
                    Relation::OccurrenceOf,
                ),
                ("version", version, asset_id.clone(), Relation::VersionOf),
            ] {
                let evidence = format!("identity.{name}.{}", member.sequence);
                graph.observations.push(Observation {
                    id: evidence.clone(),
                    scan_run_id: JOURNAL_RUN.into(),
                    observed_at: observed.clone(),
                    method: Method::UserDeclaration,
                    subject_id: from.clone(),
                    rule_id: rule.into(),
                });
                graph.relationships.push(Relationship {
                    id: format!("membership.{name}.{}", member.sequence),
                    from_id: from,
                    to_id: to,
                    relation,
                    confidence: Confidence::Declared,
                    observation_ids: vec![evidence],
                    observed_at: observed.clone(),
                    valid_from: Some(effective.clone()),
                    valid_to: None,
                });
            }
        }
    }
    graph.scan_runs.push(ScanRun {
        id: JOURNAL_RUN.into(),
        source_id: JOURNAL.into(),
        started_at: date(first_record),
        completed_at: Some(date(last_record)),
        coverage: Coverage::Unknown,
    });
    Ok(graph)
}

/// Join declarations only to occurrences present in this membership page.
/// A workload number is scoped to its original scan declaration batch.
pub fn project_with_references(
    domain: &str,
    asset: u32,
    captures: Vec<Capture>,
    references: Vec<CaptureReferences>,
    effective_ns: i64,
) -> Result<ValidatedGraph, GraphError> {
    let bad = GraphError::InvalidEvidence;
    if domain != DOMAIN || effective_ns < 0 || references.len() > captures.len() {
        return Err(bad);
    }
    let mut graph = membership_graph(domain, asset, &captures, MAX_REFERENCED_MEMBERS)?;
    let anchors: BTreeMap<_, _> = captures
        .iter()
        .map(|capture| {
            (
                capture.sequence,
                (
                    capture.run.completed_at.as_deref(),
                    capture
                        .members
                        .iter()
                        .map(|member| member.ordinal)
                        .collect::<BTreeSet<_>>(),
                ),
            )
        })
        .collect();
    let mut seen = BTreeSet::new();
    for batch in references {
        if batch.declarations.len() > MAX_REFERENCES || !seen.insert(batch.sequence) {
            return Err(bad);
        }
        let (completed, members) = anchors.get(&batch.sequence).ok_or(bad)?;
        let completed_ns = timestamp(completed.ok_or(bad)?)?
            .timestamp_nanos_opt()
            .ok_or(bad)?;
        if batch
            .declarations
            .iter()
            .any(|declaration| declaration.observed_ns() < completed_ns)
        {
            return Err(bad);
        }
        append_references(&mut graph, batch, members, effective_ns);
    }
    validate(graph, domain, ValidationMode::Synthetic)
}

fn append_references(
    graph: &mut Graph,
    batch: CaptureReferences,
    members: &BTreeSet<u32>,
    effective_ns: i64,
) {
    let declarations = batch.declarations.iter().filter(|declaration| {
        members.contains(&u32::from(declaration.occurrence()))
            && declaration.active_at(effective_ns)
    });
    let Some((first, last)) = declarations
        .clone()
        .map(|declaration| (declaration.observed_ns(), declaration.observed_ns()))
        .reduce(|(first, last), (instant, _)| (first.min(instant), last.max(instant)))
    else {
        return;
    };
    let sequence = batch.sequence;
    let source = format!("source.references.{sequence}");
    let run = format!("scan.references.{sequence}");
    let date = |ns| chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339();
    graph.nodes.push(Node::Source {
        id: source.clone(),
        source_type: SourceType::Other,
        domain_id: DOMAIN.into(),
    });
    graph.scan_runs.push(ScanRun {
        id: run.clone(),
        source_id: source,
        started_at: date(first),
        completed_at: Some(date(last)),
        coverage: Coverage::Unknown,
    });
    let mut workloads = BTreeSet::new();
    for declaration in declarations {
        let number = declaration.workload();
        let ordinal = u32::from(declaration.occurrence());
        let workload = format!("workload.{sequence}.{number}");
        if workloads.insert(number) {
            graph.nodes.push(Node::Workload {
                id: workload.clone(),
                domain_id: DOMAIN.into(),
            });
        }
        declaration.append_claim(
            graph,
            ReferenceAnchor {
                suffix: &format!("{sequence}.{number}.{ordinal:05}"),
                workload: &workload,
                occurrence: &occurrence_id(sequence, ordinal),
                scan_run: &run,
                capture_observation: &format!("filename.{sequence}.{ordinal}"),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn maximum_reference_page_fits_the_graph_contract() {
        let at = i64::MAX - 2;
        let complete = chrono::DateTime::from_timestamp_nanos(at).to_rfc3339();
        let declarations: Vec<Declaration> = serde_json::from_value(json!((0..MAX_REFERENCES)
            .map(|index| json!({
                "workload":65_535 - index,
                "occurrence":19_998,
                "observed_ns":at,
                "valid_from_ns":at,
                "valid_to_ns":at + 1
            }))
            .collect::<Vec<_>>()))
        .unwrap();
        let mut captures = Vec::new();
        let mut batches = Vec::new();
        for offset in 0..MAX_REFERENCED_MEMBERS as i64 {
            let sequence = i64::MAX - offset;
            captures.push(Capture {
                sequence,
                run: ScanRun {
                    id: "run.sample".into(),
                    source_id: "source.sample".into(),
                    started_at: complete.clone(),
                    completed_at: Some(complete.clone()),
                    coverage: Coverage::Complete,
                },
                members: vec![Member {
                    ordinal: 19_998,
                    sequence,
                    version: u32::MAX,
                    effective_ns: at,
                    recorded_ns: at,
                    profile: Profile::StructuredConfig,
                    registry_version: 2,
                    reviewed_move: true,
                }],
            });
            batches.push(CaptureReferences {
                sequence,
                declarations: declarations.clone(),
            });
        }
        let snapshot = snapshot::IdentitySnapshot::new(
            snapshot::Context {
                asset: u32::MAX,
                effective_ns: at,
                through: i64::MAX,
                after: 0,
                next_after: None,
                references_through: Some(1),
            },
            captures,
            batches,
        )
        .unwrap();
        let mut bytes = serde_json::to_vec(&snapshot).unwrap();
        bytes.push(b'\n');
        let (_, graph) = snapshot::IdentitySnapshot::decode(&bytes).unwrap();
        assert_eq!(
            graph.graph().relationships.len(),
            MAX_REFERENCED_MEMBERS * (MAX_REFERENCES + 2)
        );
        assert_eq!(graph.mode(), ValidationMode::Synthetic);
        assert!(graph.has_incomplete_coverage());
    }
}
