//! Project only registry-backed observations into one local scan snapshot.
//! Opaque indices refer to canonical candidate order within that snapshot.
use crate::profiles::{PROFILES, REGISTRY_VERSION};
use ds_domain::{
    graph::{
        validate, Coverage, Graph, GraphError, Method, Node, Observation, ScanRun, SourceType,
        ValidatedGraph, ValidationMode,
    },
    ScanReport,
};

pub fn snapshot(
    report: &ScanReport,
    domain: &str,
    start: &str,
    end: &str,
) -> Result<ValidatedGraph, GraphError> {
    if !report.structurally_valid() || report.profile_registry_version != REGISTRY_VERSION {
        return Err(GraphError::InvalidEvidence);
    }
    if report.candidates.len() >= 20_000 {
        return Err(GraphError::Limit);
    }
    let mut graph = Graph {
        schema_version: 1,
        nodes: vec![Node::Source {
            id: "source.scan".into(),
            source_type: SourceType::Filesystem,
            domain_id: domain.into(),
        }],
        scan_runs: vec![ScanRun {
            id: "run.scan".into(),
            source_id: "source.scan".into(),
            started_at: start.into(),
            completed_at: Some(end.into()),
            coverage: if report.complete_within_requested_scope {
                Coverage::Complete
            } else {
                Coverage::Partial
            },
        }],
        observations: Vec::new(),
        relationships: Vec::new(),
    };
    for (i, candidate) in report.candidates.iter().enumerate() {
        let profile = PROFILES
            .iter()
            .find(|p| p.id == candidate.profile_id && p.kind == candidate.kind)
            .ok_or(GraphError::InvalidEvidence)?;
        let id = format!("occ.{i:05}");
        graph.nodes.push(Node::Occurrence {
            id: id.clone(),
            source_id: "source.scan".into(),
            locator_id: format!("loc.{i:05}"),
            version_id: None,
        });
        graph.observations.push(Observation {
            id: format!("obs.{i:05}"),
            scan_run_id: "run.scan".into(),
            observed_at: end.into(),
            method: Method::Filename,
            subject_id: id,
            rule_id: format!("profile.v{REGISTRY_VERSION}.{}", profile.id),
        });
    }
    validate(graph, domain, ValidationMode::Catalog)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{path_hex, Candidate, CandidateKind, Evidence, SkipReason};
    #[test]
    fn partial_scan_never_invents_versions_or_accepts_unregistered_profiles() {
        let mut r = ScanReport {
            visited: 1,
            regular_file_visits: 1,
            candidates: vec![Candidate {
                kind: CandidateKind::ConfigurationCandidate,
                profile_id: "dotenv".into(),
                path_hex: path_hex(b"/synthetic/.env"),
                size_bytes: 4,
                evidence: Evidence::FilenameOnly,
            }],
            ..Default::default()
        };
        r.skip(SkipReason::Cancelled);
        let at = "2026-01-01T00:00:00Z";
        let g = snapshot(&r, "domain.test", at, at).unwrap();
        assert!(g.has_incomplete_coverage());
        assert!(matches!(
            g.node("occ.00000"),
            Some(Node::Occurrence {
                version_id: None,
                ..
            })
        ));
        assert_eq!(g.graph().observations[0].rule_id, "profile.v2.dotenv");
        assert!(g.graph().relationships.is_empty());
        r.candidates[0].profile_id = "unreviewed".into();
        assert_eq!(
            snapshot(&r, "domain.test", at, at).err(),
            Some(GraphError::InvalidEvidence)
        );
    }
}
