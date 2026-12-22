//! Project only registry-backed observations into one local scan snapshot.
//! Opaque indices refer to canonical candidate order within that snapshot.
use crate::profiles::Registry;
use ds_domain::{
    coverage::Summary,
    graph::{GraphError, ValidatedGraph},
    ScanReport,
};

pub fn snapshot(
    report: &ScanReport,
    domain: &str,
    start: &str,
    end: &str,
) -> Result<ValidatedGraph, GraphError> {
    let registry = Registry::from_version(report.profile_registry_version)
        .ok_or(GraphError::InvalidEvidence)?;
    if !report.structurally_valid() {
        return Err(GraphError::InvalidEvidence);
    }
    if report.candidates.len() > ds_domain::snapshot::MAX_PROFILES {
        return Err(GraphError::Limit);
    }
    if report
        .candidates
        .iter()
        .any(|c| !registry.contains(&c.profile_id, c.kind))
    {
        return Err(GraphError::InvalidEvidence);
    }
    let summary = Summary::from_scan(report).ok_or(GraphError::InvalidEvidence)?;
    ds_domain::snapshot::filename_graph(
        &summary,
        domain,
        start,
        end,
        report.candidates.iter().map(|c| c.profile_id.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{graph::Node, path_hex, Candidate, CandidateKind, Evidence, SkipReason};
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
        assert_eq!(
            g.graph().observations[0].rule_id,
            format!("profile.v{}.dotenv", r.profile_registry_version)
        );
        assert!(g.graph().relationships.is_empty());
        r.candidates[0].profile_id = "unreviewed".into();
        assert_eq!(
            snapshot(&r, "domain.test", at, at).err(),
            Some(GraphError::InvalidEvidence)
        );
    }
}
