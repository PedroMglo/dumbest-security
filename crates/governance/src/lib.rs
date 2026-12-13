#![forbid(unsafe_code)]
//! Deterministic, read-only review findings over one validated graph.
//! No secret extraction, severity inflation, alert delivery or remediation.
pub mod lifecycle;

use ds_domain::graph::{
    timestamp, Confidence, GraphError, Node, Relation, ValidatedGraph, ValidationMode,
};
use lifecycle::WindowState;
use serde::Serialize;
use std::collections::BTreeMap;

pub const POLICY_VERSION: &str = "builtin.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    IncompleteCoverage,
    OccurrenceWithoutVersion,
    CredentialReuseAssertion,
    CertificateRecordedEndPassed,
    CertificateRecordedEndApproaching,
    CertificateValidityUnknown,
}

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub rule: Rule,
    pub subject_id: Option<String>,
    pub related_id: Option<String>,
    pub relationship_id: Option<String>,
    pub confidence: Option<Confidence>,
    /// No automatic remediation: even confirmed facts are review inputs.
    pub requires_review: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Review {
    pub policy_version: &'static str,
    pub evaluated_at: String,
    pub synthetic: bool,
    pub findings: Vec<Finding>,
    pub total_findings: usize,
    pub truncated: bool,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub certificate_warning_days: u32,
    pub max_findings: usize,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            certificate_warning_days: 30,
            max_findings: 1000,
        }
    }
}

pub fn evaluate(graph: &ValidatedGraph, as_of: &str, policy: Policy) -> Result<Review, GraphError> {
    if policy.certificate_warning_days > 3650 || !(1..=10_000).contains(&policy.max_findings) {
        return Err(GraphError::Limit);
    }
    let at = timestamp(as_of)?;
    let mut findings = Vec::new();
    let mut total = 0usize;
    let mut push = |rule,
                    subject: Option<&str>,
                    related: Option<&str>,
                    relationship: Option<&str>,
                    confidence| {
        total += 1;
        if findings.len() < policy.max_findings {
            findings.push(Finding {
                rule,
                subject_id: subject.map(str::to_owned),
                related_id: related.map(str::to_owned),
                relationship_id: relationship.map(str::to_owned),
                confidence,
                requires_review: true,
            });
        }
    };
    let coverage = graph.has_incomplete_coverage();
    if coverage {
        push(Rule::IncompleteCoverage, None, None, None, None);
    }
    let assets: BTreeMap<_, _> = graph
        .graph()
        .nodes
        .iter()
        .filter_map(|n| match n {
            Node::Asset { id, asset_type, .. } => Some((id.as_str(), asset_type.as_str())),
            _ => None,
        })
        .collect();
    for n in &graph.graph().nodes {
        match n {
            Node::Occurrence {
                id,
                version_id: None,
                ..
            } => push(Rule::OccurrenceWithoutVersion, Some(id), None, None, None),
            Node::Version { id, asset_id, .. }
                if assets.get(asset_id.as_str()) == Some(&"certificate") =>
            {
                let rule = match lifecycle::evaluate(n, &at, policy.certificate_warning_days)? {
                    WindowState::RecordedEndPassed => Some(Rule::CertificateRecordedEndPassed),
                    WindowState::RecordedEndApproaching => {
                        Some(Rule::CertificateRecordedEndApproaching)
                    }
                    WindowState::Unknown | WindowState::PartialWindow => {
                        Some(Rule::CertificateValidityUnknown)
                    }
                    _ => None,
                };
                if let Some(rule) = rule {
                    push(rule, Some(id), Some(asset_id), None, None);
                }
            }
            _ => {}
        }
    }
    // A recorded equality claim is not proof of reuse, account linkage or
    // current activity. Do not mark generic config files as plaintext secrets.
    // Exclude future-observed and explicitly expired assertions.
    for r in &graph.graph().relationships {
        if r.relation != Relation::ReusesValueOf || timestamp(&r.observed_at)? > at {
            continue;
        }
        let start = r.valid_from.as_deref().map(timestamp).transpose()?;
        let end = r.valid_to.as_deref().map(timestamp).transpose()?;
        if start.as_ref().is_some_and(|s| s > &at) || end.as_ref().is_some_and(|e| e <= &at) {
            continue;
        }
        push(
            Rule::CredentialReuseAssertion,
            Some(&r.from_id),
            Some(&r.to_id),
            Some(&r.id),
            Some(r.confidence),
        );
    }
    Ok(Review {
        policy_version: POLICY_VERSION,
        evaluated_at: as_of.to_owned(),
        synthetic: graph.mode() == ValidationMode::Synthetic,
        truncated: total > findings.len(),
        total_findings: total,
        findings,
        incomplete_source_coverage: coverage,
        absence_is_not_proof: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, validate, ValidationMode};
    const FIXTURE: &[u8] = include_bytes!("../../../fixtures/graph-v1.json");
    fn graph() -> ValidatedGraph {
        decode(FIXTURE, "domain.synthetic", ValidationMode::Synthetic).unwrap()
    }
    #[test]
    fn reports_unknown_certificate_validity_and_reuse_with_evidence() {
        let g = graph();
        let r = evaluate(&g, "2026-01-01T01:00:00Z", Policy::default()).unwrap();
        assert!(r.synthetic && r.incomplete_source_coverage && r.absence_is_not_proof);
        assert_eq!(
            r.findings
                .iter()
                .filter(|x| x.rule == Rule::CertificateValidityUnknown)
                .count(),
            2
        );
        let reuse = r
            .findings
            .iter()
            .find(|x| x.rule == Rule::CredentialReuseAssertion)
            .unwrap();
        assert_eq!(reuse.relationship_id.as_deref(), Some("rel.1"));
        assert_eq!(reuse.confidence, Some(Confidence::Confirmed));
    }
    #[test]
    fn explicit_expiry_is_only_certificate_review_not_password_rotation() {
        let mut g = graph().graph().clone();
        for n in &mut g.nodes {
            if let Node::Version { id, valid_to, .. } = n {
                if id == "v.leaf" || id == "v.a1" {
                    *valid_to = Some("2026-01-02T00:00:00Z".into());
                }
            }
        }
        let g = validate(g, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        let r = evaluate(&g, "2026-01-03T00:00:00Z", Policy::default()).unwrap();
        assert_eq!(
            r.findings
                .iter()
                .filter(|x| x.rule == Rule::CertificateRecordedEndPassed)
                .count(),
            1
        );
        assert!(!r
            .findings
            .iter()
            .any(|x| x.subject_id.as_deref() == Some("v.a1")
                && x.rule == Rule::CertificateRecordedEndPassed));
    }
    #[test]
    fn bounded_output_and_no_future_reuse_assertions() {
        let g = graph();
        let r = evaluate(
            &g,
            "2025-12-31T23:00:00Z",
            Policy {
                max_findings: 1,
                ..Policy::default()
            },
        )
        .unwrap();
        assert_eq!(r.findings.len(), 1);
        assert!(r.truncated && r.total_findings > 1);
        let r = evaluate(&g, "2025-12-31T23:00:00Z", Policy::default()).unwrap();
        assert!(!r
            .findings
            .iter()
            .any(|x| x.rule == Rule::CredentialReuseAssertion));
    }
}
