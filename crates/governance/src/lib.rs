#![forbid(unsafe_code)]
//! Deterministic, read-only review findings over one validated graph.
//! No secret extraction, severity inflation, alert delivery or remediation.
pub mod lifecycle;

use ds_domain::graph::{
    timestamp, Confidence, GraphError, Node, Relation, Relationship, ValidatedGraph, ValidationMode,
};
use lifecycle::WindowState;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const POLICY_VERSION: &str = "builtin.v2";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    IncompleteCoverage,
    OccurrenceWithoutVersion,
    CredentialReuseAssertion,
    AssetWithoutDeclaredOrConfirmedManager,
    RotationWithRecordedOccurrence,
    RotationWithRecordedConsumer,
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
    pub observation_ids: Vec<String>,
    /// Context for a node, never evidence of absence.
    pub subject_observation_ids: Vec<String>,
    pub subject_observations_truncated: bool,
    pub consumer_relationship_id: Option<String>,
    pub consumer_confidence: Option<Confidence>,
    pub consumer_observation_ids: Vec<String>,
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
    let mut context: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for obs in &graph.graph().observations {
        if timestamp(&obs.observed_at)? <= at {
            context.entry(&obs.subject_id).or_default().push(&obs.id);
        }
    }
    let mut findings = Vec::new();
    let mut total = 0usize;
    let mut push = |rule,
                    subject: Option<&str>,
                    related: Option<&str>,
                    relationship: Option<&Relationship>,
                    consumer: Option<&Relationship>| {
        total += 1;
        if findings.len() < policy.max_findings {
            let observations = subject
                .and_then(|id| context.get(id))
                .map(Vec::as_slice)
                .unwrap_or_default();
            findings.push(Finding {
                subject_observation_ids: observations
                    .iter()
                    .take(16)
                    .map(|id| (*id).to_owned())
                    .collect(),
                subject_observations_truncated: observations.len() > 16,
                rule,
                subject_id: subject.map(str::to_owned),
                related_id: related.map(str::to_owned),
                relationship_id: relationship.map(|r| r.id.clone()),
                confidence: relationship.map(|r| r.confidence),
                observation_ids: relationship
                    .map(|r| r.observation_ids.clone())
                    .unwrap_or_default(),
                consumer_relationship_id: consumer.map(|r| r.id.clone()),
                consumer_confidence: consumer.map(|r| r.confidence),
                consumer_observation_ids: consumer
                    .map(|r| r.observation_ids.clone())
                    .unwrap_or_default(),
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
    let mut managers = BTreeSet::new();
    let mut consumers = BTreeMap::new();
    let mut occurrences = BTreeMap::new();
    let mut claims = Vec::new();
    for r in &graph.graph().relationships {
        let start = r.valid_from.as_deref().map(timestamp).transpose()?;
        let end = r.valid_to.as_deref().map(timestamp).transpose()?;
        if timestamp(&r.observed_at)? > at
            || start.is_some_and(|s| s > at)
            || end.is_some_and(|e| e <= at)
        {
            continue;
        }
        match r.relation {
            Relation::ManagedBy
                if matches!(r.confidence, Confidence::Declared | Confidence::Confirmed) =>
            {
                managers.insert(r.from_id.as_str());
            }
            Relation::ConsumedBy => {
                let version = match graph.node(&r.from_id) {
                    Some(Node::Occurrence {
                        version_id: Some(v),
                        ..
                    }) => v,
                    Some(Node::Version { .. }) => &r.from_id,
                    _ => continue,
                };
                consumers.entry(version).or_insert(r);
            }
            Relation::ReusesValueOf | Relation::RotatedTo => claims.push(r),
            _ => {}
        }
    }
    for n in &graph.graph().nodes {
        match n {
            Node::Asset { id, .. } if !managers.contains(id.as_str()) => push(
                Rule::AssetWithoutDeclaredOrConfirmedManager,
                Some(id),
                None,
                None,
                None,
            ),
            Node::Occurrence {
                id,
                version_id: Some(version),
                ..
            } => {
                occurrences.entry(version).or_insert(id);
            }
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
    // One deterministic example per category and rotation. An occurrence
    // has no independent time axis. Never treat a reference as observed use.
    for r in claims {
        if r.relation == Relation::ReusesValueOf {
            push(
                Rule::CredentialReuseAssertion,
                Some(&r.from_id),
                Some(&r.to_id),
                Some(r),
                None,
            );
            continue;
        }
        if let Some(id) = occurrences.get(&r.from_id) {
            push(
                Rule::RotationWithRecordedOccurrence,
                Some(&r.from_id),
                Some(id),
                Some(r),
                None,
            );
        }
        if let Some(consumer) = consumers.get(&r.from_id) {
            push(
                Rule::RotationWithRecordedConsumer,
                Some(&r.from_id),
                Some(&consumer.to_id),
                Some(r),
                Some(consumer),
            );
        }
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
    fn rotation_preserves_distinct_evidence_and_respects_time() {
        let mut raw = graph().graph().clone();
        raw.relationships[4].from_id = "occ.copy".into();
        raw.observations[4].subject_id = "occ.copy".into();
        raw.relationships[4].valid_to = Some("2026-01-03T00:00:00Z".into());
        let g = validate(raw, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        let review = |at| evaluate(&g, at, Policy::default()).unwrap().findings;
        let found = review("2026-01-02T00:00:00Z");
        let consumer = found
            .iter()
            .find(|f| f.rule == Rule::RotationWithRecordedConsumer)
            .unwrap();
        assert_eq!(consumer.subject_id.as_deref(), Some("v.a1"));
        assert_eq!(consumer.related_id.as_deref(), Some("workload.demo"));
        assert_eq!(consumer.observation_ids, ["obs.2"]);
        assert_eq!(consumer.consumer_observation_ids, ["obs.4"]);
        assert_eq!(consumer.consumer_confidence, Some(Confidence::Inferred));
        assert_eq!(consumer.confidence, Some(Confidence::Confirmed));
        assert_eq!(
            found
                .iter()
                .filter(|f| f.rule == Rule::RotationWithRecordedOccurrence)
                .count(),
            1
        );
        for at in ["2025-12-31T23:59:59Z", "2026-01-03T00:00:00Z"] {
            assert!(!review(at)
                .iter()
                .any(|f| f.rule == Rule::RotationWithRecordedConsumer));
        }
    }
    #[test]
    fn only_a_visible_declared_or_confirmed_manager_satisfies_policy() {
        let mut raw = graph().graph().clone();
        raw.relationships[5].relation = Relation::ManagedBy;
        raw.relationships[5].valid_from = Some("2026-01-02T00:00:00Z".into());
        let missing = |raw, at| {
            let g = validate(raw, "domain.synthetic", ValidationMode::Synthetic).unwrap();
            evaluate(&g, at, Policy::default())
                .unwrap()
                .findings
                .iter()
                .any(|f| {
                    f.rule == Rule::AssetWithoutDeclaredOrConfirmedManager
                        && f.subject_id.as_deref() == Some("asset.a")
                })
        };
        assert!(missing(raw.clone(), "2026-01-01T00:00:00Z"));
        assert!(!missing(raw.clone(), "2026-01-02T00:00:00Z"));
        raw.relationships[5].confidence = Confidence::Inferred;
        assert!(missing(raw, "2026-01-02T00:00:00Z"));
    }
    #[test]
    fn node_context_is_bounded_and_excludes_future_observations() {
        let mut raw = graph().graph().clone();
        for index in 0..17 {
            let mut obs = raw.observations[0].clone();
            obs.subject_id = "v.ca".into();
            obs.id = format!("context.{index}");
            raw.observations.push(obs);
        }
        let g = validate(raw, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        let finding = |at| {
            evaluate(&g, at, Policy::default())
                .unwrap()
                .findings
                .into_iter()
                .find(|f| f.subject_id.as_deref() == Some("v.ca"))
                .unwrap()
        };
        assert!(finding("2025-12-31T23:59:59Z")
            .subject_observation_ids
            .is_empty());
        let present = finding("2026-01-01T00:00:00Z");
        assert_eq!(present.subject_observation_ids.len(), 16);
        assert!(present.subject_observations_truncated && present.observation_ids.is_empty());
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
