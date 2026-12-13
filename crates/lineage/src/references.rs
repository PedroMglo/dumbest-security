//! Resolve explicitly scoped, sanitized reference identifiers to catalog
//! candidates. This is not a config parser or evidence of actual authentication.
//! No I/O, secret values, environment expansion, DNS or filesystem resolution.
use ds_domain::graph::{Confidence, Method, NodeKind, Relation, ValidatedGraph, ValidationMode};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_INPUTS: usize = 10_000;
const MAX_AMBIGUOUS_TARGETS: usize = 16;
const MAX_EVIDENCE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceKind {
    Environment,
    LocalLocator,
    VaultEntry,
    ConfigKey,
    ProviderSnapshot,
}

/// These are opaque, adapter-assigned identifiers, not raw paths, variable
/// values, provider URLs or secret strings. Structural validation alone cannot
/// establish sanitization or authenticity.
pub struct Binding<'a> {
    pub scope_id: &'a str,
    pub kind: ReferenceKind,
    pub key_id: &'a str,
    pub target_id: &'a str,
    pub observation_id: &'a str,
}
pub struct Request<'a> {
    pub id: &'a str,
    pub scope_id: &'a str,
    pub kind: ReferenceKind,
    pub key_id: &'a str,
    pub consumer_id: &'a str,
    pub observation_id: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveError {
    Limit,
    InvalidIdentifier,
    UnknownNode,
    InvalidScope,
    InvalidTarget,
    InvalidConsumer,
    InvalidEvidence,
    DuplicateRequest,
    IncompleteResolution,
    InvalidProjection,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Resolution {
    Unresolved,
    Ambiguous {
        candidate_ids: Vec<String>,
        distinct_targets: usize,
        truncated: bool,
    },
    Resolved {
        consumer_id: String,
        target_id: String,
        relation: Relation,
        confidence: Confidence,
        observation_ids: Vec<String>,
        evidence_truncated: bool,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ResultItem {
    pub request_id: String,
    pub resolution: Resolution,
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

fn check_scope(graph: &ValidatedGraph, id: &str) -> Result<(), ResolveError> {
    match graph.node(id).ok_or(ResolveError::UnknownNode)?.kind() {
        NodeKind::Source | NodeKind::Resource | NodeKind::Workload => Ok(()),
        _ => Err(ResolveError::InvalidScope),
    }
}

type Key<'a> = (&'a str, ReferenceKind, &'a str);
type Targets<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

/// A resolution is only a proposed inferred REFERENCES relationship. The
/// caller must supply assertion time, preserve evidence and validate the graph
/// again before committing any relationship. No automatic changes are made.
pub fn resolve<'a>(
    graph: &ValidatedGraph,
    bindings: &[Binding<'a>],
    requests: &[Request<'a>],
) -> Result<Vec<ResultItem>, ResolveError> {
    if bindings.len() > MAX_INPUTS || requests.len() > MAX_INPUTS {
        return Err(ResolveError::Limit);
    }
    let observations: BTreeMap<_, _> = graph
        .graph()
        .observations
        .iter()
        .map(|o| (o.id.as_str(), o))
        .collect();
    let synthetic = graph.mode() == ValidationMode::Synthetic;
    let valid_evidence = |id: &str, subject: &str, allowed: &[Method]| {
        observations.get(id).is_some_and(|o| {
            o.subject_id == subject
                && (allowed.contains(&o.method) || (synthetic && o.method == Method::SyntheticTest))
        })
    };
    let mut index: BTreeMap<Key<'a>, Targets<'a>> = BTreeMap::new();
    for b in bindings {
        if !token(b.key_id) {
            return Err(ResolveError::InvalidIdentifier);
        }
        check_scope(graph, b.scope_id)?;
        let target = graph.node(b.target_id).ok_or(ResolveError::UnknownNode)?;
        if !matches!(
            target.kind(),
            NodeKind::Asset
                | NodeKind::Version
                | NodeKind::Occurrence
                | NodeKind::Source
                | NodeKind::Resource
        ) {
            return Err(ResolveError::InvalidTarget);
        }
        if !valid_evidence(
            b.observation_id,
            b.target_id,
            &[Method::Metadata, Method::UserDeclaration],
        ) {
            return Err(ResolveError::InvalidEvidence);
        }
        index
            .entry((b.scope_id, b.kind, b.key_id))
            .or_default()
            .entry(b.target_id)
            .or_default()
            .insert(b.observation_id);
    }
    let mut ids = BTreeSet::new();
    let mut results = Vec::with_capacity(requests.len());
    for r in requests {
        if !token(r.id) || !token(r.key_id) {
            return Err(ResolveError::InvalidIdentifier);
        }
        if !ids.insert(r.id) {
            return Err(ResolveError::DuplicateRequest);
        }
        check_scope(graph, r.scope_id)?;
        if graph
            .node(r.consumer_id)
            .ok_or(ResolveError::UnknownNode)?
            .kind()
            != NodeKind::Workload
        {
            return Err(ResolveError::InvalidConsumer);
        }
        if !valid_evidence(r.observation_id, r.consumer_id, &[Method::StaticReference]) {
            return Err(ResolveError::InvalidEvidence);
        }
        let resolution = match index.get(&(r.scope_id, r.kind, r.key_id)) {
            None => Resolution::Unresolved,
            Some(targets) if targets.len() > 1 => Resolution::Ambiguous {
                candidate_ids: targets
                    .keys()
                    .take(MAX_AMBIGUOUS_TARGETS)
                    .map(|id| (*id).to_owned())
                    .collect(),
                distinct_targets: targets.len(),
                truncated: targets.len() > MAX_AMBIGUOUS_TARGETS,
            },
            Some(targets) => {
                let (target, evidence) = targets
                    .first_key_value()
                    .ok_or(ResolveError::InvalidTarget)?;
                let mut ids = BTreeSet::new();
                ids.insert(r.observation_id);
                // Preserve the request's evidence and bound the output. A
                // repeated binding to one target is not an ambiguity.
                for &id in evidence.iter().take(MAX_EVIDENCE - 1) {
                    ids.insert(id);
                }
                Resolution::Resolved {
                    consumer_id: r.consumer_id.to_owned(),
                    target_id: (*target).to_owned(),
                    relation: Relation::References,
                    confidence: Confidence::Inferred,
                    observation_ids: ids.into_iter().map(str::to_owned).collect(),
                    evidence_truncated: evidence.len() > MAX_EVIDENCE - 1,
                }
            }
        };
        results.push(ResultItem {
            request_id: r.id.to_owned(),
            resolution,
        });
    }
    results.sort_by(|a, b| a.request_id.cmp(&b.request_id));
    Ok(results)
}

/// Pure preview of an explicitly selected batch of requests. Rerun the
/// resolver rather than accepting caller-forged endpoint or confidence
/// fields. Refuse the entire batch if any evidence is incomplete.
pub fn preview<'a>(
    graph: &ValidatedGraph,
    bindings: &[Binding<'a>],
    selected: &[Request<'a>],
    observed_at: &str,
) -> Result<ValidatedGraph, ResolveError> {
    use ds_domain::graph::{timestamp, validate, Relationship};
    if selected.is_empty() || timestamp(observed_at).is_err() {
        return Err(ResolveError::InvalidProjection);
    }
    let mut next = graph.graph().clone();
    let mut evidence_count = 0usize;
    for item in resolve(graph, bindings, selected)? {
        let Resolution::Resolved {
            consumer_id,
            target_id,
            observation_ids,
            evidence_truncated: false,
            ..
        } = item.resolution
        else {
            return Err(ResolveError::IncompleteResolution);
        };
        evidence_count += observation_ids.len();
        if evidence_count > MAX_INPUTS {
            return Err(ResolveError::Limit);
        }
        next.relationships.push(Relationship {
            id: format!("ref.{}", item.request_id),
            from_id: consumer_id,
            to_id: target_id,
            relation: Relation::References,
            confidence: Confidence::Inferred,
            observation_ids,
            observed_at: observed_at.to_owned(),
            valid_from: None,
            valid_to: None,
        });
    }
    validate(next, graph.domain(), graph.mode()).map_err(|_| ResolveError::InvalidProjection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, validate, Observation};
    const FIXTURE: &[u8] = include_bytes!("../../../fixtures/graph-v1.json");

    fn graph() -> ValidatedGraph {
        let v = decode(FIXTURE, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        let mut g = v.graph().clone();
        for (id, subject) in [
            ("obs.binding.a", "v.a1"),
            ("obs.binding.b", "v.b1"),
            ("obs.request", "workload.demo"),
        ] {
            g.observations.push(Observation {
                id: id.into(),
                scan_run_id: "run.synthetic".into(),
                observed_at: "2026-01-01T00:00:00Z".into(),
                method: Method::SyntheticTest,
                subject_id: subject.into(),
                rule_id: "fixture.v1".into(),
            });
        }
        validate(g, "domain.synthetic", ValidationMode::Synthetic).unwrap()
    }
    fn binding(scope: &str, target: bool) -> Binding<'_> {
        Binding {
            scope_id: scope,
            kind: ReferenceKind::Environment,
            key_id: "ref.synthetic",
            target_id: if target { "v.a1" } else { "v.b1" },
            observation_id: if target {
                "obs.binding.a"
            } else {
                "obs.binding.b"
            },
        }
    }
    fn request(scope: &str) -> Request<'_> {
        Request {
            id: "request.1",
            scope_id: scope,
            kind: ReferenceKind::Environment,
            key_id: "ref.synthetic",
            consumer_id: "workload.demo",
            observation_id: "obs.request",
        }
    }
    #[test]
    fn exact_scope_and_reference_kind_do_not_cross_resolve() {
        let g = graph();
        let b = [
            binding("source.local", true),
            binding("source.vault", false),
        ];
        let r = resolve(&g, &b, &[request("source.local")]).unwrap();
        assert!(
            matches!(&r[0].resolution,Resolution::Resolved{target_id,confidence:Confidence::Inferred,..} if target_id=="v.a1")
        );
        let r = resolve(&g, &b, &[request("resource.db")]).unwrap();
        assert_eq!(r[0].resolution, Resolution::Unresolved);
        let mut req = request("source.local");
        req.kind = ReferenceKind::LocalLocator;
        assert_eq!(
            resolve(&g, &b, &[req]).unwrap()[0].resolution,
            Resolution::Unresolved
        );
    }
    #[test]
    fn duplicate_bindings_deduplicate_but_distinct_targets_are_ambiguous() {
        let g = graph();
        let b = [binding("source.local", true), binding("source.local", true)];
        assert!(matches!(
            &resolve(&g, &b, &[request("source.local")]).unwrap()[0].resolution,
            Resolution::Resolved { .. }
        ));
        let b = [
            binding("source.local", true),
            binding("source.local", false),
        ];
        let result = resolve(&g, &b, &[request("source.local")]).unwrap();
        assert!(matches!(
            &result[0].resolution,
            Resolution::Ambiguous {
                distinct_targets: 2,
                ..
            }
        ));
    }
    #[test]
    fn preview_revalidates_time_scope_confidence_and_edge_identity() {
        let g = graph();
        let scoped = "source.local";
        let bindings = [binding(scoped, true)];
        let req = [request(scoped)];
        let at = "2026-01-02T00:00:00Z";
        let next = preview(&g, &bindings, &req, at).unwrap();
        let reach = |g: &ValidatedGraph| {
            crate::impact(g, "v.a1", Default::default())
                .unwrap()
                .reached
                .into_iter()
                .find(|r| r.id == "workload.demo")
        };
        assert!(reach(&g).is_none());
        assert!(!reach(&next).unwrap().confirmed_path_found);
        assert_eq!(
            preview(&next, &bindings, &req, at).err(),
            Some(ResolveError::InvalidProjection)
        );
        assert_eq!(
            preview(&g, &bindings, &req, "2025-01-01T00:00:00Z").err(),
            Some(ResolveError::InvalidProjection)
        );
        assert_eq!(
            preview(
                &g,
                &[binding(scoped, true), binding(scoped, false)],
                &req,
                at
            )
            .err(),
            Some(ResolveError::IncompleteResolution)
        );
        let mut missing = request("source.vault");
        missing.id = "request.2";
        assert_eq!(
            preview(&g, &bindings, &[request(scoped), missing], at).err(),
            Some(ResolveError::IncompleteResolution)
        );
    }
    #[test]
    fn mismatched_evidence_is_rejected() {
        let g = graph();
        let mut b = binding("source.local", true);
        b.observation_id = "obs.binding.b";
        assert_eq!(
            resolve(&g, &[b], &[request("source.local")]).err(),
            Some(ResolveError::InvalidEvidence)
        );
    }
}
