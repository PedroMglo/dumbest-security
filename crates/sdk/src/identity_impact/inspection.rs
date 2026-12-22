//! Resolve traversed evidence against a validated comparison.
use super::{impact_limits, page_impact};
use ds_domain::{
    graph::{Observation, Relationship, ValidatedGraph},
    identity_lineage::snapshot::{comparison::ComparisonSnapshot, Context, IdentitySnapshot},
};
use ds_lineage::{ImpactPath, Link};
use serde::Serialize;

#[derive(Serialize)]
pub struct AssertionInspection {
    pub relationship_id: String,
    pub before: AssertionEndpoint,
    pub after: AssertionEndpoint,
}

#[derive(Serialize)]
pub struct AssertionEndpoint {
    pub context: Context,
    pub incomplete_source_coverage: bool,
    pub traversal_truncated: bool,
    pub evidence: Option<AssertionEvidence>,
}

#[derive(Serialize)]
pub struct AssertionEvidence {
    pub relationship: Relationship,
    pub observations: Vec<Observation>,
}

impl AssertionInspection {
    pub fn from_snapshot(snapshot: &ComparisonSnapshot, id: &str) -> Option<Self> {
        if id.is_empty() || id.len() > 128 {
            return None;
        }
        let [before, after] = snapshot.endpoints();
        let target = Link::Assertion {
            relationship_id: id.to_owned(),
        };
        let before = inspect_endpoint(before, &target, id)?;
        let after = inspect_endpoint(after, &target, id)?;
        if before.evidence.is_none() && after.evidence.is_none() {
            return None;
        }
        Some(Self {
            relationship_id: id.to_owned(),
            before,
            after,
        })
    }
}

fn inspect_endpoint(
    pages: &[IdentitySnapshot],
    target: &Link,
    id: &str,
) -> Option<AssertionEndpoint> {
    let mut context = pages.first()?.context();
    let root = format!("asset.{}", context.asset);
    let mut incomplete_source_coverage = false;
    let mut traversal_truncated = false;
    let mut evidence = None;
    for page in pages {
        let graph = page.graph()?;
        let impact = page_impact(&graph, &root)?;
        context.next_after = page.context().next_after;
        incomplete_source_coverage |= impact.incomplete_source_coverage;
        traversal_truncated |= impact.truncated;
        if impact.links.binary_search(target).is_ok() {
            if evidence.is_some() {
                return None;
            }
            evidence = Some(read_evidence(&graph, id)?);
        }
    }
    Some(AssertionEndpoint {
        context,
        incomplete_source_coverage,
        traversal_truncated,
        evidence,
    })
}

fn read_evidence(graph: &ValidatedGraph, id: &str) -> Option<AssertionEvidence> {
    let graph = graph.graph();
    let relationship = graph.relationships.iter().find(|claim| claim.id == id)?;
    let observations = relationship
        .observation_ids
        .iter()
        .map(|id| {
            graph
                .observations
                .iter()
                .find(|record| record.id == *id)
                .cloned()
        })
        .collect::<Option<_>>()?;
    Some(AssertionEvidence {
        relationship: relationship.clone(),
        observations,
    })
}

#[derive(Serialize)]
pub struct PathInspection {
    pub root: String,
    pub target: String,
    pub before: PathEndpoint,
    pub after: PathEndpoint,
}

#[derive(Serialize)]
pub struct PathEndpoint {
    pub context: Context,
    pub incomplete_source_coverage: bool,
    pub traversal_truncated: bool,
    pub shortest: Option<ImpactPath>,
    pub shortest_confirmed: Option<ImpactPath>,
}

impl PathInspection {
    pub fn from_snapshot(snapshot: &ComparisonSnapshot, target: &str) -> Option<Self> {
        if target.is_empty() || target.len() > 128 {
            return None;
        }
        let [before, after] = snapshot.endpoints();
        let root = format!("asset.{}", before.first()?.context().asset);
        let before = inspect_paths(before, &root, target)?;
        let after = inspect_paths(after, &root, target)?;
        if before.shortest.is_none() && after.shortest.is_none() {
            return None;
        }
        Some(Self {
            root,
            target: target.to_owned(),
            before,
            after,
        })
    }
}

fn inspect_paths(pages: &[IdentitySnapshot], root: &str, target: &str) -> Option<PathEndpoint> {
    let mut result = PathEndpoint {
        context: pages.first()?.context(),
        incomplete_source_coverage: false,
        traversal_truncated: false,
        shortest: None,
        shortest_confirmed: None,
    };
    for page in pages {
        result.context.next_after = page.context().next_after;
        let graph = page.graph()?;
        result.incomplete_source_coverage |= graph.has_incomplete_coverage();
        if graph.graph().nodes.is_empty() {
            continue;
        }
        // Select whole routes from individual pages. Never join fragments
        // across capture pages that merely share a version or workload ID.
        let trace = ds_lineage::impact_paths(&graph, root, target, impact_limits()).ok()?;
        result.traversal_truncated |= trace.truncated;
        prefer(&mut result.shortest, trace.shortest);
        prefer(&mut result.shortest_confirmed, trace.shortest_confirmed);
    }
    Some(result)
}

fn prefer(current: &mut Option<ImpactPath>, candidate: Option<ImpactPath>) {
    if let Some(candidate) = candidate {
        if current
            .as_ref()
            .is_none_or(|current| candidate.is_preferred_to(current))
        {
            *current = Some(candidate);
        }
    }
}
