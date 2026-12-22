//! Review only. No command strings, mutation targets or execution interface.
pub mod reuse;

use super::{add, dependencies, walk, Adjacency, Limits, QueryResult};
use ds_domain::graph::{Node, ValidatedGraph};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    RemoveFile,
    Rotate,
    ReplaceCertificate,
    RevokeCertificate,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStep {
    ResolveCoverageGaps,
    ExpandTraversal,
    InspectDependencyCycle,
    VerifyFileIdentity,
    ConfirmRotationScope,
    ReviewTrustChain,
    ReviewRevocationScope,
    CheckUnconfirmedPaths,
    ConsultOwners,
    VerifyRecoveryPlan,
}
#[derive(Debug, Serialize)]
pub struct Assessment {
    pub change: Change,
    pub upstream: QueryResult,
    pub downstream: QueryResult,
    pub downstream_cycle_found: bool,
    pub review: Vec<ReviewStep>,
    pub read_only: bool,
}

fn applicable(graph: &ValidatedGraph, root: &str, change: Change) -> bool {
    let Some(node) = graph.node(root) else {
        return false;
    };
    if matches!(change, Change::RemoveFile) {
        return matches!(node,Node::Occurrence{source_id,..} if matches!(graph.node(source_id),
            Some(Node::Source{source_type:ds_domain::graph::SourceType::Filesystem,..})));
    }
    let asset = match node {
        Node::Version { asset_id, .. } => graph.node(asset_id),
        _ => Some(node),
    };
    let Some(Node::Asset { asset_type, .. }) = asset else {
        return false;
    };
    match change {
        Change::Rotate => matches!(
            asset_type.as_str(),
            "password" | "token" | "key" | "private_key" | "api_key"
        ),
        Change::ReplaceCertificate | Change::RevokeCertificate => asset_type == "certificate",
        _ => false,
    }
}

// Kahn's algorithm over only traversed directed links, including back edges
// to the root. Missing evidence or truncation can hide other cycles.
fn cycle(adj: &Adjacency, result: &QueryResult) -> bool {
    let links: BTreeSet<_> = result.links.iter().collect();
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    for (from, edges) in adj {
        for edge in edges.iter().filter(|e| links.contains(&e.link)) {
            indegree.entry(from).or_default();
            *indegree.entry(&edge.to).or_default() += 1;
        }
    }
    let mut ready: Vec<_> = indegree
        .iter()
        .filter_map(|(&k, &n)| (n == 0).then_some(k))
        .collect();
    while let Some(k) = ready.pop() {
        if let Some(edges) = adj.get(k) {
            for e in edges.iter().filter(|e| links.contains(&e.link)) {
                if let Some(d) = indegree.get_mut(e.to.as_str()) {
                    *d -= 1;
                    if *d == 0 {
                        ready.push(&e.to);
                    }
                }
            }
        }
    }
    indegree.values().any(|&n| n > 0)
}

pub fn assess(
    graph: &ValidatedGraph,
    root: &str,
    change: Change,
    limits: Limits,
) -> Option<Assessment> {
    use ReviewStep::*;
    if !limits.valid() || !applicable(graph, root, change) {
        return None;
    }
    let adj = dependencies(graph);
    let mut reverse = Adjacency::new();
    for (from, edges) in &adj {
        for e in edges {
            add(&mut reverse, &e.to, from, e.link.clone(), e.confirmed);
        }
    }
    let downstream = walk(graph, root, &adj, limits, true).ok()?;
    let upstream = walk(graph, root, &super::ordered(reverse), limits, true).ok()?;
    let downstream_cycle_found = cycle(&adj, &downstream);
    let mut review = Vec::new();
    if graph.has_incomplete_coverage() {
        review.push(ResolveCoverageGaps);
    }
    if downstream.truncated || upstream.truncated {
        review.push(ExpandTraversal);
    }
    if downstream_cycle_found {
        review.push(InspectDependencyCycle);
    }
    review.push(match change {
        Change::RemoveFile => VerifyFileIdentity,
        Change::Rotate => ConfirmRotationScope,
        Change::ReplaceCertificate => ReviewTrustChain,
        Change::RevokeCertificate => ReviewRevocationScope,
    });
    if downstream
        .reached
        .iter()
        .chain(&upstream.reached)
        .any(|n| !n.confirmed_path_found)
    {
        review.push(CheckUnconfirmedPaths);
    }
    review.extend([ConsultOwners, VerifyRecoveryPlan]);
    Some(Assessment {
        change,
        upstream,
        downstream,
        downstream_cycle_found,
        review,
        read_only: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, ValidationMode};
    #[test]
    fn conservative_review_never_promotes_reuse_or_approves_execution() {
        let g = decode(
            include_bytes!("../../../fixtures/graph-v1.json"),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
        .unwrap();
        let a = assess(&g, "asset.a", Change::Rotate, Limits::default()).unwrap();
        assert!(a.read_only && !a.downstream_cycle_found);
        assert!(a.review.contains(&ReviewStep::ResolveCoverageGaps));
        assert!(a.review.contains(&ReviewStep::CheckUnconfirmedPaths));
        assert!(!a.downstream.reached.iter().any(|n| n.id == "v.b1"));
        assert!(assess(&g, "asset.a", Change::RevokeCertificate, Limits::default()).is_none());
        let leaf = assess(&g, "v.leaf", Change::ReplaceCertificate, Limits::default()).unwrap();
        assert!(leaf.upstream.reached.iter().any(|n| n.id == "v.ca"));
        let small = assess(
            &g,
            "v.ca",
            Change::RevokeCertificate,
            Limits {
                depth: 0,
                ..Limits::default()
            },
        )
        .unwrap();
        assert!(small.review.contains(&ReviewStep::ExpandTraversal));
    }
}
