//! Ordered evidence for routes reached by the impact traversal.
use super::{dependencies, walk_with_predecessors, Limits, Link, QueryError};
use ds_domain::graph::ValidatedGraph;
use serde::Serialize;
use std::collections::BTreeMap;

pub(super) type State = (String, bool);
pub(super) type Predecessors<'a> = BTreeMap<State, (State, &'a Link)>;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ImpactStep {
    pub from_id: String,
    pub to_id: String,
    pub link: Link,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImpactPath {
    pub steps: Vec<ImpactStep>,
    pub confirmed: bool,
}

impl ImpactPath {
    pub fn is_preferred_to(&self, other: &Self) -> bool {
        (self.steps.len(), !self.confirmed, &self.steps)
            < (other.steps.len(), !other.confirmed, &other.steps)
    }
}

pub struct ImpactPaths {
    pub shortest: Option<ImpactPath>,
    pub shortest_confirmed: Option<ImpactPath>,
    pub truncated: bool,
}

/// Recover routes found within the same bounds and dependency rules as impact.
pub fn impact_paths(
    graph: &ValidatedGraph,
    root: &str,
    target: &str,
    limits: Limits,
) -> Result<ImpactPaths, QueryError> {
    let adj = dependencies(graph);
    let mut predecessors = Predecessors::new();
    let track = root != target && graph.node(target).is_some();
    let result = walk_with_predecessors(
        graph,
        root,
        &adj,
        limits,
        true,
        track.then_some(&mut predecessors),
    )?;
    let (shortest, shortest_confirmed) = if track {
        let possible = route(&predecessors, root, target, false);
        let confirmed = route(&predecessors, root, target, true);
        match (possible, confirmed) {
            (Some(possible), Some(confirmed)) if possible.is_preferred_to(&confirmed) => {
                (Some(possible), Some(confirmed))
            }
            (_, Some(confirmed)) => (Some(confirmed.clone()), Some(confirmed)),
            (possible, None) => (possible, None),
        }
    } else {
        (None, None)
    };
    Ok(ImpactPaths {
        shortest,
        shortest_confirmed,
        truncated: result.truncated,
    })
}

fn route(
    predecessors: &Predecessors<'_>,
    root: &str,
    target: &str,
    confirmed: bool,
) -> Option<ImpactPath> {
    let mut state = (target.to_owned(), confirmed);
    let mut steps = Vec::new();
    while state.0 != root || !state.1 {
        let (previous, link) = predecessors.get(&state)?;
        steps.push(ImpactStep {
            from_id: previous.0.clone(),
            to_id: state.0.clone(),
            link: (*link).clone(),
        });
        state = previous.clone();
    }
    steps.reverse();
    Some(ImpactPath { steps, confirmed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, validate, Confidence, Relation, ValidationMode};

    #[test]
    fn keeps_a_longer_confirmed_route_and_respects_the_traversal_limit() {
        let fixture = decode(
            include_bytes!("../../../fixtures/graph-v1.json"),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
        .unwrap();
        let mut graph = fixture.graph().clone();
        let consumer = graph
            .relationships
            .iter_mut()
            .find(|r| r.id == "rel.4")
            .unwrap();
        consumer.confidence = Confidence::Confirmed;
        let mut shortcut = consumer.clone();
        shortcut.id = "rel.path-shortcut".into();
        shortcut.from_id = "workload.demo".into();
        shortcut.to_id = "asset.a".into();
        shortcut.confidence = Confidence::Inferred;
        shortcut.relation = Relation::DependsOn;
        shortcut.observation_ids = vec!["obs.5".into()];
        graph.relationships.push(shortcut);
        let graph = validate(graph, fixture.domain(), fixture.mode()).unwrap();

        let explain = |limits| impact_paths(&graph, "asset.a", "workload.demo", limits).unwrap();
        let trace = explain(Limits::default());
        assert!(!trace.truncated);
        let shortest = trace.shortest.unwrap();
        assert!(!shortest.confirmed);
        assert_eq!(
            shortest.steps,
            [ImpactStep {
                from_id: "asset.a".into(),
                to_id: "workload.demo".into(),
                link: Link::Assertion {
                    relationship_id: "rel.path-shortcut".into()
                },
            }]
        );
        let confirmed = trace.shortest_confirmed.unwrap();
        assert!(confirmed.confirmed);
        assert_eq!(confirmed.steps.len(), 2);
        assert_eq!(confirmed.steps[0].to_id, "v.a2");
        assert_eq!(
            confirmed.steps[1].link,
            Link::Assertion {
                relationship_id: "rel.4".into()
            }
        );
        let limited = explain(Limits {
            depth: 1,
            ..Limits::default()
        });
        assert!(limited.truncated);
        assert_eq!(limited.shortest, Some(shortest));
        assert!(limited.shortest_confirmed.is_none());
    }
}
