#![forbid(unsafe_code)]
//! Evidence-aware local lineage and conservative impact traversal.
pub mod catalog;
pub mod format_impact;
pub mod identity;
mod impact_paths;
pub mod kubernetes;
pub mod plan;
pub mod references;
pub mod timeline;

use chrono::{DateTime, FixedOffset};
use ds_domain::graph::{timestamp, Confidence, GraphError, Node, Relation, ValidatedGraph};
pub use impact_paths::{impact_paths, ImpactPath, ImpactPaths, ImpactStep};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Incoming,
    Outgoing,
    Both,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub depth: usize,
    pub nodes: usize,
    pub steps: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            depth: 8,
            nodes: 1000,
            steps: 10_000,
        }
    }
}
impl Limits {
    fn valid(self) -> bool {
        self.depth <= 32
            && (1..=20_000).contains(&self.nodes)
            && (1..=200_000).contains(&self.steps)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryError {
    UnknownRoot,
    InvalidLimits,
    InvalidTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Structural {
    AssetVersion,
    VersionOccurrence,
    SourceOccurrence,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Link {
    Structure {
        relation: Structural,
        from_id: String,
        to_id: String,
    },
    Assertion {
        relationship_id: String,
    },
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Reached {
    pub id: String,
    pub min_hops: usize,
    /// True only when a fully confirmed/structural path was found; not proof
    /// that a change causes downtime, or that other paths do not exist.
    pub confirmed_path_found: bool,
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct QueryResult {
    pub root: String,
    pub reached: Vec<Reached>,
    pub links: Vec<Link>,
    pub truncated: bool,
    pub incomplete_source_coverage: bool,
    /// False for historical assertion queries: node lifetimes are not reconstructed.
    pub includes_unversioned_structure: bool,
    /// Always true: missing evidence cannot establish safety of a change.
    pub absence_is_not_proof: bool,
}
#[derive(Clone)]
struct Arc {
    to: String,
    link: Link,
    confirmed: bool,
}
type Adjacency = BTreeMap<String, Vec<Arc>>;

fn add(adj: &mut Adjacency, from: &str, to: &str, link: Link, confirmed: bool) {
    adj.entry(from.to_owned()).or_default().push(Arc {
        to: to.to_owned(),
        link,
        confirmed,
    });
}
fn visible(
    observed: &str,
    from: Option<&str>,
    to: Option<&str>,
    as_of: Option<&DateTime<FixedOffset>>,
) -> Result<bool, GraphError> {
    let Some(t) = as_of else {
        return Ok(true);
    };
    if timestamp(observed)? > *t {
        return Ok(false);
    }
    let lo = from.map(timestamp).transpose()?;
    let hi = to.map(timestamp).transpose()?;
    Ok(lo.as_ref().is_none_or(|a| a <= t) && hi.as_ref().is_none_or(|b| t < b))
}
fn structural_links(graph: &ValidatedGraph) -> Vec<(String, String, Structural)> {
    // A documented membership assertion supplies the confidence for that
    // association. An implicit copy of the same edge would make a declaration
    // appear confirmed, or bring a filtered assertion back into the view.
    let asserted_memberships: BTreeSet<_> = graph
        .graph()
        .relationships
        .iter()
        .filter(|r| matches!(r.relation, Relation::VersionOf | Relation::OccurrenceOf))
        .map(|r| (r.from_id.as_str(), r.to_id.as_str()))
        .collect();
    let mut out = Vec::new();
    for n in &graph.graph().nodes {
        match n {
            Node::Version { id, asset_id, .. }
                if !asserted_memberships.contains(&(id.as_str(), asset_id.as_str())) =>
            {
                out.push((asset_id.clone(), id.clone(), Structural::AssetVersion))
            }
            Node::Occurrence {
                id,
                source_id,
                version_id,
                ..
            } => {
                out.push((source_id.clone(), id.clone(), Structural::SourceOccurrence));
                if let Some(v) = version_id
                    .as_ref()
                    .filter(|v| !asserted_memberships.contains(&(id.as_str(), v.as_str())))
                {
                    out.push((v.clone(), id.clone(), Structural::VersionOccurrence));
                }
            }
            _ => {}
        }
    }
    out
}
fn assertion_link(id: &str) -> Link {
    Link::Assertion {
        relationship_id: id.to_owned(),
    }
}

/// The as-of option filters assertions using observed_at and half-open validity
/// intervals. V1 nodes/structural references lack observation timestamps, so
/// historical queries deliberately omit implicit structural links. They do
/// not constitute complete reconstructed historical snapshots.
pub fn neighborhood(
    graph: &ValidatedGraph,
    root: &str,
    direction: Direction,
    as_of: Option<&str>,
    limits: Limits,
) -> Result<QueryResult, QueryError> {
    let t = as_of
        .map(timestamp)
        .transpose()
        .map_err(|_| QueryError::InvalidTime)?;
    let adj = neighbors(graph, direction, t.as_ref())?;
    walk(graph, root, &adj, limits, t.is_none())
}

fn neighbors(
    graph: &ValidatedGraph,
    direction: Direction,
    t: Option<&DateTime<FixedOffset>>,
) -> Result<Adjacency, QueryError> {
    let mut adj = Adjacency::new();
    let mut connect = |from: &str, to: &str, link: Link, confirmed: bool| {
        if matches!(direction, Direction::Outgoing | Direction::Both) {
            add(&mut adj, from, to, link.clone(), confirmed);
        }
        if matches!(direction, Direction::Incoming | Direction::Both) {
            add(&mut adj, to, from, link, confirmed);
        }
    };
    if t.is_none() {
        for (from, to, relation) in structural_links(graph) {
            connect(
                &from,
                &to,
                Link::Structure {
                    relation,
                    from_id: from.clone(),
                    to_id: to.clone(),
                },
                true,
            );
        }
    }
    for r in &graph.graph().relationships {
        if visible(
            &r.observed_at,
            r.valid_from.as_deref(),
            r.valid_to.as_deref(),
            t,
        )
        .map_err(|_| QueryError::InvalidTime)?
        {
            connect(
                &r.from_id,
                &r.to_id,
                assertion_link(&r.id),
                r.confidence == Confidence::Confirmed,
            );
        }
    }
    Ok(ordered(adj))
}

/// Read-only potential impact, not a remediation executor. The direction is
/// dependency -> dependent, not necessarily the direction stored in the graph.
/// Reuse, rotation, copying and storage-location proximity do not by themselves
/// imply a causal dependency. Observed file access yields possible impact only.
/// All recorded assertions (including historical ones) are considered here;
/// this is a conservative all-known-evidence view, not a current-state guarantee.
pub fn impact(
    graph: &ValidatedGraph,
    root: &str,
    limits: Limits,
) -> Result<QueryResult, QueryError> {
    walk(graph, root, &dependencies(graph), limits, true)
}

fn dependencies(graph: &ValidatedGraph) -> Adjacency {
    dependency_edges(graph, &graph.graph().relationships)
}
fn dependency_edges<'a>(
    graph: &ValidatedGraph,
    assertions: impl IntoIterator<Item = &'a ds_domain::graph::Relationship>,
) -> Adjacency {
    use Relation as R;
    let mut adj = Adjacency::new();
    for (from, to, relation) in structural_links(graph) {
        add(
            &mut adj,
            &from,
            &to,
            Link::Structure {
                relation,
                from_id: from.clone(),
                to_id: to.clone(),
            },
            true,
        );
    }
    for r in assertions {
        let (from, to, confirmed) = match r.relation {
            R::ConsumedBy => (&r.from_id, &r.to_id, r.confidence == Confidence::Confirmed),
            R::References | R::DependsOn | R::SignedBy | R::VersionOf | R::OccurrenceOf => {
                (&r.to_id, &r.from_id, r.confidence == Confidence::Confirmed)
            }
            R::AccessedBy => (&r.from_id, &r.to_id, false),
            // These have no intrinsic impact propagation semantics in v1.
            _ => continue,
        };
        add(&mut adj, from, to, assertion_link(&r.id), confirmed);
    }
    ordered(adj)
}

/// Retained adjacency is local to one immutable validated snapshot.
/// Time-filtered queries never reuse unfiltered edges.
pub struct Traversal<'a> {
    graph: &'a ValidatedGraph,
    both: OnceLock<Result<Adjacency, QueryError>>,
    impact: OnceLock<Adjacency>,
}

impl<'a> Traversal<'a> {
    pub fn new(graph: &'a ValidatedGraph) -> Self {
        Self {
            graph,
            both: OnceLock::new(),
            impact: OnceLock::new(),
        }
    }

    pub fn lineage(
        &self,
        root: &str,
        direction: Direction,
        at: Option<&str>,
        limits: Limits,
    ) -> Result<QueryResult, QueryError> {
        if at.is_some() || direction != Direction::Both {
            return neighborhood(self.graph, root, direction, at, limits);
        }
        let adj = self
            .both
            .get_or_init(|| neighbors(self.graph, Direction::Both, None))
            .as_ref()
            .map_err(|e| *e)?;
        walk(self.graph, root, adj, limits, true)
    }

    pub fn impact(&self, root: &str, limits: Limits) -> Result<QueryResult, QueryError> {
        let adj = self.impact.get_or_init(|| dependencies(self.graph));
        walk(self.graph, root, adj, limits, true)
    }
}

fn ordered(mut adj: Adjacency) -> Adjacency {
    for list in adj.values_mut() {
        list.sort_by(|a, b| (&a.to, &a.link).cmp(&(&b.to, &b.link)));
    }
    adj
}

fn walk(
    graph: &ValidatedGraph,
    root: &str,
    adj: &Adjacency,
    limits: Limits,
    includes_unversioned_structure: bool,
) -> Result<QueryResult, QueryError> {
    walk_with_predecessors(
        graph,
        root,
        adj,
        limits,
        includes_unversioned_structure,
        None,
    )
}

fn walk_with_predecessors<'a>(
    graph: &ValidatedGraph,
    root: &str,
    adj: &'a Adjacency,
    limits: Limits,
    includes_unversioned_structure: bool,
    mut predecessors: Option<&mut impact_paths::Predecessors<'a>>,
) -> Result<QueryResult, QueryError> {
    if !limits.valid() {
        return Err(QueryError::InvalidLimits);
    }
    if graph.node(root).is_none() {
        return Err(QueryError::UnknownRoot);
    }
    // Explore each (node, confirmed-path flag) state independently; an
    // inferred path must not suppress a later confirmed path. BFS keeps the
    // first visit to a state at its minimum distance and terminates on cycles.
    let mut visited = BTreeSet::new();
    let mut reached = BTreeMap::<String, Reached>::new();
    let mut links = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert((root.to_owned(), true));
    reached.insert(
        root.to_owned(),
        Reached {
            id: root.to_owned(),
            min_hops: 0,
            confirmed_path_found: true,
        },
    );
    queue.push_back((root.to_owned(), true, 0usize));
    let mut steps = 0usize;
    let mut truncated = false;
    'search: while let Some((id, strong, depth)) = queue.pop_front() {
        let Some(arcs) = adj.get(&id) else {
            continue;
        };
        for arc in arcs {
            // Count every examined arc, including boundary checks.
            if steps >= limits.steps {
                truncated = true;
                break 'search;
            }
            steps += 1;
            let next_strong = strong && arc.confirmed;
            let state = (arc.to.clone(), next_strong);
            if depth >= limits.depth {
                if !visited.contains(&state) {
                    truncated = true;
                }
                continue;
            }
            if !reached.contains_key(&arc.to) && reached.len() >= limits.nodes {
                truncated = true;
                continue;
            }
            links.insert(arc.link.clone());
            let item = reached.entry(arc.to.clone()).or_insert_with(|| Reached {
                id: arc.to.clone(),
                min_hops: depth + 1,
                confirmed_path_found: false,
            });
            item.min_hops = item.min_hops.min(depth + 1);
            item.confirmed_path_found |= next_strong;
            if visited.insert(state) {
                if let Some(predecessors) = &mut predecessors {
                    predecessors.insert(
                        (arc.to.clone(), next_strong),
                        ((id.clone(), strong), &arc.link),
                    );
                }
                queue.push_back((arc.to.clone(), next_strong, depth + 1));
            }
        }
    }
    reached.remove(root);
    Ok(QueryResult {
        root: root.to_owned(),
        reached: reached.into_values().collect(),
        links: links.into_iter().collect(),
        truncated,
        incomplete_source_coverage: graph.has_incomplete_coverage(),
        includes_unversioned_structure,
        absence_is_not_proof: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, validate, Method, Observation, Relationship, ValidationMode};
    const FIXTURE: &[u8] = include_bytes!("../../../fixtures/graph-v1.json");
    fn fixture() -> ValidatedGraph {
        decode(FIXTURE, "domain.synthetic", ValidationMode::Synthetic).unwrap()
    }

    #[test]
    fn cached_traversal_matches_fresh_queries_for_every_root_and_cutoff() {
        let graph = fixture();
        let traversal = Traversal::new(&graph);
        for id in graph.graph().nodes.iter().map(Node::id).chain(["unknown"]) {
            for limits in [
                Limits::default(),
                Limits {
                    depth: 1,
                    nodes: 3,
                    steps: 2,
                },
                Limits {
                    nodes: 0,
                    ..Limits::default()
                },
            ] {
                assert_eq!(traversal.impact(id, limits), impact(&graph, id, limits));
                for direction in [Direction::Both, Direction::Outgoing, Direction::Incoming] {
                    for at in [
                        None,
                        Some("2025-01-01T00:00:00Z"),
                        Some("2026-01-01T00:00:00Z"),
                        Some("bad"),
                    ] {
                        assert_eq!(
                            traversal.lineage(id, direction, at, limits),
                            neighborhood(&graph, id, direction, at, limits)
                        );
                    }
                }
            }
        }
        let mut raw = graph.graph().clone();
        raw.relationships.clear();
        let empty = validate(raw, graph.domain(), graph.mode()).unwrap();
        assert_ne!(
            traversal.impact("asset.a", Limits::default()),
            Traversal::new(&empty).impact("asset.a", Limits::default())
        );
    }

    #[test]
    fn impact_does_not_conflate_reused_passwords_or_rotation() {
        let g = fixture();
        let r = impact(&g, "asset.a", Limits::default()).unwrap();
        let demo = r.reached.iter().find(|x| x.id == "workload.demo").unwrap();
        assert!(!demo.confirmed_path_found);
        assert!(!r
            .reached
            .iter()
            .any(|x| x.id == "asset.b" || x.id == "v.b1"));
        assert!(r.incomplete_source_coverage && r.absence_is_not_proof);
        let old = impact(&g, "v.a1", Limits::default()).unwrap();
        assert!(!old
            .reached
            .iter()
            .any(|x| x.id == "v.a2" || x.id == "workload.demo"));
    }

    #[test]
    fn declared_membership_has_no_implicit_confirmed_shortcut() {
        use ds_domain::{
            graph::{Coverage, ScanRun},
            identity_lineage::{project, Capture, Member},
            snapshot::Profile,
        };
        let start = "2026-03-01T00:00:00Z";
        let recorded = "2026-03-02T00:00:00Z";
        let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
        let graph = project(
            "domain.test",
            7,
            vec![Capture {
                sequence: 1,
                run: ScanRun {
                    id: "run.sample".into(),
                    source_id: "source.sample".into(),
                    started_at: start.into(),
                    completed_at: Some(start.into()),
                    coverage: Coverage::Complete,
                },
                members: vec![Member {
                    ordinal: 0,
                    sequence: 1,
                    version: 5,
                    effective_ns: ns(start),
                    recorded_ns: ns(recorded),
                    profile: Profile::Dotenv,
                    registry_version: 2,
                    reviewed_move: false,
                }],
            }],
        )
        .unwrap();
        let current =
            neighborhood(&graph, "asset.7", Direction::Both, None, Limits::default()).unwrap();
        assert!(current
            .reached
            .iter()
            .any(|r| r.id == "occ.1.00000" && !r.confirmed_path_found));
        assert!(!current.links.iter().any(|link| matches!(
            link,
            Link::Structure {
                relation: Structural::AssetVersion | Structural::VersionOccurrence,
                ..
            }
        )));
        let old =
            timeline::impact_at(&graph, "asset.7", start, Some(start), Limits::default()).unwrap();
        assert!(old.links.is_empty());
        let backdated =
            timeline::impact_at(&graph, "asset.7", start, Some(recorded), Limits::default())
                .unwrap();
        assert!(backdated
            .reached
            .iter()
            .any(|r| r.id == "occ.1.00000" && !r.confirmed_path_found));
    }

    #[test]
    fn reverse_trust_and_temporal_filter() {
        let g = fixture();
        let r = impact(&g, "v.ca", Limits::default()).unwrap();
        assert!(r
            .reached
            .iter()
            .any(|x| x.id == "v.leaf" && x.confirmed_path_found));
        let old = neighborhood(
            &g,
            "v.a1",
            Direction::Both,
            Some("2025-12-31T23:00:00Z"),
            Limits::default(),
        )
        .unwrap();
        assert!(old.reached.is_empty());
    }

    #[test]
    fn historical_query_excludes_expired_assertions_and_labels_coverage() {
        let mut raw = fixture().graph().clone();
        let edge = raw
            .relationships
            .iter_mut()
            .find(|r| r.id == "rel.4")
            .unwrap();
        edge.valid_from = Some("2026-01-01T00:00:00Z".into());
        edge.valid_to = Some("2026-01-02T00:00:00Z".into());
        let g = validate(raw, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        let before = neighborhood(
            &g,
            "v.a2",
            Direction::Outgoing,
            Some("2026-01-01T12:00:00Z"),
            Limits::default(),
        )
        .unwrap();
        assert!(before.reached.iter().any(|x| x.id == "workload.demo"));
        assert!(!before.includes_unversioned_structure);
        let after = neighborhood(
            &g,
            "v.a2",
            Direction::Outgoing,
            Some("2026-01-02T00:00:00Z"),
            Limits::default(),
        )
        .unwrap();
        assert!(!after.reached.iter().any(|x| x.id == "workload.demo"));
    }

    #[test]
    fn bounded_cycles_and_alternative_confidence_paths() {
        let mut graph = fixture().graph().clone();
        for (i, from, to, confidence) in [
            (0, "workload.demo", "v.a1", Confidence::Inferred),
            (1, "workload.demo", "v.a2", Confidence::Confirmed),
            (2, "v.a2", "workload.demo", Confidence::Confirmed),
        ] {
            let oid = format!("obs.extra{i}");
            graph.observations.push(Observation {
                id: oid.clone(),
                scan_run_id: "run.synthetic".into(),
                observed_at: "2026-01-01T00:00:00Z".into(),
                method: Method::SyntheticTest,
                subject_id: from.into(),
                rule_id: "fixture.v1".into(),
            });
            graph.relationships.push(Relationship {
                id: format!("rel.extra{i}"),
                from_id: from.into(),
                to_id: to.into(),
                relation: Relation::DependsOn,
                confidence,
                observation_ids: vec![oid],
                observed_at: "2026-01-01T00:00:00Z".into(),
                valid_from: None,
                valid_to: None,
            });
        }
        let g = validate(graph, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        let r = impact(&g, "asset.a", Limits::default()).unwrap();
        assert!(r
            .reached
            .iter()
            .any(|x| x.id == "workload.demo" && x.confirmed_path_found));
        assert!(!r.truncated);
        assert!(
            plan::assess(&g, "asset.a", plan::Change::Rotate, Limits::default())
                .unwrap()
                .downstream_cycle_found
        );
        let limited = impact(
            &g,
            "asset.a",
            Limits {
                depth: 0,
                nodes: 1,
                steps: 1,
            },
        )
        .unwrap();
        assert!(limited.truncated && limited.reached.is_empty());
    }
}
