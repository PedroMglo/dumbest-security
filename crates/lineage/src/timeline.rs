//! Two time axes for recorded assertions. Absence of a valid_from cannot
//! justify projecting a fact earlier than its first observation.
use super::{QueryError, ValidatedGraph};
use ds_domain::graph::{timestamp, Node, Relationship};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transition {
    PresentAtBoth,
    Began,
    Ended,
    Transient,
}

#[derive(Serialize)]
pub struct Item<'a> {
    pub assertion: &'a Relationship,
    pub transition: Transition,
    pub effective_start: &'a str,
    pub start_from_observation: bool,
    pub learned_after_start: bool,
}
#[derive(Serialize)]
pub struct Timeline<'a> {
    pub items: Vec<Item<'a>>,
    pub total: usize,
    pub truncated: bool,
    pub incomplete_source_coverage: bool,
    pub snapshot_membership_only: bool,
    pub absence_is_not_proof: bool,
}

/// Include the selected node and its explicitly linked versions and
/// occurrences. These structural links are snapshot context, not dated events.
pub fn compare<'a>(
    g: &'a ValidatedGraph,
    id: &str,
    start: &str,
    end: &str,
    known_at: Option<&str>,
) -> Result<Timeline<'a>, QueryError> {
    let time = |v: &str| timestamp(v).map_err(|_| QueryError::InvalidTime);
    let known = time(known_at.unwrap_or(end))?;
    let (a, b) = (time(start)?, time(end)?);
    if a >= b {
        return Err(QueryError::InvalidTime);
    }
    let root = g.node(id).ok_or(QueryError::UnknownRoot)?;
    let member = |key: &str| {
        if key == id {
            return true;
        }
        let version = match g.node(key) {
            Some(Node::Occurrence {
                version_id: Some(v),
                ..
            }) => v.as_str(),
            Some(Node::Version { .. }) => key,
            _ => return false,
        };
        match root {
            Node::Asset { .. } => {
                matches!(g.node(version),Some(Node::Version{asset_id,..}) if asset_id==id)
            }
            Node::Version { .. } => version == id,
            _ => false,
        }
    };
    let mut changes = Vec::new();
    for r in &g.graph().relationships {
        if !(member(&r.from_id) || member(&r.to_id)) {
            continue;
        }
        let observed = time(&r.observed_at)?;
        if observed > known {
            continue;
        }
        let effective_start = r.valid_from.as_deref().unwrap_or(&r.observed_at);
        let from = time(effective_start)?;
        let to = r.valid_to.as_deref().map(time).transpose()?;
        // Never invent an interval for a record observed after an already
        // expired end with no recorded start.
        if from > b || to.is_some_and(|t| t <= a || t <= from) {
            continue;
        }
        let transition = match (from <= a, to.is_none_or(|t| t > b)) {
            (true, true) => Transition::PresentAtBoth,
            (true, false) => Transition::Ended,
            (false, true) => Transition::Began,
            (false, false) => Transition::Transient,
        };
        changes.push((
            from,
            Item {
                assertion: r,
                transition,
                effective_start,
                start_from_observation: r.valid_from.is_none(),
                learned_after_start: observed > a,
            },
        ));
    }
    changes.sort_by(|(t, x), (u, y)| t.cmp(u).then_with(|| x.assertion.id.cmp(&y.assertion.id)));
    let total = changes.len();
    Ok(Timeline {
        items: changes.into_iter().take(100).map(|(_, x)| x).collect(),
        total,
        truncated: total > 100,
        incomplete_source_coverage: g.has_incomplete_coverage(),
        snapshot_membership_only: true,
        absence_is_not_proof: true,
    })
}

use super::{dependency_edges, walk, Limits, QueryResult};

/// Structural membership is undated. Keep it as common context at both
/// endpoints and qualify only recorded assertions by effective and known time.
pub fn impact_at(
    g: &ValidatedGraph,
    id: &str,
    at: &str,
    known_at: Option<&str>,
    limits: Limits,
) -> Result<QueryResult, QueryError> {
    let time = |v: &str| timestamp(v).map_err(|_| QueryError::InvalidTime);
    let known = time(known_at.unwrap_or(at))?;
    let t = time(at)?;
    let mut visible = Vec::new();
    for r in &g.graph().relationships {
        if time(&r.observed_at)? <= known
            && time(r.valid_from.as_deref().unwrap_or(&r.observed_at))? <= t
            && r.valid_to
                .as_deref()
                .map(time)
                .transpose()?
                .is_none_or(|to| t < to)
        {
            visible.push(r);
        }
    }
    walk(g, id, &dependency_edges(g, visible), limits, true)
}

#[derive(Serialize)]
pub struct ImpactDiff {
    pub before: QueryResult,
    pub after: QueryResult,
    pub gained: Vec<String>,
    pub lost: Vec<String>,
    pub changed: Vec<String>,
    pub traversal_complete: bool,
    pub snapshot_membership_only: bool,
    pub known_at: String,
    pub start: String,
    pub end: String,
}

/// Fix the knowledge horizon for both endpoints. A truncated traversal can
/// hide shorter or stronger paths, so withhold all derived changes in that case.
pub fn impact_diff(
    g: &ValidatedGraph,
    id: &str,
    start: &str,
    end: &str,
    known_at: Option<&str>,
    limits: Limits,
) -> Result<ImpactDiff, QueryError> {
    use std::collections::BTreeMap;
    if timestamp(start).map_err(|_| QueryError::InvalidTime)?
        >= timestamp(end).map_err(|_| QueryError::InvalidTime)?
    {
        return Err(QueryError::InvalidTime);
    }
    let known = known_at.unwrap_or(end);
    let before = impact_at(g, id, start, Some(known), limits)?;
    let after = impact_at(g, id, end, Some(known), limits)?;
    let traversal_complete = !(before.truncated || after.truncated);
    let (mut gained, mut lost, mut changed) = (vec![], vec![], vec![]);
    if traversal_complete {
        let mut old: BTreeMap<_, _> = before.reached.iter().map(|n| (&n.id, n)).collect();
        for n in &after.reached {
            match old.remove(&n.id) {
                None => gained.push(n.id.clone()),
                Some(previous) if n != previous => changed.push(n.id.clone()),
                _ => {}
            }
        }
        lost.extend(old.into_keys().cloned());
    }
    Ok(ImpactDiff {
        before,
        after,
        gained,
        lost,
        changed,
        traversal_complete,
        snapshot_membership_only: true,
        known_at: known.into(),
        start: start.into(),
        end: end.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, validate, ValidationMode};
    #[test]
    fn shorter_confirmed_path_changes_support_without_counting_a_cycle_as_new_impact() {
        use ds_domain::graph::{Confidence, Relation};
        let graph = decode(
            include_bytes!("../../../fixtures/graph-v1.json"),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
        .unwrap();
        let mut raw = graph.graph().clone();
        let (start, end) = ("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z");
        let mut edge = raw
            .relationships
            .iter()
            .find(|r| r.id == "rel.4")
            .unwrap()
            .clone();
        edge.id = "rel.shortcut".into();
        edge.from_id = "workload.demo".into();
        edge.to_id = "asset.a".into();
        edge.relation = Relation::DependsOn;
        edge.observation_ids = vec!["obs.5".into()];
        edge.confidence = Confidence::Confirmed;
        edge.observed_at = end.into();
        raw.relationships.push(edge.clone());
        edge.id = "rel.cycle".into();
        std::mem::swap(&mut edge.from_id, &mut edge.to_id);
        raw.relationships.push(edge);
        let g = validate(raw, graph.domain(), graph.mode()).unwrap();
        let d = impact_diff(&g, "asset.a", start, end, None, Limits::default()).unwrap();
        assert!(d.traversal_complete && d.lost.is_empty() && d.gained.is_empty());
        assert_eq!(d.changed, ["workload.demo"]);
        assert!(d
            .before
            .reached
            .iter()
            .any(|r| r.id == "workload.demo" && r.min_hops == 2 && !r.confirmed_path_found));
        assert!(d
            .after
            .reached
            .iter()
            .any(|r| r.id == "workload.demo" && r.min_hops == 1 && r.confirmed_path_found));
        let earlier =
            impact_diff(&g, "asset.a", start, end, Some(start), Limits::default()).unwrap();
        assert_eq!(earlier.before, earlier.after);
        let limited = impact_diff(
            &g,
            "asset.a",
            start,
            end,
            None,
            Limits {
                steps: d.before.links.len(),
                ..Limits::default()
            },
        )
        .unwrap();
        assert!(!limited.before.truncated && limited.after.truncated);
        assert!(limited.changed.is_empty() && limited.gained.is_empty() && limited.lost.is_empty());
    }
    #[test]
    fn distinguishes_late_evidence_from_effective_time_and_exclusive_end() {
        let g = decode(
            include_bytes!("../../../fixtures/graph-v1.json"),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
        .unwrap();
        let mut raw = g.graph().clone();
        let edge = raw
            .relationships
            .iter_mut()
            .find(|r| r.id == "rel.4")
            .unwrap();
        edge.valid_from = Some("2025-11-15T00:00:00Z".into());
        edge.valid_to = Some("2025-12-01T00:00:00Z".into());
        let g = validate(raw, g.domain(), g.mode()).unwrap();
        let (early, mid, end, known) = (
            "2025-11-01T00:00:00Z",
            "2025-11-20T00:00:00Z",
            "2025-12-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
        );
        assert!(compare(&g, "asset.a", early, end, None)
            .unwrap()
            .items
            .is_empty());
        let diff = impact_diff(&g, "asset.a", mid, end, Some(known), Limits::default()).unwrap();
        assert_eq!(diff.lost, ["workload.demo"]);
        assert!(diff
            .before
            .reached
            .iter()
            .any(|r| r.id == "workload.demo" && !r.confirmed_path_found && r.min_hops == 2));
        assert!(
            impact_diff(&g, "asset.a", mid, end, None, Limits::default())
                .unwrap()
                .lost
                .is_empty()
        );
        let cut = impact_diff(
            &g,
            "asset.a",
            mid,
            end,
            Some(known),
            Limits {
                nodes: 2,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!cut.traversal_complete);
        assert!(cut.gained.is_empty() && cut.lost.is_empty() && cut.changed.is_empty());
        let history = compare(&g, "asset.a", early, end, Some(known)).unwrap();
        assert_eq!(history.total, 1);
        assert!(history.items[0].learned_after_start);
        assert_eq!(history.items[0].transition, Transition::Transient);
        assert_eq!(
            compare(&g, "v.a2", mid, end, Some(known)).unwrap().items[0].transition,
            Transition::Ended
        );
        assert!(compare(&g, "v.b1", early, end, Some(known))
            .unwrap()
            .items
            .is_empty());
        assert_eq!(
            compare(&g, "asset.a", mid, early, None).err(),
            Some(QueryError::InvalidTime)
        );
    }
}
