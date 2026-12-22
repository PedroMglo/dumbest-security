use ds_domain::graph::{Confidence, Relation, Relationship, ValidatedGraph};
use ds_lineage::Link;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

type Endpoints = (Relation, String, String);
type Support = BTreeMap<String, Confidence>;

#[derive(Default)]
pub(super) struct AssertionIndex(BTreeMap<Endpoints, Support>);

#[derive(Serialize)]
pub struct AssertionSupport {
    pub relationship_id: String,
    pub confidence: Confidence,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionChangeKind {
    EarlierOnly,
    LaterOnly,
    SupportChanged,
}

#[derive(Serialize)]
pub struct AssertionChange {
    pub kind: AssertionChangeKind,
    pub relation: Relation,
    pub from_id: String,
    pub to_id: String,
    pub before: Vec<AssertionSupport>,
    pub after: Vec<AssertionSupport>,
}

impl AssertionIndex {
    pub(super) fn include(&mut self, graph: &ValidatedGraph, links: &[Link]) {
        for claim in reached_assertions(graph, links) {
            self.0
                .entry((claim.relation, claim.from_id.clone(), claim.to_id.clone()))
                .or_default()
                .insert(claim.id.clone(), claim.confidence);
        }
    }

    pub(super) fn changes(&self, later: &Self) -> Vec<AssertionChange> {
        let keys: BTreeSet<_> = self.0.keys().chain(later.0.keys()).collect();
        keys.into_iter()
            .filter_map(|key| {
                let before = self.0.get(key);
                let after = later.0.get(key);
                let kind = match (before, after) {
                    (Some(_), None) => AssertionChangeKind::EarlierOnly,
                    (None, Some(_)) => AssertionChangeKind::LaterOnly,
                    (Some(a), Some(b)) if a != b => AssertionChangeKind::SupportChanged,
                    _ => return None,
                };
                let (relation, from_id, to_id) = key;
                Some(AssertionChange {
                    kind,
                    relation: *relation,
                    from_id: from_id.clone(),
                    to_id: to_id.clone(),
                    before: support(before),
                    after: support(after),
                })
            })
            .collect()
    }
}

pub(super) fn reached_assertions<'a>(
    graph: &'a ValidatedGraph,
    links: &'a [Link],
) -> impl Iterator<Item = &'a Relationship> {
    let reached: BTreeSet<_> = links
        .iter()
        .filter_map(|link| match link {
            Link::Assertion { relationship_id } => Some(relationship_id.as_str()),
            Link::Structure { .. } => None,
        })
        .collect();
    graph
        .graph()
        .relationships
        .iter()
        .filter(move |claim| reached.contains(claim.id.as_str()))
}

fn support(index: Option<&Support>) -> Vec<AssertionSupport> {
    index
        .into_iter()
        .flatten()
        .map(|(id, confidence)| AssertionSupport {
            relationship_id: id.clone(),
            confidence: *confidence,
        })
        .collect()
}
