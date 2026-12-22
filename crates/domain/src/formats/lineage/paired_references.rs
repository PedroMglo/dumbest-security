//! Shared alignment and replay for captured workload references.
use super::{timestamp, FormatLineage};
use crate::{
    formats::comparison::{ComparisonSnapshot, RulePolicy},
    graph::{self, Graph, Node, ValidatedGraph, ValidationMode},
    snapshot::DOMAIN,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

const MAX_ALIGNMENT_BYTES: usize = 4096;
pub const MAX_BYTES: usize = 2 * super::MAX_BYTES + MAX_ALIGNMENT_BYTES + 256;
pub const PAGE_SIZE: usize = 16;
pub(super) type Key = (u8, u8);

pub(super) fn schema_version(earlier: &FormatLineage, later: &FormatLineage) -> Option<u8> {
    match (earlier.recorded_sources(), later.recorded_sources()) {
        (None, None) => Some(1),
        (Some(earlier), Some(later)) => (earlier.capture.sequence < later.capture.sequence
            && timestamp(&earlier.capture.completed_at).ok()?
                < timestamp(&later.capture.completed_at).ok()?)
        .then_some(2),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PositionPair {
    pub earlier: u8,
    pub later: u8,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alignment {
    #[serde(deserialize_with = "wire::records")]
    pub services: Vec<PositionPair>,
    #[serde(deserialize_with = "wire::records")]
    pub targets: Vec<PositionPair>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceStatus {
    RecordedAtBoth,
    RecordedEarlierOnly,
    RecordedLaterOnly,
    UnpairedEarlier,
    UnpairedLater,
}

impl ReferenceStatus {
    pub(super) fn earlier_recorded(self) -> bool {
        matches!(
            self,
            Self::RecordedAtBoth | Self::RecordedEarlierOnly | Self::UnpairedEarlier
        )
    }

    pub(super) fn later_recorded(self) -> bool {
        matches!(
            self,
            Self::RecordedAtBoth | Self::RecordedLaterOnly | Self::UnpairedLater
        )
    }
}

pub(super) struct AlignedReference {
    pub status: ReferenceStatus,
    pub earlier: Option<Key>,
    pub later: Option<Key>,
}

impl Alignment {
    pub(super) fn validate(
        &mut self,
        endpoints: [&FormatLineage; 2],
        services: [Range<usize>; 2],
        targets: [Range<usize>; 2],
    ) -> Option<()> {
        if timestamp(endpoints[0].format().observed_at()).ok()?
            >= timestamp(endpoints[1].format().observed_at()).ok()?
        {
            return None;
        }
        validate_pairs(&mut self.services, services)?;
        validate_pairs(&mut self.targets, targets)
    }

    pub(super) fn changes(
        &self,
        earlier: impl Iterator<Item = Key>,
        later: impl Iterator<Item = Key>,
    ) -> Vec<AlignedReference> {
        let forward = Correspondence::new(self, |pair| (pair.earlier, pair.later));
        let backward = Correspondence::new(self, |pair| (pair.later, pair.earlier));
        let mut seen_later: BTreeSet<_> = later.collect();
        let mut references = Vec::new();
        for earlier in earlier {
            let later = forward.map(earlier);
            let status = match later {
                Some(key) if seen_later.remove(&key) => ReferenceStatus::RecordedAtBoth,
                Some(_) => ReferenceStatus::RecordedEarlierOnly,
                None => ReferenceStatus::UnpairedEarlier,
            };
            references.push(AlignedReference {
                status,
                earlier: Some(earlier),
                later,
            });
        }
        for later in seen_later {
            let earlier = backward.map(later);
            references.push(AlignedReference {
                status: if earlier.is_some() {
                    ReferenceStatus::RecordedLaterOnly
                } else {
                    ReferenceStatus::UnpairedLater
                },
                earlier,
                later: Some(later),
            });
        }
        references
    }

    pub(super) fn target_evidence(
        &self,
        earlier: &FormatLineage,
        later: &FormatLineage,
    ) -> Option<Vec<ComparisonSnapshot>> {
        target_evidence(&self.targets, earlier, later)
    }
}

pub(super) fn target_evidence(
    pairs: &[PositionPair],
    earlier: &FormatLineage,
    later: &FormatLineage,
) -> Option<Vec<ComparisonSnapshot>> {
    let targets = |capture: &FormatLineage| {
        capture
            .references
            .iter()
            .map(|reference| reference.occurrence() as u8)
            .collect::<BTreeSet<_>>()
    };
    let earlier_targets = targets(earlier);
    let later_targets = targets(later);
    pairs
        .iter()
        .filter(|pair| {
            earlier_targets.contains(&pair.earlier) || later_targets.contains(&pair.later)
        })
        .map(|pair| {
            ComparisonSnapshot::from_snapshots_with_policy(
                earlier.format(),
                later.format(),
                [pair.earlier, pair.later],
                RulePolicy::AllowDifferent,
            )
        })
        .collect()
}

pub(super) fn read_records(bytes: &[u8]) -> Option<(FormatLineage, FormatLineage, Alignment)> {
    let (earlier, later, alignment) = read_pair(bytes)?;
    let Object(alignment) = serde_json::from_slice(alignment).ok()?;
    Some((earlier, later, alignment))
}

pub(super) fn read_pair(bytes: &[u8]) -> Option<(FormatLineage, FormatLineage, &[u8])> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let mut lines = bytes.splitn(3, |&b| b == b'\n');
    let earlier = FormatLineage::decode(lines.next()?)?;
    let later = FormatLineage::decode(lines.next()?)?;
    let alignment = lines.next()?;
    if alignment.len() > MAX_ALIGNMENT_BYTES {
        return None;
    }
    Some((earlier, later, alignment))
}

pub(super) fn target_evidence_views<S: serde::Serializer>(
    evidence: &[ComparisonSnapshot],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(evidence.iter().map(ComparisonSnapshot::view))
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub earlier_at: String,
    pub later_at: String,
    pub earlier_references: usize,
    pub later_references: usize,
    pub paired_services: usize,
    pub paired_targets: usize,
}

impl Summary {
    pub(super) fn comparison(
        run: &RunId,
        earlier: &FormatLineage,
        later: &FormatLineage,
        alignment: &Alignment,
    ) -> Self {
        Self {
            run: run.as_str().into(),
            earlier_at: earlier.format().observed_at().into(),
            later_at: later.format().observed_at().into(),
            earlier_references: earlier.reference_count(),
            later_references: later.reference_count(),
            paired_services: alignment.services.len(),
            paired_targets: alignment.targets.len(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub runs: Vec<Summary>,
    pub next_after: Option<String>,
}

impl Page {
    pub fn from_window(mut runs: Vec<Summary>) -> Option<Self> {
        if runs.len() > PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
            Some(runs.last()?.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

pub(super) fn validate_pairs(
    pairs: &mut [PositionPair],
    [earlier, later]: [Range<usize>; 2],
) -> Option<()> {
    if pairs.len() > earlier.len().min(later.len()) {
        return None;
    }
    pairs.sort_unstable_by_key(|pair| pair.earlier);
    let mut before = BTreeSet::new();
    let mut after = BTreeSet::new();
    pairs
        .iter()
        .all(|pair| {
            earlier.contains(&usize::from(pair.earlier))
                && later.contains(&usize::from(pair.later))
                && before.insert(pair.earlier)
                && after.insert(pair.later)
        })
        .then_some(())
}

/// Keep the two captures independent when querying their declarations in one view.
pub(super) fn pair_graphs(
    earlier: ValidatedGraph,
    later: ValidatedGraph,
) -> Option<ValidatedGraph> {
    let mut earlier = scoped_graph("earlier.", earlier.into_graph())?;
    let later = scoped_graph("later.", later.into_graph())?;
    earlier.nodes.extend(later.nodes);
    earlier.scan_runs.extend(later.scan_runs);
    earlier.observations.extend(later.observations);
    earlier.relationships.extend(later.relationships);
    graph::validate(earlier, DOMAIN, ValidationMode::Synthetic).ok()
}

pub(crate) fn scoped_graph(prefix: &str, mut graph: Graph) -> Option<Graph> {
    let qualify = |id: &mut String| id.insert_str(0, prefix);
    for node in &mut graph.nodes {
        match node {
            Node::Source { id, .. } | Node::Workload { id, .. } | Node::Resource { id, .. } => {
                qualify(id)
            }
            Node::Occurrence {
                id,
                source_id,
                locator_id,
                version_id: None,
            } => {
                qualify(id);
                qualify(source_id);
                qualify(locator_id);
            }
            _ => return None,
        }
    }
    for run in &mut graph.scan_runs {
        qualify(&mut run.id);
        qualify(&mut run.source_id);
    }
    for observation in &mut graph.observations {
        qualify(&mut observation.id);
        qualify(&mut observation.scan_run_id);
        qualify(&mut observation.subject_id);
    }
    for relationship in &mut graph.relationships {
        qualify(&mut relationship.id);
        qualify(&mut relationship.from_id);
        qualify(&mut relationship.to_id);
        for observation in &mut relationship.observation_ids {
            qualify(observation);
        }
    }
    Some(graph)
}

struct Correspondence {
    services: BTreeMap<u8, u8>,
    targets: BTreeMap<u8, u8>,
}

impl Correspondence {
    fn new(alignment: &Alignment, key: impl Fn(&PositionPair) -> Key) -> Self {
        Self {
            services: alignment.services.iter().map(&key).collect(),
            targets: alignment.targets.iter().map(key).collect(),
        }
    }

    fn map(&self, (service, target): Key) -> Option<Key> {
        Some((*self.services.get(&service)?, *self.targets.get(&target)?))
    }
}
