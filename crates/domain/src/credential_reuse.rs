//! Credential reuse evidence supplied by a synthetic collector.
use crate::{
    graph::{
        timestamp, validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation,
        Relationship, ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
    wire::{records, Object},
    RunId,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeSet, num::NonZeroU16};

pub use crate::graph::capture_order;

pub mod review;
pub mod transfer;

pub const MAX_RECORDS: usize = 64;
pub const MAX_SNAPSHOT_BYTES: usize = 8192;
pub const REUSE_PAGE_SIZE: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Password,
    Token,
}

impl CredentialKind {
    pub fn from_label(label: &str) -> Option<Self> {
        [Self::Password, Self::Token]
            .into_iter()
            .find(|kind| kind.label() == label)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Token => "token",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedCapture {
    pub sequence: i64,
    pub candidates: u32,
    pub ordinals: Vec<u32>,
}

impl RecordedCapture {
    fn valid(&self, count: usize) -> bool {
        self.sequence > 0
            && self.candidates as usize <= crate::snapshot::MAX_PROFILES
            && self.ordinals.len() == count
            && self
                .ordinals
                .iter()
                .all(|&ordinal| ordinal < self.candidates)
            && self.ordinals.iter().collect::<BTreeSet<_>>().len() == count
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedOrigins {
    #[serde(deserialize_with = "crate::wire::record")]
    pub earlier: RecordedCapture,
    #[serde(deserialize_with = "crate::wire::record")]
    pub later: RecordedCapture,
}

#[derive(Serialize)]
pub struct RecordedMatch {
    pub earlier_ordinal: u32,
    pub later_ordinal: u32,
    pub kind: CredentialKind,
}

pub struct RecordedReport<'a> {
    pub origins: &'a RecordedOrigins,
    pub compared_at: &'a str,
    pub matches: Vec<RecordedMatch>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReuseSlot {
    pub scope: u8,
    pub asset: u8,
    pub ordinal: NonZeroU16,
    pub kind: CredentialKind,
    /// First batch position with equal bytes within this scope and kind.
    pub representative: u8,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CapturePair {
    earlier_observed_at: String,
    later_observed_at: String,
    first_later_slot: u8,
}

fn read_captures<'de, D: Deserializer<'de>>(d: D) -> Result<Option<CapturePair>, D::Error> {
    crate::wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReuseSnapshot {
    schema_version: u8,
    observed_at: String,
    #[serde(
        default,
        deserialize_with = "read_captures",
        skip_serializing_if = "Option::is_none"
    )]
    captures: Option<CapturePair>,
    #[serde(
        default,
        deserialize_with = "read_origins",
        skip_serializing_if = "Option::is_none"
    )]
    recorded_origins: Option<RecordedOrigins>,
    #[serde(deserialize_with = "records")]
    slots: Vec<ReuseSlot>,
}

fn read_origins<'de, D: Deserializer<'de>>(d: D) -> Result<Option<RecordedOrigins>, D::Error> {
    crate::wire::record(d).map(Some)
}

impl ReuseSnapshot {
    pub fn new(observed_at: &str, slots: Vec<ReuseSlot>) -> Option<Self> {
        let snapshot = Self {
            schema_version: 1,
            observed_at: observed_at.into(),
            captures: None,
            recorded_origins: None,
            slots,
        };
        snapshot.valid()?;
        Some(snapshot)
    }

    pub fn between(
        observed_at: &str,
        [earlier, later]: [&str; 2],
        first_later_slot: usize,
        slots: Vec<ReuseSlot>,
    ) -> Option<Self> {
        let snapshot = Self {
            schema_version: 2,
            observed_at: observed_at.into(),
            captures: Some(CapturePair {
                earlier_observed_at: earlier.into(),
                later_observed_at: later.into(),
                first_later_slot: u8::try_from(first_later_slot).ok()?,
            }),
            recorded_origins: None,
            slots,
        };
        snapshot.valid()?;
        Some(snapshot)
    }

    pub fn recorded(
        observed_at: &str,
        captures: [&str; 2],
        origins: RecordedOrigins,
        kinds: &[CredentialKind],
        representatives: &[u8],
    ) -> Option<Self> {
        if kinds.len() != representatives.len() || kinds.len() > MAX_RECORDS {
            return None;
        }
        let slots = kinds
            .iter()
            .copied()
            .zip(representatives.iter().copied())
            .enumerate()
            .map(|(index, (kind, representative))| ReuseSlot {
                scope: 0,
                asset: index as u8,
                ordinal: NonZeroU16::MIN,
                kind,
                representative,
            })
            .collect();
        let mut snapshot =
            Self::between(observed_at, captures, origins.earlier.ordinals.len(), slots)?;
        snapshot.schema_version = 3;
        snapshot.recorded_origins = Some(origins);
        snapshot.valid()?;
        Some(snapshot)
    }

    pub fn recorded_origins(&self) -> Option<&RecordedOrigins> {
        self.recorded_origins.as_ref()
    }

    pub fn recorded_occurrence(&self, index: usize) -> Option<(i64, u32)> {
        let origins = self.recorded_origins()?;
        let first = origins.earlier.ordinals.len();
        let (capture, index) = if index < first {
            (&origins.earlier, index)
        } else {
            (&origins.later, index - first)
        };
        Some((capture.sequence, *capture.ordinals.get(index)?))
    }

    pub fn recorded_report(&self) -> Option<RecordedReport<'_>> {
        self.valid()?;
        let origins = self.recorded_origins()?;
        let split = origins.earlier.ordinals.len();
        let mut matches = Vec::new();
        for (later, &later_ordinal) in origins.later.ordinals.iter().enumerate() {
            for (earlier, &earlier_ordinal) in origins.earlier.ordinals.iter().enumerate() {
                if self.pair_matches(earlier, split + later) {
                    matches.push(RecordedMatch {
                        earlier_ordinal,
                        later_ordinal,
                        kind: self.slots[earlier].kind,
                    });
                }
            }
        }
        Some(RecordedReport {
            origins,
            compared_at: &self.observed_at,
            matches,
        })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return None;
        }
        let Object(snapshot) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        snapshot.valid()?;
        Some(snapshot)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.valid()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_SNAPSHOT_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let snapshot = Self::decode(bytes)?;
        (snapshot.encode()? == bytes).then_some(snapshot)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<ReuseRunSummary> {
        let snapshot = Self::decode_stored(bytes)?;
        let mut class_sizes = [0; MAX_RECORDS];
        let mut matched_pairs = 0;
        let split = snapshot.split();
        for (index, slot) in snapshot.slots.iter().enumerate() {
            let count = &mut class_sizes[usize::from(slot.representative)];
            if split.is_none_or(|first_later| index >= first_later) {
                matched_pairs += *count;
            }
            if split.is_none_or(|first_later| index < first_later) {
                *count += 1;
            }
        }
        Some(ReuseRunSummary {
            run: run.as_str().to_owned(),
            observed_at: snapshot.observed_at,
            snapshot_version: snapshot.schema_version,
            specimens: snapshot.slots.len(),
            matched_pairs,
        })
    }

    fn split(&self) -> Option<usize> {
        Some(usize::from(self.captures.as_ref()?.first_later_slot))
    }

    fn pair_matches(&self, before: usize, after: usize) -> bool {
        self.slots[before].representative == self.slots[after].representative
            && self
                .split()
                .is_none_or(|split| before < split && after >= split)
    }

    fn valid(&self) -> Option<()> {
        timestamp(&self.observed_at).ok()?;
        if !(1..=MAX_RECORDS).contains(&self.slots.len()) {
            return None;
        }
        let split = self.split();
        match (
            self.schema_version,
            &self.captures,
            split,
            &self.recorded_origins,
        ) {
            (1, None, None, None) => {}
            (2, Some(pair), Some(first_later), None)
            | (3, Some(pair), Some(first_later), Some(_))
                if (1..self.slots.len()).contains(&first_later) =>
            {
                capture_order(
                    &pair.earlier_observed_at,
                    &pair.later_observed_at,
                    &self.observed_at,
                )?;
                if let Some(origins) = &self.recorded_origins {
                    if origins.earlier.sequence == origins.later.sequence
                        || !origins.earlier.valid(first_later)
                        || !origins.later.valid(self.slots.len() - first_later)
                        || !self.slots.iter().enumerate().all(|(index, slot)| {
                            slot.scope == 0
                                && usize::from(slot.asset) == index
                                && slot.ordinal == NonZeroU16::MIN
                        })
                    {
                        return None;
                    }
                    for date in [
                        &pair.earlier_observed_at,
                        &pair.later_observed_at,
                        &self.observed_at,
                    ] {
                        if timestamp(date).ok()?.timestamp_nanos_opt()? < 0 {
                            return None;
                        }
                    }
                }
            }
            _ => return None,
        }
        let mut scopes = BTreeSet::new();
        let mut assets = Vec::new();
        let mut versions = BTreeSet::new();
        let mut spans_captures = [false; MAX_RECORDS];
        for (index, slot) in self.slots.iter().enumerate() {
            let later_capture = split.is_some_and(|first_later| index >= first_later);
            let next_scope = scopes.len();
            if scopes.insert(slot.scope) && usize::from(slot.scope) != next_scope {
                return None;
            }
            let asset = usize::from(slot.asset);
            let context = (slot.scope, slot.kind, later_capture);
            if asset == assets.len() {
                assets.push(context);
            } else if assets.get(asset) != Some(&context) {
                return None;
            }
            let representative = usize::from(slot.representative);
            let first = self.slots.get(representative)?;
            if representative > index
                || first.representative != slot.representative
                || first.scope != slot.scope
                || first.kind != slot.kind
                || !versions.insert((slot.asset, slot.ordinal))
            {
                return None;
            }
            if split.is_some_and(|first_later| later_capture && representative < first_later) {
                spans_captures[representative] = true;
            }
        }
        if split.is_some()
            && self.slots.iter().enumerate().any(|(index, slot)| {
                let representative = usize::from(slot.representative);
                representative != index && !spans_captures[representative]
            })
        {
            return None;
        }
        Some(())
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        self.valid()?;
        let at = &self.observed_at;
        let mut graph = Graph {
            schema_version: 1,
            nodes: Vec::new(),
            scan_runs: Vec::new(),
            observations: Vec::new(),
            relationships: Vec::new(),
        };
        let mut scopes = BTreeSet::new();
        let mut assets = BTreeSet::new();
        let mut runs = BTreeSet::new();
        for (index, slot) in self.slots.iter().enumerate() {
            let source = format!("source.{:02}", slot.scope);
            let (run, captured_at) = match &self.captures {
                Some(pair) if index < usize::from(pair.first_later_slot) => (
                    format!("run.{:02}.earlier", slot.scope),
                    &pair.earlier_observed_at,
                ),
                Some(pair) => (
                    format!("run.{:02}.later", slot.scope),
                    &pair.later_observed_at,
                ),
                None => (format!("run.{:02}", slot.scope), at),
            };
            let asset = format!("asset.{:02}", slot.asset);
            let version = format!("version.{index:02}");
            if scopes.insert(slot.scope) {
                graph.nodes.push(Node::Source {
                    id: source.clone(),
                    source_type: SourceType::Other,
                    domain_id: DOMAIN.into(),
                });
            }
            if runs.insert(run.clone()) {
                graph
                    .scan_runs
                    .push(observed_run(&run, &source, captured_at));
            }
            if assets.insert(slot.asset) {
                graph.nodes.push(Node::Asset {
                    id: asset.clone(),
                    asset_type: slot.kind.label().into(),
                    domain_id: DOMAIN.into(),
                });
            }
            graph.nodes.extend([
                Node::Version {
                    id: version.clone(),
                    asset_id: asset,
                    ordinal: u64::from(slot.ordinal.get()),
                    valid_from: None,
                    valid_to: None,
                },
                Node::Occurrence {
                    id: format!("occurrence.{index:02}"),
                    source_id: source.clone(),
                    locator_id: self.recorded_occurrence(index).map_or_else(
                        || format!("slot.{index:02}"),
                        |(sequence, ordinal)| format!("capture.{sequence}.occ.{ordinal:05}"),
                    ),
                    version_id: Some(version.clone()),
                },
            ]);
            graph.observations.push(Observation {
                id: format!("observation.{index:02}"),
                scan_run_id: run.clone(),
                observed_at: captured_at.clone(),
                subject_id: version.clone(),
                method: Method::SyntheticTest,
                rule_id: if self.recorded_origins.is_some() {
                    "synthetic-recorded-credential-specimen.v1"
                } else {
                    "synthetic-credential-specimen.v1"
                }
                .into(),
            });
            for earlier in 0..index {
                if !self.pair_matches(earlier, index) {
                    continue;
                }
                let comparison_run = if self.captures.is_some() {
                    let comparison = format!("run.{:02}.comparison", slot.scope);
                    if runs.insert(comparison.clone()) {
                        graph.scan_runs.push(observed_run(&comparison, &source, at));
                    }
                    comparison
                } else {
                    run.clone()
                };
                let evidence = format!("comparison.{index:02}.{earlier:02}");
                graph.observations.push(Observation {
                    id: evidence.clone(),
                    scan_run_id: comparison_run,
                    observed_at: at.clone(),
                    subject_id: version.clone(),
                    method: Method::SyntheticTest,
                    rule_id: "synthetic-credential-exact-match.v1".into(),
                });
                graph.relationships.push(Relationship {
                    id: format!("reuse.{index:02}.{earlier:02}"),
                    from_id: version.clone(),
                    to_id: format!("version.{earlier:02}"),
                    relation: Relation::ReusesValueOf,
                    confidence: Confidence::Confirmed,
                    observation_ids: vec![
                        evidence,
                        format!("observation.{earlier:02}"),
                        format!("observation.{index:02}"),
                    ],
                    observed_at: at.clone(),
                    valid_from: None,
                    valid_to: None,
                });
            }
        }
        validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

fn observed_run(id: &str, source: &str, at: &str) -> ScanRun {
    ScanRun {
        id: id.into(),
        source_id: source.into(),
        started_at: at.into(),
        completed_at: Some(at.into()),
        coverage: Coverage::Partial,
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReuseRunSummary {
    pub run: String,
    pub observed_at: String,
    pub snapshot_version: u8,
    pub specimens: usize,
    pub matched_pairs: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReusePage {
    pub schema_version: u8,
    pub runs: Vec<ReuseRunSummary>,
    pub next_after: Option<String>,
}

impl ReusePage {
    pub fn from_window(mut runs: Vec<ReuseRunSummary>) -> Option<Self> {
        if runs.len() > REUSE_PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > REUSE_PAGE_SIZE {
            runs.truncate(REUSE_PAGE_SIZE);
            runs.last().map(|run| run.run.clone())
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

/// Immutable synthetic evidence. Run IDs and slots grant no linkage across runs.
pub trait ReuseStore {
    type Error;

    fn put_reuse(&mut self, run: &RunId, snapshot: &ReuseSnapshot) -> Result<(), Self::Error>;
    fn read_reuse(&mut self, run: &RunId) -> Result<Option<ReuseSnapshot>, Self::Error>;
    fn list_reuse(&mut self, after: Option<&RunId>) -> Result<ReusePage, Self::Error>;
}
