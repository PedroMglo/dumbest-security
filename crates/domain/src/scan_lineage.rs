//! Wire contract for explicit synthetic workload references to one scan.
//! Endpoints are positions and numbers. The caller supplies declarations
//! and their effective intervals. The projection makes no claim of actual use.
pub mod capture;
pub mod receipt_page;
pub(crate) mod reference_page;
pub mod workload_alignment;

use super::{
    graph::{
        self, Confidence, Coverage, GraphError, Method, Node, Observation, Relation, Relationship,
        ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::{self, Snapshot, DOMAIN},
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, num::NonZeroU16};

pub const MAX_REFERENCES: usize = 128;
pub const MAX_REFERENCE_BYTES: usize = 32 * 1024;
pub const MAX_BYTES: usize = snapshot::MAX_BYTES + MAX_REFERENCE_BYTES;
const SOURCE: &str = "source.declarations";
const RUN: &str = "run.declarations";

/// The immutable declaration batch attached to one saved capture.
pub struct ReferenceReceipt {
    pub sequence: i64,
    pub declarations: Vec<Declaration>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    workload: NonZeroU16,
    occurrence: u16,
    observed_ns: i64,
    valid_from_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    valid_to_ns: Option<i64>,
}

pub(crate) struct ReferenceAnchor<'a> {
    pub suffix: &'a str,
    pub workload: &'a str,
    pub occurrence: &'a str,
    pub scan_run: &'a str,
    pub capture_observation: &'a str,
}

impl Declaration {
    pub(crate) fn at_capture(workload: u16, occurrence: u16, captured_ns: i64) -> Option<Self> {
        Some(Self {
            workload: NonZeroU16::new(workload)?,
            occurrence,
            observed_ns: captured_ns,
            valid_from_ns: captured_ns,
            valid_to_ns: None,
        })
    }

    pub(crate) fn starts_at_capture(&self, captured_ns: i64) -> bool {
        self.observed_ns == captured_ns
            && self.valid_from_ns == captured_ns
            && self.valid_to_ns.is_none()
    }

    pub(crate) fn valid_interval(&self) -> bool {
        self.valid_from_ns >= 0 && self.valid_to_ns.is_none_or(|end| end > self.valid_from_ns)
    }

    pub(crate) fn active_at(&self, at: i64) -> bool {
        self.valid_from_ns <= at && self.valid_to_ns.is_none_or(|end| at < end)
    }

    pub(crate) fn starts_after(&self, at: i64) -> bool {
        self.valid_from_ns > at
    }

    pub fn occurrence(&self) -> u16 {
        self.occurrence
    }

    pub fn workload(&self) -> u16 {
        self.workload.get()
    }

    pub(crate) fn observed_ns(&self) -> i64 {
        self.observed_ns
    }

    pub fn observed_at(&self) -> String {
        reference_date(self.observed_ns)
    }

    pub fn validity(&self) -> (String, Option<String>) {
        (
            reference_date(self.valid_from_ns),
            self.valid_to_ns.map(reference_date),
        )
    }

    pub(crate) fn append_claim(&self, graph: &mut graph::Graph, anchor: ReferenceAnchor<'_>) {
        let observed_at = self.observed_at();
        let (valid_from, valid_to) = self.validity();
        let evidence = format!("declaration.{}", anchor.suffix);
        graph.observations.push(Observation {
            id: evidence.clone(),
            scan_run_id: anchor.scan_run.into(),
            observed_at: observed_at.clone(),
            method: Method::SyntheticTest,
            subject_id: anchor.workload.into(),
            rule_id: "synthetic.workload-reference.v1".into(),
        });
        graph.relationships.push(Relationship {
            id: format!("reference.{}", anchor.suffix),
            from_id: anchor.workload.into(),
            to_id: anchor.occurrence.into(),
            relation: Relation::References,
            confidence: Confidence::Declared,
            observation_ids: vec![evidence, anchor.capture_observation.into()],
            observed_at,
            valid_from: Some(valid_from),
            valid_to,
        });
    }
}

pub(crate) fn reference_date(ns: i64) -> String {
    chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339()
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ScanLineage {
    schema_version: u8,
    scan: Snapshot,
    references: Vec<Declaration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireLineage {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    #[serde(deserialize_with = "wire::records")]
    references: Vec<Declaration>,
}

impl ScanLineage {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(value): Object<WireLineage> = serde_json::from_slice(bytes).ok()?;
        if value.schema_version != 1 {
            return None;
        }
        Self::new(value.scan, value.references)
    }

    /// Decode the bounded declaration column independently from the base scan.
    pub fn from_reference_bytes(scan: Snapshot, bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REFERENCE_BYTES {
            return None;
        }
        let references: Vec<Object<Declaration>> = serde_json::from_slice(bytes).ok()?;
        Self::new(
            scan,
            references.into_iter().map(|Object(value)| value).collect(),
        )
    }

    /// Persistent adapters accept the canonical declaration column they write.
    /// User input can vary ordering or whitespace before it is normalized.
    pub fn from_stored_reference_bytes(scan: Snapshot, bytes: &[u8]) -> Option<Self> {
        let record = Self::from_reference_bytes(scan, bytes)?;
        (serde_json::to_vec(record.references()).ok()? == bytes).then_some(record)
    }

    pub fn scan(&self) -> &Snapshot {
        &self.scan
    }

    pub fn references(&self) -> &[Declaration] {
        &self.references
    }

    pub fn into_references(self) -> Vec<Declaration> {
        self.references
    }

    fn new(scan: Snapshot, mut references: Vec<Declaration>) -> Option<Self> {
        if !(1..=MAX_REFERENCES).contains(&references.len()) {
            return None;
        }
        sort_references(&mut references);
        let value = Self {
            schema_version: 1,
            scan,
            references,
        };
        value.graph().ok()?;
        Some(value)
    }

    pub fn graph(&self) -> Result<ValidatedGraph, GraphError> {
        if self.schema_version != 1 {
            return Err(GraphError::InvalidEvidence);
        }
        lineage_graph(&self.scan, Some(&self.references))
    }
}

fn lineage_graph(
    scan: &Snapshot,
    references: Option<&[Declaration]>,
) -> Result<ValidatedGraph, GraphError> {
    let graph = scan.graph()?;
    let Some(references) = references else {
        return Ok(graph);
    };
    let mut graph = graph.into_graph();
    append_references(
        &mut graph,
        references,
        scan.completed_ns(),
        scan.summary().unique_candidates as usize,
        |position| (format!("occ.{position:05}"), format!("obs.{position:05}")),
    )?;
    graph::validate(graph, DOMAIN, ValidationMode::Synthetic)
}

pub(crate) fn sort_references(references: &mut [Declaration]) {
    references.sort_unstable_by_key(|r| (r.occurrence, r.workload));
}

pub(crate) fn append_references(
    graph: &mut graph::Graph,
    references: &[Declaration],
    captured_ns: i64,
    positions: usize,
    target: impl Fn(u16) -> (String, String),
) -> Result<(), GraphError> {
    append_scoped_references(graph, references, captured_ns, positions, "", target)
}

pub(crate) fn append_scoped_references(
    graph: &mut graph::Graph,
    references: &[Declaration],
    captured_ns: i64,
    positions: usize,
    prefix: &str,
    target: impl Fn(u16) -> (String, String),
) -> Result<(), GraphError> {
    let bad = GraphError::InvalidEvidence;
    if !(1..=MAX_REFERENCES).contains(&references.len()) {
        return Err(bad);
    }
    let date = |n| chrono::DateTime::<chrono::Utc>::from_timestamp_nanos(n).to_rfc3339();
    let min = references.iter().map(|r| r.observed_ns).min().ok_or(bad)?;
    let max = references.iter().map(|r| r.observed_ns).max().ok_or(bad)?;
    if min < captured_ns {
        return Err(bad);
    }
    let source = format!("{prefix}{SOURCE}");
    let run = format!("{prefix}{RUN}");
    graph.nodes.push(Node::Source {
        id: source.clone(),
        source_type: SourceType::Other,
        domain_id: DOMAIN.into(),
    });
    graph.scan_runs.push(ScanRun {
        id: run.clone(),
        source_id: source,
        started_at: date(min),
        completed_at: Some(date(max)),
        coverage: Coverage::Unknown,
    });
    let mut endpoints = BTreeSet::new();
    let mut workloads = BTreeSet::new();
    for r in references {
        if usize::from(r.occurrence) >= positions
            || !r.valid_interval()
            || !endpoints.insert((r.occurrence, r.workload))
        {
            return Err(bad);
        }
        let workload = format!("{prefix}workload.{}", r.workload);
        if workloads.insert(r.workload) {
            graph.nodes.push(Node::Workload {
                id: workload.clone(),
                domain_id: DOMAIN.into(),
            });
        }
        let (occurrence, capture_observation) = target(r.occurrence);
        r.append_claim(
            graph,
            ReferenceAnchor {
                suffix: &format!("{prefix}{}.{:05}", r.workload, r.occurrence),
                workload: &workload,
                occurrence: &occurrence,
                scan_run: &run,
                capture_observation: &capture_observation,
            },
        );
    }
    Ok(())
}

/// Native adapters bind an immutable, portable lineage record to an exact
/// base scan. An identical retry succeeds and a conflicting record is refused.
pub trait LineageStore {
    type Error;
    fn put_lineage(&mut self, run: &RunId, lineage: &ScanLineage) -> Result<(), Self::Error>;
    fn read_lineage(&mut self, run: &RunId) -> Result<Option<ScanLineage>, Self::Error>;
}
