//! Compact, capture-scoped impact results for one catalog read.
use super::{reference_date, Capture, Position, Query, ReferenceSummary, Snapshot};
use crate::{
    formats::occurrence_review::transfer::ImpactRequest,
    snapshot::Profile,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_CAPTURES: usize = 512;
pub const MAX_REQUEST_BYTES: usize = 40 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

pub struct Request {
    pub runs: Vec<RunId>,
    pub impact: ImpactRequest,
    pub snapshot: bool,
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Selection {
            runs: Vec<String>,
            impact: ImpactRequest,
            #[serde(default)]
            snapshot: bool,
        }

        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(selection): Object<Selection> = serde_json::from_slice(bytes).ok()?;
        if !(2..=MAX_CAPTURES).contains(&selection.runs.len())
            || selection.runs.iter().collect::<BTreeSet<_>>().len() != selection.runs.len()
        {
            return None;
        }
        let runs = selection
            .runs
            .iter()
            .map(|run| RunId::parse(run))
            .collect::<Option<_>>()?;
        Some(Self {
            runs,
            impact: selection.impact,
            snapshot: selection.snapshot,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSet {
    schema_version: u8,
    #[serde(deserialize_with = "wire::records")]
    captures: Vec<Snapshot>,
}

impl SnapshotSet {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return None;
        }
        let Object(snapshot): Object<Self> = serde_json::from_slice(bytes).ok()?;
        snapshot.valid().then_some(snapshot)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_SNAPSHOT_BYTES).then_some(bytes)
    }

    pub fn captures(&self) -> &[Snapshot] {
        &self.captures
    }

    pub fn report(&self) -> Option<Report> {
        let first = self.captures.first()?;
        let mut report = Report::new(first.query, first.through, first.references.through);
        for capture in &self.captures {
            report.add_capture(capture)?;
        }
        Some(report)
    }

    fn valid(&self) -> bool {
        let Some(first) = self.captures.first() else {
            return false;
        };
        let mut captures = BTreeSet::new();
        let mut receipts = BTreeSet::new();
        let mut observations = BTreeSet::new();
        self.schema_version == 1
            && (2..=MAX_CAPTURES).contains(&self.captures.len())
            && self.captures.iter().all(|capture| {
                capture.query == first.query
                    && capture.through == first.through
                    && capture.references.through == first.references.through
                    && captures.insert(capture.capture.sequence)
                    && capture
                        .references
                        .summary()
                        .receipt
                        .is_none_or(|sequence| receipts.insert(sequence))
                    && capture
                        .targets
                        .iter()
                        .filter_map(|target| target.observation.as_ref())
                        .all(|observation| observations.insert(observation.sequence))
                    && capture.valid()
            })
    }
}

pub enum Output {
    Report(Report),
    Snapshot(SnapshotSet),
}

pub struct Builder {
    report: Report,
    export: Option<Export>,
}

struct Export {
    snapshot: SnapshotSet,
    bytes: usize,
}

impl Builder {
    pub fn new(query: Query, through: i64, references_through: i64, snapshot: bool) -> Self {
        Self {
            report: Report::new(query, through, references_through),
            export: snapshot.then(|| Export {
                snapshot: SnapshotSet {
                    schema_version: 1,
                    captures: Vec::new(),
                },
                // Reserve space for the outer object in addition to the nested records.
                bytes: 64,
            }),
        }
    }

    pub fn add_capture(&mut self, snapshot: Snapshot) -> Option<()> {
        let size = if let Some(export) = &self.export {
            let size = snapshot.encode()?.len() + 1;
            if size > MAX_SNAPSHOT_BYTES - export.bytes {
                return None;
            }
            size
        } else {
            0
        };
        self.report.add_capture(&snapshot)?;
        if let Some(export) = &mut self.export {
            export.bytes += size;
            export.snapshot.captures.push(snapshot);
        }
        Some(())
    }

    pub fn finish(self) -> Option<Output> {
        if self.report.captures.len() < 2 {
            return None;
        }
        Some(match self.export {
            Some(export) => Output::Snapshot(export.snapshot),
            None => Output::Report(self.report),
        })
    }
}

#[derive(Serialize)]
pub struct Report {
    mode: &'static str,
    #[serde(skip)]
    query: Query,
    label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    second_label: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<Profile>,
    effective_at: String,
    known_at: String,
    through: i64,
    references_through: i64,
    complete_captures: usize,
    partial_captures: usize,
    captures_without_references: usize,
    absence_is_not_proof: bool,
    captures: Vec<CaptureResult>,
}

#[derive(Serialize)]
struct CaptureResult {
    capture: Capture,
    reference_coverage: ReferenceSummary,
    referenced_occurrences: usize,
    referenced_unobserved: usize,
    referenced_observed_after_known_at: usize,
    workloads: Vec<u16>,
    matches: Vec<OccurrenceMatch>,
}

#[derive(Serialize)]
struct OccurrenceMatch {
    position: Position,
    observation_sequence: i64,
    workloads: BTreeSet<u16>,
}

impl Report {
    fn new(query: Query, through: i64, references_through: i64) -> Self {
        Self {
            mode: "capture_format_impact_set",
            query,
            label: query.label.label(),
            second_label: query.second_label.map(|label| label.label()),
            profile: query.profile,
            effective_at: reference_date(query.times.effective_ns),
            known_at: reference_date(query.times.known_ns),
            through,
            references_through,
            complete_captures: 0,
            partial_captures: 0,
            captures_without_references: 0,
            absence_is_not_proof: true,
            captures: Vec::new(),
        }
    }

    fn add_capture(&mut self, snapshot: &Snapshot) -> Option<()> {
        if self.captures.len() == MAX_CAPTURES
            || snapshot.query != self.query
            || snapshot.through != self.through
            || snapshot.references.through != self.references_through
            || self
                .captures
                .iter()
                .any(|entry| entry.capture.sequence == snapshot.capture.sequence)
        {
            return None;
        }
        let report = snapshot.report()?;
        let matches = report
            .occurrences
            .into_iter()
            .filter_map(|occurrence| {
                (!occurrence.references.active.is_empty()).then(|| OccurrenceMatch {
                    position: occurrence.position,
                    observation_sequence: occurrence.sequence,
                    workloads: occurrence
                        .references
                        .active
                        .into_iter()
                        .map(|reference| reference.workload())
                        .collect(),
                })
            })
            .collect();
        if report.capture.complete {
            self.complete_captures += 1;
        } else {
            self.partial_captures += 1;
        }
        if report.reference_coverage.receipt.is_none() {
            self.captures_without_references += 1;
        }
        self.captures.push(CaptureResult {
            capture: report.capture.clone(),
            reference_coverage: report.reference_coverage,
            referenced_occurrences: report.referenced_occurrences,
            referenced_unobserved: report.referenced_unobserved,
            referenced_observed_after_known_at: report.referenced_observed_after_known_at,
            workloads: report.workloads,
            matches,
        });
        Some(())
    }
}
