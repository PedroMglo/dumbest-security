//! Compare declared references to explicitly paired occurrences at one journal cutoff.
pub mod storage;

use super::CaptureLineage;
use crate::{
    coverage::Summary as Coverage,
    file_objects::history::Position,
    graph::{self, Confidence, Graph, Node, ScanRun, SourceType, ValidatedGraph, ValidationMode},
    scan_lineage::{
        append_scoped_references, reference_date,
        reference_page::{timestamp_ns, Batch, ReferenceSummary},
        workload_alignment::Alignment,
        Declaration, ReferenceReceipt, MAX_REFERENCES,
    },
    snapshot::{append_filename_occurrence, Profile, DOMAIN, MAX_PROFILES},
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
pub const MAX_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FilePair {
    earlier: u32,
    later: u32,
}

fn valid_pairs(files: &[FilePair]) -> bool {
    let mut later = BTreeSet::new();
    (1..=MAX_REFERENCES).contains(&files.len())
        && files
            .windows(2)
            .all(|pair| pair[0].earlier < pair[1].earlier)
        && files.iter().all(|pair| {
            [pair.earlier, pair.later]
                .into_iter()
                .all(|ordinal| ordinal < MAX_PROFILES as u32)
                && later.insert(pair.later)
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Times {
    effective_ns: i64,
    known_ns: i64,
}

impl Times {
    fn precedes(self, later: Self) -> bool {
        self.effective_ns <= later.effective_ns && self.known_ns <= later.known_ns
    }
}

#[derive(Clone)]
pub struct Request {
    runs: [RunId; 2],
    times: [Times; 2],
    references_through: Option<i64>,
    files: Vec<FilePair>,
    alignment: Alignment,
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Side {
            run: String,
            as_of: String,
            known_at: Option<String>,
        }

        impl Side {
            fn selection(&self) -> Option<(RunId, Times)> {
                Some((
                    RunId::parse(&self.run)?,
                    Times {
                        effective_ns: timestamp_ns(&self.as_of)?,
                        known_ns: timestamp_ns(self.known_at.as_deref().unwrap_or(&self.as_of))?,
                    },
                ))
            }
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireRequest {
            schema_version: u8,
            #[serde(deserialize_with = "wire::record")]
            earlier: Side,
            #[serde(deserialize_with = "wire::record")]
            later: Side,
            references_through: Option<i64>,
            #[serde(deserialize_with = "wire::records")]
            files: Vec<FilePair>,
            #[serde(deserialize_with = "wire::record")]
            alignment: Alignment,
        }

        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(mut request): Object<WireRequest> = serde_json::from_slice(bytes).ok()?;
        let (earlier, before) = request.earlier.selection()?;
        let (later, after) = request.later.selection()?;
        request.files.sort_unstable_by_key(|pair| pair.earlier);
        request.alignment.sort();
        if request.schema_version != 1
            || earlier == later
            || !before.precedes(after)
            || request.references_through.is_some_and(|cutoff| cutoff < 0)
            || !valid_pairs(&request.files)
            || !request.alignment.valid_pairs()
        {
            return None;
        }
        Some(Self {
            runs: [earlier, later],
            times: [before, after],
            references_through: request.references_through,
            files: request.files,
            alignment: request.alignment,
        })
    }

    pub fn runs(&self) -> &[RunId; 2] {
        &self.runs
    }

    pub fn references_through(&self) -> Option<i64> {
        self.references_through
    }

    pub fn compare(self, [earlier, later]: [CaptureLineage; 2]) -> Option<Comparison> {
        let through = earlier.references_through;
        if later.references_through != through
            || self
                .references_through
                .is_some_and(|requested| requested != through)
        {
            return None;
        }
        let comparison = Comparison {
            schema_version: 1,
            references_through: through,
            earlier: Endpoint::new(
                earlier,
                self.times[0],
                self.files.iter().map(|file| file.earlier),
            )?,
            later: Endpoint::new(
                later,
                self.times[1],
                self.files.iter().map(|file| file.later),
            )?,
            files: self.files,
            alignment: self.alignment,
        };
        comparison.valid().then_some(comparison)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    started_ns: i64,
    completed_ns: i64,
    #[serde(deserialize_with = "wire::record")]
    coverage: Coverage,
    #[serde(deserialize_with = "wire::record")]
    times: Times,
    #[serde(deserialize_with = "wire::records")]
    positions: Vec<Position>,
    #[serde(deserialize_with = "wire::record")]
    references: Batch,
}

impl Endpoint {
    fn new(
        capture: CaptureLineage,
        times: Times,
        wanted: impl Iterator<Item = u32>,
    ) -> Option<Self> {
        capture.graph().ok()?;
        let ordinals: BTreeSet<_> = wanted.collect();
        let positions = ordinals
            .iter()
            .map(|&ordinal| {
                Some(Position {
                    ordinal,
                    profile: capture.scan.profile_at(ordinal)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let receipt = capture.references_receipt.map(|sequence| ReferenceReceipt {
            sequence,
            declarations: capture.references,
        });
        Some(Self {
            started_ns: capture.scan.started_ns(),
            completed_ns: capture.scan.completed_ns(),
            coverage: capture.scan.summary().clone(),
            times,
            positions,
            references: Batch::for_positions(receipt, &ordinals),
        })
    }

    fn valid(&self, ordinals: BTreeSet<u32>, through: i64) -> bool {
        if !self.coverage.valid() {
            return false;
        }
        let unprofiled = self
            .positions
            .iter()
            .filter(|file| file.profile == Profile::UnprofiledFile)
            .count() as u64;
        let total_unprofiled = self.coverage.unprofiled_candidates.unwrap_or(0);
        unprofiled <= total_unprofiled
            && self.positions.len() as u64 - unprofiled
                <= self.coverage.unique_candidates - total_unprofiled
            && self.coverage.unique_candidates <= MAX_PROFILES as u64
            && (0..=self.completed_ns).contains(&self.started_ns)
            && self.completed_ns <= self.times.effective_ns
            && self.completed_ns <= self.times.known_ns
            && self
                .positions
                .iter()
                .map(|file| file.ordinal)
                .eq(ordinals.iter().copied())
            && self.positions.iter().all(|file| {
                u64::from(file.ordinal) < self.coverage.unique_candidates
                    && file
                        .profile
                        .available_in(self.coverage.profile_registry_version)
            })
            && self.references.valid_at(
                self.completed_ns,
                self.coverage.unique_candidates as u32,
                &ordinals,
                through,
            )
    }

    fn source(&self) -> Source<'_> {
        Source {
            completed_at: reference_date(self.completed_ns),
            effective_at: reference_date(self.times.effective_ns),
            known_at: reference_date(self.times.known_ns),
            coverage: &self.coverage,
            references: self.references.summary,
        }
    }

    fn position(&self, ordinal: u32) -> Option<Position> {
        let index = self
            .positions
            .binary_search_by_key(&ordinal, |item| item.ordinal)
            .ok()?;
        self.positions.get(index).copied()
    }

    fn known<'a>(&'a self, references: &'a [Declaration]) -> impl Iterator<Item = &'a Declaration> {
        references
            .iter()
            .filter(|item| item.observed_ns() <= self.times.known_ns)
    }

    fn known_workloads(&self) -> BTreeSet<u16> {
        self.known(self.references.declarations())
            .map(Declaration::workload)
            .collect()
    }

    fn evidence<'a>(&self, reference: Option<&'a Declaration>) -> Evidence<'a> {
        let state = match reference {
            Some(item) if item.active_at(self.times.effective_ns) => State::Active,
            Some(item) if item.starts_after(self.times.effective_ns) => State::NotYetEffective,
            Some(_) => State::Ended,
            None => State::NoKnownDeclaration,
        };
        Evidence {
            state,
            declaration: reference,
        }
    }

    fn append_graph(&self, graph: &mut Graph, prefix: &str) -> Option<()> {
        let source_id = format!("{prefix}source.scan");
        let completed = reference_date(self.completed_ns);
        graph.nodes.push(Node::Source {
            id: source_id.clone(),
            source_type: SourceType::Filesystem,
            domain_id: DOMAIN.into(),
        });
        graph.scan_runs.push(ScanRun {
            id: format!("{prefix}run.scan"),
            source_id,
            started_at: reference_date(self.started_ns),
            completed_at: Some(completed.clone()),
            coverage: graph::Coverage::Partial,
        });
        for file in &self.positions {
            append_filename_occurrence(
                graph,
                prefix,
                file.ordinal,
                file.profile,
                self.coverage.profile_registry_version,
                &completed,
            );
        }
        let declarations: Vec<_> = self
            .known(self.references.declarations())
            .filter(|item| item.active_at(self.times.effective_ns))
            .cloned()
            .collect();
        if !declarations.is_empty() {
            append_scoped_references(
                graph,
                &declarations,
                self.completed_ns,
                self.coverage.unique_candidates as usize,
                prefix,
                |ordinal| {
                    (
                        format!("{prefix}occ.{ordinal:05}"),
                        format!("{prefix}obs.{ordinal:05}"),
                    )
                },
            )
            .ok()?;
        }
        Some(())
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    references_through: i64,
    #[serde(deserialize_with = "wire::record")]
    earlier: Endpoint,
    #[serde(deserialize_with = "wire::record")]
    later: Endpoint,
    #[serde(deserialize_with = "wire::records")]
    files: Vec<FilePair>,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

#[derive(Serialize)]
pub struct Source<'a> {
    pub completed_at: String,
    pub effective_at: String,
    pub known_at: String,
    pub coverage: &'a Coverage,
    pub references: ReferenceSummary,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Active,
    NotYetEffective,
    Ended,
    NoKnownDeclaration,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::NotYetEffective => "Not yet effective",
            Self::Ended => "Ended",
            Self::NoKnownDeclaration => "No known declaration",
        }
    }
}

#[derive(Serialize)]
pub struct Evidence<'a> {
    pub state: State,
    pub declaration: Option<&'a Declaration>,
}

#[derive(Serialize)]
pub struct PairedWorkload<'a> {
    pub earlier_workload: u16,
    pub later_workload: u16,
    pub earlier: Evidence<'a>,
    pub later: Evidence<'a>,
}

#[derive(Serialize)]
pub struct FileComparison<'a> {
    pub earlier: Position,
    pub later: Position,
    pub paired: Vec<PairedWorkload<'a>>,
    pub unpaired_earlier: Vec<Evidence<'a>>,
    pub unpaired_later: Vec<Evidence<'a>>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub references_through: i64,
    pub earlier: Source<'a>,
    pub later: Source<'a>,
    pub files: Vec<FileComparison<'a>>,
    pub confidence: Confidence,
}

impl Comparison {
    pub fn references_through(&self) -> i64 {
        self.references_through
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.valid().then_some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn valid(&self) -> bool {
        let earlier_receipt = self.earlier.references.summary.receipt;
        self.schema_version == 1
            && self.references_through >= 0
            && self.earlier.completed_ns < self.later.completed_ns
            && self.earlier.times.precedes(self.later.times)
            && (earlier_receipt.is_none()
                || earlier_receipt != self.later.references.summary.receipt)
            && valid_pairs(&self.files)
            && self.earlier.valid(
                self.files.iter().map(|file| file.earlier).collect(),
                self.references_through,
            )
            && self.later.valid(
                self.files.iter().map(|file| file.later).collect(),
                self.references_through,
            )
            && self.alignment.valid(
                &self.earlier.known_workloads(),
                self.later.known_workloads(),
            )
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if !self.valid() {
            return None;
        }
        let aligned_earlier: BTreeSet<_> = self
            .alignment
            .workloads
            .iter()
            .map(|pair| pair.earlier)
            .collect();
        let aligned_later: BTreeSet<_> = self
            .alignment
            .workloads
            .iter()
            .map(|pair| pair.later)
            .collect();
        let files = self
            .files
            .iter()
            .map(|file| {
                let earlier = self.earlier.references.for_ordinal(file.earlier);
                let later = self.later.references.for_ordinal(file.later);
                let paired = self
                    .alignment
                    .workloads
                    .iter()
                    .filter_map(|pair| {
                        let before = self
                            .earlier
                            .known(earlier)
                            .find(|item| item.workload() == pair.earlier);
                        let after = self
                            .later
                            .known(later)
                            .find(|item| item.workload() == pair.later);
                        (before.is_some() || after.is_some()).then(|| PairedWorkload {
                            earlier_workload: pair.earlier,
                            later_workload: pair.later,
                            earlier: self.earlier.evidence(before),
                            later: self.later.evidence(after),
                        })
                    })
                    .collect();
                Some(FileComparison {
                    earlier: self.earlier.position(file.earlier)?,
                    later: self.later.position(file.later)?,
                    paired,
                    unpaired_earlier: self
                        .earlier
                        .known(earlier)
                        .filter(|item| !aligned_earlier.contains(&item.workload()))
                        .map(|item| self.earlier.evidence(Some(item)))
                        .collect(),
                    unpaired_later: self
                        .later
                        .known(later)
                        .filter(|item| !aligned_later.contains(&item.workload()))
                        .map(|item| self.later.evidence(Some(item)))
                        .collect(),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Report {
            references_through: self.references_through,
            earlier: self.earlier.source(),
            later: self.later.source(),
            files,
            confidence: Confidence::Declared,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        if !self.valid() {
            return None;
        }
        let mut graph = Graph {
            schema_version: 1,
            nodes: Vec::new(),
            scan_runs: Vec::new(),
            observations: Vec::new(),
            relationships: Vec::new(),
        };
        self.earlier.append_graph(&mut graph, "earlier.")?;
        self.later.append_graph(&mut graph, "later.")?;
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

pub trait Reader {
    type Error;
    fn compare_capture_lineage(
        &mut self,
        request: Request,
    ) -> Result<Option<Comparison>, Self::Error>;
}
