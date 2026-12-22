//! Review recorded key packets at explicitly aligned workload file references.
pub mod storage;

use super::{OpenPgpSnapshot, RecordedOpenPgpInventory, Review, MAX_SNAPSHOT_BYTES};
use crate::{
    graph::ValidatedGraph,
    openpgp::RecordedOpenPgpPair,
    scan_lineage::{
        reference_date, reference_page::ReferenceSummary,
        workload_alignment::MAX_BYTES as MAX_ALIGNMENT_BYTES, Declaration,
    },
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::scan_lineage::workload_alignment::{Alignment, WorkloadPair};

pub const MAX_BYTES: usize = MAX_SNAPSHOT_BYTES + 2 * super::MAX_BYTES + MAX_ALIGNMENT_BYTES + 128;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    key_packets: OpenPgpSnapshot,
    #[serde(deserialize_with = "wire::record")]
    earlier: Review,
    #[serde(deserialize_with = "wire::record")]
    later: Review,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Compared,
    Inconclusive,
    UnpairedEarlier,
    UnpairedLater,
}

#[derive(Default, Serialize)]
pub struct WorkloadEvidence<'a> {
    pub workload: u16,
    pub active_files: Vec<&'a Declaration>,
    pub keys: BTreeSet<String>,
    pub files_with_skipped_deleted_records: Vec<u32>,
    pub not_yet_effective: usize,
    pub ended: usize,
}

#[derive(Serialize)]
pub struct Differences {
    pub earlier_only: Vec<String>,
    pub later_only: Vec<String>,
}

#[derive(Serialize)]
pub struct WorkloadChange<'a> {
    pub outcome: Outcome,
    pub earlier: Option<WorkloadEvidence<'a>>,
    pub later: Option<WorkloadEvidence<'a>>,
    pub shared_keys: Vec<String>,
    pub differences: Option<Differences>,
}

#[derive(Serialize)]
pub struct Endpoint {
    pub inventory: RecordedOpenPgpInventory,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub unselected_declarations: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub compared_at: String,
    pub earlier: Endpoint,
    pub later: Endpoint,
    pub workloads: Vec<WorkloadChange<'a>>,
    pub absence_is_not_proof: bool,
}

impl Comparison {
    pub fn new(
        key_packets: OpenPgpSnapshot,
        earlier: Review,
        later: Review,
        mut alignment: Alignment,
    ) -> Option<Self> {
        alignment.sort();
        let comparison = Self {
            schema_version: 1,
            key_packets,
            earlier,
            later,
            alignment,
        };
        comparison.checked_pair()?;
        Some(comparison)
    }

    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let mut lines = bytes.splitn(4, |&byte| byte == b'\n');
        let key_packets = OpenPgpSnapshot::decode(lines.next()?)?;
        let earlier = Review::decode(lines.next()?)?;
        let later = Review::decode(lines.next()?)?;
        let alignment = lines.next()?;
        if alignment.len() > MAX_ALIGNMENT_BYTES {
            return None;
        }
        let Object(alignment): Object<Alignment> = serde_json::from_slice(alignment).ok()?;
        Self::new(key_packets, earlier, later, alignment)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.checked_pair()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_pair()?;
        let bytes = serde_json::to_vec(self).ok()?;
        // Reserve room for the line ending added by pipe exporters.
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    fn checked_pair(&self) -> Option<RecordedOpenPgpPair> {
        if self.schema_version != 1
            || self.earlier.effective_ns > self.later.effective_ns
            || !self
                .key_packets
                .recorded_pair_matches([&self.earlier.inventory, &self.later.inventory])
        {
            return None;
        }
        self.key_packets.encode()?;
        let pair = self.key_packets.recorded_pair_inventory()?;
        self.earlier.validate(&pair.earlier)?;
        self.later.validate(&pair.later)?;
        self.alignment
            .valid(
                &known_workloads(&self.earlier, &pair.earlier),
                known_workloads(&self.later, &pair.later),
            )
            .then_some(pair)
    }

    /// Packet identity and capture-specific binding observations from the paired worker.
    pub fn key_graph(&self) -> Option<ValidatedGraph> {
        self.checked_pair()?;
        self.key_packets.graph()
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let pair = self.checked_pair()?;
        let mut earlier = collect_workloads(&self.earlier, &pair.earlier);
        let mut later = collect_workloads(&self.later, &pair.later);
        let mut workloads = Vec::new();
        for aligned in &self.alignment.workloads {
            workloads.push(workload_change(
                Some(earlier.remove(&aligned.earlier)?),
                Some(later.remove(&aligned.later)?),
            ));
        }
        workloads.extend(
            earlier
                .into_values()
                .map(|row| workload_change(Some(row), None)),
        );
        workloads.extend(
            later
                .into_values()
                .map(|row| workload_change(None, Some(row))),
        );
        Some(Report {
            compared_at: pair.compared_at,
            earlier: endpoint(&self.earlier, pair.earlier),
            later: endpoint(&self.later, pair.later),
            workloads,
            absence_is_not_proof: true,
        })
    }
}

fn endpoint(review: &Review, inventory: RecordedOpenPgpInventory) -> Endpoint {
    Endpoint {
        inventory,
        effective_at: reference_date(review.effective_ns),
        known_at: reference_date(review.known_ns),
        references_through: review.references_through,
        reference_coverage: review.references.summary,
        unselected_declarations: review.references.omitted(),
    }
}

fn known_declarations(review: &Review, ordinal: u32) -> impl Iterator<Item = &Declaration> {
    review
        .references
        .for_ordinal(ordinal)
        .iter()
        .filter(|item| item.observed_ns() <= review.known_ns)
}

fn known_workloads(review: &Review, inventory: &RecordedOpenPgpInventory) -> BTreeSet<u16> {
    inventory
        .files
        .iter()
        .flat_map(|file| known_declarations(review, file.ordinal))
        .map(Declaration::workload)
        .collect()
}

fn collect_workloads<'a>(
    review: &'a Review,
    inventory: &RecordedOpenPgpInventory,
) -> BTreeMap<u16, WorkloadEvidence<'a>> {
    let mut workloads = BTreeMap::new();
    for file in &inventory.files {
        let skipped = file
            .inventory
            .keybox_coverage()
            .is_some_and(|coverage| coverage.skipped_deleted_blobs > 0);
        for declaration in known_declarations(review, file.ordinal) {
            let workload = declaration.workload();
            let evidence = workloads
                .entry(workload)
                .or_insert_with(|| WorkloadEvidence {
                    workload,
                    ..Default::default()
                });
            if declaration.active_at(review.effective_ns) {
                evidence.active_files.push(declaration);
                evidence.keys.extend(
                    file.inventory
                        .entries
                        .iter()
                        .map(|entry| entry.asset.clone()),
                );
                if skipped {
                    evidence
                        .files_with_skipped_deleted_records
                        .push(file.ordinal);
                }
            } else if declaration.starts_after(review.effective_ns) {
                evidence.not_yet_effective += 1;
            } else {
                evidence.ended += 1;
            }
        }
    }
    workloads
}

fn workload_change<'a>(
    earlier: Option<WorkloadEvidence<'a>>,
    later: Option<WorkloadEvidence<'a>>,
) -> WorkloadChange<'a> {
    let mut shared_keys = Vec::new();
    let mut differences = None;
    let outcome = match (&earlier, &later) {
        (Some(a), Some(b)) => {
            shared_keys.extend(a.keys.intersection(&b.keys).cloned());
            if [a, b].into_iter().all(|side| {
                !side.active_files.is_empty() && side.files_with_skipped_deleted_records.is_empty()
            }) {
                differences = Some(Differences {
                    earlier_only: a.keys.difference(&b.keys).cloned().collect(),
                    later_only: b.keys.difference(&a.keys).cloned().collect(),
                });
                Outcome::Compared
            } else {
                Outcome::Inconclusive
            }
        }
        (Some(_), None) => Outcome::UnpairedEarlier,
        (None, _) => Outcome::UnpairedLater,
    };
    WorkloadChange {
        outcome,
        earlier,
        later,
        shared_keys,
        differences,
    }
}
