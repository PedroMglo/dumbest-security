//! Potential workload impact through declared references to recorded public-key files.
pub mod comparison;
pub mod transfer;

use super::{
    Encoding, InventoryEntry, OpenPgpSnapshot, RecordedOpenPgpFile, RecordedOpenPgpInventory,
    MAX_SNAPSHOT_BYTES,
};
use crate::{
    file_objects::history::Capture,
    graph::{timestamp, ValidatedGraph},
    scan_lineage::{
        reference_date,
        reference_page::{Batch, EffectiveReferences, ReferenceSummary},
        Declaration, ReferenceReceipt, MAX_REFERENCE_BYTES,
    },
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = MAX_SNAPSHOT_BYTES + MAX_REFERENCE_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    inventory: OpenPgpSnapshot,
    effective_ns: i64,
    known_ns: i64,
    references_through: i64,
    #[serde(deserialize_with = "wire::record")]
    references: Batch,
}

#[derive(Serialize)]
pub struct FileReview<'a> {
    #[serde(flatten)]
    pub file: RecordedOpenPgpFile,
    pub declarations: EffectiveReferences<'a>,
    pub declared_after_known_at: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: Capture,
    pub observed_at: String,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub files: Vec<FileReview<'a>>,
    pub potential_workloads_by_key: BTreeMap<String, BTreeSet<u16>>,
    pub key_usage_unverified: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Focus<'a> {
    AllFiles,
    Key(&'a str),
    Workload(u16),
}

#[derive(Serialize)]
pub struct FileEvidence<'a> {
    pub ordinal: u32,
    pub encoding: Encoding,
    pub entries: Vec<&'a InventoryEntry>,
    pub declarations: Vec<&'a Declaration>,
}

impl Report<'_> {
    pub fn active_workloads(&self) -> BTreeSet<u16> {
        self.files
            .iter()
            .flat_map(|file| file.declarations.active.iter().map(|item| item.workload()))
            .collect()
    }

    /// Return exact selected packet positions and the active file declarations supporting the query.
    pub fn evidence(&self, focus: Focus<'_>) -> Option<Vec<FileEvidence<'_>>> {
        let files = self
            .files
            .iter()
            .filter_map(|file| {
                let entries = file
                    .file
                    .inventory
                    .entries
                    .iter()
                    .filter(|entry| match focus {
                        Focus::Key(key) => entry.asset == key,
                        _ => true,
                    })
                    .collect::<Vec<_>>();
                let declarations = file
                    .declarations
                    .active
                    .iter()
                    .copied()
                    .filter(|item| match focus {
                        Focus::Workload(workload) => item.workload() == workload,
                        _ => true,
                    })
                    .collect::<Vec<_>>();
                match focus {
                    Focus::Key(_) if entries.is_empty() => None,
                    Focus::Workload(_) if declarations.is_empty() => None,
                    _ => Some(FileEvidence {
                        ordinal: file.file.ordinal,
                        encoding: file.file.inventory.encoding,
                        entries,
                        declarations,
                    }),
                }
            })
            .collect::<Vec<_>>();
        (!files.is_empty()).then_some(files)
    }
}

impl Review {
    pub fn new(
        inventory: OpenPgpSnapshot,
        effective_at: Option<&str>,
        known_at: Option<&str>,
        references_through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let recorded = inventory.recorded_inventory()?;
        let review = Self {
            schema_version: 1,
            inventory,
            effective_ns: nanos(effective_at.unwrap_or(&recorded.observed_at))?,
            known_ns: nanos(known_at.unwrap_or(&recorded.observed_at))?,
            references_through,
            references: Batch::for_positions(receipt, &positions(&recorded)),
        };
        review.validate(&recorded)?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.checked_inventory()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_inventory()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn validate(&self, inventory: &RecordedOpenPgpInventory) -> Option<()> {
        (self.schema_version == 1
            && self.effective_ns >= 0
            && self.known_ns >= nanos(&inventory.observed_at)?
            && self.references_through >= 0
            && self.inventory.encode().is_some()
            && self.references.valid(
                &inventory.capture,
                &positions(inventory),
                self.references_through,
            ))
        .then_some(())
    }

    fn checked_inventory(&self) -> Option<RecordedOpenPgpInventory> {
        let inventory = self.inventory.recorded_inventory()?;
        self.validate(&inventory)?;
        Some(inventory)
    }

    /// Packet identity and verified binding evidence from the original observation.
    pub fn key_graph(&self) -> Option<ValidatedGraph> {
        self.checked_inventory()?;
        self.inventory.graph()
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let inventory = self.checked_inventory()?;
        let mut potential_workloads_by_key = BTreeMap::new();
        let mut files = Vec::new();
        for file in inventory.files {
            let declarations = self.references.for_ordinal(file.ordinal);
            let declared_after_known_at = declarations
                .iter()
                .filter(|item| item.observed_ns() > self.known_ns)
                .count();
            let declarations =
                EffectiveReferences::at(declarations, self.effective_ns, self.known_ns);
            for entry in &file.inventory.entries {
                let workloads: &mut BTreeSet<_> = potential_workloads_by_key
                    .entry(entry.asset.clone())
                    .or_default();
                workloads.extend(declarations.active.iter().map(|item| item.workload()));
            }
            files.push(FileReview {
                file,
                declarations,
                declared_after_known_at,
            });
        }
        Some(Report {
            capture: inventory.capture,
            observed_at: inventory.observed_at,
            effective_at: reference_date(self.effective_ns),
            known_at: reference_date(self.known_ns),
            references_through: self.references_through,
            reference_coverage: self.references.summary,
            files,
            potential_workloads_by_key,
            key_usage_unverified: true,
        })
    }
}

fn positions(inventory: &RecordedOpenPgpInventory) -> BTreeSet<u32> {
    inventory.files.iter().map(|file| file.ordinal).collect()
}

fn nanos(value: &str) -> Option<i64> {
    let ns = timestamp(value).ok()?.timestamp_nanos_opt()?;
    (ns >= 0).then_some(ns)
}
