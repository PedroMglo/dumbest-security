//! Declared workload references to files in one recorded SSH inventory.
pub mod transfer;

use super::{InputKind, InventoryEntry, RecordedSshSources, SshSnapshot, MAX_SNAPSHOT_BYTES};
use crate::{
    file_objects::history::Capture,
    graph::ValidatedGraph,
    scan_lineage::{
        reference_date,
        reference_page::{timestamp_ns, Batch, EffectiveReferences, ReferenceSummary},
        ReferenceReceipt, MAX_REFERENCE_BYTES,
    },
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::scan_lineage::reference_page::{ReviewRequest, MAX_REVIEW_REQUEST_BYTES};
pub const MAX_BYTES: usize = MAX_SNAPSHOT_BYTES + MAX_REFERENCE_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    inventory: SshSnapshot,
    effective_ns: i64,
    known_ns: i64,
    references_through: i64,
    #[serde(deserialize_with = "wire::record")]
    references: Batch,
}

#[derive(Serialize)]
pub struct FileReview<'a> {
    pub ordinal: u32,
    pub entries: Vec<InventoryEntry>,
    pub declarations: EffectiveReferences<'a>,
    pub declared_after_known_at: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub input_kind: InputKind,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub files: Vec<FileReview<'a>>,
    pub potential_workloads_by_key: BTreeMap<String, BTreeSet<u16>>,
    pub key_usage_unverified: bool,
}

impl Review {
    pub fn new(
        inventory: SshSnapshot,
        request: &ReviewRequest,
        references_through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let observed_at = inventory.observed_at();
        let effective_ns = timestamp_ns(request.effective_at.as_deref().unwrap_or(observed_at))?;
        let known_ns = timestamp_ns(request.known_at.as_deref().unwrap_or(observed_at))?;
        let positions = positions(inventory.recorded_sources()?);
        let review = Self {
            schema_version: 1,
            inventory,
            effective_ns,
            known_ns,
            references_through,
            references: Batch::for_positions(receipt, &positions),
        };
        review.checked_sources()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.checked_sources()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_sources()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn checked_sources(&self) -> Option<&RecordedSshSources> {
        let sources = self.inventory.recorded_sources()?;
        (self.schema_version == 1
            && self.effective_ns >= timestamp_ns(&sources.capture.completed_at)?
            && self.known_ns >= timestamp_ns(self.inventory.observed_at())?
            && self.references_through >= 0
            && self.inventory.encode().is_some()
            && self.references.valid(
                &sources.capture,
                &positions(sources),
                self.references_through,
            ))
        .then_some(sources)
    }

    pub fn key_graph(&self) -> Option<ValidatedGraph> {
        self.checked_sources()?;
        self.inventory.graph()
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let sources = self.checked_sources()?;
        let mut entries = self.inventory.inventory_entries()?.into_iter();
        let mut potential_workloads_by_key: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        let mut files = Vec::with_capacity(sources.files.len());
        for file in &sources.files {
            let entries: Vec<_> = entries.by_ref().take(file.lines.len()).collect();
            let declarations = self.references.for_ordinal(file.ordinal);
            let declared_after_known_at = declarations
                .iter()
                .filter(|item| item.observed_ns() > self.known_ns)
                .count();
            let declarations =
                EffectiveReferences::at(declarations, self.effective_ns, self.known_ns);
            for entry in &entries {
                potential_workloads_by_key
                    .entry(entry.asset.clone())
                    .or_default()
                    .extend(declarations.active.iter().map(|item| item.workload()));
            }
            files.push(FileReview {
                ordinal: file.ordinal,
                entries,
                declarations,
                declared_after_known_at,
            });
        }
        Some(Report {
            capture: &sources.capture,
            input_kind: self.inventory.input_kind(),
            observed_at: self.inventory.observed_at(),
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

fn positions(sources: &RecordedSshSources) -> BTreeSet<u32> {
    sources.files.iter().map(|file| file.ordinal).collect()
}
