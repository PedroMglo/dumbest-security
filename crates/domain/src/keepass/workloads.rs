//! Declared references to the recorded vault container and unlock file.
pub mod comparison;
pub mod transfer;

use super::{KeepassSnapshot, RecordedKeepassSource, DOMAIN, MAX_SNAPSHOT_BYTES};
use crate::{
    file_objects::history::Capture,
    graph::{self, Coverage, Method, Observation, ScanRun, ValidatedGraph, ValidationMode},
    scan_lineage::{
        append_scoped_references, reference_date,
        reference_page::{timestamp_ns, Batch, EffectiveReferences, ReferenceSummary},
        ReferenceReceipt, MAX_REFERENCE_BYTES,
    },
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use crate::scan_lineage::reference_page::{ReviewRequest, MAX_REVIEW_REQUEST_BYTES};
pub const MAX_BYTES: usize = MAX_SNAPSHOT_BYTES + MAX_REFERENCE_BYTES + 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    Vault,
    KeyFile,
}

impl FileRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vault => "Vault container",
            Self::KeyFile => "Key file",
        }
    }

    pub fn node_id(self) -> &'static str {
        match self {
            Self::Vault => "file.vault",
            Self::KeyFile => "file.key",
        }
    }

    pub(super) fn recorded_rule(self) -> &'static str {
        match self {
            Self::Vault => "kdbx.recorded-container.v1",
            Self::KeyFile => "kdbx.recorded-key-file.v1",
        }
    }

    fn capture_evidence(self) -> &'static str {
        match self {
            Self::Vault => "observation.capture.vault",
            Self::KeyFile => "observation.capture.key",
        }
    }
}

impl RecordedKeepassSource {
    pub(super) fn files(&self) -> impl Iterator<Item = (FileRole, u32)> + '_ {
        std::iter::once((FileRole::Vault, self.vault_ordinal)).chain(
            self.key_file_ordinal
                .map(|ordinal| (FileRole::KeyFile, ordinal)),
        )
    }

    pub fn ordinals(&self) -> impl Iterator<Item = u32> + '_ {
        self.files().map(|(_, ordinal)| ordinal)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    inventory: KeepassSnapshot,
    effective_ns: i64,
    known_ns: i64,
    references_through: i64,
    #[serde(deserialize_with = "wire::record")]
    references: Batch,
}

#[derive(Serialize)]
pub struct FileReview<'a> {
    pub role: FileRole,
    pub ordinal: u32,
    pub declarations: EffectiveReferences<'a>,
    pub declared_after_known_at: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub files: Vec<FileReview<'a>>,
    pub inventory_effective: bool,
    pub entry_usage_unverified: bool,
}

impl Review {
    pub fn new(
        inventory: KeepassSnapshot,
        request: &ReviewRequest,
        references_through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let at = &inventory.observed_at;
        let effective_ns = timestamp_ns(request.effective_at.as_deref().unwrap_or(at))?;
        let known_ns = timestamp_ns(request.known_at.as_deref().unwrap_or(at))?;
        let positions = inventory.recorded_source()?.ordinals().collect();
        let review = Self {
            schema_version: 1,
            inventory,
            effective_ns,
            known_ns,
            references_through,
            references: Batch::for_positions(receipt, &positions),
        };
        review.checked_source()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.checked_source()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_source()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn checked_source(&self) -> Option<&RecordedKeepassSource> {
        self.inventory.validate()?;
        let source = self.inventory.recorded_source()?;
        (self.schema_version == 1
            && self.effective_ns >= timestamp_ns(&source.capture.completed_at)?
            && self.known_ns >= timestamp_ns(&self.inventory.observed_at)?
            && self.references_through >= 0
            && self.references.valid(
                &source.capture,
                &source.ordinals().collect::<BTreeSet<_>>(),
                self.references_through,
            ))
        .then_some(source)
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let source = self.checked_source()?;
        let files = source
            .files()
            .map(|(role, ordinal)| {
                let declarations = self.references.for_ordinal(ordinal);
                FileReview {
                    role,
                    ordinal,
                    declarations: EffectiveReferences::at(
                        declarations,
                        self.effective_ns,
                        self.known_ns,
                    ),
                    declared_after_known_at: declarations
                        .iter()
                        .filter(|item| item.observed_ns() > self.known_ns)
                        .count(),
                }
            })
            .collect();
        Some(Report {
            capture: &source.capture,
            observed_at: &self.inventory.observed_at,
            effective_at: reference_date(self.effective_ns),
            known_at: reference_date(self.known_ns),
            references_through: self.references_through,
            reference_coverage: self.references.summary,
            files,
            inventory_effective: self.effective_ns >= timestamp_ns(&self.inventory.observed_at)?,
            entry_usage_unverified: true,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let report = self.report()?;
        let mut graph = self.inventory.capture_graph("");
        if !report.inventory_effective {
            graph.relationships.clear();
        }
        append_workload_references(&mut graph, "", &report)?;
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

fn append_workload_references(
    graph: &mut graph::Graph,
    prefix: &str,
    report: &Report<'_>,
) -> Option<()> {
    let active = report
        .files
        .iter()
        .flat_map(|file| &file.declarations.active)
        .map(|&record| record.clone())
        .collect::<Vec<_>>();
    if active.is_empty() {
        return Some(());
    }
    let run = format!("{prefix}run.keepass-capture");
    let completed = &report.capture.completed_at;
    graph.scan_runs.push(ScanRun {
        id: run.clone(),
        source_id: format!("{prefix}source.files"),
        started_at: completed.clone(),
        completed_at: Some(completed.clone()),
        coverage: Coverage::Partial,
    });
    for file in &report.files {
        graph.observations.push(Observation {
            id: format!("{prefix}{}", file.role.capture_evidence()),
            scan_run_id: run.clone(),
            observed_at: completed.clone(),
            subject_id: format!("{prefix}{}", file.role.node_id()),
            method: Method::Metadata,
            rule_id: "synthetic.keepass-capture-position.v1".into(),
        });
    }
    let vault = report.files.first()?.ordinal;
    append_scoped_references(
        graph,
        &active,
        timestamp_ns(completed)?,
        report.capture.candidates as usize,
        prefix,
        |ordinal| {
            let role = if u32::from(ordinal) == vault {
                FileRole::Vault
            } else {
                FileRole::KeyFile
            };
            (
                format!("{prefix}{}", role.node_id()),
                format!("{prefix}{}", role.capture_evidence()),
            )
        },
    )
    .ok()
}
