//! Compare declared use of recorded vault files alongside authenticated entry membership.
pub mod storage;

use super::{append_workload_references, FileRole, RecordedKeepassSource, Review, DOMAIN};
use crate::{
    graph::{self, ValidatedGraph, ValidationMode},
    keepass::{comparison::Membership, KeepassComparison, MAX_COMPARISON_BYTES},
    scan_lineage::{
        reference_date,
        reference_page::{timestamp_ns, ReferenceSummary},
        workload_alignment::MAX_BYTES as MAX_ALIGNMENT_BYTES,
        Declaration,
    },
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use crate::scan_lineage::workload_alignment::{Alignment, WorkloadPair};

pub const MAX_BYTES: usize =
    MAX_COMPARISON_BYTES + 2 * super::MAX_BYTES + MAX_ALIGNMENT_BYTES + 128;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    entries: KeepassComparison,
    #[serde(deserialize_with = "wire::record")]
    earlier: Review,
    #[serde(deserialize_with = "wire::record")]
    later: Review,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclarationState {
    Active,
    Ended,
    NotYetEffective,
    NoKnownDeclaration,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    ActiveInBoth,
    ActiveEarlierOnly,
    ActiveLaterOnly,
    InactiveInBoth,
    FileNotSelected,
    WorkloadUnpaired,
}

#[derive(Serialize)]
pub struct FileEvidence<'a> {
    pub ordinal: u32,
    pub state: DeclarationState,
    pub declaration: Option<&'a Declaration>,
}

#[derive(Serialize)]
pub struct FileChange<'a> {
    pub role: FileRole,
    pub earlier: Option<FileEvidence<'a>>,
    pub later: Option<FileEvidence<'a>>,
    pub change: Change,
}

#[derive(Serialize)]
pub struct WorkloadChange<'a> {
    pub earlier_workload: Option<u16>,
    pub later_workload: Option<u16>,
    pub files: Vec<FileChange<'a>>,
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub source: &'a RecordedKeepassSource,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub inventory_effective: bool,
    pub declarations_outside_selection: usize,
    pub declarations_after_known_at: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub entries: Membership<'a>,
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub workloads: Vec<WorkloadChange<'a>>,
    pub entry_usage_unverified: bool,
}

impl Comparison {
    pub fn new(
        entries: KeepassComparison,
        earlier: Review,
        later: Review,
        mut alignment: Alignment,
    ) -> Option<Self> {
        alignment.sort();
        let comparison = Self {
            schema_version: 1,
            entries,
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
        let entries = KeepassComparison::decode(lines.next()?)?;
        let earlier = Review::decode(lines.next()?)?;
        let later = Review::decode(lines.next()?)?;
        let alignment = lines.next()?;
        if alignment.len() > MAX_ALIGNMENT_BYTES {
            return None;
        }
        let Object(alignment): Object<Alignment> = serde_json::from_slice(alignment).ok()?;
        Self::new(entries, earlier, later, alignment)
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
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    fn checked_pair(&self) -> Option<[BTreeSet<u16>; 2]> {
        if self.schema_version != 1
            || self.earlier.effective_ns > self.later.effective_ns
            || !self
                .entries
                .matches_recorded_inventories([&self.earlier.inventory, &self.later.inventory])
        {
            return None;
        }
        let earlier = known_workloads(&self.earlier)?;
        let later = known_workloads(&self.later)?;
        if !self.alignment.valid_pairs()
            || !self
                .alignment
                .workloads
                .iter()
                .all(|pair| earlier.contains(&pair.earlier) && later.contains(&pair.later))
        {
            return None;
        }
        Some([earlier, later])
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let [mut earlier, mut later] = self.checked_pair()?;
        let mut workloads = Vec::new();
        for pair in &self.alignment.workloads {
            earlier.remove(&pair.earlier);
            later.remove(&pair.later);
            workloads.push(self.workload_change([Some(pair.earlier), Some(pair.later)]));
        }
        workloads.extend(
            earlier
                .into_iter()
                .map(|id| self.workload_change([Some(id), None])),
        );
        workloads.extend(
            later
                .into_iter()
                .map(|id| self.workload_change([None, Some(id)])),
        );
        Some(Report {
            entries: self.entries.membership()?,
            earlier: endpoint(&self.earlier)?,
            later: endpoint(&self.later)?,
            workloads,
            entry_usage_unverified: true,
        })
    }

    fn workload_change(&self, workloads: [Option<u16>; 2]) -> WorkloadChange<'_> {
        let [earlier_workload, later_workload] = workloads;
        let paired = workloads.iter().all(Option::is_some);
        let files = [FileRole::Vault, FileRole::KeyFile]
            .into_iter()
            .filter_map(|role| {
                let earlier =
                    earlier_workload.and_then(|id| file_evidence(&self.earlier, id, role));
                let later = later_workload.and_then(|id| file_evidence(&self.later, id, role));
                file_change(earlier, later, paired, role)
            })
            .collect();
        WorkloadChange {
            earlier_workload,
            later_workload,
            files,
        }
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        self.checked_pair()?;
        let mut graph = self.entries.project_graph();
        for (prefix, review) in [("earlier.", &self.earlier), ("later.", &self.later)] {
            let report = review.report()?;
            if !report.inventory_effective {
                graph
                    .relationships
                    .retain(|edge| !edge.id.starts_with(prefix));
            }
            append_workload_references(&mut graph, prefix, &report)?;
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

fn endpoint(review: &Review) -> Option<Endpoint<'_>> {
    let source = review.checked_source()?;
    let declarations_after_known_at = source
        .ordinals()
        .flat_map(|ordinal| review.references.for_ordinal(ordinal))
        .filter(|item| item.observed_ns() > review.known_ns)
        .count();
    Some(Endpoint {
        source,
        effective_at: reference_date(review.effective_ns),
        known_at: reference_date(review.known_ns),
        references_through: review.references_through,
        reference_coverage: review.references.summary,
        inventory_effective: review.effective_ns >= timestamp_ns(&review.inventory.observed_at)?,
        declarations_outside_selection: review.references.omitted(),
        declarations_after_known_at,
    })
}

fn known_workloads(review: &Review) -> Option<BTreeSet<u16>> {
    let source = review.checked_source()?;
    Some(
        source
            .ordinals()
            .flat_map(|ordinal| review.references.for_ordinal(ordinal))
            .filter(|item| item.observed_ns() <= review.known_ns)
            .map(Declaration::workload)
            .collect(),
    )
}

fn file_evidence(review: &Review, workload: u16, role: FileRole) -> Option<FileEvidence<'_>> {
    let source = review.inventory.recorded_source()?;
    let ordinal = match role {
        FileRole::Vault => source.vault_ordinal,
        FileRole::KeyFile => source.key_file_ordinal?,
    };
    let declaration = review
        .references
        .for_ordinal(ordinal)
        .iter()
        .find(|item| item.workload() == workload && item.observed_ns() <= review.known_ns);
    let state = match declaration {
        Some(item) if item.active_at(review.effective_ns) => DeclarationState::Active,
        Some(item) if item.starts_after(review.effective_ns) => DeclarationState::NotYetEffective,
        Some(_) => DeclarationState::Ended,
        None => DeclarationState::NoKnownDeclaration,
    };
    Some(FileEvidence {
        ordinal,
        state,
        declaration,
    })
}

fn file_change<'a>(
    earlier: Option<FileEvidence<'a>>,
    later: Option<FileEvidence<'a>>,
    paired: bool,
    role: FileRole,
) -> Option<FileChange<'a>> {
    let change = match (&earlier, &later) {
        (None, None) => return None,
        _ if !paired => Change::WorkloadUnpaired,
        (Some(a), Some(b)) => match (
            a.state == DeclarationState::Active,
            b.state == DeclarationState::Active,
        ) {
            (true, true) => Change::ActiveInBoth,
            (true, false) => Change::ActiveEarlierOnly,
            (false, true) => Change::ActiveLaterOnly,
            (false, false) => Change::InactiveInBoth,
        },
        _ => Change::FileNotSelected,
    };
    Some(FileChange {
        role,
        earlier,
        later,
        change,
    })
}
