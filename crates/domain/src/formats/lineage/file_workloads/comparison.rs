//! Comparison of two recorded selections at explicit journal and date cutoffs.
pub(in crate::formats::lineage) mod storage;

use super::{Dates, Review};
use crate::{
    formats::lineage::{paired_references::pair_graphs, FileReference},
    graph::ValidatedGraph,
    scan_lineage::{
        reference_page::timestamp_ns, workload_alignment::MAX_BYTES as MAX_ALIGNMENT_BYTES,
        Declaration,
    },
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::scan_lineage::workload_alignment::{Alignment, WorkloadPair};

pub const MAX_BYTES: usize = 2 * super::MAX_BYTES + MAX_ALIGNMENT_BYTES + 128;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison<const VERSION: u8> {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    pub(in crate::formats::lineage) earlier: Review<VERSION>,
    #[serde(deserialize_with = "wire::record")]
    pub(in crate::formats::lineage) later: Review<VERSION>,
    #[serde(deserialize_with = "wire::record")]
    pub(in crate::formats::lineage) alignment: Alignment,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclarationState {
    Active,
    Ended,
    NotYetEffective,
    NoKnownDeclaration,
}

#[derive(Clone, Copy, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FileEvidence<'a> {
    Selected {
        sample: u16,
        ordinal: u32,
        state: DeclarationState,
        declaration: Option<&'a Declaration>,
    },
    Unselected {},
    Deferred {},
    Empty {},
    NoSetting {},
}

impl FileEvidence<'_> {
    pub fn active(self) -> bool {
        matches!(
            self,
            Self::Selected {
                state: DeclarationState::Active,
                ..
            }
        )
    }

    fn has_declaration(self) -> bool {
        matches!(
            self,
            Self::Selected {
                declaration: Some(_),
                ..
            }
        )
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    ActiveInBoth,
    ActiveEarlierOnly,
    ActiveLaterOnly,
    InactiveInBoth,
    FileNotSelected,
    SettingObservedLater,
    WorkloadUnpaired,
}

impl Change {
    pub(in crate::formats::lineage) fn activity(earlier: bool, later: bool) -> Self {
        match (earlier, later) {
            (true, true) => Self::ActiveInBoth,
            (true, false) => Self::ActiveEarlierOnly,
            (false, true) => Self::ActiveLaterOnly,
            (false, false) => Self::InactiveInBoth,
        }
    }
}

#[derive(Serialize)]
pub struct FileChange<'a, Role> {
    pub role: Role,
    pub earlier: Option<FileEvidence<'a>>,
    pub later: Option<FileEvidence<'a>>,
    pub change: Change,
}

#[derive(Serialize)]
pub struct WorkloadChange<'a, Role> {
    pub earlier_workload: Option<u16>,
    pub later_workload: Option<u16>,
    pub files: Vec<FileChange<'a, Role>>,
}

pub(in crate::formats::lineage) struct ReviewEndpoint<'a> {
    pub dates: Dates<'a>,
    pub declarations_outside_selection: usize,
    pub declarations_after_known_at: usize,
}

pub(in crate::formats::lineage) struct Projection<'a, Role> {
    pub endpoints: [ReviewEndpoint<'a>; 2],
    pub workloads: Vec<WorkloadChange<'a, Role>>,
}

struct Indexed<'a> {
    endpoint: ReviewEndpoint<'a>,
    effective_ns: i64,
    positions: &'a [u32],
    known: BTreeMap<u16, BTreeMap<u16, &'a Declaration>>,
}

impl<const VERSION: u8> Comparison<VERSION> {
    pub fn new(
        earlier: Review<VERSION>,
        later: Review<VERSION>,
        mut alignment: Alignment,
    ) -> Option<Self> {
        alignment.sort();
        let comparison = Self {
            schema_version: 1,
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
        let mut lines = bytes.splitn(3, |&byte| byte == b'\n');
        let earlier = Review::decode(lines.next()?)?;
        let later = Review::decode(lines.next()?)?;
        let alignment = lines.next()?;
        if alignment.len() > MAX_ALIGNMENT_BYTES {
            return None;
        }
        let Object(alignment) = serde_json::from_slice(alignment).ok()?;
        Self::new(earlier, later, alignment)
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

    fn checked_pair(&self) -> Option<[Indexed<'_>; 2]> {
        let [earlier, later] = [Indexed::new(&self.earlier)?, Indexed::new(&self.later)?];
        let (earlier_effective, earlier_known) = self.earlier.review_dates_ns();
        let (later_effective, later_known) = self.later.review_dates_ns();
        if self.schema_version != 1
            || timestamp_ns(&earlier.endpoint.dates.capture.completed_at)?
                >= timestamp_ns(&later.endpoint.dates.capture.completed_at)?
            || earlier_effective > later_effective
            || earlier_known > later_known
            || !self.alignment.valid_pairs()
            || !self.alignment.workloads.iter().all(|pair| {
                earlier.known.contains_key(&pair.earlier) && later.known.contains_key(&pair.later)
            })
        {
            return None;
        }
        Some([earlier, later])
    }

    pub(in crate::formats::lineage) fn project<Role: Copy + Ord>(
        &self,
        roles_by_endpoint: [BTreeMap<Role, FileReference>; 2],
        configuration: Role,
    ) -> Option<Projection<'_, Role>> {
        let [earlier, later] = self.checked_pair()?;
        let pair = [&earlier, &later];
        let roles = roles_by_endpoint
            .iter()
            .flat_map(|roles| roles.keys().copied())
            .collect();
        let mut left: BTreeSet<_> = earlier.known.keys().copied().collect();
        let mut right: BTreeSet<_> = later.known.keys().copied().collect();
        let mut workloads = Vec::new();
        for aligned in &self.alignment.workloads {
            left.remove(&aligned.earlier);
            right.remove(&aligned.later);
            workloads.push(workload_change(
                pair,
                &roles,
                &roles_by_endpoint,
                configuration,
                [Some(aligned.earlier), Some(aligned.later)],
            ));
        }
        workloads.extend(left.into_iter().map(|id| {
            workload_change(
                pair,
                &roles,
                &roles_by_endpoint,
                configuration,
                [Some(id), None],
            )
        }));
        workloads.extend(right.into_iter().map(|id| {
            workload_change(
                pair,
                &roles,
                &roles_by_endpoint,
                configuration,
                [None, Some(id)],
            )
        }));
        Some(Projection {
            endpoints: [earlier.endpoint, later.endpoint],
            workloads,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        self.checked_pair()?;
        pair_graphs(self.earlier.graph()?, self.later.graph()?)
    }
}

impl<'a> Indexed<'a> {
    fn new<const VERSION: u8>(review: &'a Review<VERSION>) -> Option<Self> {
        let (dates, files) = review.file_report(|_| Some(()))?;
        let positions = &review.lineage().recorded_sources()?.ordinals;
        let mut known = BTreeMap::<_, BTreeMap<_, _>>::new();
        let mut included = 0;
        let mut learned_later = 0;
        for file in &files {
            learned_later += file.declared_after_known_at;
            for declaration in review.known_declarations(file.ordinal) {
                known
                    .entry(declaration.workload())
                    .or_default()
                    .insert(file.sample, declaration);
                included += 1;
            }
        }
        Some(Self {
            endpoint: ReviewEndpoint {
                declarations_outside_selection: dates
                    .reference_coverage
                    .declared
                    .checked_sub(included + learned_later)?,
                declarations_after_known_at: learned_later,
                dates,
            },
            effective_ns: review.review_dates_ns().0,
            positions,
            known,
        })
    }

    fn evidence(&self, workload: u16, reference: Option<FileReference>) -> FileEvidence<'a> {
        match reference {
            Some(FileReference::Selected { occurrence: sample }) => {
                let ordinal = self.positions[usize::from(sample)];
                let declaration = self
                    .known
                    .get(&workload)
                    .and_then(|files| files.get(&sample))
                    .copied();
                let state = match declaration {
                    Some(item) if item.active_at(self.effective_ns) => DeclarationState::Active,
                    Some(item) if item.starts_after(self.effective_ns) => {
                        DeclarationState::NotYetEffective
                    }
                    Some(_) => DeclarationState::Ended,
                    None => DeclarationState::NoKnownDeclaration,
                };
                FileEvidence::Selected {
                    sample,
                    ordinal,
                    state,
                    declaration,
                }
            }
            Some(FileReference::Unselected {}) => FileEvidence::Unselected {},
            Some(FileReference::Deferred {}) => FileEvidence::Deferred {},
            Some(FileReference::Empty {}) => FileEvidence::Empty {},
            None => FileEvidence::NoSetting {},
        }
    }
}

fn workload_change<'a, Role: Copy + Ord>(
    [a, b]: [&Indexed<'a>; 2],
    roles: &BTreeSet<Role>,
    roles_by_endpoint: &[BTreeMap<Role, FileReference>; 2],
    configuration: Role,
    [earlier_workload, later_workload]: [Option<u16>; 2],
) -> WorkloadChange<'a, Role> {
    let files = roles
        .iter()
        .filter_map(|&role| {
            let earlier =
                earlier_workload.map(|id| a.evidence(id, roles_by_endpoint[0].get(&role).copied()));
            let later =
                later_workload.map(|id| b.evidence(id, roles_by_endpoint[1].get(&role).copied()));
            if !(earlier.is_some_and(FileEvidence::has_declaration)
                || later.is_some_and(FileEvidence::has_declaration))
            {
                return None;
            }
            let change = match (earlier, later) {
                (None, _) | (_, None) => Change::WorkloadUnpaired,
                (
                    Some(left @ FileEvidence::Selected { .. }),
                    Some(right @ FileEvidence::Selected { .. }),
                ) => {
                    if role != configuration
                        && !(a.endpoint.dates.links_effective && b.endpoint.dates.links_effective)
                    {
                        Change::SettingObservedLater
                    } else {
                        Change::activity(left.active(), right.active())
                    }
                }
                _ => Change::FileNotSelected,
            };
            Some(FileChange {
                role,
                earlier,
                later,
                change,
            })
        })
        .collect();
    WorkloadChange {
        earlier_workload,
        later_workload,
        files,
    }
}
