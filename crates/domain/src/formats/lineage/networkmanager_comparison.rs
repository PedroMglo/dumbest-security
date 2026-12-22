//! Compare closed NetworkManager declaration roles across two selected profiles.
use super::{
    networkmanager_files::{Material, Role},
    paired_references::{
        read_pair, schema_version, target_evidence, target_evidence_views, validate_pairs,
    },
    timestamp, FormatLineage,
};
use crate::{
    file_objects::history::Capture,
    formats::comparison::ComparisonSnapshot,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use super::paired_references::{PositionPair, MAX_BYTES, PAGE_SIZE};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alignment {
    #[serde(deserialize_with = "wire::records")]
    pub targets: Vec<PositionPair>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Wire")]
pub struct Comparison {
    schema_version: u8,
    earlier: FormatLineage,
    later: FormatLineage,
    alignment: Alignment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    earlier: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    later: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    EarlierOnly,
    LaterOnly,
    SameRecordedState,
    RecordedStateChanged,
    AlignedTarget,
    DifferentAlignedTarget,
    UnpairedTargets,
}

#[derive(Clone, Copy, Serialize)]
pub struct Position {
    pub material: Material,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
}

impl Position {
    pub fn sample(self) -> Option<u8> {
        let Material::File { reference } = self.material else {
            return None;
        };
        u8::try_from(reference.occurrence()?).ok()
    }
}

#[derive(Serialize)]
pub struct RoleChange {
    pub role: Role,
    pub status: Status,
    pub earlier: Option<Position>,
    pub later: Option<Position>,
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub observed_at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<&'a Capture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_ordinal: Option<u32>,
    pub system_ca_certificates: bool,
    pub has_inline_credentials: bool,
    pub has_empty_credentials: bool,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub alignment: &'a Alignment,
    pub roles: Vec<RoleChange>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "target_evidence_views"
    )]
    pub target_evidence: Vec<ComparisonSnapshot>,
    pub absence_is_not_proof: bool,
}

impl TryFrom<Wire> for Comparison {
    type Error = &'static str;

    fn try_from(wire: Wire) -> Result<Self, Self::Error> {
        let pair = Self::new(wire.earlier, wire.later, wire.alignment)
            .ok_or("invalid NetworkManager comparison")?;
        (pair.schema_version == wire.schema_version)
            .then_some(pair)
            .ok_or("invalid NetworkManager comparison version")
    }
}

impl Comparison {
    pub fn new(
        earlier: FormatLineage,
        later: FormatLineage,
        mut alignment: Alignment,
    ) -> Option<Self> {
        earlier.networkmanager_files()?;
        later.networkmanager_files()?;
        if timestamp(earlier.format().observed_at()).ok()?
            >= timestamp(later.format().observed_at()).ok()?
        {
            return None;
        }
        let schema_version = schema_version(&earlier, &later)?;
        validate_pairs(
            &mut alignment.targets,
            [
                1..earlier.format.samples.len(),
                1..later.format.samples.len(),
            ],
        )?;
        Some(Self {
            schema_version,
            earlier,
            later,
            alignment,
        })
    }

    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        let (earlier, later, alignment) = read_pair(bytes)?;
        let Object(alignment): Object<Alignment> = serde_json::from_slice(alignment).ok()?;
        Self::new(earlier, later, alignment)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(pair): Object<Self> = serde_json::from_slice(bytes).ok()?;
        Some(pair)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let pair = Self::decode(bytes)?;
        (pair.encode()? == bytes).then_some(pair)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let pair = Self::decode_stored(bytes)?;
        Some(Summary {
            run: run.as_str().into(),
            earlier_at: pair.earlier.format().observed_at().into(),
            later_at: pair.later.format().observed_at().into(),
            earlier_references: pair.earlier.reference_count(),
            later_references: pair.later.reference_count(),
            paired_targets: pair.alignment.targets.len(),
        })
    }

    pub fn endpoints(&self) -> [&FormatLineage; 2] {
        [&self.earlier, &self.later]
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let (earlier, before) = positions(&self.earlier)?;
        let (later, after) = positions(&self.later)?;
        let roles = before
            .keys()
            .chain(after.keys())
            .copied()
            .collect::<BTreeSet<_>>();
        let roles = roles
            .into_iter()
            .map(|role| {
                let earlier = before.get(&role).copied();
                let later = after.get(&role).copied();
                Some(RoleChange {
                    role,
                    status: status(earlier, later, &self.alignment.targets)?,
                    earlier,
                    later,
                })
            })
            .collect::<Option<_>>()?;
        Some(Report {
            earlier,
            later,
            alignment: &self.alignment,
            roles,
            target_evidence: target_evidence(&self.alignment.targets, &self.earlier, &self.later)?,
            absence_is_not_proof: true,
        })
    }
}

fn positions(lineage: &FormatLineage) -> Option<(Endpoint<'_>, BTreeMap<Role, Position>)> {
    let files = lineage.networkmanager_files()?;
    let sources = lineage.recorded_sources();
    let endpoint = Endpoint {
        observed_at: lineage.format().observed_at(),
        capture: sources.map(|sources| &sources.capture),
        profile_ordinal: sources.and_then(|sources| sources.ordinal(0)),
        system_ca_certificates: files.system_ca_certificates,
        has_inline_credentials: files.has_inline_credentials,
        has_empty_credentials: files.has_empty_credentials,
    };
    let positions = files
        .declarations
        .iter()
        .map(|declaration| {
            let mut position = Position {
                material: declaration.material,
                ordinal: None,
            };
            position.ordinal =
                sources.and_then(|sources| sources.ordinal(u16::from(position.sample()?)));
            (declaration.role, position)
        })
        .collect();
    Some((endpoint, positions))
}

fn status(
    earlier: Option<Position>,
    later: Option<Position>,
    targets: &[PositionPair],
) -> Option<Status> {
    let (earlier, later) = match (earlier, later) {
        (Some(earlier), Some(later)) => (earlier, later),
        (Some(_), None) => return Some(Status::EarlierOnly),
        (None, Some(_)) => return Some(Status::LaterOnly),
        (None, None) => return None,
    };
    Some(match [earlier.sample(), later.sample()] {
        [Some(before), Some(after)] => {
            if targets
                .iter()
                .any(|pair| pair.earlier == before && pair.later == after)
            {
                Status::AlignedTarget
            } else if targets
                .iter()
                .any(|pair| pair.earlier == before || pair.later == after)
            {
                Status::DifferentAlignedTarget
            } else {
                Status::UnpairedTargets
            }
        }
        _ if earlier.material == later.material => Status::SameRecordedState,
        _ => Status::RecordedStateChanged,
    })
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub run: String,
    pub earlier_at: String,
    pub later_at: String,
    pub earlier_references: usize,
    pub later_references: usize,
    pub paired_targets: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Page {
    pub schema_version: u8,
    pub runs: Vec<Summary>,
    pub next_after: Option<String>,
}

impl Page {
    pub fn from_window(mut runs: Vec<Summary>) -> Option<Self> {
        if runs.len() > PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
            Some(runs.last()?.run.clone())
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

pub trait Store {
    type Error;

    fn put_networkmanager_comparison(
        &mut self,
        run: &RunId,
        pair: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_networkmanager_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_networkmanager_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
