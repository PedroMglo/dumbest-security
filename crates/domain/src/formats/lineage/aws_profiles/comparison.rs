//! Compare source-profile declarations only under an explicit profile alignment.
pub mod storage;
use super::{AwsProfiles, SourceProfile};
use crate::{
    formats::lineage::{
        paired_references::{self, pair_graphs, read_pair, validate_pairs},
        FormatLineage, RecordedFormatSources,
    },
    graph::{timestamp, ValidatedGraph},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use paired_references::PositionPair;
pub const MAX_BYTES: usize = paired_references::MAX_BYTES;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Alignment {
    #[serde(deserialize_with = "wire::records")]
    pub profiles: Vec<PositionPair>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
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

impl TryFrom<Wire> for Comparison {
    type Error = &'static str;

    fn try_from(wire: Wire) -> Result<Self, Self::Error> {
        if wire.schema_version != 1 {
            return Err("unsupported AWS profile comparison version");
        }
        Self::new(wire.earlier, wire.later, wire.alignment).ok_or("invalid AWS profile comparison")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    NoDeclaration,
    DeclarationAdded,
    DeclarationRemoved,
    Retained,
    Redirected,
    TargetUnpaired,
    ResolutionChanged,
    EmptyAtBoth,
    Unresolved,
}

impl Change {
    pub fn label(self) -> &'static str {
        match self {
            Self::NoDeclaration => "No source declaration",
            Self::DeclarationAdded => "Declaration added",
            Self::DeclarationRemoved => "Declaration removed",
            Self::Retained => "Source profile retained",
            Self::Redirected => "Source profile redirected",
            Self::TargetUnpaired => "Source profiles unpaired",
            Self::ResolutionChanged => "Resolution changed",
            Self::EmptyAtBoth => "Empty at both captures",
            Self::Unresolved => "Unresolved at both captures",
        }
    }
}

#[derive(Clone, Copy, Serialize)]
pub struct ProfileEvidence {
    pub profile: u8,
    pub file: u16,
    pub source: Option<SourceProfile>,
    pub cycle_member: bool,
}

#[derive(Serialize)]
pub struct ProfileChange {
    pub earlier: ProfileEvidence,
    pub later: ProfileEvidence,
    pub change: Change,
}

#[derive(Serialize)]
pub struct Capture<'a> {
    pub observed_at: &'a str,
    pub recorded_sources: Option<&'a RecordedFormatSources>,
    pub profiles: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Capture<'a>,
    pub later: Capture<'a>,
    pub paired_profiles: Vec<ProfileChange>,
    pub unpaired_earlier: Vec<ProfileEvidence>,
    pub unpaired_later: Vec<ProfileEvidence>,
}

impl Comparison {
    pub fn new(
        earlier: FormatLineage,
        later: FormatLineage,
        mut alignment: Alignment,
    ) -> Option<Self> {
        if timestamp(earlier.format().observed_at()).ok()?
            >= timestamp(later.format().observed_at()).ok()?
        {
            return None;
        }
        let before = earlier.aws_profiles()?.sections.len();
        let after = later.aws_profiles()?.sections.len();
        validate_pairs(&mut alignment.profiles, [0..before, 0..after])?;
        Some(Self {
            schema_version: 1,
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
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let earlier = self.earlier.aws_profiles()?;
        let later = self.later.aws_profiles()?;
        let forward: BTreeMap<_, _> = self
            .alignment
            .profiles
            .iter()
            .map(|pair| (pair.earlier, pair.later))
            .collect();
        let backward: BTreeMap<_, _> = self
            .alignment
            .profiles
            .iter()
            .map(|pair| (pair.later, pair.earlier))
            .collect();
        let before = profile_evidence(earlier);
        let after = profile_evidence(later);
        let paired_profiles = self
            .alignment
            .profiles
            .iter()
            .map(|pair| {
                let earlier = before[usize::from(pair.earlier)];
                let later = after[usize::from(pair.later)];
                ProfileChange {
                    change: compare_sources(earlier.source, later.source, &forward, &backward),
                    earlier,
                    later,
                }
            })
            .collect();
        Some(Report {
            earlier: capture(&self.earlier, before.len()),
            later: capture(&self.later, after.len()),
            paired_profiles,
            unpaired_earlier: before
                .into_iter()
                .filter(|item| !forward.contains_key(&item.profile))
                .collect(),
            unpaired_later: after
                .into_iter()
                .filter(|item| !backward.contains_key(&item.profile))
                .collect(),
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        pair_graphs(self.earlier.graph().ok()?, self.later.graph().ok()?)
    }
}

fn capture(lineage: &FormatLineage, profiles: usize) -> Capture<'_> {
    Capture {
        observed_at: lineage.format().observed_at(),
        recorded_sources: lineage.recorded_sources(),
        profiles,
    }
}

fn profile_evidence(profiles: &AwsProfiles) -> Vec<ProfileEvidence> {
    let cycles = profiles.cycle_members();
    profiles
        .sections
        .iter()
        .enumerate()
        .map(|(index, section)| ProfileEvidence {
            profile: index as u8,
            file: section.file,
            source: section.source,
            cycle_member: cycles.binary_search(&index).is_ok(),
        })
        .collect()
}

fn compare_sources(
    earlier: Option<SourceProfile>,
    later: Option<SourceProfile>,
    forward: &BTreeMap<u8, u8>,
    backward: &BTreeMap<u8, u8>,
) -> Change {
    use Change::*;
    match (earlier, later) {
        (None, None) => NoDeclaration,
        (None, Some(_)) => DeclarationAdded,
        (Some(_), None) => DeclarationRemoved,
        (
            Some(SourceProfile::Selected { profile: before }),
            Some(SourceProfile::Selected { profile: after }),
        ) => {
            let before = before as u8;
            let after = after as u8;
            if forward.get(&before) == Some(&after) {
                Retained
            } else if forward.contains_key(&before) || backward.contains_key(&after) {
                Redirected
            } else {
                TargetUnpaired
            }
        }
        (Some(before), Some(after)) if before != after => ResolutionChanged,
        (Some(SourceProfile::Empty {}), Some(SourceProfile::Empty {})) => EmptyAtBoth,
        _ => Unresolved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::{
            lineage::aws_profiles::ProfileSection, CredentialValueKind, Format, FormatSnapshot,
        },
        graph::Relation,
    };

    fn lineage(at: &str, sources: &[Option<SourceProfile>]) -> FormatLineage {
        let mut kinds = CredentialValueKind::Reference.into();
        kinds |= CredentialValueKind::Empty.into();
        kinds |= CredentialValueKind::Unclassified.into();
        let format = FormatSnapshot::with_credential_values(
            at,
            vec![(Format::AwsSharedProfile, kinds)],
            None,
        )
        .unwrap();
        FormatLineage::from_aws_profiles(
            format,
            AwsProfiles {
                sections: sources
                    .iter()
                    .map(|&source| ProfileSection { file: 0, source })
                    .collect(),
            },
        )
        .unwrap()
    }

    #[test]
    fn compares_only_explicitly_aligned_profiles_and_targets() {
        let selected = |profile| Some(SourceProfile::Selected { profile });
        let earlier = lineage(
            "2026-03-01T00:00:00Z",
            &[
                selected(1),
                None,
                selected(1),
                selected(10),
                None,
                selected(5),
                Some(SourceProfile::Ambiguous {}),
                Some(SourceProfile::Deferred {}),
                Some(SourceProfile::Empty {}),
                selected(1),
                None,
                None,
            ],
        );
        let later = lineage(
            "2026-03-02T00:00:00Z",
            &[
                selected(2),
                None,
                None,
                selected(10),
                selected(1),
                selected(2),
                Some(SourceProfile::Unselected {}),
                Some(SourceProfile::Deferred {}),
                Some(SourceProfile::Empty {}),
                selected(1),
                None,
                None,
            ],
        );
        let alignment = Alignment {
            profiles: (0..=9)
                .rev()
                .chain([11])
                .map(|earlier| PositionPair {
                    earlier,
                    later: match earlier {
                        1 => 2,
                        2 => 1,
                        index => index,
                    },
                })
                .collect(),
        };
        let comparison = Comparison::new(earlier, later, alignment).unwrap();
        let encoded = comparison.encode().unwrap();
        assert_eq!(Comparison::decode(&encoded).unwrap(), comparison);
        let report = comparison.report().unwrap();
        assert_eq!(
            report
                .paired_profiles
                .iter()
                .map(|pair| pair.change)
                .collect::<Vec<_>>(),
            [
                Change::Retained,
                Change::NoDeclaration,
                Change::DeclarationRemoved,
                Change::TargetUnpaired,
                Change::DeclarationAdded,
                Change::Redirected,
                Change::ResolutionChanged,
                Change::Unresolved,
                Change::EmptyAtBoth,
                Change::Redirected,
                Change::NoDeclaration,
            ]
        );
        assert!(report.paired_profiles[5].earlier.cycle_member);
        assert!(!report.paired_profiles[5].later.cycle_member);
        assert_eq!(report.unpaired_earlier[0].profile, 10);
        assert_eq!(report.unpaired_later[0].profile, 10);
        assert!(comparison
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .all(|edge| {
                edge.relation == Relation::References
                    && (edge.from_id.starts_with("earlier.") == edge.to_id.starts_with("earlier."))
            }));

        let wire: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let mut unpaired = wire.clone();
        unpaired["alignment"]["profiles"] = serde_json::json!([]);
        let unpaired = Comparison::decode(&serde_json::to_vec(&unpaired).unwrap()).unwrap();
        let unpaired = unpaired.report().unwrap();
        assert!(unpaired.paired_profiles.is_empty());
        assert_eq!(
            (
                unpaired.unpaired_earlier.len(),
                unpaired.unpaired_later.len()
            ),
            (12, 12)
        );
        let mut invalid = wire.clone();
        invalid["alignment"]["profiles"][1]["later"] =
            invalid["alignment"]["profiles"][0]["later"].clone();
        assert!(Comparison::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        let mut invalid = wire.clone();
        invalid["alignment"]["profiles"][0]["earlier"] = serde_json::json!(12);
        assert!(Comparison::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        let mut invalid = wire;
        invalid["later"] = invalid["earlier"].clone();
        assert!(Comparison::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }
}
