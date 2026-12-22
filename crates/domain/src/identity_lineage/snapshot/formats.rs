//! Redacted format declarations keyed by a membership on one identity page.
use super::{super::occurrence_id, date, CaptureRecord};
use crate::{
    formats::{FormatEvidence, SampleEvidence},
    graph::timestamp,
    wire::{self, Object},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatSourceVerification {
    RecordedFileVersion,
    RecordedFilePrefix,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatDeclaration {
    pub membership_sequence: i64,
    pub sequence: i64,
    pub effective_ns: i64,
    #[serde(deserialize_with = "read_sample")]
    pub sample: Option<SampleEvidence>,
    #[serde(
        default,
        deserialize_with = "read_verification",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_verification: Option<FormatSourceVerification>,
}

impl FormatDeclaration {
    pub fn effective_at(&self) -> String {
        date(self.effective_ns)
    }

    pub fn records(&self, evidence: FormatEvidence) -> bool {
        self.sample
            .as_ref()
            .is_some_and(|sample| sample.observations.contains(&evidence.label()))
    }

    pub(crate) fn valid_at(
        &self,
        membership_ns: i64,
        completed_ns: Option<i64>,
        effective_ns: i64,
        through: i64,
    ) -> bool {
        if !(1..=through).contains(&self.sequence)
            || !(membership_ns..=effective_ns).contains(&self.effective_ns)
        {
            return false;
        }
        let Some(sample) = &self.sample else {
            return self.source_verification.is_none();
        };
        let Some(observed) = timestamp(&sample.observed_at)
            .ok()
            .and_then(|date| date.timestamp_nanos_opt())
        else {
            return false;
        };
        sample.valid()
            && (0..=self.effective_ns).contains(&observed)
            && match self.source_verification {
                None => true,
                Some(verification) => {
                    sample.position == 0
                        && sample.prefix_only
                            == (verification == FormatSourceVerification::RecordedFilePrefix)
                        && completed_ns.is_some_and(|completed| observed >= completed)
                }
            }
    }
}

fn read_sample<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SampleEvidence>, D::Error> {
    Ok(Option::<Object<SampleEvidence>>::deserialize(d)?.map(|Object(sample)| sample))
}

fn read_verification<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<FormatSourceVerification>, D::Error> {
    FormatSourceVerification::deserialize(d).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatDeclarations {
    pub through: i64,
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<FormatDeclaration>,
}

pub(super) fn read_page<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<FormatDeclarations>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Serialize)]
pub struct VisibleFormatEvidence {
    pub through: i64,
    pub members: BTreeMap<String, FormatDeclaration>,
}

#[derive(Serialize)]
pub struct FormatChanges {
    pub through: i64,
    pub changes: Option<Vec<FormatChange>>,
}

#[derive(Serialize)]
pub struct FormatChange {
    pub occurrence: String,
    pub kind: FormatChangeKind,
    pub before: Option<FormatDeclaration>,
    pub after: Option<FormatDeclaration>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatChangeKind {
    Declared,
    Updated,
    Withdrawn,
    MembershipChanged,
    MembershipEnded,
}

impl FormatChanges {
    /// Compare only complete effective projections under the same journal cutoff.
    pub fn between(
        through: i64,
        endpoints: Option<[BTreeMap<String, FormatDeclaration>; 2]>,
    ) -> Self {
        let changes = endpoints.map(|[before, mut after]| {
            let mut rows = Vec::new();
            for (occurrence, earlier) in before {
                let later = after.remove(&occurrence);
                let kind = match &later {
                    Some(later) if earlier == *later => continue,
                    Some(later) if earlier.membership_sequence != later.membership_sequence => {
                        FormatChangeKind::MembershipChanged
                    }
                    Some(later) if later.sample.is_none() => FormatChangeKind::Withdrawn,
                    Some(_) if earlier.sample.is_none() => FormatChangeKind::Declared,
                    Some(_) => FormatChangeKind::Updated,
                    None => FormatChangeKind::MembershipEnded,
                };
                rows.push(FormatChange {
                    occurrence,
                    kind,
                    before: Some(earlier),
                    after: later,
                });
            }
            rows.extend(
                after
                    .into_iter()
                    .map(|(occurrence, declaration)| FormatChange {
                        occurrence,
                        kind: if declaration.sample.is_some() {
                            FormatChangeKind::Declared
                        } else {
                            FormatChangeKind::Withdrawn
                        },
                        before: None,
                        after: Some(declaration),
                    }),
            );
            rows.sort_unstable_by(|a, b| a.occurrence.cmp(&b.occurrence));
            rows
        });
        Self { through, changes }
    }
}

impl FormatDeclarations {
    pub(super) fn has_source_verification(&self) -> bool {
        self.declarations
            .iter()
            .any(|declaration| declaration.source_verification.is_some())
    }

    pub(super) fn validate(&self, captures: &[CaptureRecord], effective_ns: i64) -> Option<()> {
        let members: BTreeMap<_, _> = captures
            .iter()
            .flat_map(|capture| {
                capture
                    .members
                    .iter()
                    .map(|member| (member.sequence, (member.effective_ns, capture.completed_ns)))
            })
            .collect();
        if self.through < 0
            || self.declarations.len() > members.len()
            || self
                .declarations
                .windows(2)
                .any(|pair| pair[0].membership_sequence >= pair[1].membership_sequence)
        {
            return None;
        }
        let mut sequences = BTreeSet::new();
        for declaration in &self.declarations {
            let (membership_date, completed) = *members.get(&declaration.membership_sequence)?;
            if !declaration.valid_at(membership_date, Some(completed), effective_ns, self.through)
                || !sequences.insert(declaration.sequence)
            {
                return None;
            }
        }
        Some(())
    }

    /// Resolve page-local membership sequences only after validation.
    pub(super) fn visible(self, captures: &[CaptureRecord]) -> Option<VisibleFormatEvidence> {
        let mut nodes: BTreeMap<_, _> = captures
            .iter()
            .flat_map(|capture| {
                capture
                    .members
                    .iter()
                    .map(|member| (member.sequence, (capture.sequence, member.ordinal)))
            })
            .collect();
        let members = self
            .declarations
            .into_iter()
            .map(|declaration| {
                let (capture, ordinal) = nodes.remove(&declaration.membership_sequence)?;
                Some((occurrence_id(capture, ordinal), declaration))
            })
            .collect::<Option<_>>()?;
        Some(VisibleFormatEvidence {
            through: self.through,
            members,
        })
    }
}
