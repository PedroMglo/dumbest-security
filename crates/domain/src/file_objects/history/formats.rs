use super::{optional_record, Page};
use crate::{
    formats::{
        comparison::{ComparisonSnapshot, View},
        SampleEvidence,
    },
    graph::timestamp,
    identity_lineage::{journal::Decision, snapshot::FormatDeclaration},
    wire::{record, records},
};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FormatHistory {
    pub through: i64,
    #[serde(deserialize_with = "optional_record")]
    pub origin: Option<FormatDeclaration>,
    #[serde(deserialize_with = "records")]
    pub items: Vec<RecordedFormats>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedFormats {
    #[serde(deserialize_with = "optional_record")]
    pub original_location: Option<FormatDeclaration>,
    #[serde(deserialize_with = "optional_record")]
    pub moved_object: Option<FormatDeclaration>,
}

pub(super) fn read_history<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<FormatHistory>, D::Error> {
    record(d).map(Some)
}

impl FormatHistory {
    pub(super) fn schema_version(&self) -> u8 {
        let declarations = std::iter::once(&self.origin).chain(
            self.items
                .iter()
                .flat_map(|recorded| [&recorded.original_location, &recorded.moved_object]),
        );
        if declarations
            .flatten()
            .any(|declaration| declaration.source_verification.is_some())
        {
            4
        } else {
            3
        }
    }

    pub(super) fn valid(&self, page: &Page) -> bool {
        let mut sequences = BTreeSet::new();
        let mut valid = |format: Option<&FormatDeclaration>,
                         decision: Option<&Decision>,
                         completed_at: &str| {
            format.is_none_or(|format| {
                decision.is_some_and(|decision| {
                    decision.declaration.is_some_and(|receipt| {
                        receipt.declaration.asset > 0
                            && receipt.sequence == format.membership_sequence
                            && format.valid_at(
                                receipt.declaration.effective_ns,
                                timestamp(completed_at)
                                    .ok()
                                    .and_then(|date| date.timestamp_nanos_opt()),
                                decision.effective_ns,
                                self.through,
                            )
                            && sequences.insert(format.sequence)
                    })
                })
            })
        };
        self.through >= 0
            && self.items.len() == page.items.len()
            && valid(
                self.origin.as_ref(),
                page.origin_decision.as_ref(),
                &page.origin.completed_at,
            )
            && self.items.iter().zip(&page.items).all(|(stored, entry)| {
                entry.membership.as_ref().is_some_and(|membership| {
                    valid(
                        stored.original_location.as_ref(),
                        membership.original_location.as_ref(),
                        &entry.capture.completed_at,
                    ) && valid(
                        stored.moved_object.as_ref(),
                        membership.moved_object.as_ref(),
                        &entry.capture.completed_at,
                    )
                })
            })
    }

    pub(super) fn comparisons(&self, page: &Page) -> Vec<FormatRow> {
        self.items
            .iter()
            .zip(&page.items)
            .map(|(stored, entry)| FormatRow {
                capture: entry.capture.sequence,
                original_location: entry
                    .location
                    .as_ref()
                    .map(|_| self.compare(stored.original_location.as_ref())),
                moved_object: entry
                    .moved_position()
                    .map(|_| self.compare(stored.moved_object.as_ref())),
            })
            .collect()
    }

    pub fn compare(&self, target: Option<&FormatDeclaration>) -> FormatComparison {
        let samples = || {
            let earlier = self
                .origin
                .as_ref()
                .ok_or(FormatUnavailable::OriginUndeclared)?;
            let earlier = earlier
                .sample
                .as_ref()
                .ok_or(FormatUnavailable::OriginWithdrawn)?;
            let later = target.ok_or(FormatUnavailable::TargetUndeclared)?;
            let later = later
                .sample
                .as_ref()
                .ok_or(FormatUnavailable::TargetWithdrawn)?;
            Ok((earlier, later))
        };
        match samples() {
            Ok((earlier, later)) => compare_samples(earlier, later, false),
            Err(reason) => FormatComparison::Unavailable(reason),
        }
    }
}

pub(super) fn compare_samples(
    earlier: &SampleEvidence,
    later: &SampleEvidence,
    compare_headers: bool,
) -> FormatComparison {
    let result = (|| {
        let headers = earlier.prefix_only && later.prefix_only && compare_headers;
        if (earlier.prefix_only || later.prefix_only) && !headers {
            return Err(FormatUnavailable::PrefixSample);
        }
        let valid_time = |at| timestamp(at).map_err(|_| FormatUnavailable::InvalidObservation);
        if valid_time(&earlier.observed_at)? >= valid_time(&later.observed_at)? {
            return Err(FormatUnavailable::SampleNotLater);
        }
        if headers {
            if !earlier.valid() || !later.valid() {
                return Err(FormatUnavailable::InvalidObservation);
            }
            let earlier_label = earlier.observations[0];
            let later_label = later.observations[0];
            let label_changed = (earlier.rule_version == later.rule_version)
                .then_some(earlier_label != later_label);
            return Ok(FormatComparison::Headers(HeaderComparison {
                earlier_label,
                later_label,
                earlier_rule_version: earlier.rule_version,
                later_rule_version: later.rule_version,
                label_changed,
            }));
        }
        ComparisonSnapshot::from_evidence(earlier, later)
            .map(FormatComparison::Observations)
            .ok_or(FormatUnavailable::InvalidObservation)
    })();
    result.unwrap_or_else(FormatComparison::Unavailable)
}

#[derive(Serialize)]
pub struct FormatRow {
    pub capture: i64,
    pub original_location: Option<FormatComparison>,
    pub moved_object: Option<FormatComparison>,
}

pub enum FormatComparison {
    Observations(ComparisonSnapshot),
    Headers(HeaderComparison),
    Unavailable(FormatUnavailable),
}

#[derive(Serialize)]
pub struct HeaderComparison {
    pub earlier_label: &'static str,
    pub later_label: &'static str,
    pub earlier_rule_version: u32,
    pub later_rule_version: u32,
    pub label_changed: Option<bool>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatUnavailable {
    OriginUndeclared,
    OriginWithdrawn,
    TargetUndeclared,
    TargetWithdrawn,
    OriginUnobserved,
    TargetUnobserved,
    PrefixSample,
    SampleNotLater,
    InvalidObservation,
}

impl FormatComparison {
    pub fn view(&self) -> Option<View<'_>> {
        self.view_paired_by("file_history")
    }

    pub(crate) fn view_paired_by(&self, pairing: &'static str) -> Option<View<'_>> {
        match self {
            Self::Observations(pair) => Some(pair.view_paired_by(pairing)),
            Self::Unavailable(_) | Self::Headers(_) => None,
        }
    }
}

impl Serialize for FormatComparison {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.serialize_paired_by("file_history", serializer)
    }
}

impl FormatComparison {
    pub(crate) fn serialize_paired_by<S: Serializer>(
        &self,
        pairing: &'static str,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        if let Self::Headers(headers) = self {
            #[derive(Serialize)]
            struct Headers<'a> {
                header_comparison: &'a HeaderComparison,
            }
            return Headers {
                header_comparison: headers,
            }
            .serialize(serializer);
        }
        if let Self::Unavailable(reason) = self {
            #[derive(Serialize)]
            struct Unavailable {
                unavailable: FormatUnavailable,
            }
            return Unavailable {
                unavailable: *reason,
            }
            .serialize(serializer);
        }
        self.view_paired_by(pairing).serialize(serializer)
    }
}
