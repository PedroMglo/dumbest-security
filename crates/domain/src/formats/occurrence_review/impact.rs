//! Workload declarations bound to verified observations in one scan.
pub mod capture;

use super::{Capture, Coverage, Entry, Observation, Page, Position, Window};
use crate::{
    formats::{read_label, write_label, CredentialValueKind, FormatEvidence, SampleEvidence},
    graph::timestamp,
    scan_lineage::{
        reference_date,
        reference_page::{Batch, EffectiveReferences, ReferenceSummary},
        Declaration, ReferenceReceipt,
    },
    snapshot::Profile,
    wire,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadReferences {
    pub through: i64,
    #[serde(deserialize_with = "wire::record")]
    batch: Batch,
}

impl WorkloadReferences {
    pub(super) fn new(through: i64, entries: &[Entry], receipt: Option<ReferenceReceipt>) -> Self {
        Self::for_positions(through, &positions(entries), receipt)
    }

    fn for_positions(
        through: i64,
        positions: &BTreeSet<u32>,
        receipt: Option<ReferenceReceipt>,
    ) -> Self {
        Self {
            through,
            batch: Batch::for_positions(receipt, positions),
        }
    }

    pub(super) fn valid(&self, capture: &Capture, entries: &[Entry]) -> bool {
        self.through >= 0 && self.batch.valid(capture, &positions(entries), self.through)
    }

    pub fn summary(&self) -> ReferenceSummary {
        self.batch.summary
    }

    pub fn for_ordinal(&self, ordinal: u32) -> &[Declaration] {
        self.batch.for_ordinal(ordinal)
    }
}

fn positions(entries: &[Entry]) -> BTreeSet<u32> {
    entries.iter().map(|entry| entry.position.ordinal).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Times {
    effective_ns: i64,
    known_ns: i64,
}

fn nanos(value: &str) -> Option<i64> {
    timestamp(value).ok()?.timestamp_nanos_opt()
}

impl Times {
    fn parse(as_of: &str, known_at: Option<&str>) -> Option<Self> {
        let times = Self {
            effective_ns: nanos(as_of)?,
            known_ns: nanos(known_at.unwrap_or(as_of))?,
        };
        (times.effective_ns >= 0 && times.known_ns >= 0).then_some(times)
    }

    fn valid_for(self, capture: &Capture) -> bool {
        self.effective_ns >= 0
            && self.known_ns >= 0
            && nanos(&capture.completed_at).is_some_and(|completed| completed <= self.effective_ns)
    }
}

pub(super) fn read_second_label<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<FormatEvidence>, D::Error> {
    read_label(d).map(Some)
}

fn write_second_label<S: Serializer>(
    label: &Option<FormatEvidence>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match label {
        Some(label) => write_label(label, serializer),
        None => serializer.serialize_none(),
    }
}

#[derive(Serialize)]
pub struct OccurrenceImpact<'a> {
    pub position: Position,
    pub sequence: i64,
    pub sample: &'a SampleEvidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terraform_resource_matches: Option<TerraformResourceMatches>,
    pub references: EffectiveReferences<'a>,
}

#[derive(Serialize)]
pub struct TerraformResourceMatches {
    pub total: u32,
    pub positions: Vec<u32>,
}

#[derive(Serialize)]
pub struct WorkloadImpact<'a> {
    pub label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_label: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    pub capture: &'a Capture,
    pub capture_coverage: Coverage,
    pub window: Window,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub effective_at: String,
    pub known_at: String,
    pub page_unobserved: usize,
    pub page_observed_after_known_at: usize,
    pub workloads: Vec<u16>,
    pub occurrences: Vec<OccurrenceImpact<'a>>,
    pub absence_is_not_proof: bool,
}

#[derive(Default)]
struct Evaluation<'a> {
    unobserved: usize,
    observed_after_known_at: usize,
    workloads: Vec<u16>,
    occurrences: Vec<OccurrenceImpact<'a>>,
}

fn evaluate<'a>(
    label: FormatEvidence,
    second_label: Option<FormatEvidence>,
    times: Times,
    references: &'a WorkloadReferences,
    entries: impl Iterator<Item = (Position, Option<(i64, &'a SampleEvidence)>)>,
) -> Option<Evaluation<'a>> {
    let mut result = Evaluation::default();
    let mut workloads = BTreeSet::new();
    let mut value_kinds = [Some(label), second_label]
        .into_iter()
        .flatten()
        .filter_map(|label| match label {
            FormatEvidence::CredentialValue(kind) => Some(kind),
            _ => None,
        });
    let resource_kind = value_kinds.next().filter(|_| value_kinds.next().is_none());
    for (position, observation) in entries {
        let Some((sequence, sample)) = observation else {
            result.unobserved += 1;
            continue;
        };
        if nanos(&sample.observed_at)? > times.known_ns {
            result.observed_after_known_at += 1;
            continue;
        }
        if !sample.observations.contains(&label.label())
            || second_label.is_some_and(|label| !sample.observations.contains(&label.label()))
        {
            continue;
        }
        let references = EffectiveReferences::at(
            references.for_ordinal(position.ordinal),
            times.effective_ns,
            times.known_ns,
        );
        workloads.extend(
            references
                .active
                .iter()
                .map(|reference| reference.workload()),
        );
        result.occurrences.push(OccurrenceImpact {
            position,
            sequence,
            sample,
            terraform_resource_matches: resource_kind
                .and_then(|kind| matching_resources(sample, kind)),
            references,
        });
    }
    result.workloads = workloads.into_iter().collect();
    Some(result)
}

fn matching_resources(
    sample: &SampleEvidence,
    kind: CredentialValueKind,
) -> Option<TerraformResourceMatches> {
    let resources = sample.terraform_resources.as_ref()?;
    Some(TerraformResourceMatches {
        total: resources.count(kind),
        positions: resources
            .items
            .iter()
            .filter(|item| item.kinds.iter().any(|value| value == kind))
            .map(|item| item.position)
            .collect(),
    })
}

impl Page {
    /// Evaluate archived format evidence and declared consumers for the returned page.
    pub fn workload_impact(
        &self,
        label: FormatEvidence,
        as_of: &str,
        known_at: Option<&str>,
    ) -> Option<WorkloadImpact<'_>> {
        self.workload_impact_query(capture::Query::new(label, as_of, known_at)?)
    }

    pub fn workload_impact_query(&self, query: capture::Query) -> Option<WorkloadImpact<'_>> {
        self.validate()?;
        let references = self.workload_references()?;
        if !query.valid_for(&self.capture) {
            return None;
        }
        let times = query.times;
        let entries = self
            .items
            .iter()
            .filter(|item| query.matches_profile(item.position.profile))
            .map(|item| {
                let observation = match &item.observation {
                    Observation::Observed { sequence, sample } => Some((*sequence, sample)),
                    _ => None,
                };
                (item.position, observation)
            });
        let result = evaluate(query.label, query.second_label, times, references, entries)?;
        Some(WorkloadImpact {
            label: query.label.label(),
            second_label: query.second_label.map(FormatEvidence::label),
            profile: query.profile,
            capture: &self.capture,
            capture_coverage: self.coverage,
            window: self.window,
            references_through: references.through,
            reference_coverage: references.summary(),
            effective_at: reference_date(times.effective_ns),
            known_at: reference_date(times.known_ns),
            page_unobserved: result.unobserved,
            page_observed_after_known_at: result.observed_after_known_at,
            workloads: result.workloads,
            occurrences: result.occurrences,
            absence_is_not_proof: true,
        })
    }
}
