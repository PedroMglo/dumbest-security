//! A bounded, path-free review page for verified occurrences in one capture.
pub mod capture_coverage;
mod impact;
pub mod partition_credential_survey;
pub mod partition_read_gaps;
#[cfg(test)]
mod source_tests;
mod survey;
pub mod transfer;

use super::{
    credential_coverage::{Counts, Status, UnassessedReason},
    read_label,
    registry_auth::MAX_REGISTRY_DETAIL_BYTES,
    terraform_resources::MAX_RESOURCE_DETAIL_BYTES,
    write_label, FormatEvidence, SampleEvidence,
};
use crate::{
    file_objects::history::{Capture, Position},
    graph::timestamp,
    scan_lineage::{ReferenceReceipt, MAX_REFERENCE_BYTES},
    snapshot::Profile,
    wire::{self, Object},
};
pub use impact::{capture as capture_impact, OccurrenceImpact, WorkloadImpact, WorkloadReferences};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
pub use survey::{Assessment, CredentialSurvey};

pub const PAGE_SIZE: usize = 16;
const MAX_FORMAT_PAGE_BYTES: usize = 16 * 1024;
const MAX_SURVEY_PAGE_BYTES: usize = 24 * 1024;
const MAX_SAMPLE_DETAIL_BYTES: usize = if MAX_REGISTRY_DETAIL_BYTES > MAX_RESOURCE_DETAIL_BYTES {
    MAX_REGISTRY_DETAIL_BYTES
} else {
    MAX_RESOURCE_DETAIL_BYTES
};
pub const MAX_BYTES: usize =
    MAX_SURVEY_PAGE_BYTES + PAGE_SIZE * MAX_SAMPLE_DETAIL_BYTES + MAX_REFERENCE_BYTES + 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Filter {
    #[default]
    All,
    AwaitingObservation,
    ReadGap {
        gap: ReadGap,
    },
    Evidence {
        #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
        label: FormatEvidence,
    },
    EvidencePair {
        #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
        first: FormatEvidence,
        #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
        second: FormatEvidence,
    },
    Profile {
        profile: Profile,
        #[serde(
            default,
            deserialize_with = "read_observation_filter",
            skip_serializing_if = "Option::is_none"
        )]
        observation: Option<ObservationFilter>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservationFilter {
    AwaitingObservation,
    ReadGap {
        gap: ReadGap,
    },
    Evidence {
        #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
        label: FormatEvidence,
    },
    EvidencePair {
        #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
        first: FormatEvidence,
        #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
        second: FormatEvidence,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadGap {
    Any,
    AwaitingObservation,
    AboveReadLimit,
    FileVersionUnavailable,
    PrefixOnly,
}

impl ReadGap {
    pub fn parse(label: &str) -> Option<Self> {
        Some(match label {
            "any" => Self::Any,
            "awaiting-observation" => Self::AwaitingObservation,
            "above-read-limit" => Self::AboveReadLimit,
            "file-version-unavailable" => Self::FileVersionUnavailable,
            "prefix-only" => Self::PrefixOnly,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Any => "Incomplete reads",
            Self::AwaitingObservation => "Awaiting observation",
            Self::AboveReadLimit => "Above whole-file read limit",
            Self::FileVersionUnavailable => "File version unavailable",
            Self::PrefixOnly => "Header-only reads",
        }
    }

    fn includes(self, observation: &Observation) -> bool {
        observation
            .read_gap()
            .is_some_and(|gap| self == Self::Any || self == gap)
    }

    pub fn matching_count(self, coverage: Coverage, prefix_observed: u32) -> Option<usize> {
        if prefix_observed > coverage.observed {
            return None;
        }
        let count = match self {
            Self::Any => {
                coverage.total() - u64::from(coverage.observed) + u64::from(prefix_observed)
            }
            Self::PrefixOnly => u64::from(prefix_observed),
            Self::AwaitingObservation => u64::from(coverage.awaiting_observation),
            Self::AboveReadLimit => u64::from(coverage.above_read_limit),
            Self::FileVersionUnavailable => u64::from(coverage.untracked),
        };
        count.try_into().ok()
    }
}

fn read_observation_filter<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<ObservationFilter>, D::Error> {
    wire::record(d).map(Some)
}

impl Filter {
    pub fn with_profile(self, profile: Profile) -> Self {
        Self::Profile {
            profile,
            observation: self.observation(),
        }
    }

    pub fn profile(self) -> Option<Profile> {
        match self {
            Self::Profile { profile, .. } => Some(profile),
            _ => None,
        }
    }

    pub fn observation(self) -> Option<ObservationFilter> {
        match self {
            Self::All => None,
            Self::AwaitingObservation => Some(ObservationFilter::AwaitingObservation),
            Self::ReadGap { gap } => Some(ObservationFilter::ReadGap { gap }),
            Self::Evidence { label } => Some(ObservationFilter::Evidence { label }),
            Self::EvidencePair { first, second } => {
                Some(ObservationFilter::EvidencePair { first, second })
            }
            Self::Profile { observation, .. } => observation,
        }
    }

    pub fn valid(self) -> bool {
        !matches!(self.observation(), Some(ObservationFilter::EvidencePair { first, second }) if first == second)
    }

    pub fn matches_profile(self, profile: Profile) -> bool {
        self.profile().is_none_or(|selected| selected == profile)
    }

    pub fn read_gap(self) -> Option<ReadGap> {
        match self.observation() {
            Some(ObservationFilter::ReadGap { gap }) => Some(gap),
            _ => None,
        }
    }

    pub fn is_evidence(self) -> bool {
        matches!(
            self.observation(),
            Some(ObservationFilter::Evidence { .. } | ObservationFilter::EvidencePair { .. })
        )
    }

    pub fn needs_observed_sample(self, prefix_only: bool) -> bool {
        match self.observation() {
            Some(ObservationFilter::AwaitingObservation) => false,
            Some(ObservationFilter::ReadGap { gap }) => {
                prefix_only && matches!(gap, ReadGap::Any | ReadGap::PrefixOnly)
            }
            _ => true,
        }
    }

    pub fn includes(self, observation: &Observation) -> bool {
        match self.observation() {
            None => true,
            Some(ObservationFilter::AwaitingObservation) => {
                matches!(observation, Observation::AwaitingObservation)
            }
            Some(ObservationFilter::ReadGap { gap }) => gap.includes(observation),
            Some(ObservationFilter::Evidence { label }) => {
                matches!(observation, Observation::Observed { sample, .. }
                    if sample.observations.contains(&label.label()))
            }
            Some(ObservationFilter::EvidencePair { first, second }) => {
                first != second
                    && matches!(observation, Observation::Observed { sample, .. }
                    if sample.observations.contains(&first.label())
                        && sample.observations.contains(&second.label()))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub observed: u32,
    pub awaiting_observation: u32,
    pub above_read_limit: u32,
    pub untracked: u32,
}

impl Coverage {
    pub fn record(&mut self, observation: &Observation) {
        match observation {
            Observation::Observed { .. } => self.observed += 1,
            Observation::AwaitingObservation => self.awaiting_observation += 1,
            Observation::AboveReadLimit => self.above_read_limit += 1,
            Observation::Untracked => self.untracked += 1,
        }
    }

    fn total(self) -> u64 {
        [
            self.observed,
            self.awaiting_observation,
            self.above_read_limit,
            self.untracked,
        ]
        .into_iter()
        .map(u64::from)
        .sum()
    }

    pub fn accounts_for(self, candidates: u32) -> bool {
        self.total() == u64::from(candidates)
    }

    fn supports(self, page: Self) -> bool {
        page.observed <= self.observed
            && page.awaiting_observation <= self.awaiting_observation
            && page.above_read_limit <= self.above_read_limit
            && page.untracked <= self.untracked
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Observation {
    Observed {
        sequence: i64,
        #[serde(deserialize_with = "wire::record")]
        sample: SampleEvidence,
    },
    AwaitingObservation,
    AboveReadLimit,
    Untracked,
}

impl Observation {
    pub fn read_gap(&self) -> Option<ReadGap> {
        match self {
            Self::Observed { sample, .. } => sample.prefix_only.then_some(ReadGap::PrefixOnly),
            Self::AwaitingObservation => Some(ReadGap::AwaitingObservation),
            Self::AboveReadLimit => Some(ReadGap::AboveReadLimit),
            Self::Untracked => Some(ReadGap::FileVersionUnavailable),
        }
    }

    fn credential_status(&self, evidence: FormatEvidence) -> Option<Status> {
        let reason = match self {
            Self::Observed { sample, .. } => return sample.credential_status(evidence),
            Self::AwaitingObservation => UnassessedReason::AwaitingObservation,
            Self::AboveReadLimit => UnassessedReason::AboveReadLimit,
            Self::Untracked => UnassessedReason::FileVersionUnavailable,
        };
        Some(Status::Unassessed { reason })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonCount {
    pub reason: UnassessedReason,
    pub count: u32,
}

/// One rule assessed against every recorded occurrence at the page's cutoff.
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureAssessment {
    #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
    label: FormatEvidence,
    #[serde(deserialize_with = "wire::record")]
    counts: Counts,
    #[serde(deserialize_with = "wire::records")]
    unassessed_reasons: Vec<ReasonCount>,
}

impl CaptureAssessment {
    pub fn new(label: FormatEvidence) -> Option<Self> {
        label.is_credential_observation().then_some(Self {
            label,
            counts: Counts::default(),
            unassessed_reasons: Vec::new(),
        })
    }

    pub fn label(&self) -> FormatEvidence {
        self.label
    }

    pub fn counts(&self) -> &Counts {
        &self.counts
    }

    pub fn unassessed_reasons(&self) -> &[ReasonCount] {
        &self.unassessed_reasons
    }

    pub fn record(&mut self, observation: &Observation) -> Option<()> {
        self.include(observation.credential_status(self.label)?)
    }

    fn include(&mut self, status: Status) -> Option<()> {
        if let Status::Unassessed { reason } = status {
            self.add_reason(reason, 1)?;
        }
        self.counts.include(status);
        Some(())
    }

    fn add_reason(&mut self, reason: UnassessedReason, count: u32) -> Option<()> {
        match self
            .unassessed_reasons
            .binary_search_by_key(&reason, |row| row.reason)
        {
            Ok(index) => {
                let row = &mut self.unassessed_reasons[index];
                row.count = row.count.checked_add(count)?;
            }
            Err(index) => self
                .unassessed_reasons
                .insert(index, ReasonCount { reason, count }),
        }
        Some(())
    }

    fn combined(&self, other: &Self) -> Option<Self> {
        if self.label != other.label {
            return None;
        }
        let mut result = Self::new(self.label)?;
        result.counts = Counts {
            observed: self.counts.observed.checked_add(other.counts.observed)?,
            no_match: self.counts.no_match.checked_add(other.counts.no_match)?,
            unassessed: self
                .counts
                .unassessed
                .checked_add(other.counts.unassessed)?,
        };
        for row in self
            .unassessed_reasons
            .iter()
            .chain(&other.unassessed_reasons)
        {
            result.add_reason(row.reason, row.count)?;
        }
        Some(result)
    }

    fn supports(&self, selected: &Self) -> bool {
        self.counts.observed >= selected.counts.observed
            && self.counts.no_match >= selected.counts.no_match
            && selected
                .unassessed_reasons
                .iter()
                .all(|row| self.reason_count(row.reason) >= row.count)
    }

    fn reason_count(&self, reason: UnassessedReason) -> u32 {
        self.unassessed_reasons
            .binary_search_by_key(&reason, |row| row.reason)
            .ok()
            .map_or(0, |index| self.unassessed_reasons[index].count)
    }

    fn validate(&self, coverage: Coverage, items: &[Entry]) -> Option<()> {
        let mut visible = Self::new(self.label)?;
        let counts = &self.counts;
        if counts
            .observed
            .checked_add(counts.no_match)?
            .checked_add(counts.unassessed)?
            != coverage.total() as usize
            || self.unassessed_reasons.iter().any(|row| row.count == 0)
            || self
                .unassessed_reasons
                .windows(2)
                .any(|pair| pair[0].reason >= pair[1].reason)
            || self
                .unassessed_reasons
                .iter()
                .map(|row| u64::from(row.count))
                .sum::<u64>()
                != counts.unassessed as u64
            || self.reason_count(UnassessedReason::AwaitingObservation)
                != coverage.awaiting_observation
            || self.reason_count(UnassessedReason::AboveReadLimit) != coverage.above_read_limit
            || self.reason_count(UnassessedReason::FileVersionUnavailable) != coverage.untracked
        {
            return None;
        }
        for item in items {
            visible.record(&item.observation)?;
        }
        self.supports(&visible).then_some(())
    }
}

fn read_assessment<'de, D: Deserializer<'de>>(d: D) -> Result<Option<CaptureAssessment>, D::Error> {
    wire::record(d).map(Some)
}

fn read_survey<'de, D: Deserializer<'de>>(d: D) -> Result<Option<CredentialSurvey>, D::Error> {
    wire::record(d).map(Some)
}

fn read_references<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<WorkloadReferences>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(deserialize_with = "wire::record")]
    pub position: Position,
    #[serde(deserialize_with = "wire::record")]
    pub observation: Observation,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub through: i64,
    pub after: Option<u32>,
    pub next_after: Option<u32>,
    #[serde(deserialize_with = "wire::record")]
    pub filter: Filter,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceMatches {
    pub occurrences: u32,
    pub prefixes: u32,
    pub before_page: u32,
}

impl EvidenceMatches {
    pub fn record(&mut self, ordinal: u32, after: Option<u32>, observation: &Observation) {
        self.occurrences += 1;
        self.prefixes += u32::from(observation.read_gap() == Some(ReadGap::PrefixOnly));
        self.before_page += u32::from(after.is_some_and(|after| ordinal <= after));
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    schema_version: u8,
    #[serde(
        default,
        deserialize_with = "read_source",
        skip_serializing_if = "Option::is_none"
    )]
    source: Option<Source>,
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    #[serde(deserialize_with = "wire::record")]
    pub coverage: Coverage,
    #[serde(
        default,
        deserialize_with = "read_profile_coverage",
        skip_serializing_if = "Option::is_none"
    )]
    profile_coverage: Option<Coverage>,
    #[serde(
        default,
        deserialize_with = "read_prefix_count",
        skip_serializing_if = "Option::is_none"
    )]
    selected_prefix_observed: Option<u32>,
    #[serde(
        default,
        deserialize_with = "read_evidence_matches",
        skip_serializing_if = "Option::is_none"
    )]
    evidence_matches: Option<EvidenceMatches>,
    #[serde(deserialize_with = "wire::record")]
    pub window: Window,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<Entry>,
    #[serde(
        default,
        deserialize_with = "read_assessment",
        skip_serializing_if = "Option::is_none"
    )]
    capture_assessment: Option<CaptureAssessment>,
    #[serde(
        default,
        deserialize_with = "read_survey",
        skip_serializing_if = "Option::is_none"
    )]
    credential_survey: Option<CredentialSurvey>,
    #[serde(
        default,
        deserialize_with = "read_references",
        skip_serializing_if = "Option::is_none"
    )]
    workload_references: Option<WorkloadReferences>,
}

/// A producer's source claim, preserved independently of the evidence labels.
/// Earlier page schemas describe synthetic fixtures and omit this field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    LocalCatalog,
}

fn read_source<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Source>, D::Error> {
    Source::deserialize(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct AssessedOccurrence {
    pub position: Position,
    #[serde(flatten)]
    pub status: Status,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CredentialCoverage<'a> {
    pub label: &'static str,
    pub capture: &'a Capture,
    pub capture_coverage: Coverage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_coverage: Option<Coverage>,
    pub window: Window,
    pub page_counts: Counts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_assessment: Option<&'a CaptureAssessment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_assessment: Option<&'a CaptureAssessment>,
    pub absence_is_not_proof: bool,
    pub occurrences: Vec<AssessedOccurrence>,
}

fn read_profile_coverage<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Coverage>, D::Error> {
    wire::record(d).map(Some)
}

fn read_prefix_count<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    u32::deserialize(d).map(Some)
}

fn read_evidence_matches<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<EvidenceMatches>, D::Error> {
    wire::record(d).map(Some)
}

impl Page {
    pub fn new(
        capture: Capture,
        coverage: Coverage,
        window: Window,
        items: Vec<Entry>,
    ) -> Option<Self> {
        Self::new_with_profile_coverage(capture, coverage, window, items, None)
    }

    pub fn new_with_profile_coverage(
        capture: Capture,
        coverage: Coverage,
        window: Window,
        items: Vec<Entry>,
        profile_coverage: Option<Coverage>,
    ) -> Option<Self> {
        Self::new_with_read_coverage(capture, coverage, window, items, profile_coverage, None)
    }

    pub fn new_with_read_coverage(
        capture: Capture,
        coverage: Coverage,
        window: Window,
        items: Vec<Entry>,
        profile_coverage: Option<Coverage>,
        selected_prefix_observed: Option<u32>,
    ) -> Option<Self> {
        let page = Self {
            schema_version: 1,
            source: None,
            capture,
            coverage,
            profile_coverage,
            selected_prefix_observed,
            evidence_matches: None,
            window,
            items,
            capture_assessment: None,
            credential_survey: None,
            workload_references: None,
        };
        page.checked()
    }

    /// Mark a review produced from a nonfixture catalog. This does not certify
    /// the producer or authorize reads; the storage adapter checks that scope.
    pub fn with_local_catalog(mut self) -> Option<Self> {
        self.source = Some(Source::LocalCatalog);
        self.checked()
    }

    pub fn is_synthetic(&self) -> bool {
        self.source.is_none()
    }

    pub fn with_capture_assessment(mut self, assessment: CaptureAssessment) -> Option<Self> {
        self.capture_assessment = Some(assessment);
        self.checked()
    }

    pub fn capture_assessment(&self) -> Option<&CaptureAssessment> {
        self.capture_assessment.as_ref()
    }

    pub fn credential_survey(&self) -> Option<&CredentialSurvey> {
        self.credential_survey.as_ref()
    }

    pub fn with_workload_references(
        mut self,
        through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        self.workload_references = Some(WorkloadReferences::new(through, &self.items, receipt));
        self.checked()
    }

    pub fn workload_references(&self) -> Option<&WorkloadReferences> {
        self.workload_references.as_ref()
    }

    pub fn profile_coverage(&self) -> Option<Coverage> {
        self.profile_coverage
    }

    pub fn matching_read_gaps(&self) -> Option<usize> {
        self.window.filter.read_gap()?.matching_count(
            self.profile_coverage.unwrap_or(self.coverage),
            self.selected_prefix_observed?,
        )
    }

    pub fn with_evidence_matches(mut self, counts: EvidenceMatches) -> Option<Self> {
        self.evidence_matches = Some(counts);
        self.checked()
    }

    pub fn evidence_matches(&self) -> Option<EvidenceMatches> {
        self.evidence_matches
    }

    fn max_bytes(&self) -> usize {
        let page = if self.credential_survey.is_some() {
            MAX_SURVEY_PAGE_BYTES
        } else {
            MAX_FORMAT_PAGE_BYTES
        };
        let detailed = self
            .items
            .iter()
            .filter(|entry| {
                matches!(&entry.observation, Observation::Observed { sample, .. }
                if sample.terraform_resources.is_some() || sample.registry_auth.is_some())
            })
            .count();
        page + detailed * MAX_SAMPLE_DETAIL_BYTES
            + self.workload_references.is_some() as usize * (MAX_REFERENCE_BYTES + 128)
    }

    fn expected_schema(&self) -> u8 {
        if !self.is_synthetic() {
            return 10;
        }
        if self.evidence_matches.is_some() {
            9
        } else if self.window.filter.read_gap().is_some() {
            8
        } else if self.credential_survey.is_some() {
            7
        } else if matches!(
            self.window.filter.observation(),
            Some(ObservationFilter::EvidencePair { .. })
        ) {
            6
        } else if self.window.filter.profile().is_some() {
            5
        } else if self.workload_references.is_some() {
            4
        } else if self.capture_assessment.is_some() {
            3
        } else if self.items.iter().any(|entry| {
            matches!(&entry.observation, Observation::Observed { sample, .. } if sample.prefix_only)
        }) {
            2
        } else {
            1
        }
    }

    fn checked(mut self) -> Option<Self> {
        self.schema_version = self.expected_schema();
        self.validate()?;
        (serde_json::to_vec(&self).ok()?.len() < self.max_bytes()).then_some(self)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(page): Object<Self> = serde_json::from_slice(bytes).ok()?;
        page.validate()?;
        (bytes.len() <= page.max_bytes()).then_some(page)
    }

    /// Assess the returned occurrences at the page's pinned observation cutoff.
    pub fn credential_coverage(&self, evidence: FormatEvidence) -> Option<CredentialCoverage<'_>> {
        if !evidence.is_credential_observation() || self.validate().is_none() {
            return None;
        }
        let mut page_counts = Counts::default();
        let mut occurrences = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let status = item.observation.credential_status(evidence)?;
            page_counts.include(status);
            occurrences.push(AssessedOccurrence {
                position: item.position,
                status,
            });
        }
        let survey = self.credential_survey();
        Some(CredentialCoverage {
            label: evidence.label(),
            capture: &self.capture,
            capture_coverage: self.coverage,
            profile_coverage: self.profile_coverage,
            window: self.window,
            page_counts,
            capture_assessment: self
                .capture_assessment()
                .filter(|assessment| assessment.label == evidence)
                .or_else(|| {
                    survey?
                        .capture()
                        .iter()
                        .find(|assessment| assessment.label == evidence)
                }),
            profile_assessment: survey
                .and_then(CredentialSurvey::profile)
                .and_then(|profile| {
                    profile
                        .iter()
                        .find(|assessment| assessment.label == evidence)
                }),
            absence_is_not_proof: true,
            occurrences,
        })
    }

    fn validate(&self) -> Option<()> {
        let window = self.window;
        let first = window.after.map_or(0, |after| after.saturating_add(1));
        if self.schema_version != self.expected_schema()
            || (!self.is_synthetic() && self.workload_references.is_some())
            || (self.capture_assessment.is_some() && self.credential_survey.is_some())
            || !self.capture.valid()
            || !window.filter.valid()
            || window.filter.profile().is_some() != self.profile_coverage.is_some()
            || window.filter.read_gap().is_some() != self.selected_prefix_observed.is_some()
            || (self.evidence_matches.is_some() && !window.filter.is_evidence())
            || self.profile_coverage.is_some_and(|coverage| {
                !self.coverage.supports(coverage)
                    || (coverage.total() != 0
                        && window.filter.profile().is_some_and(|profile| {
                            !profile.available_in(self.capture.profile_registry_version)
                        }))
            })
            || self
                .workload_references()
                .is_some_and(|references| !references.valid(&self.capture, &self.items))
            || self.coverage.total() != u64::from(self.capture.candidates)
            || i64::from(self.coverage.observed) > window.through
            || window
                .after
                .is_some_and(|after| after >= self.capture.candidates)
            || self.items.len() > PAGE_SIZE
            || window.next_after.is_some_and(|after| {
                self.items.len() != PAGE_SIZE
                    || self.items.last().map(|entry| entry.position.ordinal) != Some(after)
                    || after.saturating_add(1) >= self.capture.candidates
            })
        {
            return None;
        }
        let selected = self.profile_coverage.unwrap_or(self.coverage);
        let observation = window.filter.observation();
        let (minimum, possible) = match observation {
            None => (selected.total() as usize, selected.total() as usize),
            Some(ObservationFilter::AwaitingObservation) => (
                selected.awaiting_observation as usize,
                selected.awaiting_observation as usize,
            ),
            Some(ObservationFilter::ReadGap { .. }) => {
                let count = self.matching_read_gaps()?;
                (count, count)
            }
            Some(ObservationFilter::Evidence { .. } | ObservationFilter::EvidencePair { .. }) => {
                (0, selected.observed as usize)
            }
        };
        if self.items.len() > possible || (window.next_after.is_some() && possible <= PAGE_SIZE) {
            return None;
        }
        if window.filter == Filter::All {
            let remaining = (self.capture.candidates - first) as usize;
            if self.items.len() != remaining.min(PAGE_SIZE)
                || window.next_after.is_some() != (remaining > PAGE_SIZE)
            {
                return None;
            }
        } else {
            let minimum = if window.filter.read_gap().is_some() {
                minimum.saturating_sub(first as usize)
            } else if window.after.is_none() {
                minimum
            } else {
                0
            };
            if self.items.len() < minimum.min(PAGE_SIZE)
                || (minimum > PAGE_SIZE && window.next_after.is_none())
            {
                return None;
            }
        }
        let completed = timestamp(&self.capture.completed_at)
            .ok()?
            .timestamp_nanos_opt()?;
        let mut count = Coverage::default();
        let mut prefixes = 0;
        let mut sequences = BTreeSet::new();
        let mut next = first;
        for item in &self.items {
            let Position { ordinal, profile } = item.position;
            if ordinal < next
                || ordinal >= self.capture.candidates
                || (window.filter == Filter::All && ordinal != next)
                || !profile.available_in(self.capture.profile_registry_version)
                || !window.filter.matches_profile(profile)
                || !window.filter.includes(&item.observation)
            {
                return None;
            }
            if let Observation::Observed { sequence, sample } = &item.observation {
                if !(1..=window.through).contains(sequence)
                    || !sequences.insert(*sequence)
                    || sample.position != 0
                    || !sample.valid()
                    || timestamp(&sample.observed_at).ok()?.timestamp_nanos_opt()? < completed
                {
                    return None;
                }
            }
            count.record(&item.observation);
            prefixes += u32::from(item.observation.read_gap() == Some(ReadGap::PrefixOnly));
            next = ordinal + 1;
        }
        self.coverage.supports(count).then_some(())?;
        if self
            .profile_coverage
            .is_some_and(|coverage| !coverage.supports(count))
        {
            return None;
        }
        if self.selected_prefix_observed.is_some_and(|total| {
            prefixes > total || count.observed - prefixes > selected.observed - total
        }) {
            return None;
        }
        if let Some(matches) = self.evidence_matches {
            let remaining = matches.occurrences.checked_sub(matches.before_page)? as usize;
            let whole = matches.occurrences.checked_sub(matches.prefixes)?;
            if matches.occurrences > selected.observed
                || matches.before_page > first
                || remaining > (self.capture.candidates - first) as usize
                || self.items.len() != remaining.min(PAGE_SIZE)
                || window.next_after.is_some() != (remaining > PAGE_SIZE)
                || prefixes > matches.prefixes
                || count.observed - prefixes > whole
            {
                return None;
            }
        }
        if let Some(assessment) = self.capture_assessment() {
            assessment.validate(self.coverage, &self.items)?;
        }
        if let Some(survey) = self.credential_survey() {
            survey.validate(self.coverage, self.profile_coverage, &self.items)?;
        }
        Some(())
    }
}
