//! Compare explicitly aligned archived occurrences from one catalog.
use super::{
    history::{Entry as Observation, ExportRequest, ExportSelection},
    sample_valid_at, BATCH_SIZE, MAX_SAMPLE_BYTES,
};
use crate::{
    file_objects::history::{compare_archived_samples, Capture, FormatComparison, Position},
    formats::{
        read_label,
        reconciliation::{
            classify_paired, CredentialReview, EvidenceStatus, ReferenceCoverage, ReferenceImpact,
            ReferencePage, ReferenceTimes, RowReferences,
        },
        write_label, FormatEvidence,
    },
    graph::timestamp,
    scan_lineage::{ReferenceReceipt, MAX_REFERENCE_BYTES},
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeSet;

pub const MAX_REQUEST_BYTES: usize = BATCH_SIZE * 160 + 512;
const MAX_FORMAT_BYTES: usize = 2 * BATCH_SIZE * (MAX_SAMPLE_BYTES + 160) + 1024;
pub const MAX_BYTES: usize = MAX_FORMAT_BYTES + 2 * MAX_REFERENCE_BYTES;

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    #[serde(deserialize_with = "wire::record")]
    pub earlier: ExportSelection,
    #[serde(deserialize_with = "wire::record")]
    pub later: ExportSelection,
}

pub struct Query {
    runs: [RunId; 2],
    through: Option<i64>,
    credential_rule: Option<FormatEvidence>,
    references: Option<Option<i64>>,
    pairs: Vec<Selection>,
}

impl Query {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            schema_version: u8,
            earlier: String,
            later: String,
            through: Option<i64>,
            #[serde(default, deserialize_with = "read_rule")]
            credential_rule: Option<FormatEvidence>,
            #[serde(default)]
            with_references: bool,
            references_through: Option<i64>,
            #[serde(deserialize_with = "wire::records")]
            pairs: Vec<Selection>,
        }

        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request) = serde_json::from_slice::<Object<Request>>(bytes).ok()?;
        let runs = [
            RunId::parse(&request.earlier)?,
            RunId::parse(&request.later)?,
        ];
        if request.schema_version != 1
            || runs[0] == runs[1]
            || request
                .references_through
                .is_some_and(|through| through < 0 || !request.with_references)
        {
            return None;
        }
        let mut pairs = request.pairs;
        pairs.sort_unstable_by_key(|pair| pair.earlier.ordinal);
        if !valid_alignment(
            pairs
                .iter()
                .map(|pair| [pair.earlier.ordinal, pair.later.ordinal]),
        ) {
            return None;
        }
        let query = Self {
            runs,
            through: request.through,
            credential_rule: request.credential_rule,
            references: request
                .with_references
                .then_some(request.references_through),
            pairs,
        };
        query.exports()?;
        Some(query)
    }

    pub fn runs(&self) -> [&RunId; 2] {
        self.runs.each_ref()
    }

    pub fn through(&self) -> Option<i64> {
        self.through
    }

    pub fn credential_rule(&self) -> Option<FormatEvidence> {
        self.credential_rule
    }

    pub fn references(&self) -> Option<Option<i64>> {
        self.references
    }

    pub fn pairs(&self) -> &[Selection] {
        &self.pairs
    }

    pub fn exports(&self) -> Option<[ExportRequest; 2]> {
        Some([
            ExportRequest::new(
                self.through,
                self.pairs.iter().map(|pair| pair.earlier).collect(),
            )?,
            ExportRequest::new(
                self.through,
                self.pairs.iter().map(|pair| pair.later).collect(),
            )?,
        ])
    }
}

fn read_rule<'de, D: Deserializer<'de>>(d: D) -> Result<Option<FormatEvidence>, D::Error> {
    let rule = read_label(d)?;
    rule.is_credential_observation()
        .then_some(Some(rule))
        .ok_or_else(|| serde::de::Error::custom("expected a credential rule"))
}

fn write_rule<S: Serializer>(
    rule: &Option<FormatEvidence>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match rule {
        Some(rule) => write_label(rule, serializer),
        None => serializer.serialize_none(),
    }
}

fn valid_alignment(pairs: impl ExactSizeIterator<Item = [u32; 2]>) -> bool {
    if !(1..=BATCH_SIZE).contains(&pairs.len()) {
        return false;
    }
    let mut previous = None;
    let mut later_positions = BTreeSet::new();
    for [earlier, later] in pairs {
        if previous.is_some_and(|ordinal| ordinal >= earlier) || !later_positions.insert(later) {
            return false;
        }
        previous = Some(earlier);
    }
    true
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    #[serde(deserialize_with = "wire::record")]
    pub position: Position,
    #[serde(deserialize_with = "optional_observation")]
    pub observation: Option<Observation>,
}

fn optional_observation<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Observation>, D::Error> {
    Option::<Object<Observation>>::deserialize(d)
        .map(|observation| observation.map(|Object(observation)| observation))
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    #[serde(deserialize_with = "wire::record")]
    pub earlier: Endpoint,
    #[serde(deserialize_with = "wire::record")]
    pub later: Endpoint,
}

impl Pair {
    fn ordinals(&self) -> [u32; 2] {
        [self.earlier.position.ordinal, self.later.position.ordinal]
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    earlier: Capture,
    #[serde(deserialize_with = "wire::record")]
    later: Capture,
    through: i64,
    #[serde(
        default,
        deserialize_with = "read_rule",
        serialize_with = "write_rule",
        skip_serializing_if = "Option::is_none"
    )]
    credential_rule: Option<FormatEvidence>,
    #[serde(deserialize_with = "wire::records")]
    pairs: Vec<Pair>,
    #[serde(
        default,
        deserialize_with = "optional_references",
        skip_serializing_if = "Option::is_none"
    )]
    references: Option<ReferencePage>,
}

fn optional_references<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ReferencePage>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Serialize)]
pub struct Row<'a> {
    pub earlier: &'a Endpoint,
    pub later: &'a Endpoint,
    pub status: EvidenceStatus,
    #[serde(serialize_with = "write_comparison")]
    pub format: FormatComparison,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialReview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_references: Option<RowReferences<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_impact: Option<ReferenceImpact<'a>>,
}

fn write_comparison<S: Serializer>(
    comparison: &FormatComparison,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    comparison.serialize_paired_by("explicit_occurrence_alignment", serializer)
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: &'a Capture,
    pub later: &'a Capture,
    pub through: i64,
    pub credential_rule: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_coverage: Option<ReferenceCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_times: Option<ReferenceTimes>,
    pub rows: Vec<Row<'a>>,
}

impl Comparison {
    pub fn new(
        earlier: Capture,
        later: Capture,
        through: i64,
        credential_rule: Option<FormatEvidence>,
        pairs: Vec<Pair>,
    ) -> Option<Self> {
        let comparison = Self {
            schema_version: 1,
            earlier,
            later,
            through,
            credential_rule,
            pairs,
            references: None,
        };
        comparison.valid()?;
        Some(comparison)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        comparison.valid()?;
        (bytes.len() <= comparison.byte_limit()).then_some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.valid()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= self.byte_limit()).then_some(bytes)
    }

    fn byte_limit(&self) -> usize {
        if self.references.is_some() {
            MAX_BYTES
        } else {
            MAX_FORMAT_BYTES
        }
    }

    pub fn with_workload_references(
        mut self,
        through: i64,
        receipts: [Option<ReferenceReceipt>; 2],
    ) -> Option<Self> {
        self.references = Some(ReferencePage::for_positions(
            through,
            &self.positions(),
            receipts,
        ));
        self.schema_version = 2;
        self.valid()?;
        Some(self)
    }

    fn positions(&self) -> [BTreeSet<u32>; 2] {
        [
            self.pairs
                .iter()
                .map(|pair| pair.earlier.position.ordinal)
                .collect(),
            self.pairs
                .iter()
                .map(|pair| pair.later.position.ordinal)
                .collect(),
        ]
    }

    pub fn report(&self) -> Option<Report<'_>> {
        self.report_with_times(None)
    }

    pub fn reference_times(
        &self,
        first: &str,
        second: &str,
        known_at: Option<&str>,
    ) -> Option<ReferenceTimes> {
        self.references.as_ref()?;
        ReferenceTimes::for_captures([&self.earlier, &self.later], [first, second], known_at)
    }

    pub fn report_at_reference_times(&self, times: ReferenceTimes) -> Option<Report<'_>> {
        self.references.as_ref()?;
        if !times.valid_for(&self.earlier, &self.later) {
            return None;
        }
        self.report_with_times(Some(times))
    }

    fn report_with_times(&self, times: Option<ReferenceTimes>) -> Option<Report<'_>> {
        self.valid()?;
        let rows = self
            .pairs
            .iter()
            .map(|pair| {
                let [earlier, later] = [&pair.earlier, &pair.later].map(|endpoint| {
                    endpoint
                        .observation
                        .as_ref()
                        .map(|observation| &observation.sample)
                });
                let format = compare_archived_samples(earlier, later);
                let status = classify_paired(Some(&format), earlier.is_some() && later.is_some());
                let credential = match self.credential_rule {
                    Some(rule) => {
                        Some(CredentialReview::for_samples(rule, [earlier, later], true)?)
                    }
                    None => None,
                };
                let references = self
                    .references
                    .as_ref()
                    .map(|references| references.for_ordinals(pair.ordinals().map(Some)));
                let (workload_references, workload_impact) = match times {
                    Some(times) => (
                        None,
                        references.map(|references| references.impact_at(times)),
                    ),
                    None => (references, None),
                };
                Some(Row {
                    earlier: &pair.earlier,
                    later: &pair.later,
                    status,
                    format,
                    credential,
                    workload_references,
                    workload_impact,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Report {
            earlier: &self.earlier,
            later: &self.later,
            through: self.through,
            credential_rule: self.credential_rule.map(FormatEvidence::label),
            reference_coverage: self.references.as_ref().map(ReferencePage::coverage),
            reference_times: times,
            rows,
        })
    }

    fn valid(&self) -> Option<()> {
        if !matches!(
            (self.schema_version, &self.references),
            (1, None) | (2, Some(_))
        ) || self.through < 0
            || !self.earlier.valid()
            || !self.later.valid()
            || self.earlier.sequence == self.later.sequence
            || self
                .credential_rule
                .is_some_and(|rule| !rule.is_credential_observation())
            || !valid_alignment(self.pairs.iter().map(Pair::ordinals))
        {
            return None;
        }
        let earlier_ns = timestamp(&self.earlier.completed_at)
            .ok()?
            .timestamp_nanos_opt()?;
        let later_ns = timestamp(&self.later.completed_at)
            .ok()?
            .timestamp_nanos_opt()?;
        if earlier_ns >= later_ns {
            return None;
        }
        let mut sequences = BTreeSet::new();
        let mut earlier_sources = BTreeSet::new();
        let mut later_sources = BTreeSet::new();
        for pair in &self.pairs {
            for (endpoint, capture, completed, sources) in [
                (
                    &pair.earlier,
                    &self.earlier,
                    earlier_ns,
                    &mut earlier_sources,
                ),
                (&pair.later, &self.later, later_ns, &mut later_sources),
            ] {
                if endpoint.position.ordinal >= capture.candidates
                    || !endpoint
                        .position
                        .profile
                        .available_in(capture.profile_registry_version)
                    || endpoint.observation.as_ref().is_some_and(|observation| {
                        !(1..=self.through).contains(&observation.sequence)
                            || !sequences.insert(observation.sequence)
                            || observation.source_sequence <= 0
                            || !sources.insert(observation.source_sequence)
                            || !sample_valid_at(&observation.sample, completed)
                    })
                {
                    return None;
                }
            }
        }
        if let Some(references) = &self.references {
            if !references.valid(&self.earlier, &self.later, &self.positions()) {
                return None;
            }
        }
        Some(())
    }
}
