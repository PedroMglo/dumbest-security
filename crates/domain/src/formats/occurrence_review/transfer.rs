//! Explicit transfer of redacted observations from one archived scan.
use super::{
    capture_impact::{read_profile, Query},
    impact::read_second_label,
    Filter,
};
use crate::{
    formats::{read_label, FormatEvidence, SampleEvidence},
    graph::timestamp,
    snapshot::{self, Snapshot},
    wire::{self, Object},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

pub mod archive;
pub mod history;
pub mod paired;

pub const BATCH_SIZE: usize = 128;
pub const MAX_SAMPLE_BYTES: usize = 2048;
pub const MAX_BYTES: usize = snapshot::MAX_BYTES + BATCH_SIZE * (MAX_SAMPLE_BYTES + 96) + 128;
pub const MAX_ELIGIBILITY_BYTES: usize = snapshot::MAX_BYTES + snapshot::MAX_PROFILES + 128;
pub const MAX_REVIEW_REQUEST_BYTES: usize = 1024;

/// A pre-observation eligibility state. Transport contains no filesystem metadata.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReadEligibility {
    Untracked,
    WholeFile,
    AboveReadLimit,
}

impl ReadEligibility {
    fn code(self) -> char {
        match self {
            Self::Untracked => 'u',
            Self::WholeFile => 'w',
            Self::AboveReadLimit => 'h',
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            b'u' => Self::Untracked,
            b'w' => Self::WholeFile,
            b'h' => Self::AboveReadLimit,
            _ => return None,
        })
    }

    pub fn unobserved(self) -> super::Observation {
        match self {
            Self::Untracked => super::Observation::Untracked,
            Self::WholeFile => super::Observation::AwaitingObservation,
            Self::AboveReadLimit => super::Observation::AboveReadLimit,
        }
    }

    pub fn accepts(self, sample: &SampleEvidence) -> bool {
        match self {
            Self::Untracked => false,
            Self::WholeFile => !sample.prefix_only,
            Self::AboveReadLimit => sample.prefix_only || sample.allows_extended_state_read(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Eligibility {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    /// One ASCII code per occurrence in scan ordinal order.
    eligibility: String,
}

impl Eligibility {
    pub fn new(scan: Snapshot, states: impl IntoIterator<Item = ReadEligibility>) -> Option<Self> {
        let report = Self {
            schema_version: 1,
            scan,
            eligibility: states
                .into_iter()
                .take(snapshot::MAX_PROFILES + 1)
                .map(ReadEligibility::code)
                .collect(),
        };
        report.valid().then_some(report)
    }

    pub fn scan(&self) -> &Snapshot {
        &self.scan
    }

    pub fn states_bytes(&self) -> &[u8] {
        self.eligibility.as_bytes()
    }

    pub fn read_states(scan: &Snapshot, bytes: &[u8]) -> Option<Vec<ReadEligibility>> {
        if bytes.len() > snapshot::MAX_PROFILES
            || bytes.len() as u64 != scan.summary().unique_candidates
        {
            return None;
        }
        bytes
            .iter()
            .copied()
            .map(ReadEligibility::from_code)
            .collect()
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.scan.graph().is_ok()
            && Self::read_states(&self.scan, self.states_bytes()).is_some()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_ELIGIBILITY_BYTES {
            return None;
        }
        let Object(report) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        report.valid().then_some(report)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_ELIGIBILITY_BYTES).then_some(bytes)
    }
}

#[derive(Clone, Copy, Default)]
pub struct ReviewRequest {
    pub through: Option<i64>,
    pub after: Option<u32>,
    pub filter: Filter,
    pub assess: Option<FormatEvidence>,
    pub assess_all: bool,
    pub with_references: bool,
    pub references_through: Option<i64>,
    pub count_matches: bool,
}

impl ReviewRequest {
    pub fn valid(&self) -> bool {
        self.assess
            .is_none_or(|label| label.is_credential_observation() && !self.assess_all)
            && self.filter.valid()
            && (!self.count_matches || self.filter.is_evidence())
            && self.through.is_none_or(|through| through >= 0)
            && self.references_through.is_none_or(|through| through >= 0)
            && (self.with_references || self.references_through.is_none())
            && self.after.is_none_or(|after| {
                (after as usize) < snapshot::MAX_PROFILES
                    && self.through.is_some()
                    && (!self.with_references || self.references_through.is_some())
            })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            schema_version: u8,
            through: Option<i64>,
            after: Option<u32>,
            #[serde(default, deserialize_with = "wire::record")]
            filter: Filter,
            assess: Option<String>,
            #[serde(default)]
            assess_all: bool,
            #[serde(default)]
            with_references: bool,
            references_through: Option<i64>,
            #[serde(default)]
            count_matches: bool,
        }

        if bytes.len() > MAX_REVIEW_REQUEST_BYTES {
            return None;
        }
        let Object(request) = serde_json::from_slice::<Object<Request>>(bytes).ok()?;
        if request.schema_version != 1 {
            return None;
        }
        let assess = match request.assess {
            Some(label) => Some(FormatEvidence::from_label(&label)?),
            None => None,
        };
        let request = Self {
            through: request.through,
            after: request.after,
            filter: request.filter,
            assess,
            assess_all: request.assess_all,
            with_references: request.with_references,
            references_through: request.references_through,
            count_matches: request.count_matches,
        };
        request.valid().then_some(request)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub ordinal: u32,
    pub source_sequence: i64,
    #[serde(deserialize_with = "wire::record")]
    pub sample: SampleEvidence,
}

impl Observation {
    fn valid(&self, scan: &Snapshot) -> bool {
        self.source_sequence > 0
            && scan.profile_at(self.ordinal).is_some()
            && sample_valid_at(&self.sample, scan.completed_ns())
    }

    pub fn sample_bytes(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(&self.sample).ok()?;
        (bytes.len() <= MAX_SAMPLE_BYTES).then_some(bytes)
    }

    pub fn from_stored(
        scan: &Snapshot,
        ordinal: u32,
        source_sequence: i64,
        bytes: &[u8],
    ) -> Option<Self> {
        if bytes.len() > MAX_SAMPLE_BYTES {
            return None;
        }
        let Object(sample) = serde_json::from_slice(bytes).ok()?;
        let observation = Self {
            ordinal,
            source_sequence,
            sample,
        };
        (observation.valid(scan) && observation.sample_bytes()? == bytes).then_some(observation)
    }
}

fn sample_valid_at(sample: &SampleEvidence, completed_ns: i64) -> bool {
    sample.position == 0
        && sample.valid()
        && sample.observed_at.len() <= 64
        && timestamp(&sample.observed_at)
            .ok()
            .and_then(|date| date.timestamp_nanos_opt())
            .is_some_and(|date| date >= completed_ns)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    #[serde(deserialize_with = "wire::records")]
    observations: Vec<Observation>,
}

impl Batch {
    pub fn new(scan: Snapshot, observations: Vec<Observation>) -> Option<Self> {
        Self::versioned(1, scan, observations)
    }

    pub fn from_selected_observations(
        scan: Snapshot,
        observations: Vec<Observation>,
    ) -> Option<Self> {
        Self::versioned(Self::schema_for(&observations), scan, observations)
    }

    fn schema_for(observations: &[Observation]) -> u8 {
        if observations
            .windows(2)
            .any(|pair| pair[0].ordinal == pair[1].ordinal)
        {
            2
        } else {
            1
        }
    }

    fn versioned(
        schema_version: u8,
        scan: Snapshot,
        observations: Vec<Observation>,
    ) -> Option<Self> {
        let batch = Self {
            schema_version,
            scan,
            observations,
        };
        batch.valid().then_some(batch)
    }

    pub fn scan(&self) -> &Snapshot {
        &self.scan
    }

    pub fn observations(&self) -> &[Observation] {
        &self.observations
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(batch): Object<Self> = serde_json::from_slice(bytes).ok()?;
        batch.valid().then_some(batch)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn valid(&self) -> bool {
        self.schema_version == Self::schema_for(&self.observations)
            && (1..=BATCH_SIZE).contains(&self.observations.len())
            && valid_observations(&self.scan, &self.observations)
    }
}

fn valid_observations(scan: &Snapshot, observations: &[Observation]) -> bool {
    let mut sequences = BTreeSet::new();
    observations.windows(2).all(|pair| {
        (pair[0].ordinal, pair[0].source_sequence) < (pair[1].ordinal, pair[1].source_sequence)
    }) && scan.graph().is_ok()
        && observations.iter().all(|observation| {
            sequences.insert(observation.source_sequence)
                && observation.valid(scan)
                && observation.sample_bytes().is_some()
        })
}

pub const MAX_IMPACT_REQUEST_BYTES: usize = 1024;

pub struct ImpactRequest {
    pub query: Query,
    pub through: Option<i64>,
    pub references_through: Option<i64>,
}

impl ImpactRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_IMPACT_REQUEST_BYTES {
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }
}

impl<'de> Deserialize<'de> for ImpactRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            schema_version: u8,
            #[serde(deserialize_with = "read_label")]
            label: FormatEvidence,
            #[serde(default, deserialize_with = "read_second_label")]
            second_label: Option<FormatEvidence>,
            #[serde(default, deserialize_with = "read_profile")]
            profile: Option<snapshot::Profile>,
            as_of: String,
            known_at: Option<String>,
            through: Option<i64>,
            references_through: Option<i64>,
        }

        let Object(request): Object<Request> = Object::deserialize(deserializer)?;
        if request.schema_version != 1
            || request.through.is_some_and(|value| value < 0)
            || request.references_through.is_some_and(|value| value < 0)
        {
            return Err(serde::de::Error::custom("invalid impact request"));
        }
        Ok(Self {
            query: Query::with_labels(
                request.label,
                request.second_label,
                &request.as_of,
                request.known_at.as_deref(),
            )
            .ok_or_else(|| serde::de::Error::custom("invalid impact query"))?
            .with_profile(request.profile),
            through: request.through,
            references_through: request.references_through,
        })
    }
}
