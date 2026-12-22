//! Recorded format observations on exact occurrences in an effective identity page.
use super::CaptureRecord;
use crate::{
    file_objects::history::VerifiedFormatObservation, graph::timestamp, snapshot::MAX_PROFILES,
    wire,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedOccurrences {
    through: i64,
    #[serde(deserialize_with = "wire::records")]
    observations: Vec<VerifiedFormatObservation>,
}

impl VerifiedOccurrences {
    pub fn new(through: i64, mut observations: Vec<VerifiedFormatObservation>) -> Option<Self> {
        observations.sort_unstable_by_key(anchor);
        let page = Self {
            through,
            observations,
        };
        page.valid().then_some(page)
    }

    pub fn through(&self) -> i64 {
        self.through
    }

    pub fn observations(&self) -> &[VerifiedFormatObservation] {
        &self.observations
    }

    pub fn valid(&self) -> bool {
        let mut sequences = BTreeSet::new();
        self.through >= 0
            && self.observations.len() <= super::super::MAX_MEMBERS
            && self
                .observations
                .windows(2)
                .all(|pair| anchor(&pair[0]) < anchor(&pair[1]))
            && self.observations.iter().all(|observation| {
                observation.capture > 0
                    && (observation.ordinal as usize) < MAX_PROFILES
                    && sequences.insert(observation.sequence)
                    && observation.valid_sample(self.through)
            })
    }

    pub(super) fn validate(&self, captures: &[CaptureRecord]) -> Option<()> {
        if !self.valid() {
            return None;
        }
        let members: BTreeMap<_, _> = captures
            .iter()
            .flat_map(|capture| {
                capture
                    .members
                    .iter()
                    .map(|member| ((capture.sequence, member.ordinal), capture.completed_ns))
            })
            .collect();
        for observation in &self.observations {
            let completed = *members.get(&anchor(observation))?;
            if timestamp(&observation.sample.observed_at)
                .ok()?
                .timestamp_nanos_opt()?
                < completed
            {
                return None;
            }
        }
        Some(())
    }
}

fn anchor(observation: &VerifiedFormatObservation) -> (i64, u32) {
    (observation.capture, observation.ordinal)
}

pub(super) fn read_page<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<VerifiedOccurrences>, D::Error> {
    wire::record(d).map(Some)
}
