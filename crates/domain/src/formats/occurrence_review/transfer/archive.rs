//! A bounded page of source revisions for a single archived capture.
use super::{valid_observations, Observation, Snapshot, BATCH_SIZE};
use crate::{
    snapshot::MAX_PROFILES,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = super::MAX_BYTES + 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub ordinal: u32,
    pub source_sequence: i64,
}

impl Cursor {
    pub fn from_observation(observation: &Observation) -> Self {
        Self {
            ordinal: observation.ordinal,
            source_sequence: observation.source_sequence,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Request {
    pub through: Option<i64>,
    pub after: Option<Cursor>,
}

impl Request {
    pub fn valid(self) -> bool {
        self.through.is_none_or(|through| through >= 0)
            && self.after.is_none_or(|cursor| {
                (cursor.ordinal as usize) < MAX_PROFILES
                    && cursor.source_sequence > 0
                    && self
                        .through
                        .is_some_and(|through| cursor.source_sequence <= through)
            })
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    through: i64,
    #[serde(deserialize_with = "read_cursor")]
    after: Option<Cursor>,
    #[serde(deserialize_with = "wire::records")]
    observations: Vec<Observation>,
    #[serde(deserialize_with = "read_cursor")]
    next_after: Option<Cursor>,
}

fn read_cursor<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Cursor>, D::Error> {
    Option::<Object<Cursor>>::deserialize(d).map(|cursor| cursor.map(|Object(cursor)| cursor))
}

impl Page {
    pub fn from_window(
        scan: Snapshot,
        through: i64,
        after: Option<Cursor>,
        mut observations: Vec<Observation>,
    ) -> Option<Self> {
        if observations.len() > BATCH_SIZE + 1
            || !valid_window(&scan, through, after, &observations)
        {
            return None;
        }
        let next_after = if observations.len() > BATCH_SIZE {
            observations.pop()?;
            observations.last().map(Cursor::from_observation)
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            scan,
            through,
            after,
            observations,
            next_after,
        })
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.observations.len() <= BATCH_SIZE
            && self.next_after.is_none_or(|cursor| {
                self.observations.len() == BATCH_SIZE
                    && self.observations.last().map(Cursor::from_observation) == Some(cursor)
            })
            && valid_window(&self.scan, self.through, self.after, &self.observations)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(page): Object<Self> = serde_json::from_slice(bytes).ok()?;
        page.valid().then_some(page)
    }

    pub fn scan(&self) -> &Snapshot {
        &self.scan
    }

    pub fn through(&self) -> i64 {
        self.through
    }

    pub fn after(&self) -> Option<Cursor> {
        self.after
    }

    pub fn next_after(&self) -> Option<Cursor> {
        self.next_after
    }

    pub fn observations(&self) -> &[Observation] {
        &self.observations
    }
}

fn valid_window(
    scan: &Snapshot,
    through: i64,
    after: Option<Cursor>,
    observations: &[Observation],
) -> bool {
    (Request {
        through: Some(through),
        after,
    })
    .valid()
        && after.is_none_or(|cursor| {
            scan.profile_at(cursor.ordinal).is_some()
                && observations
                    .first()
                    .is_none_or(|item| cursor < Cursor::from_observation(item))
                && observations
                    .iter()
                    .all(|item| item.source_sequence != cursor.source_sequence)
        })
        && observations
            .iter()
            .all(|item| item.source_sequence <= through)
        && valid_observations(scan, observations)
}
