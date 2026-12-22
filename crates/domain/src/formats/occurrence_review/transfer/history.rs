//! Redacted occurrence history ordered by the original observation sequence.
use super::{sample_valid_at, BATCH_SIZE, MAX_SAMPLE_BYTES};
use crate::{
    file_objects::history::{Capture, Position},
    formats::SampleEvidence,
    graph::timestamp,
    snapshot::MAX_PROFILES,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const PAGE_SIZE: usize = 16;
pub const MAX_PAGE_BYTES: usize = PAGE_SIZE * (MAX_SAMPLE_BYTES + 96) + 1024;
pub const MAX_REQUEST_BYTES: usize = 256;
pub const MAX_EXPORT_REQUEST_BYTES: usize = BATCH_SIZE * 80 + 128;

#[derive(Clone, Copy)]
pub struct HistoryRequest {
    pub ordinal: u32,
    pub through: Option<i64>,
    pub after: i64,
}

impl HistoryRequest {
    pub fn valid(self) -> bool {
        (self.ordinal as usize) < MAX_PROFILES
            && self.through.is_none_or(|through| through >= 0)
            && self.after >= 0
            && (self.after == 0 || self.through.is_some())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            schema_version: u8,
            ordinal: u32,
            through: Option<i64>,
            #[serde(default)]
            after: i64,
        }

        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request) = serde_json::from_slice::<Object<Request>>(bytes).ok()?;
        let query = Self {
            ordinal: request.ordinal,
            through: request.through,
            after: request.after,
        };
        (request.schema_version == 1 && query.valid()).then_some(query)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportSelection {
    pub ordinal: u32,
    pub source_sequence: Option<i64>,
}

pub struct ExportRequest {
    through: Option<i64>,
    selections: Vec<ExportSelection>,
}

impl ExportRequest {
    pub fn new(through: Option<i64>, mut selections: Vec<ExportSelection>) -> Option<Self> {
        if through.is_some_and(|through| through < 0)
            || !(1..=BATCH_SIZE).contains(&selections.len())
        {
            return None;
        }
        selections.sort_unstable();
        let mut exact = BTreeSet::new();
        if selections.iter().any(|selection| {
            selection.ordinal as usize >= MAX_PROFILES
                || selection
                    .source_sequence
                    .is_some_and(|sequence| sequence <= 0 || !exact.insert(sequence))
        }) || selections
            .windows(2)
            .any(|pair| pair[0].ordinal == pair[1].ordinal && pair[0].source_sequence.is_none())
        {
            return None;
        }
        Some(Self {
            through,
            selections,
        })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            schema_version: u8,
            through: Option<i64>,
            #[serde(deserialize_with = "wire::records")]
            selections: Vec<ExportSelection>,
        }

        if bytes.len() > MAX_EXPORT_REQUEST_BYTES {
            return None;
        }
        let Object(request) = serde_json::from_slice::<Object<Request>>(bytes).ok()?;
        (request.schema_version == 1).then_some(())?;
        Self::new(request.through, request.selections)
    }

    pub fn through(&self) -> Option<i64> {
        self.through
    }

    pub fn selections(&self) -> &[ExportSelection] {
        &self.selections
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub sequence: i64,
    pub source_sequence: i64,
    #[serde(deserialize_with = "wire::record")]
    pub sample: SampleEvidence,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    #[serde(deserialize_with = "wire::record")]
    pub position: Position,
    pub through: i64,
    pub after: i64,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<Entry>,
    pub next_after: Option<i64>,
}

impl Page {
    pub fn from_window(
        capture: Capture,
        position: Position,
        through: i64,
        after: i64,
        items: Vec<Entry>,
    ) -> Option<Self> {
        let mut page = Self {
            schema_version: 1,
            capture,
            position,
            through,
            after,
            items,
            next_after: None,
        };
        // Validate the lookahead before choosing the continuation cursor.
        if page.items.len() > PAGE_SIZE + 1 {
            return None;
        }
        page.validate_records()?;
        if page.items.len() > PAGE_SIZE {
            page.items.pop();
            page.next_after = page.items.last().map(|entry| entry.source_sequence);
        }
        page.encode()?;
        Some(page)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PAGE_BYTES {
            return None;
        }
        let Object(page) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        page.validate()?;
        Some(page)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_PAGE_BYTES).then_some(bytes)
    }

    fn validate(&self) -> Option<()> {
        if self.items.len() > PAGE_SIZE
            || self.next_after.is_some_and(|next| {
                self.items.len() != PAGE_SIZE
                    || self.items.last().map(|entry| entry.source_sequence) != Some(next)
            })
        {
            return None;
        }
        self.validate_records()
    }

    fn validate_records(&self) -> Option<()> {
        if self.schema_version != 1
            || !self.capture.valid()
            || self.position.ordinal >= self.capture.candidates
            || !self
                .position
                .profile
                .available_in(self.capture.profile_registry_version)
            || self.through < 0
            || self.after < 0
        {
            return None;
        }
        let completed = timestamp(&self.capture.completed_at)
            .ok()?
            .timestamp_nanos_opt()?;
        let mut last_source = self.after;
        let mut sequences = BTreeSet::new();
        for item in &self.items {
            if item.source_sequence <= last_source
                || !(1..=self.through).contains(&item.sequence)
                || !sequences.insert(item.sequence)
                || !sample_valid_at(&item.sample, completed)
            {
                return None;
            }
            last_source = item.source_sequence;
        }
        Some(())
    }
}
