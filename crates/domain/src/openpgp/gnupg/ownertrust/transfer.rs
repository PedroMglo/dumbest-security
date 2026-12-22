//! Bind a recorded review to the exact redacted scan selected for transfer.
use super::Review;
use crate::{
    snapshot::{self, Snapshot},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = snapshot::MAX_BYTES + super::MAX_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    schema_version: u8,
    scan_run: u32,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    review: Review,
}

impl Source {
    pub fn new(scan_run: u32, scan: Snapshot, review: Review) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            scan_run,
            scan,
            review,
        };
        source.valid().then_some(source)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(source): Object<Self> = serde_json::from_slice(bytes).ok()?;
        source.valid().then_some(source)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn scan_run(&self) -> u32 {
        self.scan_run
    }

    pub fn scan(&self) -> &Snapshot {
        &self.scan
    }

    pub fn review(&self) -> &Review {
        &self.review
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.scan_run != 0
            && self
                .review
                .recorded_sources()
                .is_some_and(|sources| sources.matches_scan(&self.scan))
            && self.review.encode().is_some()
            && self.scan.graph().is_ok()
    }
}
