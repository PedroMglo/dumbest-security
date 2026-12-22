//! Transfer one recorded comparison with its exact redacted source scan.
use super::Comparison;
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
    comparison: Comparison,
}

impl Source {
    pub fn new(scan_run: u32, scan: Snapshot, comparison: Comparison) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            scan_run,
            scan,
            comparison,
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

    pub fn comparison(&self) -> &Comparison {
        &self.comparison
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.scan_run > 0
            && self.comparison.valid()
            && self.comparison.recorded_sources().is_some_and(|sources| {
                sources.capture.matches_scan(&self.scan)
                    && self.scan.profile_at(sources.request_ordinal).is_some()
                    && self.scan.profile_at(sources.certificate_ordinal).is_some()
            })
            && self.scan.graph().is_ok()
    }
}
