//! Transfer a recorded comparison with both exact path-free scan projections.
use super::Comparison;
use crate::{
    snapshot::{self, Snapshot},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 2 * snapshot::MAX_BYTES + super::MAX_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    schema_version: u8,
    earlier_scan_run: u32,
    later_scan_run: u32,
    #[serde(deserialize_with = "wire::record")]
    earlier_scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    later_scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    comparison: Comparison,
}

impl Source {
    pub fn new(
        [earlier_scan_run, later_scan_run]: [u32; 2],
        [earlier_scan, later_scan]: [Snapshot; 2],
        comparison: Comparison,
    ) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            earlier_scan_run,
            later_scan_run,
            earlier_scan,
            later_scan,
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

    pub fn scans(&self) -> [(u32, &Snapshot); 2] {
        [
            (self.earlier_scan_run, &self.earlier_scan),
            (self.later_scan_run, &self.later_scan),
        ]
    }

    pub fn comparison(&self) -> &Comparison {
        &self.comparison
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.earlier_scan_run != 0
            && self.later_scan_run != 0
            && self.earlier_scan_run != self.later_scan_run
            && self
                .comparison
                .recorded_sources()
                .is_some_and(|[earlier, later]| {
                    earlier.matches_scan(&self.earlier_scan) && later.matches_scan(&self.later_scan)
                })
            && self.comparison.encode().is_some()
            && self.earlier_scan.graph().is_ok()
            && self.later_scan.graph().is_ok()
    }
}
