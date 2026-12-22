//! Transfer a recorded comparison with both explicitly assigned portable scans.
use super::Comparison;
use crate::{
    graph::capture_order,
    kubernetes::transfer::validate_recorded_scan,
    snapshot::{self, Snapshot},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 2 * snapshot::MAX_BYTES + super::MAX_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    schema_version: u8,
    scan_runs: [u32; 2],
    #[serde(deserialize_with = "wire::record")]
    earlier_scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    later_scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    comparison: Comparison,
}

impl Source {
    pub fn new(
        scan_runs: [u32; 2],
        [earlier_scan, later_scan]: [Snapshot; 2],
        comparison: Comparison,
    ) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            scan_runs,
            earlier_scan,
            later_scan,
            comparison,
        };
        source.validate()?;
        Some(source)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(source): Object<Self> = serde_json::from_slice(bytes).ok()?;
        source.validate()?;
        Some(source)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn runs(&self) -> [u32; 2] {
        self.scan_runs
    }

    pub fn scans(&self) -> [&Snapshot; 2] {
        [&self.earlier_scan, &self.later_scan]
    }

    pub fn comparison(&self) -> &Comparison {
        &self.comparison
    }

    fn validate(&self) -> Option<()> {
        if self.schema_version != 1
            || self.scan_runs.contains(&0)
            || self.scan_runs[0] == self.scan_runs[1]
        {
            return None;
        }
        self.comparison.validate()?;
        let [earlier, later] = self.comparison.endpoints();
        let [first, second] = [earlier.recorded_sources()?, later.recorded_sources()?];
        if first.capture.sequence >= second.capture.sequence {
            return None;
        }
        capture_order(
            &first.capture.completed_at,
            &second.capture.completed_at,
            later.observed_at(),
        )?;
        for (endpoint, scan) in [earlier, later].into_iter().zip(self.scans()) {
            validate_recorded_scan(endpoint, scan)?;
        }
        Some(())
    }
}
