//! Redacted recorded reuse with the two portable scans approved for transfer.
use super::{ReuseSnapshot, MAX_SNAPSHOT_BYTES};
use crate::{
    snapshot::{self, Snapshot},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_SOURCE_BYTES: usize = 2 * snapshot::MAX_BYTES + MAX_SNAPSHOT_BYTES + 1024;
pub const MAX_REVIEW_REQUEST_BYTES: usize = 1024;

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
    report: ReuseSnapshot,
}

impl Source {
    pub fn new(
        scan_runs: [u32; 2],
        [earlier_scan, later_scan]: [Snapshot; 2],
        report: ReuseSnapshot,
    ) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            scan_runs,
            earlier_scan,
            later_scan,
            report,
        };
        source.valid().then_some(source)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SOURCE_BYTES {
            return None;
        }
        let Object(source): Object<Self> = serde_json::from_slice(bytes).ok()?;
        source.valid().then_some(source)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_SOURCE_BYTES).then_some(bytes)
    }

    pub fn scans(&self) -> [(u32, &Snapshot); 2] {
        [
            (self.scan_runs[0], &self.earlier_scan),
            (self.scan_runs[1], &self.later_scan),
        ]
    }

    pub fn report(&self) -> &ReuseSnapshot {
        &self.report
    }

    pub fn into_records(self) -> ([u32; 2], [Snapshot; 2], ReuseSnapshot) {
        (
            self.scan_runs,
            [self.earlier_scan, self.later_scan],
            self.report,
        )
    }

    fn valid(&self) -> bool {
        let Some(origins) = self.report.recorded_origins() else {
            return false;
        };
        self.schema_version == 1
            && self.scan_runs.iter().all(|&id| id > 0)
            && self.scan_runs[0] != self.scan_runs[1]
            && self.report.encode().is_some()
            && [&origins.earlier, &origins.later]
                .into_iter()
                .zip(self.scans())
                .zip([0, origins.earlier.ordinals.len() as u8])
                .all(|((origin, (_, scan)), slot)| {
                    u32::try_from(origin.sequence).is_ok()
                        && self.report.specimen_observed_ns(slot) == Some(scan.completed_ns())
                        && u64::from(origin.candidates) == scan.summary().unique_candidates
                        && origin
                            .ordinals
                            .iter()
                            .all(|&ordinal| scan.profile_at(ordinal).is_some())
                        && scan.graph().is_ok()
                })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    schema_version: u8,
    pub through: Option<i64>,
    #[serde(default)]
    pub with_references: bool,
    pub references_through: Option<i64>,
}

impl ReviewRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REVIEW_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (request.schema_version == 1
            && request.through.is_none_or(|value| value >= 0)
            && request
                .references_through
                .is_none_or(|value| request.with_references && value >= 0))
        .then_some(request)
    }
}
