//! A recorded report and the portable scan that supplies its file positions.
use super::Snapshot;
use crate::{
    snapshot::{self, Snapshot as Scan},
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
    scan: Scan,
    #[serde(deserialize_with = "wire::record")]
    report: Snapshot,
}

impl Source {
    pub fn new(scan_run: u32, scan: Scan, report: Snapshot) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            scan_run,
            scan,
            report,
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

    pub fn run(&self) -> u32 {
        self.scan_run
    }

    pub fn scan(&self) -> &Scan {
        &self.scan
    }

    pub fn report(&self) -> &Snapshot {
        &self.report
    }

    fn validate(&self) -> Option<()> {
        if self.schema_version != 1 || self.scan_run == 0 {
            return None;
        }
        self.report.encode()?;
        validate_recorded_scan(&self.report, &self.scan)
    }
}

pub(super) fn validate_recorded_scan(report: &Snapshot, scan: &Scan) -> Option<()> {
    report.object_sources()?;
    let source = report.recorded_sources()?;
    if !source.capture.matches_scan(scan)
        || source
            .ordinals
            .iter()
            .any(|&ordinal| scan.profile_at(ordinal).is_none())
    {
        return None;
    }
    scan.graph().ok()?;
    Some(())
}
