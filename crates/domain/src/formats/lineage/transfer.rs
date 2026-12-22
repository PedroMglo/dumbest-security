//! A recorded format projection and the exact portable scan approved for transfer.
use super::{FormatLineage, MAX_BYTES};
use crate::{
    snapshot::{self, Snapshot},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_SOURCE_BYTES: usize = snapshot::MAX_BYTES + MAX_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "Wire")]
pub struct Source {
    schema_version: u8,
    scan_run: u32,
    scan: Snapshot,
    lineage: FormatLineage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u8,
    scan_run: u32,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    lineage: FormatLineage,
}

impl TryFrom<Wire> for Source {
    type Error = &'static str;

    fn try_from(wire: Wire) -> Result<Self, Self::Error> {
        if wire.schema_version != 1 {
            return Err("unsupported format lineage source version");
        }
        Self::new(wire.scan_run, wire.scan, wire.lineage).ok_or("invalid format lineage scan")
    }
}

impl Source {
    pub fn new(scan_run: u32, scan: Snapshot, lineage: FormatLineage) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            scan_run,
            scan,
            lineage,
        };
        source.valid().then_some(source)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SOURCE_BYTES {
            return None;
        }
        let Object(source): Object<Self> = serde_json::from_slice(bytes).ok()?;
        Some(source)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_SOURCE_BYTES).then_some(bytes)
    }

    pub fn scan_run(&self) -> u32 {
        self.scan_run
    }

    pub fn scan(&self) -> &Snapshot {
        &self.scan
    }

    pub fn lineage(&self) -> &FormatLineage {
        &self.lineage
    }

    pub fn into_lineage(self) -> FormatLineage {
        self.lineage
    }

    pub fn into_records(self) -> (Snapshot, FormatLineage) {
        (self.scan, self.lineage)
    }

    fn valid(&self) -> bool {
        self.scan_run > 0
            && self.lineage.recorded_sources().is_some_and(|sources| {
                sources.capture.matches_scan(&self.scan)
                    && sources
                        .ordinals
                        .iter()
                        .all(|&ordinal| self.scan.profile_at(ordinal).is_some())
            })
            && self.scan.graph().is_ok()
    }
}
