//! Portable bindings between redacted OpenPGP observations and selected scan runs.
use super::{OpenPgpSnapshot, RecordedOpenPgpInventory, MAX_SNAPSHOT_BYTES};
use crate::{
    snapshot::{self, Snapshot},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_SOURCE_BYTES: usize = snapshot::MAX_BYTES + MAX_SNAPSHOT_BYTES + 1024;
pub const MAX_PAIR_SOURCE_BYTES: usize = 2 * snapshot::MAX_BYTES + MAX_SNAPSHOT_BYTES + 1024;
pub use crate::scan_lineage::reference_page::{
    ReviewRequest, MAX_REVIEW_REQUEST_BYTES as MAX_REQUEST_BYTES,
};

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    schema_version: u8,
    scan_run: u32,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    inventory: OpenPgpSnapshot,
}

impl Source {
    pub fn new(scan_run: u32, scan: Snapshot, inventory: OpenPgpSnapshot) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            scan_run,
            scan,
            inventory,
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
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_SOURCE_BYTES).then_some(bytes)
    }

    pub fn scan_run(&self) -> u32 {
        self.scan_run
    }

    pub fn scan(&self) -> &Snapshot {
        &self.scan
    }

    pub fn inventory(&self) -> &OpenPgpSnapshot {
        &self.inventory
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.scan_run > 0
            && self.scan.graph().is_ok()
            && self.inventory.encode().is_some()
            && matches_capture(&self.scan, &self.inventory)
    }
}

pub fn matches_capture(scan: &Snapshot, inventory: &OpenPgpSnapshot) -> bool {
    inventory
        .recorded_inventory()
        .is_some_and(|recorded| matches_scan(scan, &recorded))
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PairSource {
    schema_version: u8,
    earlier_scan_run: u32,
    later_scan_run: u32,
    #[serde(deserialize_with = "wire::record")]
    earlier_scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    later_scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    pair: OpenPgpSnapshot,
}

impl PairSource {
    pub fn new(
        [earlier_scan_run, later_scan_run]: [u32; 2],
        [earlier_scan, later_scan]: [Snapshot; 2],
        pair: OpenPgpSnapshot,
    ) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            earlier_scan_run,
            later_scan_run,
            earlier_scan,
            later_scan,
            pair,
        };
        source.valid().then_some(source)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PAIR_SOURCE_BYTES {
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
        (bytes.len() < MAX_PAIR_SOURCE_BYTES).then_some(bytes)
    }

    pub fn scans(&self) -> [(u32, &Snapshot); 2] {
        [
            (self.earlier_scan_run, &self.earlier_scan),
            (self.later_scan_run, &self.later_scan),
        ]
    }

    pub fn pair(&self) -> &OpenPgpSnapshot {
        &self.pair
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.earlier_scan_run != 0
            && self.later_scan_run != 0
            && self.earlier_scan_run != self.later_scan_run
            && self.earlier_scan.graph().is_ok()
            && self.later_scan.graph().is_ok()
            && self.pair.encode().is_some()
            && matches_captures([&self.earlier_scan, &self.later_scan], &self.pair)
    }
}

pub fn matches_captures([earlier, later]: [&Snapshot; 2], pair: &OpenPgpSnapshot) -> bool {
    pair.recorded_pair_inventory().is_some_and(|recorded| {
        matches_scan(earlier, &recorded.earlier) && matches_scan(later, &recorded.later)
    })
}

fn matches_scan(scan: &Snapshot, recorded: &RecordedOpenPgpInventory) -> bool {
    recorded.capture.matches_scan(scan)
        && recorded
            .files
            .iter()
            .all(|file| scan.profile_at(file.ordinal).is_some())
}
