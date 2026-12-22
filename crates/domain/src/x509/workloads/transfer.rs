//! Portable binding of recorded X.509 evidence to a selected scan run.
use super::{recorded_inventory, reviewed_path, X509Snapshot, MAX_SNAPSHOT_BYTES};
use crate::{
    graph::timestamp,
    snapshot::{self, Snapshot},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_SOURCE_BYTES: usize = snapshot::MAX_BYTES + MAX_SNAPSHOT_BYTES + 1024;
pub const MAX_REQUEST_BYTES: usize = 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProofSource {
    schema_version: u8,
    scan_run: u32,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    proof: X509Snapshot,
}

impl ProofSource {
    pub fn new(scan_run: u32, scan: Snapshot, proof: X509Snapshot) -> Option<Self> {
        let source = Self {
            schema_version: source_version(&proof)?,
            scan_run,
            scan,
            proof,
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

    pub fn proof(&self) -> &X509Snapshot {
        &self.proof
    }

    fn valid(&self) -> bool {
        Some(self.schema_version) == source_version(&self.proof)
            && self.scan_run > 0
            && self.scan.graph().is_ok()
            && self.proof.encode().is_some()
            && matches_capture(&self.scan, &self.proof)
    }
}

fn source_version(snapshot: &X509Snapshot) -> Option<u8> {
    if snapshot.java_tls_stores().is_some() {
        Some(2)
    } else if recorded_inventory(snapshot) {
        Some(3)
    } else {
        reviewed_path(snapshot).map(|_| 1)
    }
}

/// Compare the redacted capture attributes visible to both storage adapters.
pub fn matches_capture(scan: &Snapshot, proof: &X509Snapshot) -> bool {
    let Some(sources) = proof.recorded_sources() else {
        return false;
    };
    source_version(proof).is_some()
        && sources.capture.matches_scan(scan)
        && proof
            .recorded_file_ordinals()
            .chain(
                proof
                    .java_tls_stores()
                    .into_iter()
                    .flat_map(|stores| stores.selected_ordinals()),
            )
            .all(|ordinal| scan.profile_at(ordinal).is_some())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    schema_version: u8,
    pub known_at: Option<String>,
    pub references_through: Option<i64>,
}

impl ReviewRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (request.schema_version == 1
            && request
                .references_through
                .is_none_or(|through| through >= 0)
            && request.known_at.as_deref().is_none_or(|at| {
                timestamp(at)
                    .ok()
                    .and_then(|date| date.timestamp_nanos_opt())
                    .is_some_and(|at| at >= 0)
            }))
        .then_some(request)
    }
}
