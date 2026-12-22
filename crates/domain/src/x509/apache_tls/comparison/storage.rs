//! Catalog-local source bindings for an archived Apache comparison.
use super::{Comparison, Request, MAX_BYTES, MAX_REQUEST_BYTES};
use crate::{wire, RunId};
use serde::{Deserialize, Serialize};

pub const MAX_STORED_BYTES: usize = MAX_BYTES + MAX_REQUEST_BYTES + 256;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
struct ScanId(
    #[serde(
        deserialize_with = "super::read_id",
        serialize_with = "super::write_id"
    )]
    RunId,
);

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Stored {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    request: Request,
    scans: [ScanId; 2],
    #[serde(deserialize_with = "wire::record")]
    comparison: Comparison,
}

impl Stored {
    pub fn new(request: Request, scans: [RunId; 2], comparison: Comparison) -> Option<Self> {
        let stored = Self {
            schema_version: 1,
            request,
            scans: scans.map(ScanId),
            comparison,
        };
        stored.valid().then_some(stored)
    }

    pub fn request(&self) -> &Request {
        &self.request
    }

    fn valid(&self) -> bool {
        if self.schema_version != 1 || self.scans[0] == self.scans[1] || !self.request.valid() {
            return false;
        }
        self.comparison.report().is_some_and(|report| {
            report.earlier.declaration == self.request.earlier.declaration
                && report.later.declaration == self.request.later.declaration
        })
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_STORED_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_STORED_BYTES {
            return None;
        }
        let wire::Object(stored): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        (stored.valid() && stored.encode()?.as_slice() == bytes).then_some(stored)
    }

    pub fn replay(self, scans: [RunId; 2], comparison: Comparison) -> Option<Comparison> {
        (self.scans == scans.map(ScanId) && self.comparison == comparison).then_some(comparison)
    }
}
