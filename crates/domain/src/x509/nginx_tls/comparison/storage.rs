//! Catalog-local scan bindings and frozen workload cutoffs for NGINX replay.
use super::{Comparison, Endpoint, EndpointRequest, Request, MAX_BYTES, MAX_REQUEST_BYTES};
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
        if scans[0] == scans[1] {
            return None;
        }
        comparison.validate()?;
        Some(Self {
            schema_version: 1,
            request: pin_request(&request, &comparison)?,
            scans: scans.map(ScanId),
            comparison,
        })
    }

    pub fn request(&self) -> &Request {
        &self.request
    }

    /// Omitted cutoffs reuse the dates and receipt prefix frozen at first write.
    pub fn accepts(&self, request: &Request) -> bool {
        pin_request(request, &self.comparison).as_ref() == Some(&self.request)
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
        if stored.schema_version != 1
            || stored.scans[0] == stored.scans[1]
            || !stored.accepts(&stored.request)
        {
            return None;
        }
        stored.comparison.validate()?;
        (stored.encode()?.as_slice() == bytes).then_some(stored)
    }

    pub fn replay(self, scans: [RunId; 2], comparison: Comparison) -> Option<Comparison> {
        (self.scans == scans.map(ScanId) && self.comparison == comparison).then_some(comparison)
    }
}

fn pin_request(request: &Request, comparison: &Comparison) -> Option<Request> {
    if !request.valid() || request.pairing != comparison.pairing {
        return None;
    }
    let report = comparison.report()?;
    let pin = |endpoint: &EndpointRequest, report: &Endpoint<'_>| {
        Some(EndpointRequest {
            configuration: endpoint.configuration.clone(),
            review: endpoint.review.pinned_at(
                &report.effective_at,
                &report.known_at,
                report.references_through,
            )?,
        })
    };
    Some(Request {
        earlier: pin(&request.earlier, &report.earlier)?,
        later: pin(&request.later, &report.later)?,
        ..request.clone()
    })
}
