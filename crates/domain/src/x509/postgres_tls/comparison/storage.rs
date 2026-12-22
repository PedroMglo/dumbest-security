//! Catalog-local bindings for a portable client certificate comparison.
use super::{Certificates, Comparison, Review, WorkloadPair, MAX_ALIGNMENT_BYTES, MAX_BYTES};
use crate::{scan_lineage::workload_alignment::Alignment, wire, RunId};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const MAX_REQUEST_BYTES: usize = MAX_ALIGNMENT_BYTES + 512;
pub const MAX_STORED_BYTES: usize = MAX_BYTES + MAX_REQUEST_BYTES + 256;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Id(#[serde(with = "id")] RunId);

mod id {
    use super::*;

    pub(super) fn serialize<S: Serializer>(id: &RunId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(id.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<RunId, D::Error> {
        let value = String::deserialize(deserializer)?;
        RunId::parse(&value).ok_or_else(|| serde::de::Error::custom("invalid run ID"))
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sources {
    configuration: Id,
    proof: Id,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema_version: u8,
    certificates: Id,
    #[serde(deserialize_with = "wire::record")]
    earlier: Sources,
    #[serde(deserialize_with = "wire::record")]
    later: Sources,
    #[serde(deserialize_with = "wire::records")]
    workloads: Vec<WorkloadPair>,
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let wire::Object(mut request): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        request.workloads.sort_unstable_by_key(|pair| pair.earlier);
        request.valid().then_some(request)
    }

    fn alignment(&self) -> Alignment {
        Alignment {
            workloads: self.workloads.clone(),
        }
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.earlier.configuration != self.later.configuration
            && self.earlier.proof != self.later.proof
            && self.alignment().valid_pairs()
    }

    pub fn certificates(&self) -> &RunId {
        &self.certificates.0
    }

    pub fn reviews(&self) -> [[&RunId; 2]; 2] {
        [&self.earlier, &self.later].map(|sources| [&sources.configuration.0, &sources.proof.0])
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stored {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    request: Request,
    scans: [Id; 2],
    #[serde(deserialize_with = "wire::record")]
    comparison: Comparison,
}

impl Stored {
    pub fn new(
        request: Request,
        certificates: Certificates,
        [(earlier, earlier_scan), (later, later_scan)]: [(Review, RunId); 2],
    ) -> Option<Self> {
        if earlier_scan == later_scan || !request.valid() {
            return None;
        }
        let comparison = Comparison::new(certificates, earlier, later, request.alignment())?;
        Some(Self {
            schema_version: 1,
            request,
            scans: [Id(earlier_scan), Id(later_scan)],
            comparison,
        })
    }

    pub fn request(&self) -> &Request {
        &self.request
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
        stored.comparison.endpoints()?;
        (stored.schema_version == 1
            && stored.scans[0] != stored.scans[1]
            && stored.request.valid()
            && stored.request.workloads == stored.comparison.alignment.workloads
            && stored.encode()?.as_slice() == bytes)
            .then_some(stored)
    }

    pub fn replay(
        self,
        certificates: Certificates,
        reviews: [(Review, RunId); 2],
    ) -> Option<Comparison> {
        let [earlier, later] = &reviews;
        if [&earlier.1, &later.1] != [&self.scans[0].0, &self.scans[1].0] {
            return None;
        }
        let replayed = Self::new(self.request, certificates, reviews)?.comparison;
        (replayed == self.comparison).then_some(replayed)
    }
}
