//! Compare the checked leaf and explicitly aligned libpq profiles across scans.
use super::{ClientReport, Review};
use crate::{
    scan_lineage::workload_alignment::{Alignment, WorkloadPair, MAX_BYTES as MAX_ALIGNMENT_BYTES},
    wire::{self, Object},
    x509::comparison::{Comparison as Certificates, MAX_BYTES as MAX_CERTIFICATES_BYTES},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub mod storage;
pub use crate::x509::comparison::LeafMatch;

pub const MAX_BYTES: usize =
    MAX_CERTIFICATES_BYTES + 2 * super::MAX_BYTES + MAX_ALIGNMENT_BYTES + 128;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    certificates: Certificates,
    #[serde(deserialize_with = "wire::record")]
    earlier: Review,
    #[serde(deserialize_with = "wire::record")]
    later: Review,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: ClientReport<'a>,
    pub later: ClientReport<'a>,
    pub leaf_match: LeafMatch,
    pub profile_pairs: &'a [WorkloadPair],
    pub unpaired_earlier: Vec<u16>,
    pub unpaired_later: Vec<u16>,
}

impl Comparison {
    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let mut lines = bytes.splitn(4, |&byte| byte == b'\n');
        let certificates = Certificates::decode(lines.next()?)?;
        let earlier = Review::decode(lines.next()?)?;
        let later = Review::decode(lines.next()?)?;
        let alignment = lines.next()?;
        if alignment.len() > MAX_ALIGNMENT_BYTES {
            return None;
        }
        let Object(alignment): Object<Alignment> = serde_json::from_slice(alignment).ok()?;
        Self::new(certificates, earlier, later, alignment)
    }

    fn new(
        certificates: Certificates,
        earlier: Review,
        later: Review,
        mut alignment: Alignment,
    ) -> Option<Self> {
        alignment.sort();
        let comparison = Self {
            schema_version: 1,
            certificates,
            earlier,
            later,
            alignment,
        };
        comparison.endpoints()?;
        Some(comparison)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.endpoints()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.endpoints()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn endpoints(&self) -> Option<([ClientReport<'_>; 2], LeafMatch)> {
        if self.schema_version != 1
            || self.earlier.schema_version != 2
            || self.later.schema_version != 2
        {
            return None;
        }
        let earlier = self.earlier.client_report()?;
        let later = self.later.client_report()?;
        let leaf_match = self.certificates.recorded_leaf_match(
            [&self.earlier.proof, &self.later.proof],
            [earlier.path.leaf()?, later.path.leaf()?],
        )?;
        let profiles = |review: &ClientReport<'_>| -> BTreeSet<_> {
            review
                .profiles
                .iter()
                .map(|profile| profile.profile)
                .collect()
        };
        self.alignment
            .valid(&profiles(&earlier), profiles(&later))
            .then_some(([earlier, later], leaf_match))
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let ([earlier, later], leaf_match) = self.endpoints()?;
        let pairs = &self.alignment.workloads;
        let unpaired_earlier = earlier
            .profiles
            .iter()
            .map(|profile| profile.profile)
            .filter(|profile| !pairs.iter().any(|pair| pair.earlier == *profile))
            .collect();
        let unpaired_later = later
            .profiles
            .iter()
            .map(|profile| profile.profile)
            .filter(|profile| !pairs.iter().any(|pair| pair.later == *profile))
            .collect();
        Some(Report {
            earlier,
            later,
            leaf_match,
            profile_pairs: pairs,
            unpaired_earlier,
            unpaired_later,
        })
    }
}
