//! Report-local certificate and public-key matches between two sealed captures.
mod graph;

use super::{Algorithm, Certificate, RecordedCertificateSources, X509Snapshot, MAX_SNAPSHOT_BYTES};
use crate::{
    graph::timestamp,
    wire::{record, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_BYTES: usize = 2 * MAX_SNAPSHOT_BYTES + 1024;
pub const PAGE_SIZE: usize = super::X509_PAGE_SIZE;
type Pair = [usize; 2];

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u8,
    #[serde(deserialize_with = "record")]
    earlier: X509Snapshot,
    #[serde(deserialize_with = "record")]
    later: X509Snapshot,
    // The positions refer to the first occurrence of an SPKI on each side.
    matching_keys: Vec<Pair>,
    identical_certificates: Vec<Pair>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Comparison(Wire);

impl<'de> Deserialize<'de> for Comparison {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let Object(wire) = Object::<Wire>::deserialize(d)?;
        let comparison = Self(wire);
        comparison
            .valid()
            .then_some(comparison)
            .ok_or_else(|| serde::de::Error::custom("invalid certificate comparison"))
    }
}

#[derive(Serialize)]
pub struct KeyGroup {
    pub algorithm: Algorithm,
    pub earlier: Vec<usize>,
    pub later: Vec<usize>,
    pub identical_certificates: Vec<Pair>,
    pub earlier_only: Vec<usize>,
    pub later_only: Vec<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeafMatch {
    IdenticalCertificate,
    SamePublicKey,
    DifferentPublicKeys,
}

impl LeafMatch {
    pub fn label(self) -> &'static str {
        match self {
            Self::IdenticalCertificate => "Identical certificate",
            Self::SamePublicKey => "Different certificate · Same public key",
            Self::DifferentPublicKeys => "Different public keys",
        }
    }
}

#[derive(Serialize)]
pub struct View<'a> {
    pub earlier: &'a X509Snapshot,
    pub later: &'a X509Snapshot,
    pub key_groups: Vec<KeyGroup>,
    pub incomplete_source_coverage: bool,
}

impl View<'_> {
    pub fn observed_at(&self) -> Option<[String; 2]> {
        Some([
            super::instant(self.earlier.observed_at)?,
            super::instant(self.later.observed_at)?,
        ])
    }
}

impl Comparison {
    pub fn new(
        earlier: X509Snapshot,
        later: X509Snapshot,
        matching_keys: Vec<Pair>,
        identical_certificates: Vec<Pair>,
    ) -> Option<Self> {
        let comparison = Self(Wire {
            schema_version: 1,
            earlier,
            later,
            matching_keys,
            identical_certificates,
        });
        comparison.valid().then_some(comparison)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }

    pub fn with_recorded_sources(
        self,
        [earlier, later]: [RecordedCertificateSources; 2],
    ) -> Option<Self> {
        if self.0.schema_version != 1 {
            return None;
        }
        let schema_version = match (earlier.bundle_page, later.bundle_page) {
            (None, None) => 2,
            (Some(_), Some(_)) => 3,
            _ => return None,
        };
        let comparison = Self(Wire {
            schema_version,
            earlier: self.0.earlier.with_recorded_sources(earlier)?,
            later: self.0.later.with_recorded_sources(later)?,
            ..self.0
        });
        comparison.valid().then_some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let comparison = Self::decode(bytes)?;
        (comparison.encode()? == bytes).then_some(comparison)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let comparison = Self::decode_stored(bytes)?;
        let [earlier, later] = comparison.captures();
        Some(Summary {
            run: run.as_str().into(),
            earlier_observed_at: super::instant(earlier.observed_at)?,
            later_observed_at: super::instant(later.observed_at)?,
            earlier_certificates: earlier.certificates.len(),
            later_certificates: later.certificates.len(),
            shared_public_keys: comparison.0.matching_keys.len(),
            identical_certificates: comparison.0.identical_certificates.len(),
        })
    }

    pub fn captures(&self) -> [&X509Snapshot; 2] {
        [&self.0.earlier, &self.0.later]
    }

    pub fn observed_at(&self) -> [i64; 2] {
        self.captures().map(|capture| capture.observed_at)
    }

    pub fn view(&self) -> View<'_> {
        let [earlier, later] = self.captures();
        View {
            earlier,
            later,
            key_groups: self.key_groups(),
            incomplete_source_coverage: true,
        }
    }

    /// Require the comparison to describe both exact recorded proof inputs.
    pub(super) fn recorded_leaf_match(
        &self,
        proofs: [&X509Snapshot; 2],
        [earlier, later]: Pair,
    ) -> Option<LeafMatch> {
        if !self.matches_recorded_inputs(proofs) {
            return None;
        }
        let [a, b] = self.captures();
        let key_pair = [
            representative(a.certificates().get(earlier)?, earlier),
            representative(b.certificates().get(later)?, later),
        ];
        Some(if self.identical_certificate_pair([earlier, later]) {
            LeafMatch::IdenticalCertificate
        } else if self.0.matching_keys.contains(&key_pair) {
            LeafMatch::SamePublicKey
        } else {
            LeafMatch::DifferentPublicKeys
        })
    }

    pub(super) fn matches_recorded_inputs(&self, proofs: [&X509Snapshot; 2]) -> bool {
        self.captures()
            .into_iter()
            .zip(proofs)
            .all(|(capture, proof)| {
                capture.observed_at() == proof.observed_at()
                    && capture.recorded_sources().is_some()
                    && capture.recorded_sources() == proof.recorded_sources()
                    && capture.certificates() == proof.certificates()
            })
    }

    pub(super) fn identical_certificate_pair(&self, pair: Pair) -> bool {
        self.0.identical_certificates.contains(&pair)
    }

    fn valid(&self) -> bool {
        let [earlier, later] = self.captures();
        if earlier.observed_at >= later.observed_at
            || self.captures().iter().any(|capture| {
                capture.references.is_some()
                    || capture.verified_path.is_some()
                    || capture.revocation_evidence.is_some()
                    || capture.java_tls_stores().is_some()
                    || capture.pkcs12_coverage().is_some()
                    || capture.encode().is_none()
            })
        {
            return false;
        }
        match (
            self.0.schema_version,
            earlier.recorded_sources(),
            later.recorded_sources(),
        ) {
            (1, None, None) => {}
            (version @ (2 | 3), Some(a), Some(b))
                if a.bundle_page.is_some() == (version == 3)
                    && b.bundle_page.is_some() == (version == 3)
                    && a.capture.sequence < b.capture.sequence
                    && timestamp(&a.capture.completed_at)
                        .ok()
                        .zip(timestamp(&b.capture.completed_at).ok())
                        .is_some_and(|(first, second)| first < second) => {}
            _ => return false,
        }
        let valid_pairs = |pairs: &[Pair], check: &dyn Fn(Pair) -> bool| {
            let mut used = BTreeSet::new();
            pairs.windows(2).all(|pair| pair[0][0] < pair[1][0])
                && pairs.iter().all(|&[a, b]| {
                    a < earlier.certificates.len()
                        && b < later.certificates.len()
                        && used.insert(b)
                        && check([a, b])
                })
        };
        valid_pairs(&self.0.matching_keys, &|[a, b]| {
            let first = &earlier.certificates[a];
            let second = &later.certificates[b];
            a == representative(first, a)
                && b == representative(second, b)
                && first.key_algorithm == second.key_algorithm
        }) && valid_pairs(&self.0.identical_certificates, &|[a, b]| {
            let first = &earlier.certificates[a];
            let second = &later.certificates[b];
            self.0
                .matching_keys
                .contains(&[representative(first, a), representative(second, b)])
                && same_der_metadata(first, second)
        })
    }

    fn key_groups(&self) -> Vec<KeyGroup> {
        let [earlier, later] = self.captures();
        let mut groups = Vec::new();
        for (index, certificate) in earlier.certificates.iter().enumerate() {
            if representative(certificate, index) != index {
                continue;
            }
            let earlier_members = members(certificate, index);
            let later_members = self
                .0
                .matching_keys
                .iter()
                .find(|pair| pair[0] == index)
                .map_or_else(Vec::new, |&[_, index]| {
                    members(&later.certificates[index], index)
                });
            let identical_certificates: Vec<Pair> = self
                .0
                .identical_certificates
                .iter()
                .copied()
                .filter(|pair| earlier_members.contains(&pair[0]))
                .collect();
            let earlier_only = earlier_members
                .iter()
                .copied()
                .filter(|position| {
                    !identical_certificates
                        .iter()
                        .any(|pair| pair[0] == *position)
                })
                .collect();
            let later_only = later_members
                .iter()
                .copied()
                .filter(|position| {
                    !identical_certificates
                        .iter()
                        .any(|pair| pair[1] == *position)
                })
                .collect();
            groups.push(KeyGroup {
                algorithm: certificate.key_algorithm,
                earlier: earlier_members,
                later: later_members,
                identical_certificates,
                earlier_only,
                later_only,
            });
        }
        for (index, certificate) in later.certificates.iter().enumerate() {
            if representative(certificate, index) == index
                && !self.0.matching_keys.iter().any(|pair| pair[1] == index)
            {
                let later = members(certificate, index);
                groups.push(KeyGroup {
                    algorithm: certificate.key_algorithm,
                    earlier: Vec::new(),
                    later_only: later.clone(),
                    later,
                    identical_certificates: Vec::new(),
                    earlier_only: Vec::new(),
                });
            }
        }
        groups
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub earlier_observed_at: String,
    pub later_observed_at: String,
    pub earlier_certificates: usize,
    pub later_certificates: usize,
    pub shared_public_keys: usize,
    pub identical_certificates: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub runs: Vec<Summary>,
    pub next_after: Option<String>,
}

impl Page {
    pub fn from_window(mut runs: Vec<Summary>) -> Option<Self> {
        if runs.len() > PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
            runs.last().map(|run| run.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

pub trait Store {
    type Error;

    fn put_x509_comparison(
        &mut self,
        run: &RunId,
        snapshot: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_x509_comparison(&mut self, run: &RunId) -> Result<Option<Comparison>, Self::Error>;
    fn list_x509_comparisons(&mut self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}

fn representative(certificate: &Certificate, position: usize) -> usize {
    certificate
        .identical_spki
        .first()
        .map_or(position, |&first| first.min(position))
}

fn members(certificate: &Certificate, representative: usize) -> Vec<usize> {
    std::iter::once(representative)
        .chain(certificate.identical_spki.iter().copied())
        .collect()
}

fn same_der_metadata(a: &Certificate, b: &Certificate) -> bool {
    // Validity window and in-bundle links depend on the capture.
    a.extended_usage == b.extended_usage
        && a.key_algorithm == b.key_algorithm
        && a.not_before == b.not_before
        && a.not_after == b.not_after
        && a.ca == b.ca
        && a.key_usage_bits == b.key_usage_bits
        && a.alternative_names == b.alternative_names
        && a.self_signature_verified == b.self_signature_verified
        && a.unsupported_critical_extension == b.unsupported_critical_extension
}
