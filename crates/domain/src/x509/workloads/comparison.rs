//! Compare declared certificate-file evidence for explicitly paired workloads.
use super::{Report as ReviewReport, Review};
use crate::{
    scan_lineage::{workload_alignment::MAX_BYTES as MAX_ALIGNMENT_BYTES, Declaration},
    wire::{self, Object},
    x509::comparison::{Comparison as Certificates, KeyGroup, MAX_BYTES as MAX_CERTIFICATES_BYTES},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::scan_lineage::workload_alignment::{Alignment, WorkloadPair};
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

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Compared,
    Inconclusive,
    UnpairedEarlier,
    UnpairedLater,
}

#[derive(Default, Serialize)]
pub struct WorkloadEvidence {
    pub workload: u16,
    pub active_files: Vec<u32>,
    pub certificates: BTreeSet<usize>,
    pub not_yet_effective: usize,
    pub ended: usize,
}

#[derive(Serialize)]
pub struct SharedKeyChange {
    pub key_group: usize,
    pub earlier: Vec<usize>,
    pub later: Vec<usize>,
}

#[derive(Serialize)]
pub struct CertificateChanges {
    pub identical: Vec<[usize; 2]>,
    pub earlier_only: Vec<usize>,
    pub later_only: Vec<usize>,
    pub differing_certificates_with_shared_keys: Vec<SharedKeyChange>,
}

#[derive(Serialize)]
pub struct WorkloadChange {
    pub outcome: Outcome,
    pub earlier: Option<WorkloadEvidence>,
    pub later: Option<WorkloadEvidence>,
    pub certificates: Option<CertificateChanges>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: ReviewReport<'a>,
    pub later: ReviewReport<'a>,
    pub comparable_path_evidence: bool,
    pub workloads: Vec<WorkloadChange>,
    pub absence_is_not_proof: bool,
}

impl Comparison {
    pub fn new(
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
        comparison.valid().then_some(comparison)
    }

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

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.valid().then_some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.certificates.encode().is_some()
            && self
                .certificates
                .captures()
                .into_iter()
                .zip([&self.earlier, &self.later])
                .all(|(inventory, review)| {
                    review.schema_version == 1
                        && review.valid()
                        && inventory.observed_at() == review.proof.observed_at()
                        && inventory.recorded_sources() == review.sources()
                        && inventory.certificates() == review.proof.certificates()
                })
            && self.alignment.valid(
                &known_workloads(&self.earlier),
                known_workloads(&self.later),
            )
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if !self.valid() {
            return None;
        }
        let earlier = self.earlier.report()?;
        let later = self.later.report()?;
        let same_path_evidence = earlier.outcome == later.outcome
            && earlier.usage == later.usage
            && earlier.revocation_checked == later.revocation_checked;
        let [mut left, mut right] = [
            collect_workloads(&self.earlier, &earlier),
            collect_workloads(&self.later, &later),
        ];
        let groups = self.certificates.view().key_groups;
        let mut workloads = Vec::new();
        for pair in &self.alignment.workloads {
            let a = left.remove(&pair.earlier)?;
            let b = right.remove(&pair.later)?;
            let comparable =
                same_path_evidence && !a.certificates.is_empty() && !b.certificates.is_empty();
            workloads.push(WorkloadChange {
                outcome: if comparable {
                    Outcome::Compared
                } else {
                    Outcome::Inconclusive
                },
                certificates: comparable
                    .then(|| certificate_changes(&a.certificates, &b.certificates, &groups)),
                earlier: Some(a),
                later: Some(b),
            });
        }
        workloads.extend(left.into_values().map(|earlier| WorkloadChange {
            outcome: Outcome::UnpairedEarlier,
            earlier: Some(earlier),
            later: None,
            certificates: None,
        }));
        workloads.extend(right.into_values().map(|later| WorkloadChange {
            outcome: Outcome::UnpairedLater,
            earlier: None,
            later: Some(later),
            certificates: None,
        }));
        Some(Report {
            earlier,
            later,
            comparable_path_evidence: same_path_evidence,
            workloads,
            absence_is_not_proof: true,
        })
    }
}

fn declarations(review: &Review, ordinal: u32) -> impl Iterator<Item = &Declaration> {
    review
        .references
        .for_ordinal(ordinal)
        .iter()
        .filter(|item| item.observed_ns() <= review.known_ns)
}

fn known_workloads(review: &Review) -> BTreeSet<u16> {
    review
        .sources()
        .into_iter()
        .flat_map(|source| &source.files)
        .flat_map(|file| declarations(review, file.ordinal))
        .map(Declaration::workload)
        .collect()
}

fn collect_workloads(
    review: &Review,
    report: &ReviewReport<'_>,
) -> BTreeMap<u16, WorkloadEvidence> {
    let effective = review.proof.observed_at() * 1_000_000_000;
    let mut workloads = BTreeMap::new();
    for file in &report.files {
        for item in declarations(review, file.ordinal) {
            let workload = item.workload();
            let evidence = workloads
                .entry(workload)
                .or_insert_with(|| WorkloadEvidence {
                    workload,
                    ..Default::default()
                });
            if item.active_at(effective) {
                evidence.active_files.push(file.ordinal);
                evidence.certificates.extend(
                    file.path_members
                        .iter()
                        .map(|member| usize::from(member.certificate)),
                );
            } else if item.starts_after(effective) {
                evidence.not_yet_effective += 1;
            } else {
                evidence.ended += 1;
            }
        }
    }
    workloads
}

pub(in crate::x509) fn certificate_changes(
    earlier: &BTreeSet<usize>,
    later: &BTreeSet<usize>,
    groups: &[KeyGroup],
) -> CertificateChanges {
    let identical: Vec<_> = groups
        .iter()
        .flat_map(|group| &group.identical_certificates)
        .copied()
        .filter(|[a, b]| earlier.contains(a) && later.contains(b))
        .collect();
    let earlier_only: Vec<_> = earlier
        .iter()
        .copied()
        .filter(|a| !identical.iter().any(|pair| pair[0] == *a))
        .collect();
    let later_only: Vec<_> = later
        .iter()
        .copied()
        .filter(|b| !identical.iter().any(|pair| pair[1] == *b))
        .collect();
    let differing_certificates_with_shared_keys = groups
        .iter()
        .enumerate()
        .filter_map(|(key_group, group)| {
            let earlier: Vec<_> = earlier_only
                .iter()
                .copied()
                .filter(|position| group.earlier.contains(position))
                .collect();
            let later: Vec<_> = later_only
                .iter()
                .copied()
                .filter(|position| group.later.contains(position))
                .collect();
            (!earlier.is_empty() && !later.is_empty()).then_some(SharedKeyChange {
                key_group,
                earlier,
                later,
            })
        })
        .collect();
    CertificateChanges {
        identical,
        earlier_only,
        later_only,
        differing_certificates_with_shared_keys,
    }
}
