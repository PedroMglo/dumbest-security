//! Compare recorded Java TLS roles, certificate inventories and workload declarations.
pub mod storage;

use super::{Report as ReviewReport, Review};
use crate::{
    scan_lineage::{
        reference_page::timestamp_ns,
        workload_alignment::{Alignment, WorkloadPair, MAX_BYTES as MAX_WORKLOAD_ALIGNMENT_BYTES},
        Declaration,
    },
    wire::{self, Object},
    x509::{
        comparison::{Comparison as Certificates, KeyGroup, MAX_BYTES as MAX_CERTIFICATES_BYTES},
        java_tls::{JavaStore, JavaTlsStores},
        workloads::comparison::{certificate_changes, CertificateChanges},
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_ALIGNMENT_BYTES: usize = MAX_WORKLOAD_ALIGNMENT_BYTES + 512;
pub const MAX_BYTES: usize =
    MAX_CERTIFICATES_BYTES + 2 * super::MAX_BYTES + MAX_ALIGNMENT_BYTES + 256;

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
    workloads: Alignment,
    #[serde(deserialize_with = "wire::records")]
    files: Vec<FilePair>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    #[serde(deserialize_with = "wire::records")]
    workloads: Vec<WorkloadPair>,
    #[serde(deserialize_with = "wire::records")]
    files: Vec<FilePair>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilePair {
    pub earlier: u32,
    pub later: u32,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    KeyStore,
    TrustStore,
}

impl Role {
    fn store(self, stores: &JavaTlsStores) -> Option<JavaStore> {
        match self {
            Self::KeyStore => stores.key_store,
            Self::TrustStore => stores.trust_store,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::KeyStore => "Key store",
            Self::TrustStore => "Trust store",
        }
    }
}

const ROLES: [Role; 2] = [Role::KeyStore, Role::TrustStore];

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileSelection {
    Paired,
    DifferentPairedFiles,
    Unaligned,
    Unavailable,
}

#[derive(Serialize)]
pub struct StoreChange {
    pub role: Role,
    pub earlier: Option<JavaStore>,
    pub later: Option<JavaStore>,
    pub file_selection: FileSelection,
    pub certificates: Option<CertificateChanges>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclarationState {
    Active,
    Ended,
    NotYetEffective,
    NoKnownDeclaration,
}

#[derive(Serialize)]
pub struct WorkloadRoute {
    pub role: Role,
    pub ordinal: u32,
    pub direct: DeclarationState,
    pub via_configuration: bool,
}

#[derive(Serialize)]
pub struct WorkloadEvidence {
    pub workload: u16,
    pub configuration: DeclarationState,
    pub stores: Vec<WorkloadRoute>,
}

#[derive(Serialize)]
pub struct WorkloadChange {
    pub earlier: Option<WorkloadEvidence>,
    pub later: Option<WorkloadEvidence>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: ReviewReport<'a>,
    pub later: ReviewReport<'a>,
    pub file_pairs: &'a [FilePair],
    pub stores: [StoreChange; 2],
    pub workloads: Vec<WorkloadChange>,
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
        let selection = lines.next()?;
        if selection.len() > MAX_ALIGNMENT_BYTES {
            return None;
        }
        let Object(Selection {
            workloads,
            mut files,
        }) = serde_json::from_slice(selection).ok()?;
        let mut workloads = Alignment { workloads };
        workloads.sort();
        files.sort_unstable_by_key(|file| file.earlier);
        let comparison = Self {
            schema_version: 1,
            certificates,
            earlier,
            later,
            workloads,
            files,
        };
        comparison.checked_workloads()?;
        Some(comparison)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.checked_workloads()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_workloads()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn checked_workloads(&self) -> Option<[BTreeSet<u16>; 2]> {
        let endpoints = [&self.earlier, &self.later];
        let [earlier, later] = endpoints.map(|review| &review.inventory);
        let [a, b] = [earlier.recorded_sources()?, later.recorded_sources()?];
        if self.schema_version != 1
            || a.capture.sequence >= b.capture.sequence
            || timestamp_ns(&a.capture.completed_at)? >= timestamp_ns(&b.capture.completed_at)?
            || self.earlier.effective_ns > self.later.effective_ns
            || self.earlier.known_ns > self.later.known_ns
            || self.certificates.encode().is_none()
        {
            return None;
        }
        for (review, evidence) in endpoints.into_iter().zip(self.certificates.captures()) {
            review.checked_sources()?;
            if evidence.observed_at() != review.inventory.observed_at()
                || evidence.recorded_sources() != review.inventory.recorded_sources()
                || evidence.certificates() != review.inventory.certificates()
                || review.inventory.pkcs12_coverage().is_some()
            {
                return None;
            }
        }
        let [a, b] = endpoints.map(known_workloads);
        if !self.workloads.valid_pairs()
            || self
                .workloads
                .workloads
                .iter()
                .any(|pair| !a.contains(&pair.earlier) || !b.contains(&pair.later))
            || !self.valid_files(earlier.java_tls_stores()?, later.java_tls_stores()?)
        {
            return None;
        }
        Some([a, b])
    }

    fn valid_files(&self, earlier: &JavaTlsStores, later: &JavaTlsStores) -> bool {
        let contains = |stores: &JavaTlsStores, ordinal| {
            stores
                .roles()
                .any(|(_, store)| store.ordinal() == Some(ordinal))
        };
        let mut later_ordinals = BTreeSet::new();
        self.files.len() <= ROLES.len()
            && self
                .files
                .windows(2)
                .all(|pair| pair[0].earlier < pair[1].earlier)
            && self.files.iter().all(|pair| {
                contains(earlier, pair.earlier)
                    && contains(later, pair.later)
                    && later_ordinals.insert(pair.later)
            })
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let [mut left, mut right] = self.checked_workloads()?;
        let earlier = self.earlier.report()?;
        let later = self.later.report()?;
        let groups = self.certificates.view().key_groups;
        let stores = ROLES.map(|role| self.store_change(role, [&earlier, &later], &groups));
        let mut workloads = Vec::new();
        for pair in &self.workloads.workloads {
            left.remove(&pair.earlier);
            right.remove(&pair.later);
            workloads.push(WorkloadChange {
                earlier: Some(workload_evidence(&self.earlier, &earlier, pair.earlier)),
                later: Some(workload_evidence(&self.later, &later, pair.later)),
            });
        }
        workloads.extend(left.into_iter().map(|slot| WorkloadChange {
            earlier: Some(workload_evidence(&self.earlier, &earlier, slot)),
            later: None,
        }));
        workloads.extend(right.into_iter().map(|slot| WorkloadChange {
            earlier: None,
            later: Some(workload_evidence(&self.later, &later, slot)),
        }));
        Some(Report {
            earlier,
            later,
            file_pairs: &self.files,
            stores,
            workloads,
        })
    }

    fn store_change(
        &self,
        role: Role,
        reports: [&ReviewReport<'_>; 2],
        groups: &[KeyGroup],
    ) -> StoreChange {
        let [earlier, later] = reports.map(|report| role.store(report.stores));
        let ordinals = reports.map(|report| {
            report
                .configuration_effective
                .then(|| role.store(report.stores)?.ordinal())
                .flatten()
        });
        let file_selection = match ordinals {
            [Some(a), Some(b)]
                if self
                    .files
                    .iter()
                    .any(|file| file.earlier == a && file.later == b) =>
            {
                FileSelection::Paired
            }
            [Some(a), Some(b)]
                if self
                    .files
                    .iter()
                    .any(|file| file.earlier == a || file.later == b) =>
            {
                FileSelection::DifferentPairedFiles
            }
            [Some(_), Some(_)] => FileSelection::Unaligned,
            _ => FileSelection::Unavailable,
        };
        let positions = |report: &ReviewReport<'_>, ordinal| {
            report
                .files
                .iter()
                .find(|file| Some(file.ordinal) == ordinal)
                .map_or_else(BTreeSet::new, |file| {
                    file.certificates
                        .iter()
                        .map(|item| usize::from(item.certificate))
                        .collect()
                })
        };
        let a = positions(reports[0], ordinals[0]);
        let b = positions(reports[1], ordinals[1]);
        StoreChange {
            role,
            earlier,
            later,
            file_selection,
            certificates: (!a.is_empty() && !b.is_empty())
                .then(|| certificate_changes(&a, &b, groups)),
        }
    }
}

fn known_workloads(review: &Review) -> BTreeSet<u16> {
    review
        .inventory
        .java_tls_stores()
        .into_iter()
        .flat_map(JavaTlsStores::selected_ordinals)
        .flat_map(|ordinal| review.references.for_ordinal(ordinal))
        .filter(|item| item.observed_ns() <= review.known_ns)
        .map(Declaration::workload)
        .collect()
}

fn workload_evidence(
    review: &Review,
    report: &ReviewReport<'_>,
    workload: u16,
) -> WorkloadEvidence {
    let state = |ordinal| {
        review
            .references
            .for_ordinal(ordinal)
            .iter()
            .find(|item| item.workload() == workload && item.observed_ns() <= review.known_ns)
            .map_or(DeclarationState::NoKnownDeclaration, |item| {
                if item.active_at(review.effective_ns) {
                    DeclarationState::Active
                } else if item.starts_after(review.effective_ns) {
                    DeclarationState::NotYetEffective
                } else {
                    DeclarationState::Ended
                }
            })
    };
    let configuration = state(report.stores.configuration_ordinal);
    let stores = ROLES
        .into_iter()
        .filter_map(|role| {
            let ordinal = role.store(report.stores)?.ordinal()?;
            Some(WorkloadRoute {
                role,
                ordinal,
                direct: state(ordinal),
                via_configuration: report.configuration_effective
                    && configuration == DeclarationState::Active,
            })
        })
        .collect();
    WorkloadEvidence {
        workload,
        configuration,
        stores,
    }
}
