//! Replay catalog workload declarations alongside one recorded Java TLS inventory.
pub mod comparison;

use super::JavaTlsStores;
use crate::{
    file_objects::history::Capture,
    graph::{
        self, Coverage, Method, Node, Observation, ScanRun, SourceType, ValidatedGraph,
        ValidationMode,
    },
    scan_lineage::{
        reference_date,
        reference_page::{timestamp_ns, Batch, EffectiveReferences, ReferenceSummary},
        ReferenceAnchor, ReferenceReceipt, MAX_REFERENCE_BYTES,
    },
    snapshot::DOMAIN,
    wire::{self, Object},
    x509::{instant, RecordedCertificateSources, X509Snapshot, MAX_SNAPSHOT_BYTES},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use crate::scan_lineage::reference_page::{ReviewRequest, MAX_REVIEW_REQUEST_BYTES};
pub const MAX_BYTES: usize = MAX_SNAPSHOT_BYTES + MAX_REFERENCE_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    inventory: X509Snapshot,
    effective_ns: i64,
    known_ns: i64,
    references_through: i64,
    #[serde(deserialize_with = "wire::record")]
    references: Batch,
}

#[derive(Serialize)]
pub struct FileReview<'a> {
    pub ordinal: u32,
    pub file: String,
    pub roles: Vec<&'static str>,
    pub certificates: Vec<CertificateMember>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread_encrypted_safes: Option<std::num::NonZeroU16>,
    pub declarations: EffectiveReferences<'a>,
    pub declared_after_known_at: usize,
    pub workloads_via_configuration: Vec<u16>,
}

#[derive(Serialize)]
pub struct CertificateMember {
    pub locator: String,
    pub certificate: u8,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub stores: &'a JavaTlsStores,
    pub inventory_observed_at: String,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub configuration_effective: bool,
    pub inventory_effective: bool,
    pub files: Vec<FileReview<'a>>,
}

impl Review {
    pub fn new(
        inventory: X509Snapshot,
        request: &ReviewRequest,
        through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let stores = inventory.java_tls_stores()?;
        let observed = latest_observation(&inventory, stores)?;
        let effective_ns = request
            .effective_at
            .as_deref()
            .map_or(Some(observed), timestamp_ns)?;
        let known_ns = request
            .known_at
            .as_deref()
            .map_or(Some(observed), timestamp_ns)?;
        let references = Batch::for_positions(receipt, &stores.selected_ordinals().collect());
        let review = Self {
            schema_version: 1,
            inventory,
            effective_ns,
            known_ns,
            references_through: through,
            references,
        };
        review.checked_sources()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.checked_sources()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_sources()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn inventory(&self) -> &X509Snapshot {
        &self.inventory
    }

    fn checked_sources(&self) -> Option<(&JavaTlsStores, &RecordedCertificateSources)> {
        let sources = self.inventory.recorded_sources()?;
        let stores = self.inventory.java_tls_stores()?;
        (self.schema_version == 1
            && self.inventory.encode().is_some()
            && self.effective_ns >= timestamp_ns(&sources.capture.completed_at)?
            && self.known_ns >= latest_observation(&self.inventory, stores)?
            && self.references_through >= 0
            && self.references.valid(
                &sources.capture,
                &stores.selected_ordinals().collect(),
                self.references_through,
            ))
        .then_some((stores, sources))
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let (stores, sources) = self.checked_sources()?;
        let configuration_effective = timestamp_ns(&stores.observed_at)? <= self.effective_ns;
        let inventory_observed_at = instant(self.inventory.observed_at())?;
        let inventory_effective = timestamp_ns(&inventory_observed_at)? <= self.effective_ns;
        let configuration_workloads = if configuration_effective {
            EffectiveReferences::at(
                self.references.for_ordinal(stores.configuration_ordinal),
                self.effective_ns,
                self.known_ns,
            )
            .active
            .iter()
            .map(|reference| reference.workload())
            .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let files = stores
            .selected_ordinals()
            .map(|ordinal| {
                let configuration = ordinal == stores.configuration_ordinal;
                let mut matched_roles = stores
                    .roles()
                    .filter(|(_, store)| store.ordinal() == Some(ordinal))
                    .peekable();
                let store = matched_roles.peek().map(|(_, store)| *store);
                let roles = if configuration {
                    vec!["Configuration"]
                } else {
                    matched_roles.map(|(role, _)| role).collect()
                };
                let declarations = self.references.for_ordinal(ordinal);
                let coverage = self.inventory.pkcs12_coverage();
                let certificates = if inventory_effective {
                    store
                        .into_iter()
                        .flat_map(|store| {
                            store.certificate_positions_with_coverage(sources, coverage)
                        })
                        .map(|position| CertificateMember {
                            locator: position.locator_id(),
                            certificate: position.certificate,
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let unread_encrypted_safes = coverage
                    .filter(|_| inventory_effective)
                    .and_then(|coverage| coverage.unread_encrypted_safes_at(ordinal));
                FileReview {
                    ordinal,
                    file: sources.file_resource_id(ordinal),
                    roles,
                    certificates,
                    unread_encrypted_safes,
                    declarations: EffectiveReferences::at(
                        declarations,
                        self.effective_ns,
                        self.known_ns,
                    ),
                    declared_after_known_at: declarations
                        .iter()
                        .filter(|item| item.observed_ns() > self.known_ns)
                        .count(),
                    workloads_via_configuration: if configuration {
                        Vec::new()
                    } else {
                        configuration_workloads.clone()
                    },
                }
            })
            .collect();
        Some(Report {
            capture: &sources.capture,
            stores,
            inventory_observed_at,
            effective_at: reference_date(self.effective_ns),
            known_at: reference_date(self.known_ns),
            references_through: self.references_through,
            reference_coverage: self.references.summary,
            configuration_effective,
            inventory_effective,
            files,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let report = self.report()?;
        let sources = self.inventory.recorded_sources()?;
        let mut graph = self.inventory.project_graph(false)?;
        graph.relationships.retain(|edge| {
            timestamp_ns(&edge.observed_at).is_some_and(|at| at <= self.effective_ns)
        });
        if report.configuration_effective {
            report
                .stores
                .add_configuration_dependencies(&mut graph, sources)?;
        }
        const SOURCE: &str = "source.java-consumers";
        const RUN: &str = "run.java-consumers";
        graph.nodes.push(Node::Source {
            id: SOURCE.into(),
            source_type: SourceType::Other,
            domain_id: DOMAIN.into(),
        });
        graph.scan_runs.push(ScanRun {
            id: RUN.into(),
            source_id: SOURCE.into(),
            coverage: Coverage::Partial,
            started_at: report.capture.completed_at.clone(),
            completed_at: Some(report.known_at),
        });
        let mut workloads = BTreeSet::new();
        for file in report.files {
            if file.declarations.active.is_empty() {
                continue;
            }
            let capture_observation = format!("observation.java-capture.{:05}", file.ordinal);
            graph.observations.push(Observation {
                id: capture_observation.clone(),
                subject_id: file.file.clone(),
                scan_run_id: RUN.into(),
                method: Method::Metadata,
                observed_at: report.capture.completed_at.clone(),
                rule_id: "synthetic.java-capture-position.v1".into(),
            });
            for declaration in file.declarations.active {
                let slot = declaration.workload();
                let workload = format!("workload.consumer.{slot}");
                if workloads.insert(slot) {
                    graph.nodes.push(Node::Workload {
                        id: workload.clone(),
                        domain_id: DOMAIN.into(),
                    });
                }
                declaration.append_claim(
                    &mut graph,
                    ReferenceAnchor {
                        suffix: &format!("java-consumer.{slot}.{:05}", file.ordinal),
                        workload: &workload,
                        occurrence: &file.file,
                        scan_run: RUN,
                        capture_observation: &capture_observation,
                    },
                );
            }
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

fn latest_observation(inventory: &X509Snapshot, stores: &JavaTlsStores) -> Option<i64> {
    Some(
        timestamp_ns(&stores.observed_at)?.max(inventory.observed_at().checked_mul(1_000_000_000)?),
    )
}
