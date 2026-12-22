//! File-level workload declarations reviewed against recorded certificate evidence.
pub mod comparison;
pub mod expiry;
pub mod transfer;

use super::{
    instant, CrlCheck, RecordedCertificateSources, VerifiedUsage, X509Snapshot, MAX_SNAPSHOT_BYTES,
};
use crate::{
    file_objects::history::Capture,
    graph::{
        self, Confidence, Coverage, Method, Node, Observation, Relation, Relationship, ScanRun,
        SourceType, ValidatedGraph, ValidationMode,
    },
    scan_lineage::{
        reference_date,
        reference_page::{Batch, EffectiveReferences, ReferenceSummary},
        ReferenceAnchor, ReferenceReceipt, MAX_REFERENCE_BYTES,
    },
    snapshot::DOMAIN,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_BYTES: usize = MAX_SNAPSHOT_BYTES + MAX_REFERENCE_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    proof: X509Snapshot,
    known_ns: i64,
    references_through: i64,
    #[serde(deserialize_with = "wire::record")]
    references: Batch,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Verified,
    Revoked,
    Inventory,
}

#[derive(Serialize)]
pub struct Member {
    pub locator: String,
    pub occurrence: String,
    pub certificate: u8,
}

#[derive(Serialize)]
pub struct FileReview<'a> {
    pub ordinal: u32,
    pub file: String,
    pub path_members: Vec<Member>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_members: Option<Vec<Member>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread_encrypted_safes: Option<std::num::NonZeroU16>,
    pub declarations: EffectiveReferences<'a>,
    pub observed_after_known_at: usize,
}

impl FileReview<'_> {
    fn members(&self) -> &[Member] {
        self.inventory_members
            .as_deref()
            .unwrap_or(&self.path_members)
    }
}

#[derive(Serialize)]
pub struct RecordedCrlCheck<'a> {
    pub ordinal: u32,
    pub file: String,
    pub check: &'a CrlCheck,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_page: Option<super::BundlePage>,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<VerifiedUsage>,
    pub revocation_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_crl_files: Option<&'a [u32]>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recorded_crl_checks: Vec<RecordedCrlCheck<'a>>,
    pub path: &'a [usize],
    pub reviewed_members: &'a [usize],
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub workloads: Vec<u16>,
    pub files: Vec<FileReview<'a>>,
    pub absence_is_not_proof: bool,
}

impl Review {
    pub fn new(
        proof: X509Snapshot,
        known_at: Option<&str>,
        references_through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let known_ns = match known_at {
            Some(time) => graph::timestamp(time).ok()?.timestamp_nanos_opt()?,
            None => proof.observed_at().checked_mul(1_000_000_000)?,
        };
        let positions = selected_ordinals(proof.recorded_sources()?);
        let review = Self {
            schema_version: review_version(&proof)?,
            proof,
            known_ns,
            references_through,
            references: Batch::for_positions(receipt, &positions),
        };
        review.valid().then_some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.valid().then_some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn sources(&self) -> Option<&RecordedCertificateSources> {
        self.proof.recorded_sources()
    }

    pub fn pkcs12_coverage(&self) -> Option<&super::Pkcs12Coverage> {
        self.proof.pkcs12_coverage()
    }

    fn valid(&self) -> bool {
        let Some(sources) = self.sources() else {
            return false;
        };
        review_version(&self.proof) == Some(self.schema_version)
            && self.references_through >= 0
            && self.proof.encode().is_some()
            && self
                .proof
                .observed_at()
                .checked_mul(1_000_000_000)
                .is_some_and(|at| at <= self.known_ns)
            && self.references.valid(
                &sources.capture,
                &selected_ordinals(sources),
                self.references_through,
            )
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if !self.valid() {
            return None;
        }
        let sources = self.sources()?;
        let (outcome, path, reviewed_members) =
            reviewed_path(&self.proof).unwrap_or((Outcome::Inventory, &[], &[]));
        let (usage, revocation_checked) = match outcome {
            Outcome::Verified => {
                let path = self.proof.verified_path()?;
                (path.usage, path.revocation_checked)
            }
            Outcome::Revoked => (self.proof.revocation_evidence()?.usage, true),
            Outcome::Inventory => (None, false),
        };
        let inventory_only = outcome == Outcome::Inventory;
        let effective = self.proof.observed_at().checked_mul(1_000_000_000)?;
        let mut workloads = BTreeSet::new();
        let files = sources
            .files
            .iter()
            .map(|file| {
                let members: Vec<_> = sources
                    .positions()
                    .filter(|position| {
                        position.ordinal == file.ordinal
                            && (inventory_only
                                || reviewed_members.contains(&usize::from(position.certificate)))
                    })
                    .map(|position| Member {
                        locator: position.locator_id(),
                        occurrence: position.occurrence_id(),
                        certificate: position.certificate,
                    })
                    .collect();
                let declarations = self.references.for_ordinal(file.ordinal);
                let observed_after_known_at = declarations
                    .iter()
                    .filter(|item| item.observed_ns() > self.known_ns)
                    .count();
                let declarations = EffectiveReferences::at(declarations, effective, self.known_ns);
                if !members.is_empty() {
                    workloads.extend(declarations.active.iter().map(|item| item.workload()));
                }
                let (path_members, inventory_members) = if inventory_only {
                    (Vec::new(), Some(members))
                } else {
                    (members, None)
                };
                FileReview {
                    ordinal: file.ordinal,
                    file: sources.file_resource_id(file.ordinal),
                    path_members,
                    inventory_members,
                    unread_encrypted_safes: self
                        .pkcs12_coverage()
                        .and_then(|coverage| coverage.unread_encrypted_safes_at(file.ordinal)),
                    declarations,
                    observed_after_known_at,
                }
            })
            .collect();
        Some(Report {
            capture: &sources.capture,
            bundle_page: sources.bundle_page,
            outcome,
            usage,
            revocation_checked,
            recorded_crl_files: self.proof.recorded_crl_files(),
            recorded_crl_checks: recorded_review_crls(&self.proof, reviewed_members)?,
            path,
            reviewed_members,
            effective_at: instant(self.proof.observed_at())?,
            known_at: reference_date(self.known_ns),
            references_through: self.references_through,
            reference_coverage: self.references.summary,
            workloads: workloads.into_iter().collect(),
            files,
            absence_is_not_proof: true,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let report = self.report()?;
        let mut graph = if report.outcome == Outcome::Inventory {
            let mut graph = self.proof.project_graph(false)?;
            graph
                .relationships
                .retain(|edge| edge.relation != Relation::SignedBy);
            graph
        } else {
            project_workload_path(&self.proof)?
        };
        const SOURCE: &str = "source.x509-workloads";
        const RUN: &str = "run.x509-workloads";
        graph.nodes.push(Node::Source {
            id: SOURCE.into(),
            domain_id: DOMAIN.into(),
            source_type: SourceType::Other,
        });
        graph.scan_runs.push(ScanRun {
            id: RUN.into(),
            source_id: SOURCE.into(),
            started_at: report.capture.completed_at.clone(),
            completed_at: Some(report.known_at.clone()),
            coverage: Coverage::Partial,
        });
        graph
            .nodes
            .extend(report.workloads.iter().map(|slot| Node::Workload {
                id: format!("workload.{}.{slot}", report.capture.sequence),
                domain_id: DOMAIN.into(),
            }));
        for file in report
            .files
            .iter()
            .filter(|file| !file.members().is_empty())
        {
            if !graph.nodes.iter().any(|node| node.id() == file.file) {
                graph.nodes.push(Node::Resource {
                    id: file.file.clone(),
                    domain_id: DOMAIN.into(),
                });
            }
            let evidence = format!("observation.{}", file.file);
            if !graph
                .observations
                .iter()
                .any(|observation| observation.id == evidence)
            {
                graph.observations.push(Observation {
                    id: evidence.clone(),
                    scan_run_id: RUN.into(),
                    observed_at: report.capture.completed_at.clone(),
                    method: Method::SyntheticTest,
                    subject_id: file.file.clone(),
                    rule_id: "x509.file-capture.v1".into(),
                });
                let observed_membership =
                    (report.outcome == Outcome::Inventory).then_some(report.effective_at.as_str());
                for position in file.members() {
                    append_file_membership(
                        &mut graph,
                        RUN,
                        &report.effective_at,
                        &file.file,
                        &position.locator,
                        &position.occurrence,
                        observed_membership,
                    );
                }
            }
            for declaration in &file.declarations.active {
                let slot = declaration.workload();
                declaration.append_claim(
                    &mut graph,
                    ReferenceAnchor {
                        suffix: &format!("x509.{slot}.{:05}", file.ordinal),
                        workload: &format!("workload.{}.{slot}", report.capture.sequence),
                        occurrence: &file.file,
                        scan_run: RUN,
                        capture_observation: &evidence,
                    },
                );
            }
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

pub(super) fn append_file_membership(
    graph: &mut graph::Graph,
    run: &str,
    observed_at: &str,
    file: &str,
    locator: &str,
    occurrence: &str,
    valid_from: Option<&str>,
) {
    let membership = format!("observation.{locator}");
    graph.observations.push(Observation {
        id: membership.clone(),
        scan_run_id: run.into(),
        observed_at: observed_at.into(),
        method: Method::SyntheticTest,
        subject_id: occurrence.into(),
        rule_id: "x509.file-membership.v1".into(),
    });
    graph.relationships.push(Relationship {
        id: format!("membership.{locator}"),
        from_id: file.into(),
        to_id: occurrence.into(),
        relation: Relation::DependsOn,
        confidence: Confidence::Confirmed,
        observation_ids: vec![format!("observation.{file}"), membership],
        observed_at: observed_at.into(),
        valid_from: valid_from.map(str::to_owned),
        valid_to: None,
    });
}

fn selected_ordinals(sources: &RecordedCertificateSources) -> BTreeSet<u32> {
    sources.files.iter().map(|file| file.ordinal).collect()
}

fn review_version(proof: &X509Snapshot) -> Option<u8> {
    if reviewed_path(proof).is_some() {
        Some(1)
    } else {
        recorded_inventory(proof).then_some(2)
    }
}

pub(super) fn recorded_inventory(proof: &X509Snapshot) -> bool {
    proof.recorded_sources().is_some()
        && proof.verified_path().is_none()
        && proof.revocation_evidence().is_none()
        && proof.references().is_none()
        && proof.java_tls_stores().is_none()
}

fn reviewed_path(proof: &X509Snapshot) -> Option<(Outcome, &[usize], &[usize])> {
    if let Some(verified) = proof.verified_path() {
        return Some((Outcome::Verified, &verified.path, &verified.path));
    }
    let revoked = proof.revocation_evidence()?;
    let last = revoked
        .checks
        .iter()
        .rposition(|check| check.revoked_at.is_some())?;
    Some((Outcome::Revoked, &revoked.path, revoked.path.get(..=last)?))
}

fn recorded_review_crls<'a>(
    proof: &'a X509Snapshot,
    reviewed_members: &[usize],
) -> Option<Vec<RecordedCrlCheck<'a>>> {
    let Some(files) = proof.recorded_crl_files() else {
        return Some(Vec::new());
    };
    let sources = proof.recorded_sources()?;
    proof
        .revocation_evidence()?
        .checks
        .iter()
        .filter(|check| reviewed_members.contains(&check.certificate))
        .map(|check| {
            let ordinal = *files.get(check.list)?;
            Some(RecordedCrlCheck {
                ordinal,
                file: sources.file_resource_id(ordinal),
                check,
            })
        })
        .collect()
}

pub(super) fn project_workload_path(proof: &X509Snapshot) -> Option<graph::Graph> {
    let mut graph = proof.project_graph(false)?;
    let (outcome, _, reviewed_members) = reviewed_path(proof)?;
    if outcome == Outcome::Revoked {
        let affected_links: Vec<_> = reviewed_members
            .windows(2)
            .map(|pair| {
                (
                    format!("version.{}", pair[0]),
                    format!("version.{}", pair[1]),
                )
            })
            .collect();
        let list_dependencies: Vec<_> = recorded_review_crls(proof, reviewed_members)?
            .into_iter()
            .map(|list| (format!("version.{}", list.check.certificate), list.file))
            .collect();
        graph.relationships.retain(|edge| {
            let path = match edge.relation {
                Relation::SignedBy => &affected_links,
                Relation::DependsOn => &list_dependencies,
                _ => return false,
            };
            path.iter()
                .any(|(from, to)| edge.from_id == *from && edge.to_id == *to)
        });
    }
    Some(graph)
}
