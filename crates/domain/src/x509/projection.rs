//! Rebuild lineage from the same observation model used by the sealed worker.
use super::{
    instant, workloads::append_file_membership, Certificate, CertificatePosition, Pkcs12Coverage,
    VerifiedUsage, X509Snapshot,
};
use crate::graph::{
    validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation, Relationship,
    ScanRun, SourceType, ValidatedGraph, ValidationMode,
};
use std::collections::BTreeSet;

pub(super) const BUNDLE_RUN: &str = "run.bundle";
const PKCS12_UNREAD: &str = "x509.pkcs12-encrypted-safes-unread.v1";

pub(super) fn append_recorded_file_memberships(
    graph: &mut Graph,
    run: &str,
    at: &str,
    file: &str,
    positions: impl Iterator<Item = CertificatePosition>,
) {
    let mut positions = positions.peekable();
    let id = format!("observation.{file}");
    if positions.peek().is_none() || graph.observations.iter().any(|entry| entry.id == id) {
        return;
    }
    graph.observations.push(Observation {
        id,
        scan_run_id: run.into(),
        subject_id: file.into(),
        method: Method::SyntheticTest,
        observed_at: at.into(),
        rule_id: "x509.file-capture.v1".into(),
    });
    for position in positions {
        append_file_membership(
            graph,
            run,
            at,
            file,
            &position.locator_id(),
            &position.occurrence_id(),
            Some(at),
        );
    }
}

pub(super) fn public_key_nodes(position: usize) -> [Node; 2] {
    let id = format!("public-key.{position}");
    [
        Node::Asset {
            id: id.clone(),
            asset_type: "public-key".into(),
            domain_id: crate::snapshot::DOMAIN.into(),
        },
        Node::Version {
            id: format!("key-version.{position}"),
            asset_id: id,
            ordinal: 1,
            valid_from: None,
            valid_to: None,
        },
    ]
}

pub(super) fn certificate_nodes(cert: &Certificate, suffix: &str) -> Option<[Node; 2]> {
    let asset = format!("certificate.{suffix}");
    // notAfter is inclusive at second resolution.
    Some([
        Node::Asset {
            id: asset.clone(),
            asset_type: "certificate".into(),
            domain_id: crate::snapshot::DOMAIN.into(),
        },
        Node::Version {
            id: format!("version.{suffix}"),
            asset_id: asset,
            ordinal: 1,
            valid_from: Some(instant(cert.not_before)?),
            valid_to: Some(instant(cert.not_after.checked_add(1)?)?),
        },
    ])
}

impl X509Snapshot {
    pub fn graph(&self) -> Option<ValidatedGraph> {
        validate(
            self.project_graph(true)?,
            crate::snapshot::DOMAIN,
            ValidationMode::Synthetic,
        )
        .ok()
    }

    pub(super) fn project_graph(&self, include_connector_declarations: bool) -> Option<Graph> {
        self.validate()?;
        let at = instant(self.observed_at)?;
        const DOMAIN: &str = "domain.synthetic";
        const SOURCE: &str = "source.bundle";
        const RUN: &str = BUNDLE_RUN;
        let mut graph = Graph {
            schema_version: 1,
            nodes: vec![Node::Source {
                id: SOURCE.into(),
                domain_id: DOMAIN.into(),
                source_type: if self.recorded_sources.is_some() {
                    SourceType::Filesystem
                } else {
                    SourceType::Other
                },
            }],
            scan_runs: vec![ScanRun {
                id: RUN.into(),
                source_id: SOURCE.into(),
                started_at: at.clone(),
                completed_at: Some(at.clone()),
                coverage: Coverage::Partial,
            }],
            observations: vec![],
            relationships: vec![],
        };
        for (i, cert) in self.certificates.iter().enumerate() {
            let version = format!("version.{i}");
            graph.nodes.extend(certificate_nodes(cert, &i.to_string())?);
            if self.recorded_sources.is_none() {
                graph.nodes.push(Node::Occurrence {
                    id: format!("occurrence.{i}"),
                    source_id: SOURCE.into(),
                    locator_id: format!("position.{i}"),
                    version_id: Some(version.clone()),
                });
            }
            graph.observations.push(Observation {
                id: format!("observation.{i}"),
                scan_run_id: RUN.into(),
                subject_id: version.clone(),
                method: Method::SyntheticTest,
                observed_at: at.clone(),
                rule_id: if self.recorded_sources.is_some() {
                    "x509.recorded-file.v1"
                } else {
                    "x509.bundle.v1"
                }
                .into(),
            });
            for j in cert
                .matching_signers
                .iter()
                .filter(|_| self.verified_path.is_none())
            {
                graph.relationships.push(Relationship {
                    id: format!("candidate.{i}.{j}"),
                    from_id: version.clone(),
                    to_id: format!("version.{j}"),
                    relation: Relation::SignedBy,
                    confidence: Confidence::Inferred,
                    observation_ids: vec![format!("observation.{i}"), format!("observation.{j}")],
                    observed_at: at.clone(),
                    valid_from: None,
                    valid_to: None,
                });
            }
        }
        if let Some(sources) = &self.recorded_sources {
            graph
                .nodes
                .extend(sources.positions().map(|position| Node::Occurrence {
                    id: position.occurrence_id(),
                    source_id: SOURCE.into(),
                    locator_id: position.locator_id(),
                    version_id: Some(format!("version.{}", position.certificate)),
                }));
        }
        if let Some(java) = self.java_tls_stores() {
            java.apply(&mut graph, self.recorded_sources()?, RUN, &at)?;
        }
        let unread_evidence = |subject: &str| Observation {
            id: format!("observation.pkcs12-unread.{subject}"),
            scan_run_id: RUN.into(),
            subject_id: subject.into(),
            method: Method::SyntheticTest,
            observed_at: at.clone(),
            rule_id: PKCS12_UNREAD.into(),
        };
        match self.pkcs12_coverage() {
            Some(Pkcs12Coverage::Standalone { .. }) => {
                graph.observations.push(unread_evidence(SOURCE));
            }
            Some(Pkcs12Coverage::Recorded { files }) => {
                let sources = self.recorded_sources()?;
                for gap in files {
                    let file = sources.file_resource_id(gap.ordinal);
                    if !graph.nodes.iter().any(|node| node.id() == file) {
                        graph.nodes.push(Node::Resource {
                            id: file.clone(),
                            domain_id: DOMAIN.into(),
                        });
                    }
                    graph.observations.push(unread_evidence(&file));
                    append_recorded_file_memberships(
                        &mut graph,
                        RUN,
                        &at,
                        &file,
                        sources
                            .positions()
                            .filter(|position| position.ordinal == gap.ordinal),
                    );
                }
            }
            None => {}
        }
        if let Some(verified) = &self.verified_path {
            let (purpose, rule) = match (verified.usage, verified.revocation_checked) {
                (Some(VerifiedUsage::TlsClientUri), true) => {
                    ("client-uri-path", "x509.client-uri-path.crl.v1")
                }
                (Some(VerifiedUsage::TlsClientUri), false) => {
                    ("client-uri-path", "x509.client-uri-path.v1")
                }
                (None, true) => ("server-path", "x509.server-path.crl.v1"),
                (None, false) => ("server-path", "x509.server-path.v1"),
            };
            for pair in verified.path.windows(2) {
                let [child, issuer] = pair else {
                    return None;
                };
                let from_id = format!("version.{child}");
                let observation = format!("observation.{purpose}.{child}");
                graph.observations.push(Observation {
                    id: observation.clone(),
                    scan_run_id: RUN.into(),
                    subject_id: from_id.clone(),
                    method: Method::SyntheticTest,
                    observed_at: at.clone(),
                    rule_id: rule.into(),
                });
                graph.relationships.push(Relationship {
                    id: format!("verified.{child}.{issuer}"),
                    from_id,
                    to_id: format!("version.{issuer}"),
                    relation: Relation::SignedBy,
                    confidence: Confidence::Confirmed,
                    observation_ids: vec![observation, format!("observation.{issuer}")],
                    observed_at: at.clone(),
                    valid_from: None,
                    valid_to: None,
                });
            }
        }
        if let Some(evidence) = &self.revocation_evidence {
            let recorded = self.recorded_sources().zip(self.recorded_crl_files());
            let mut crl_nodes = BTreeSet::new();
            for check in &evidence.checks {
                let observation = format!("observation.crl.{}", check.certificate);
                let certificate = format!("version.{}", check.certificate);
                graph.observations.push(Observation {
                    id: observation.clone(),
                    scan_run_id: RUN.into(),
                    subject_id: certificate.clone(),
                    method: Method::SyntheticTest,
                    observed_at: at.clone(),
                    rule_id: if check.revoked_at.is_some() {
                        "x509.crl.revoked.v1"
                    } else {
                        "x509.crl.checked.v1"
                    }
                    .into(),
                });
                if let Some((sources, crls)) = recorded {
                    let ordinal = *crls.get(check.list)?;
                    let file = sources.file_resource_id(ordinal);
                    if crl_nodes.insert(ordinal) {
                        graph.nodes.push(Node::Resource {
                            id: file.clone(),
                            domain_id: DOMAIN.into(),
                        });
                    }
                    graph.relationships.push(Relationship {
                        id: format!("crl.{}.{}", check.certificate, ordinal),
                        from_id: certificate,
                        to_id: file,
                        relation: Relation::DependsOn,
                        confidence: Confidence::Confirmed,
                        observation_ids: vec![observation],
                        observed_at: at.clone(),
                        valid_from: None,
                        valid_to: None,
                    });
                }
            }
        }
        if let Some(refs) = self
            .references
            .as_ref()
            .filter(|_| include_connector_declarations)
        {
            for (kind, entries) in [("store", &refs.stores), ("deployment", &refs.deployments)] {
                if entries.is_empty() {
                    continue;
                }
                let source = format!("source.{kind}");
                let run = format!("run.{kind}");
                graph.nodes.push(Node::Source {
                    id: source.clone(),
                    domain_id: DOMAIN.into(),
                    source_type: SourceType::Other,
                });
                graph.scan_runs.push(ScanRun {
                    id: run.clone(),
                    source_id: source,
                    started_at: at.clone(),
                    completed_at: Some(at.clone()),
                    coverage: Coverage::Partial,
                });
                let mut ids = std::collections::BTreeSet::new();
                for &(slot, index) in entries {
                    let id = format!("{kind}.{slot}");
                    if ids.insert(slot) {
                        graph.nodes.push(if kind == "store" {
                            Node::Resource {
                                id: id.clone(),
                                domain_id: DOMAIN.into(),
                            }
                        } else {
                            Node::Workload {
                                id: id.clone(),
                                domain_id: DOMAIN.into(),
                            }
                        });
                    }
                    let observation = format!("observation.{kind}.{slot}.{index}");
                    graph.observations.push(Observation {
                        id: observation.clone(),
                        scan_run_id: run.clone(),
                        subject_id: id.clone(),
                        method: Method::SyntheticTest,
                        observed_at: at.clone(),
                        rule_id: format!("x509.{kind}.v1"),
                    });
                    graph.relationships.push(Relationship {
                        id: format!("reference.{kind}.{slot}.{index}"),
                        from_id: id,
                        to_id: format!("version.{index}"),
                        relation: Relation::References,
                        confidence: Confidence::Declared,
                        observation_ids: vec![observation, format!("observation.{index}")],
                        observed_at: at.clone(),
                        valid_from: None,
                        valid_to: None,
                    });
                }
            }
        }
        Some(graph)
    }
}
