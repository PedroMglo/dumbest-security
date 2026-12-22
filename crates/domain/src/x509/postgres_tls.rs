//! X.509 paths joined to recorded PostgreSQL certificate declarations.
pub mod comparison;

use super::{
    instant,
    tls_configuration::{
        append_certificate_file, declaration, server_leaf_at, ConfigurationEvidence,
    },
    workloads::project_workload_path,
    CertificatePosition, RecordedCertificateSources, RevocationEvidence, VerifiedPath,
    VerifiedUsage, X509Snapshot, MAX_SNAPSHOT_BYTES,
};
use crate::{
    file_objects::history::Capture,
    formats::lineage::{
        postgres_service_files::Role as ClientRole,
        postgres_tls_files::{DeclaredTls, Role},
        FileReference, FormatLineage,
    },
    graph::{self, Method, Node, Observation, Relation, ValidatedGraph, ValidationMode},
    snapshot::DOMAIN,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_BYTES: usize = crate::formats::lineage::MAX_BYTES + MAX_SNAPSHOT_BYTES + 128;
pub const MAX_REQUEST_BYTES: usize = 128;

const WORKLOAD: &str = "workload.postgres";
const SOURCE: &str = "source.postgres-tls-configuration";
const RUN: &str = "run.postgres-tls-configuration";
const CONFIG: &str = "observation.postgres-tls-configuration";
const CONFIGURATION: ConfigurationEvidence = ConfigurationEvidence {
    source: SOURCE,
    run: RUN,
    observation: CONFIG,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    schema_version: u8,
    certificate_report: u32,
}

impl ReviewRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (request.schema_version == 1 && request.certificate_report != 0).then_some(request)
    }

    pub fn certificate_report(&self) -> Option<RunId> {
        RunId::parse(&self.certificate_report.to_string())
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    configuration: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    proof: X509Snapshot,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub configuration_ordinal: u32,
    pub configuration: String,
    pub configuration_observed_at: &'a str,
    pub tls: DeclaredTls,
    pub has_includes: bool,
    pub workload: &'static str,
    pub certificate_ordinal: u32,
    pub certificate_file: String,
    pub leaf_locator: String,
    pub leaf_occurrence: String,
    pub leaf_version: String,
    pub verification_at: String,
    pub verified_path: &'a VerifiedPath,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum ReviewReport<'a> {
    Server(Report<'a>),
    Client(ClientReport<'a>),
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum ClientPath<'a> {
    Verified {
        verified_path: &'a VerifiedPath,
    },
    Revoked {
        revocation_evidence: &'a RevocationEvidence,
    },
}

impl ClientPath<'_> {
    fn leaf(&self) -> Option<usize> {
        match self {
            Self::Verified { verified_path } => verified_path.path.first().copied(),
            Self::Revoked {
                revocation_evidence,
            } => revocation_evidence.path.first().copied(),
        }
    }
}

#[derive(Serialize)]
pub struct ClientProfile {
    pub profile: u16,
    pub workload: String,
    pub certificate_ordinal: u32,
    pub certificate_file: String,
    pub leaf_locator: String,
    pub leaf_occurrence: String,
}

#[derive(Serialize)]
pub struct ClientReport<'a> {
    pub capture: &'a Capture,
    pub configuration_ordinal: u32,
    pub configuration: String,
    pub configuration_observed_at: &'a str,
    pub profiles: Vec<ClientProfile>,
    pub leaf_version: String,
    pub verification_at: String,
    #[serde(flatten)]
    pub path: ClientPath<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_crl_files: Option<&'a [u32]>,
}

impl Review {
    pub fn new(configuration: FormatLineage, proof: X509Snapshot) -> Option<Self> {
        let review = Self {
            schema_version: if configuration.postgres_service_files().is_some() {
                2
            } else {
                1
            },
            configuration,
            proof,
        };
        review.summary()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.summary()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.summary()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn sources(&self) -> Option<&RecordedCertificateSources> {
        self.proof.recorded_sources()
    }

    pub fn summary(&self) -> Option<ReviewReport<'_>> {
        match self.schema_version {
            1 => self.report().map(ReviewReport::Server),
            2 => self.client_report().map(ReviewReport::Client),
            _ => None,
        }
    }

    fn binding(&self) -> Option<(u32, CertificatePosition, &VerifiedPath)> {
        let roles = self.configuration.postgres_tls_files()?;
        let configuration = self.configuration.recorded_sources()?;
        if self.schema_version != 1 {
            return None;
        }
        let server_file = roles
            .settings
            .iter()
            .find(|setting| setting.role == Role::Certificate)?;
        let FileReference::Selected { occurrence } = server_file.file else {
            return None;
        };
        let certificate_ordinal = configuration.ordinal(occurrence)?;
        let (position, verified) =
            server_leaf_at(&self.proof, &configuration.capture, certificate_ordinal)?;
        Some((configuration.ordinal(0)?, position, verified))
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let (configuration_ordinal, leaf, verified_path) = self.binding()?;
        let sources = self.sources()?;
        let roles = self.configuration.postgres_tls_files()?;
        Some(Report {
            capture: &sources.capture,
            configuration_ordinal,
            configuration: sources.file_resource_id(configuration_ordinal),
            configuration_observed_at: self.configuration.format().observed_at(),
            tls: roles.tls,
            has_includes: roles.has_includes,
            workload: WORKLOAD,
            certificate_ordinal: leaf.ordinal,
            certificate_file: sources.file_resource_id(leaf.ordinal),
            leaf_locator: leaf.locator_id(),
            leaf_occurrence: leaf.occurrence_id(),
            leaf_version: format!("version.{}", leaf.certificate),
            verification_at: instant(self.proof.observed_at())?,
            verified_path,
        })
    }

    fn client_report(&self) -> Option<ClientReport<'_>> {
        let service = self.configuration.postgres_service_files()?;
        let configuration = self.configuration.recorded_sources()?;
        let sources = self.sources()?;
        let configuration_ordinal = configuration.ordinal(0)?;
        if configuration.capture != sources.capture
            || self.proof.references().is_some()
            || self
                .proof
                .recorded_file_ordinals()
                .any(|ordinal| ordinal == configuration_ordinal)
        {
            return None;
        }
        self.proof.validate()?;
        let path = match self.proof.verified_path() {
            Some(path) if path.usage == Some(VerifiedUsage::TlsClientUri) => ClientPath::Verified {
                verified_path: path,
            },
            Some(_) => return None,
            None => {
                let evidence = self.proof.revocation_evidence()?;
                if evidence.usage != Some(VerifiedUsage::TlsClientUri) {
                    return None;
                }
                ClientPath::Revoked {
                    revocation_evidence: evidence,
                }
            }
        };
        let leaf = path.leaf()?;
        let profiles: Vec<_> = service
            .services
            .iter()
            .zip(1u16..)
            .filter_map(|(service, profile)| {
                let setting = service
                    .settings
                    .iter()
                    .find(|setting| setting.role == ClientRole::ClientCertificate)?;
                let FileReference::Selected { occurrence } = setting.file else {
                    return None;
                };
                let ordinal = configuration.ordinal(occurrence)?;
                let occurrence = sources.positions().find(|position| {
                    position.ordinal == ordinal
                        && position.in_file == 0
                        && usize::from(position.certificate) == leaf
                })?;
                Some(ClientProfile {
                    profile,
                    workload: format!("workload.{profile}"),
                    certificate_ordinal: ordinal,
                    certificate_file: sources.file_resource_id(ordinal),
                    leaf_locator: occurrence.locator_id(),
                    leaf_occurrence: occurrence.occurrence_id(),
                })
            })
            .collect();
        if profiles.is_empty() {
            return None;
        }
        Some(ClientReport {
            capture: &sources.capture,
            configuration_ordinal,
            configuration: sources.file_resource_id(configuration_ordinal),
            configuration_observed_at: self.configuration.format().observed_at(),
            profiles,
            leaf_version: format!("version.{leaf}"),
            verification_at: instant(self.proof.observed_at())?,
            path,
            recorded_crl_files: self.proof.recorded_crl_files(),
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let mut graph = project_workload_path(&self.proof)?;
        match self.summary()? {
            ReviewReport::Server(report) => append_server(&mut graph, report),
            ReviewReport::Client(report) => append_profiles(&mut graph, report),
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

fn append_server(graph: &mut graph::Graph, report: Report<'_>) {
    const DECLARATION: &str = "observation.postgres-server-certificate-file";
    let at = report.configuration_observed_at;
    CONFIGURATION.append(
        graph,
        &report.configuration,
        at,
        "synthetic.postgres-tls-config-source.v1",
    );
    append_certificate_file(
        graph,
        &report.certificate_file,
        &report.leaf_locator,
        &report.leaf_occurrence,
        &report.verification_at,
    );
    graph.nodes.push(Node::Workload {
        id: WORKLOAD.into(),
        domain_id: DOMAIN.into(),
    });
    graph.observations.push(Observation {
        id: DECLARATION.into(),
        scan_run_id: RUN.into(),
        subject_id: report.certificate_file.clone(),
        method: Method::StaticReference,
        observed_at: at.into(),
        rule_id: "synthetic.postgres-server-certificate-file.v1".into(),
    });
    graph.relationships.extend([
        declaration(
            "reference.postgres-configuration".into(),
            WORKLOAD.into(),
            report.configuration.clone(),
            Relation::References,
            vec![CONFIG.into()],
            at,
        ),
        declaration(
            "dependency.postgres-server-certificate".into(),
            report.configuration,
            report.certificate_file,
            Relation::DependsOn,
            vec![CONFIG.into(), DECLARATION.into()],
            at,
        ),
    ]);
}

fn append_profiles(graph: &mut graph::Graph, report: ClientReport<'_>) {
    let at = report.configuration_observed_at;
    CONFIGURATION.append(
        graph,
        &report.configuration,
        at,
        "synthetic.postgres-service-source.v1",
    );
    let mut ordinals = BTreeSet::new();
    for profile in report.profiles {
        let configured_file = format!(
            "observation.postgres-client-file.{}",
            profile.certificate_ordinal
        );
        if ordinals.insert(profile.certificate_ordinal) {
            append_certificate_file(
                graph,
                &profile.certificate_file,
                &profile.leaf_locator,
                &profile.leaf_occurrence,
                &report.verification_at,
            );
            graph.observations.push(Observation {
                id: configured_file.clone(),
                scan_run_id: RUN.into(),
                subject_id: profile.certificate_file.clone(),
                method: Method::SyntheticTest,
                observed_at: at.into(),
                rule_id: "synthetic.postgres-service-file.v1".into(),
            });
        }
        graph.nodes.push(Node::Workload {
            id: profile.workload.clone(),
            domain_id: DOMAIN.into(),
        });
        let evidence = format!(
            "observation.postgres-client-certificate.{}",
            profile.profile
        );
        graph.observations.push(Observation {
            id: evidence.clone(),
            scan_run_id: RUN.into(),
            subject_id: profile.workload.clone(),
            method: Method::StaticReference,
            observed_at: at.into(),
            rule_id: "synthetic.postgres-client-certificate-file.v1".into(),
        });
        graph.relationships.extend([
            declaration(
                format!("reference.postgres-configuration.{}", profile.profile),
                profile.workload.clone(),
                report.configuration.clone(),
                Relation::References,
                vec![CONFIG.into()],
                at,
            ),
            declaration(
                format!("dependency.postgres-client-certificate.{}", profile.profile),
                profile.workload,
                profile.certificate_file,
                Relation::DependsOn,
                vec![evidence, configured_file],
                at,
            ),
        ]);
    }
}
