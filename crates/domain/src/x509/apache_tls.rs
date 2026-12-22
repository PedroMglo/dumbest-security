//! Join one Apache certificate declaration to a verified leaf in the same scan.
pub mod comparison;
pub mod revocation;

use super::{
    instant,
    tls_configuration::{
        append_certificate_file, declaration, server_leaf_at, ConfigurationEvidence,
    },
    workloads::project_workload_path,
    CertificatePosition, DeclaredTlsKeyFile, RecordedCertificateSources, TlsFileTarget, TlsKeyRole,
    VerifiedPath, X509Snapshot, MAX_SNAPSHOT_BYTES,
};
use crate::{
    file_objects::history::Capture,
    formats::lineage::{
        apache_auth_files::Scope, apache_tls_files::Role, FileReference, FormatLineage,
    },
    graph::{self, Method, Node, Observation, Relation, ValidatedGraph, ValidationMode},
    scan_lineage::MAX_REFERENCES,
    snapshot::DOMAIN,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = crate::formats::lineage::MAX_BYTES + MAX_SNAPSHOT_BYTES + 128;
pub const MAX_REQUEST_BYTES: usize = 128;

const WORKLOAD: &str = "workload.apache";
const CONFIGURATION: ConfigurationEvidence = ConfigurationEvidence {
    source: "source.apache-tls-configuration",
    run: "run.apache-tls-configuration",
    observation: "observation.apache-tls-configuration",
};

pub fn valid_declaration(declaration: u16) -> bool {
    (1..=MAX_REFERENCES).contains(&usize::from(declaration))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    schema_version: u8,
    certificate_report: u32,
    pub declaration: u16,
}

impl ReviewRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (request.schema_version == 1
            && request.certificate_report != 0
            && valid_declaration(request.declaration))
        .then_some(request)
    }

    pub fn certificate_report(&self) -> Option<RunId> {
        RunId::parse(&self.certificate_report.to_string())
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    declaration: u16,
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
    pub declaration: u16,
    pub scope: Scope,
    pub has_includes: bool,
    pub workload: &'static str,
    pub certificate_ordinal: u32,
    pub certificate_file: String,
    pub leaf_locator: String,
    pub leaf_occurrence: String,
    pub leaf_version: String,
    pub verification_at: String,
    pub verified_path: &'a VerifiedPath,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub declared_key_files: Vec<DeclaredTlsKeyFile<Scope>>,
    #[serde(skip)]
    sources: &'a RecordedCertificateSources,
}

impl Report<'_> {
    /// Recorded occurrences of a version in this capture, including duplicates.
    pub fn recorded_positions(
        &self,
        version: usize,
    ) -> impl Iterator<Item = CertificatePosition> + '_ {
        self.sources
            .positions()
            .filter(move |position| usize::from(position.certificate) == version)
    }
}

impl Review {
    pub fn new(
        configuration: FormatLineage,
        proof: X509Snapshot,
        declaration: u16,
    ) -> Option<Self> {
        let review = Self {
            schema_version: 1,
            declaration,
            configuration,
            proof,
        };
        review.report()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.report()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.report()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn sources(&self) -> Option<&RecordedCertificateSources> {
        self.proof.recorded_sources()
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if self.schema_version != 1 || !valid_declaration(self.declaration) {
            return None;
        }
        let files = self.configuration.apache_tls_files()?;
        let declared = files.declarations.get(usize::from(self.declaration - 1))?;
        if declared.role != Role::Certificate {
            return None;
        }
        let configuration = self.configuration.recorded_sources()?;
        let configuration_ordinal = configuration.ordinal(0)?;
        if self
            .proof
            .recorded_file_ordinals()
            .any(|ordinal| ordinal == configuration_ordinal)
        {
            return None;
        }
        let FileReference::Selected { occurrence } = declared.file else {
            return None;
        };
        let certificate_ordinal = configuration.ordinal(occurrence)?;
        let (leaf, verified_path) =
            server_leaf_at(&self.proof, &configuration.capture, certificate_ordinal)?;
        let sources = self.sources()?;
        let declared_key_files = files
            .declarations
            .iter()
            .enumerate()
            .filter(|(_, file)| file.role == Role::PrivateKey)
            .map(|(index, file)| {
                Some(DeclaredTlsKeyFile {
                    declaration: index as u16 + 1,
                    scope: file.scope,
                    block: None,
                    role: TlsKeyRole::PrivateKey,
                    target: TlsFileTarget::from_reference(
                        file.file,
                        configuration,
                        |_, ordinal| sources.file_resource_id(ordinal),
                    )?,
                })
            })
            .collect::<Option<_>>()?;
        Some(Report {
            capture: &sources.capture,
            configuration_ordinal,
            configuration: sources.file_resource_id(configuration_ordinal),
            configuration_observed_at: self.configuration.format().observed_at(),
            declaration: self.declaration,
            scope: declared.scope,
            has_includes: files.has_includes,
            workload: WORKLOAD,
            certificate_ordinal,
            certificate_file: sources.file_resource_id(certificate_ordinal),
            leaf_locator: leaf.locator_id(),
            leaf_occurrence: leaf.occurrence_id(),
            leaf_version: format!("version.{}", leaf.certificate),
            verification_at: instant(self.proof.observed_at())?,
            verified_path,
            declared_key_files,
            sources,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        const DECLARATION: &str = "observation.apache-server-certificate-file";
        let report = self.report()?;
        let mut graph = project_workload_path(&self.proof)?;
        let at = report.configuration_observed_at;
        CONFIGURATION.append(
            &mut graph,
            &report.configuration,
            at,
            "synthetic.apache-tls-config-source.v1",
        );
        append_certificate_file(
            &mut graph,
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
            scan_run_id: CONFIGURATION.run.into(),
            subject_id: report.certificate_file.clone(),
            method: Method::StaticReference,
            observed_at: at.into(),
            rule_id: "synthetic.apache-server-certificate-file.v1".into(),
        });
        graph.relationships.extend([
            declaration(
                "reference.apache-configuration".into(),
                WORKLOAD.into(),
                report.configuration.clone(),
                Relation::References,
                vec![CONFIGURATION.observation.into()],
                at,
            ),
            declaration(
                "dependency.apache-server-certificate".into(),
                report.configuration.clone(),
                report.certificate_file,
                Relation::DependsOn,
                vec![CONFIGURATION.observation.into(), DECLARATION.into()],
                at,
            ),
        ]);
        if !report.declared_key_files.is_empty() {
            let configuration = graph
                .observations
                .iter()
                .find(|observation| observation.id == CONFIGURATION.observation)?
                .clone();
            for file in &report.declared_key_files {
                file.append_dependencies(
                    &mut graph,
                    &[&report.configuration],
                    &configuration,
                    "apache-tls",
                );
            }
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}
