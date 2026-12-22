//! Bind verified server and proxy client leaves to their recorded declarations.
pub mod comparison;
pub mod revocation;
pub mod trust_bundle;

use super::{
    instant, projection::BUNDLE_RUN, tls_configuration::path_for_usage,
    workloads::append_file_membership, CertificatePosition, DeclaredTlsKeyFile, VerifiedPath,
    VerifiedUsage, X509Snapshot, MAX_SNAPSHOT_BYTES,
};
use crate::{
    formats::lineage::{
        file_workloads, nginx_tls_files::Scope, nginx_tls_workloads, FormatLineage,
    },
    graph::{self, Method, Observation, ValidatedGraph, ValidationMode},
    scan_lineage::{reference_page::timestamp_ns, ReferenceReceipt},
    snapshot::DOMAIN,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use super::tls_configuration::{
    WorkloadRequest as Request, WORKLOAD_REQUEST_BYTES as MAX_REQUEST_BYTES,
};

pub const MAX_BYTES: usize = file_workloads::MAX_BYTES + MAX_SNAPSHOT_BYTES + 128;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(
        default,
        deserialize_with = "read_workloads",
        skip_serializing_if = "Option::is_none"
    )]
    workloads: Option<nginx_tls_workloads::Review>,
    #[serde(
        default,
        deserialize_with = "read_workloads",
        skip_serializing_if = "Option::is_none"
    )]
    proxy_workloads: Option<nginx_tls_workloads::ProxyReview>,
    #[serde(deserialize_with = "wire::record")]
    proof: X509Snapshot,
}

fn read_workloads<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Serialize)]
pub struct Binding {
    pub ordinal: u32,
    pub sample: u16,
    pub occurrence: String,
    pub locator: String,
}

impl Binding {
    fn new(position: CertificatePosition, sample: u16) -> Self {
        Self {
            ordinal: position.ordinal,
            sample,
            occurrence: position.occurrence_id(),
            locator: position.locator_id(),
        }
    }
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub nginx: nginx_tls_workloads::Report<'a>,
    pub verification_at: String,
    pub verified_path: &'a VerifiedPath,
    pub leaf_version: String,
    pub certificate_links_effective: bool,
    pub runtime_use_unverified: bool,
    pub bindings: Vec<Binding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub declared_key_files: Vec<DeclaredTlsKeyFile<Scope>>,
}

impl Review {
    pub fn new(
        configuration: FormatLineage,
        proof: X509Snapshot,
        request: &Request,
        through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let verified_at = instant(proof.observed_at())?;
        let request =
            request.at_observations(configuration.format().observed_at(), &verified_at)?;
        let review = match proof.verified_path()?.usage {
            None => Self {
                schema_version: 1,
                workloads: Some(nginx_tls_workloads::Review::new(
                    configuration,
                    &request,
                    through,
                    receipt,
                )?),
                proxy_workloads: None,
                proof,
            },
            Some(VerifiedUsage::TlsClientUri) => Self {
                schema_version: 2,
                workloads: None,
                proxy_workloads: Some(nginx_tls_workloads::ProxyReview::new(
                    configuration,
                    &request,
                    through,
                    receipt,
                )?),
                proof,
            },
        };
        review.report()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.graph()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.graph()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let (nginx, lineage, usage) =
            match (self.schema_version, &self.workloads, &self.proxy_workloads) {
                (1, Some(workloads), None) => (
                    nginx_tls_workloads::report(workloads)?,
                    workloads.lineage(),
                    None,
                ),
                (2, None, Some(workloads)) => (
                    nginx_tls_workloads::report(workloads)?,
                    workloads.lineage(),
                    Some(VerifiedUsage::TlsClientUri),
                ),
                _ => return None,
            };
        let verified_path = path_for_usage(&self.proof, nginx.capture, usage)?;
        let leaf = *verified_path.path.first()?;
        let verification_at = instant(self.proof.observed_at())?;
        let verified_ns = timestamp_ns(&verification_at)?;
        let configuration = nginx.files.first()?.ordinal;
        if timestamp_ns(&nginx.known_at)? < verified_ns
            || self
                .proof
                .recorded_file_ordinals()
                .any(|ordinal| ordinal == configuration)
        {
            return None;
        }
        let certificates: BTreeMap<_, _> = nginx.files[1..]
            .iter()
            .map(|file| (file.ordinal, file.sample))
            .collect();
        let bindings: Vec<_> = self
            .proof
            .recorded_sources()?
            .positions()
            .filter(|position| position.in_file == 0 && usize::from(position.certificate) == leaf)
            .filter_map(|position| {
                Some(Binding::new(
                    position,
                    *certificates.get(&position.ordinal)?,
                ))
            })
            .collect();
        if bindings.is_empty() {
            return None;
        }
        let bound_samples = bindings
            .iter()
            .map(|binding| binding.sample)
            .collect::<BTreeSet<_>>();
        let blocks = nginx
            .files
            .iter()
            .filter(|file| bound_samples.contains(&file.sample))
            .flat_map(|file| file.settings.iter().map(|setting| setting.block))
            .collect();
        let declared_key_files =
            nginx_tls_workloads::declared_key_files(lineage, &blocks, usage.is_some())?;
        let certificate_links_effective = timestamp_ns(&nginx.effective_at)? >= verified_ns;
        Some(Report {
            nginx,
            verification_at,
            verified_path,
            leaf_version: format!("version.{leaf}"),
            certificate_links_effective,
            runtime_use_unverified: true,
            bindings,
            declared_key_files,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let report = self.report()?;
        let mut graph = if let Some(workloads) = &self.proxy_workloads {
            workloads.graph()?
        } else {
            self.workloads.as_ref()?.graph()?
        }
        .into_graph();
        let proof = self.proof.project_graph(false)?;
        graph.nodes.extend(proof.nodes);
        graph.scan_runs.extend(proof.scan_runs);
        graph.observations.extend(proof.observations);
        if report.nginx.configuration_links_effective && !report.declared_key_files.is_empty() {
            let configuration = graph
                .observations
                .iter()
                .find(|observation| observation.id == "observation.format.00")?
                .clone();
            for file in &report.declared_key_files {
                let block = format!("workload.{}", file.block? + 1);
                file.append_dependencies(
                    &mut graph,
                    &[&block, &configuration.subject_id],
                    &configuration,
                    "nginx-tls",
                );
            }
        }
        if report.certificate_links_effective {
            graph.relationships.extend(proof.relationships);
            for binding in report.bindings {
                let file = format!("sample.{:02}", binding.sample);
                graph.observations.push(Observation {
                    id: format!("observation.{file}"),
                    scan_run_id: BUNDLE_RUN.into(),
                    observed_at: report.verification_at.clone(),
                    subject_id: file.clone(),
                    method: Method::SyntheticTest,
                    rule_id: "x509.file-capture.v1".into(),
                });
                append_file_membership(
                    &mut graph,
                    BUNDLE_RUN,
                    &report.verification_at,
                    &file,
                    &binding.locator,
                    &binding.occurrence,
                    Some(&report.verification_at),
                );
            }
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                nginx_tls_files::{Declaration as Setting, NginxTlsFiles, Role, Scope},
                FileReference, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        scan_lineage::Declaration,
        x509::{comparison::Comparison, CertificateFile, RecordedCertificateSources},
    };

    const KEY: &str = "fixture-proof";

    #[test]
    fn binds_only_the_first_verified_leaf_and_its_declaring_blocks() {
        let pair = Comparison::decode(include_bytes!(
            "../../../../fixtures/x509-comparison-v1.json"
        ))
        .unwrap();
        let source = pair.captures()[0];
        let captured = instant(source.observed_at() - 2).unwrap();
        let configured = instant(source.observed_at() - 1).unwrap();
        let capture = Capture {
            sequence: 7,
            completed_at: captured.clone(),
            complete: true,
            profile_registry_version: 5,
            candidates: 4,
        };
        let configuration = |block_aware: bool| {
            FormatLineage::from_nginx_tls_files(
                FormatSnapshot::with_credential_values(
                    &configured,
                    vec![
                        (
                            Format::NginxTlsConfig,
                            CredentialValueKind::Reference.into(),
                        ),
                        (Format::CertificatePem, Default::default()),
                        (Format::CertificatePem, Default::default()),
                    ],
                    None,
                )
                .unwrap(),
                NginxTlsFiles {
                    has_includes: true,
                    declarations: [
                        (Scope::Server, 2, Role::Certificate, 1),
                        (Scope::Server, 5, Role::Certificate, 1),
                        (Scope::Location, 6, Role::Certificate, 1),
                        (Scope::Server, 7, Role::ClientCa, 2),
                    ]
                    .into_iter()
                    .map(|(scope, block, role, occurrence)| Setting {
                        scope,
                        block: block_aware.then_some(block),
                        role,
                        file: FileReference::Selected { occurrence },
                    })
                    .collect(),
                },
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: capture.clone(),
                ordinals: vec![3, 0, 1],
            })
            .unwrap()
        };
        let proof = |sequence, ordinal, leaf_second| {
            let mut files = Vec::new();
            if leaf_second {
                files.push(CertificateFile {
                    ordinal: 1,
                    certificates: vec![0],
                });
            }
            files.extend([
                CertificateFile {
                    ordinal,
                    certificates: if leaf_second { vec![1, 0] } else { vec![0] },
                },
                CertificateFile {
                    ordinal: 2,
                    certificates: vec![1, 2],
                },
            ]);
            X509Snapshot::decode(&source.encode().unwrap())
                .unwrap()
                .with_verified_path(vec![0, 1], false)
                .unwrap()
                .with_recorded_sources(RecordedCertificateSources {
                    bundle_page: None,
                    capture: Capture {
                        sequence,
                        ..capture.clone()
                    },
                    files,
                })
                .unwrap()
        };
        let request = |effective: Option<&str>, known: Option<&str>| {
            let value = serde_json::json!({"schema_version":1,"certificate_report":KEY,
                "effective_at":effective,"known_at":known});
            Request::decode(&serde_json::to_vec(&value).unwrap()).unwrap()
        };
        let receipt = || {
            let ns = timestamp_ns(&captured).unwrap();
            ReferenceReceipt {
                sequence: 3,
                declarations: [(11, 0), (12, 1), (13, 3)]
                    .map(|(workload, ordinal)| {
                        Declaration::at_capture(workload, ordinal, ns).unwrap()
                    })
                    .into(),
            }
        };
        let ordinary = request(None, None);
        let review = Review::new(
            configuration(true),
            proof(7, 0, false),
            &ordinary,
            3,
            Some(receipt()),
        )
        .unwrap();
        let report = review.report().unwrap();
        assert_eq!(report.nginx.reference_coverage.receipt, Some(3));
        assert_eq!(
            report.nginx.files[1]
                .settings
                .iter()
                .map(|setting| setting.block)
                .collect::<Vec<_>>(),
            [2, 5]
        );
        assert_eq!(report.bindings[0].ordinal, 0);
        assert_eq!(report.leaf_version, "version.0");
        let graph = review.graph().unwrap();
        let edges = &graph.graph().relationships;
        for from in [
            "sample.00",
            "workload.3",
            "workload.6",
            "workload.consumer.11",
        ] {
            assert!(edges
                .iter()
                .any(|edge| edge.from_id == from && edge.to_id == "sample.01"));
        }
        assert!(edges
            .iter()
            .any(|edge| edge.from_id == "workload.consumer.13" && edge.to_id == "sample.00"));
        assert!(!edges
            .iter()
            .any(|edge| ["workload.7", "workload.8", "workload.consumer.12"]
                .contains(&edge.from_id.as_str())));
        assert_eq!(Review::decode(&review.encode().unwrap()), Some(review));

        let past = Review::new(
            configuration(true),
            proof(7, 0, false),
            &request(Some(&configured), None),
            3,
            Some(receipt()),
        )
        .unwrap();
        assert!(!past.report().unwrap().certificate_links_effective);
        assert!(!past
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.id.starts_with("membership.")));
        for unrelated in [
            proof(8, 0, false),
            proof(7, 1, false),
            proof(7, 0, true),
            proof(7, 3, false),
        ] {
            assert!(Review::new(configuration(true), unrelated, &ordinary, 0, None).is_none());
        }
        assert!(
            Review::new(configuration(false), proof(7, 0, false), &ordinary, 0, None).is_none()
        );
        assert!(Review::new(
            configuration(true),
            proof(7, 0, false),
            &request(None, Some(&configured)),
            0,
            None
        )
        .is_none());
    }
}
