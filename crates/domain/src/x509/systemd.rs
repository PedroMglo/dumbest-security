//! Join verified certificate positions to one recorded systemd workload review.
use super::{
    instant, projection::BUNDLE_RUN, workloads::append_file_membership, VerifiedPath, X509Snapshot,
    MAX_SNAPSHOT_BYTES,
};
use crate::{
    formats::lineage::{systemd_workloads, FormatLineage},
    graph::{self, Method, Observation, ValidatedGraph, ValidationMode},
    scan_lineage::{reference_page::timestamp_ns, ReferenceReceipt},
    snapshot::DOMAIN,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = systemd_workloads::MAX_BYTES + MAX_SNAPSHOT_BYTES + 128;
pub use super::tls_configuration::{
    WorkloadRequest as Request, WORKLOAD_REQUEST_BYTES as MAX_REQUEST_BYTES,
};

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    workloads: systemd_workloads::Review,
    #[serde(deserialize_with = "wire::record")]
    proof: X509Snapshot,
}

#[derive(Serialize)]
pub struct Binding {
    pub ordinal: u32,
    pub sample: u16,
    pub certificate: u8,
    pub in_file: usize,
    pub occurrence: String,
    pub locator: String,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub systemd: systemd_workloads::Report<'a>,
    pub verification_at: String,
    pub verified_path: &'a VerifiedPath,
    pub leaf_version: String,
    pub certificate_links_effective: bool,
    pub bindings: Vec<Binding>,
}

impl Review {
    pub fn new(
        lineage: FormatLineage,
        proof: X509Snapshot,
        request: &Request,
        through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let verified_at = instant(proof.observed_at())?;
        let observed_at = lineage.format().observed_at();
        let workload_request = request.at_observations(observed_at, &verified_at)?;
        let workloads =
            systemd_workloads::Review::new(lineage, &workload_request, through, receipt)?;
        let review = Self {
            schema_version: 1,
            workloads,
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
        review.graph()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.graph()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn report(&self) -> Option<Report<'_>> {
        self.proof.validate()?;
        let systemd = self.workloads.report()?;
        let sources = self.proof.recorded_sources()?;
        let verified_path = self.proof.verified_path()?;
        let leaf = *verified_path.path.first()?;
        let verification_at = instant(self.proof.observed_at())?;
        let verified_ns = timestamp_ns(&verification_at)?;
        if self.schema_version != 1
            || systemd.capture != &sources.capture
            || timestamp_ns(&systemd.known_at)? < verified_ns
        {
            return None;
        }
        let credential_files: BTreeMap<_, _> = systemd
            .files
            .iter()
            .filter(|file| {
                file.settings
                    .iter()
                    .any(|setting| setting.loads_credential())
            })
            .map(|file| (file.ordinal, file.sample))
            .collect();
        let bindings: Vec<_> = sources
            .positions()
            .filter(|position| {
                verified_path
                    .path
                    .contains(&usize::from(position.certificate))
            })
            .filter_map(|position| {
                Some(Binding {
                    ordinal: position.ordinal,
                    sample: *credential_files.get(&position.ordinal)?,
                    certificate: position.certificate,
                    in_file: position.in_file,
                    occurrence: position.occurrence_id(),
                    locator: position.locator_id(),
                })
            })
            .collect();
        if !bindings
            .iter()
            .any(|binding| usize::from(binding.certificate) == leaf)
        {
            return None;
        }
        let certificate_links_effective = timestamp_ns(&systemd.effective_at)? >= verified_ns;
        Some(Report {
            systemd,
            verification_at,
            verified_path,
            leaf_version: format!("version.{leaf}"),
            certificate_links_effective,
            bindings,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let report = self.report()?;
        let mut graph = self.workloads.graph()?.into_graph();
        let certificates = self.proof.project_graph(false)?;
        graph.nodes.extend(certificates.nodes);
        graph.scan_runs.extend(certificates.scan_runs);
        graph.observations.extend(certificates.observations);
        if report.certificate_links_effective {
            graph.relationships.extend(certificates.relationships);
            let mut observed = BTreeSet::new();
            for binding in report.bindings {
                let file = format!("sample.{:02}", binding.sample);
                if observed.insert(binding.sample) {
                    graph.observations.push(Observation {
                        id: format!("observation.{file}"),
                        scan_run_id: BUNDLE_RUN.into(),
                        observed_at: report.verification_at.clone(),
                        method: Method::SyntheticTest,
                        subject_id: file.clone(),
                        rule_id: "x509.file-capture.v1".into(),
                    });
                }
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
                environment_files::{
                    EnvironmentFileBinding, EnvironmentFileCoverage, EnvironmentFileRequirement,
                    EnvironmentFiles,
                },
                RecordedFormatSources, SystemdNameBinding, SystemdNameCoverage, SystemdNames,
                SystemdServiceCoverage,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        graph::Confidence,
        scan_lineage::Declaration,
        x509::{Algorithm, Certificate, CertificateFile, RecordedCertificateSources, Window},
    };

    const CAPTURE_AT: &str = "2026-01-02T00:00:00Z";
    const CONFIG_AT: &str = "2026-01-02T00:00:01Z";
    const PROOF_AT: &str = "2026-01-02T00:00:02Z";

    fn capture(sequence: i64) -> Capture {
        Capture {
            sequence,
            completed_at: CAPTURE_AT.into(),
            complete: true,
            profile_registry_version: 5,
            candidates: 4,
        }
    }

    fn lineage() -> FormatLineage {
        systemd_lineage(true)
    }

    fn systemd_lineage(leaf_is_credential: bool) -> FormatLineage {
        FormatLineage::from_systemd_environment_capture(
            FormatSnapshot::with_credential_values(
                CONFIG_AT,
                vec![
                    (
                        Format::SystemdService,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::OtherText, Default::default()),
                    (Format::OtherText, Default::default()),
                ],
                None,
            )
            .unwrap(),
            vec![SystemdServiceCoverage::default()],
            vec![(1, 1), (1, 2)],
            leaf_is_credential.then(|| SystemdNames {
                services: vec![SystemdNameCoverage::default()],
                bindings: vec![SystemdNameBinding {
                    workload: 1,
                    occurrence: 1,
                }],
            }),
            EnvironmentFiles {
                services: vec![EnvironmentFileCoverage::default()],
                bindings: if leaf_is_credential {
                    Vec::new()
                } else {
                    vec![EnvironmentFileBinding {
                        workload: 1,
                        occurrence: 1,
                        requirement: EnvironmentFileRequirement::Required,
                        environment_only: true,
                    }]
                },
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: capture(8),
            ordinals: vec![3, 0, 2],
        })
        .unwrap()
    }

    fn proof(sequence: i64, leaf_ordinals: &[u32], verified: bool) -> X509Snapshot {
        let at = timestamp_ns(PROOF_AT).unwrap() / 1_000_000_000;
        let certificate = |ca| Certificate {
            extended_usage: None,
            key_algorithm: Algorithm::Ec,
            not_before: at - 5,
            not_after: at + 5,
            window: Window::Within,
            ca,
            key_usage_bits: None,
            alternative_names: usize::from(!ca),
            self_signature_verified: ca,
            unsupported_critical_extension: false,
            matching_signers: if ca { Vec::new() } else { vec![1] },
            identical_spki: Vec::new(),
        };
        let observed = X509Snapshot::new(at, vec![certificate(false), certificate(true)]).unwrap();
        let proof = if verified {
            observed.with_verified_path(vec![0, 1], false).unwrap()
        } else {
            observed
        };
        proof
            .with_recorded_sources(RecordedCertificateSources {
                bundle_page: None,
                capture: capture(sequence),
                files: leaf_ordinals
                    .iter()
                    .map(|&ordinal| CertificateFile {
                        ordinal,
                        certificates: vec![0],
                    })
                    .chain([CertificateFile {
                        ordinal: 2,
                        certificates: vec![1],
                    }])
                    .collect(),
            })
            .unwrap()
    }

    fn request(extra: serde_json::Value) -> Request {
        let mut fields = serde_json::json!({"schema_version":1,"certificate_report":"proof"});
        fields
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Request::decode(&serde_json::to_vec(&fields).unwrap()).unwrap()
    }

    #[test]
    fn joins_exact_certificate_positions_and_keeps_temporal_and_inferred_evidence() {
        let at = timestamp_ns(CONFIG_AT).unwrap();
        let receipt = ReferenceReceipt {
            sequence: 3,
            declarations: vec![Declaration::at_capture(9, 3, at).unwrap()],
        };
        let review = Review::new(
            lineage(),
            proof(8, &[0, 1], true),
            &request(serde_json::json!({})),
            3,
            Some(receipt),
        )
        .unwrap();
        let report = review.report().unwrap();
        assert_eq!(report.systemd.reference_coverage.receipt, Some(3));
        assert!(report.certificate_links_effective);
        assert_eq!(
            report
                .bindings
                .iter()
                .map(|binding| binding.ordinal)
                .collect::<Vec<_>>(),
            [0, 2]
        );
        let graph = review.graph().unwrap();
        let edges = &graph.graph().relationships;
        assert!(edges
            .iter()
            .any(|edge| edge.from_id == "sample.01" && edge.to_id == "occurrence.00000.0"));
        assert!(!edges
            .iter()
            .any(|edge| edge.id.starts_with("membership.") && edge.to_id == "occurrence.00001.0"));
        assert!(edges.iter().any(|edge| edge.from_id == "sample.00"
            && edge.to_id == "sample.01"
            && edge.confidence == Confidence::Inferred));
        assert!(edges
            .iter()
            .any(|edge| edge.from_id == "workload.consumer.9" && edge.to_id == "sample.00"));
        assert_eq!(Review::decode(&review.encode().unwrap()), Some(review));

        let earlier = Review::new(
            lineage(),
            proof(8, &[0], true),
            &request(serde_json::json!({"effective_at":CONFIG_AT})),
            0,
            None,
        )
        .unwrap();
        assert!(!earlier.report().unwrap().certificate_links_effective);
        assert!(!earlier
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.id.starts_with("membership.") || edge.id.starts_with("verified.")));
    }

    #[test]
    fn refuses_a_foreign_capture_an_unbound_leaf_and_unverified_or_future_evidence() {
        let normal = request(serde_json::json!({}));
        for bad_proof in [
            proof(9, &[0], true),
            proof(8, &[1], true),
            proof(8, &[0], false),
        ] {
            assert!(Review::new(lineage(), bad_proof, &normal, 0, None).is_none());
        }
        assert!(Review::new(
            systemd_lineage(false),
            proof(8, &[0], true),
            &normal,
            0,
            None
        )
        .is_none());
        let too_early = request(serde_json::json!({"known_at":CONFIG_AT}));
        assert!(Review::new(lineage(), proof(8, &[0], true), &too_early, 0, None).is_none());
    }
}
