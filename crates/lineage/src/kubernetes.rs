//! Reconstruct Kubernetes reference findings and inferred graph edges.
pub mod comparison;

use crate::references::{self, Binding, ReferenceKind, Request, Resolution, ResultItem};
pub use ds_domain::kubernetes::{
    RegistrySecretKind, ServiceAccountOrigin, ServiceAccountSelection,
};
pub use ds_domain::x509::Window;
use ds_domain::{
    formats::{lineage::RecordedFormatSources, CredentialValueKind},
    graph::{
        timestamp, validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation,
        Relationship, ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    kubernetes::{Id, Location, RegistryEvidence, Selector, Snapshot, TlsEvidence},
    snapshot::DOMAIN,
    x509::{instant, CertificateValidity},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const SOURCE: &str = "source.kubernetes";
const RUN: &str = "run.kubernetes";

fn rule(location: Location) -> &'static str {
    match location {
        Location::EnvironmentKey => "synthetic-kubernetes.env-key.v1",
        Location::EnvironmentSource => "synthetic-kubernetes.env-source.v1",
        Location::SecretVolume => "synthetic-kubernetes.volume.v1",
        Location::ProjectedVolume => "synthetic-kubernetes.projected-volume.v1",
        Location::SecretVolumeSubPath => "synthetic-kubernetes.volume-sub-path.v1",
        Location::ProjectedVolumeSubPath => "synthetic-kubernetes.projected-volume-sub-path.v1",
        Location::SecretVolumeSubPathExpression => {
            "synthetic-kubernetes.volume-sub-path-expression.v1"
        }
        Location::ProjectedVolumeSubPathExpression => {
            "synthetic-kubernetes.projected-volume-sub-path-expression.v1"
        }
        Location::ImagePull => "synthetic-kubernetes.image-pull.v1",
        Location::ServiceAccountImagePull => "synthetic-kubernetes.service-account-image-pull.v1",
        Location::IngressTls => "synthetic-kubernetes.ingress-tls.v1",
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Missing {
    SecretNotSupplied,
    KeyNotDeclared,
    MountPathUnresolved,
}

#[derive(Serialize)]
pub struct Finding {
    #[serde(flatten)]
    result: ResultItem,
    pub workload: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_occurrence: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_occurrence: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_account: Option<ServiceAccountOrigin>,
    pub location: Location,
    pub optional: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing: Option<Missing>,
}

impl Finding {
    pub fn target(&self) -> Option<&str> {
        match &self.result.resolution {
            Resolution::Resolved { target_id, .. } => Some(target_id),
            _ => None,
        }
    }

    pub fn id(&self) -> &str {
        &self.result.request_id
    }
}

#[derive(Serialize)]
pub struct ObjectOccurrences {
    pub secrets: Vec<u32>,
    pub workloads: Vec<u32>,
}

#[derive(Serialize)]
pub struct Certificate {
    pub id: String,
    pub not_before: String,
    pub not_after: String,
    pub window: Window,
}

impl Certificate {
    fn new(
        secret: Id,
        position: usize,
        validity: &CertificateValidity,
        observed: i64,
    ) -> Option<Self> {
        Some(Self {
            id: format!("certificate.{secret}.{position}"),
            not_before: instant(validity.not_before)?,
            not_after: instant(validity.not_after)?,
            window: Window::at(validity.not_before, validity.not_after, observed),
        })
    }
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CertificateEvidence {
    Missing,
    Unavailable,
    Observed { certificates: Vec<Certificate> },
}

#[derive(Serialize)]
pub struct TlsSecret {
    pub secret: String,
    pub secret_occurrence: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_key: Option<Id>,
    pub evidence: CertificateEvidence,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PullCredentialEvidence {
    Missing,
    Unavailable,
    Observed {
        entries: u16,
        credential_value_kinds: Vec<CredentialValueKind>,
    },
}

impl From<RegistryEvidence> for PullCredentialEvidence {
    fn from(evidence: RegistryEvidence) -> Self {
        match evidence {
            RegistryEvidence::Missing {} => Self::Missing,
            RegistryEvidence::Unavailable {} => Self::Unavailable,
            RegistryEvidence::Observed {
                entries,
                credential_value_kinds,
            } => Self::Observed {
                entries,
                credential_value_kinds: credential_value_kinds.iter().collect(),
            },
        }
    }
}

#[derive(Serialize)]
pub struct RegistrySecret {
    pub secret: String,
    pub secret_occurrence: u32,
    pub kind: RegistrySecretKind,
    pub evidence: PullCredentialEvidence,
    pub image_pull_workloads: Vec<String>,
}

#[derive(Serialize)]
pub struct Findings {
    pub secrets: usize,
    pub workloads: usize,
    pub skipped_objects: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_sources: Option<RecordedFormatSources>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_occurrences: Option<ObjectOccurrences>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tls_secrets: Vec<TlsSecret>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub registry_secrets: Vec<RegistrySecret>,
    pub requests: Vec<Finding>,
}

pub struct Inspection {
    pub graph: ValidatedGraph,
    pub findings: Findings,
}

struct Anchor {
    scope: String,
    key: String,
    subject: String,
    evidence: String,
}

impl Anchor {
    fn new(scope: Id, name: Id, key: u16, subject: &str, evidence: String) -> Self {
        Self {
            scope: format!("scope.{scope}"),
            key: format!("key.{name}.{key}"),
            subject: subject.into(),
            evidence,
        }
    }

    fn observation(&self, at: &str, method: Method, rule: &str) -> Observation {
        Observation {
            id: self.evidence.clone(),
            scan_run_id: RUN.into(),
            subject_id: self.subject.clone(),
            observed_at: at.into(),
            method,
            rule_id: rule.into(),
        }
    }
}

fn tls_field_id(secret: Id) -> String {
    format!("certificate-field.{secret}")
}

fn tls_secrets(snapshot: &Snapshot, graph: &mut Graph) -> Option<Vec<TlsSecret>> {
    let at = snapshot.observed_at();
    let observed = timestamp(at).ok()?.timestamp();
    let mut secrets = Vec::new();
    for tls in snapshot.tls_certificates() {
        let secret = format!("asset.{}", tls.secret);
        let evidence = match &tls.evidence {
            TlsEvidence::Missing {} => CertificateEvidence::Missing,
            TlsEvidence::Unavailable {} => CertificateEvidence::Unavailable,
            TlsEvidence::Observed { certificates } => {
                let source = if tls.certificate_key.is_some() {
                    let id = tls_field_id(tls.secret);
                    let observation = format!("observation.{id}");
                    graph.nodes.push(Node::Resource {
                        id: id.clone(),
                        domain_id: DOMAIN.into(),
                    });
                    graph.observations.push(Observation {
                        id: observation.clone(),
                        scan_run_id: RUN.into(),
                        subject_id: id.clone(),
                        observed_at: at.into(),
                        method: Method::Metadata,
                        rule_id: "synthetic-kubernetes.tls-certificate-field.v1".into(),
                    });
                    graph.relationships.push(Relationship {
                        id: format!("dependency.{id}"),
                        from_id: id.clone(),
                        to_id: secret.clone(),
                        relation: Relation::DependsOn,
                        confidence: Confidence::Inferred,
                        observation_ids: vec![observation],
                        observed_at: at.into(),
                        valid_from: None,
                        valid_to: None,
                    });
                    id
                } else {
                    secret.clone()
                };
                let mut entries = Vec::with_capacity(certificates.len());
                for (index, certificate) in certificates.iter().enumerate() {
                    let entry = Certificate::new(tls.secret, index + 1, certificate, observed)?;
                    let id = &entry.id;
                    graph.nodes.push(Node::Asset {
                        id: id.clone(),
                        asset_type: "certificate".into(),
                        domain_id: DOMAIN.into(),
                    });
                    let observation = format!("observation.{id}");
                    graph.observations.push(Observation {
                        id: observation.clone(),
                        scan_run_id: RUN.into(),
                        subject_id: id.clone(),
                        observed_at: at.into(),
                        method: Method::Metadata,
                        rule_id: "synthetic-kubernetes.tls-certificate.v1".into(),
                    });
                    graph.relationships.push(Relationship {
                        id: format!("dependency.{id}"),
                        from_id: source.clone(),
                        to_id: id.clone(),
                        relation: Relation::DependsOn,
                        confidence: Confidence::Inferred,
                        observation_ids: vec![observation],
                        observed_at: at.into(),
                        valid_from: None,
                        valid_to: None,
                    });
                    entries.push(entry);
                }
                CertificateEvidence::Observed {
                    certificates: entries,
                }
            }
        };
        secrets.push(TlsSecret {
            secret,
            secret_occurrence: snapshot.secret_occurrence(usize::from(tls.secret.get()) - 1)?,
            certificate_key: tls.certificate_key,
            evidence,
        });
    }
    Some(secrets)
}

fn registry_secrets(snapshot: &Snapshot, findings: &[Finding]) -> Option<Vec<RegistrySecret>> {
    snapshot
        .registry_credentials()
        .iter()
        .map(|registry| {
            let secret = format!("asset.{}", registry.secret);
            let image_pull_workloads = findings
                .iter()
                .filter(|finding| {
                    finding.location.is_image_pull() && finding.target() == Some(secret.as_str())
                })
                .map(|finding| finding.workload.as_str())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(str::to_owned)
                .collect();
            Some(RegistrySecret {
                secret,
                secret_occurrence: snapshot
                    .secret_occurrence(usize::from(registry.secret.get()) - 1)?,
                kind: registry.kind,
                evidence: registry.evidence.into(),
                image_pull_workloads,
            })
        })
        .collect()
}

fn certificate_field_reference(
    snapshot: &Snapshot,
    secret_index: Option<usize>,
    selector: &Selector,
    query: &Request<'_>,
    at: &str,
) -> Option<Relationship> {
    let secret = Id::new((secret_index? + 1).try_into().ok()?)?;
    let record = snapshot.tls_certificate_record(secret)?;
    let key = record.certificate_key?;
    if !matches!(record.evidence, TlsEvidence::Observed { .. })
        || selector.location.is_image_pull()
        || (selector.key != 0 && selector.key != key.get())
    {
        return None;
    }
    let field = tls_field_id(secret);
    Some(Relationship {
        id: format!("tls.{}", query.id),
        from_id: query.consumer_id.to_owned(),
        observation_ids: vec![
            query.observation_id.to_owned(),
            format!("observation.{field}"),
        ],
        to_id: field,
        relation: Relation::DependsOn,
        confidence: Confidence::Inferred,
        observed_at: at.into(),
        valid_from: None,
        valid_to: None,
    })
}

pub fn inspect(snapshot: &Snapshot) -> Option<Inspection> {
    snapshot.validate()?;
    let at = snapshot.observed_at();
    let mut graph = Graph {
        schema_version: 1,
        nodes: vec![Node::Source {
            id: SOURCE.into(),
            domain_id: DOMAIN.into(),
            source_type: SourceType::Other,
        }],
        scan_runs: vec![ScanRun {
            id: RUN.into(),
            source_id: SOURCE.into(),
            started_at: at.into(),
            completed_at: Some(at.into()),
            coverage: Coverage::Unknown,
        }],
        observations: Vec::new(),
        relationships: Vec::new(),
    };
    let mut scopes = BTreeSet::new();
    let mut anchors = Vec::new();
    let mut supplied = BTreeMap::new();
    for (index, secret) in snapshot.secrets().iter().enumerate() {
        let subject = format!("asset.{}", index + 1);
        graph.nodes.push(Node::Asset {
            id: subject.clone(),
            asset_type: "secret".into(),
            domain_id: DOMAIN.into(),
        });
        supplied.insert((secret.scope, secret.name), index);
        scopes.insert(secret.scope);
        for key in 0..=secret.keys {
            let anchor = Anchor::new(
                secret.scope,
                secret.name,
                key,
                &subject,
                format!("observation.binding.{}", anchors.len() + 1),
            );
            let rule = if key == 0 {
                "synthetic-kubernetes.secret-object.v1"
            } else {
                "synthetic-kubernetes.secret-key.v1"
            };
            graph
                .observations
                .push(anchor.observation(at, Method::Metadata, rule));
            anchors.push(anchor);
        }
    }
    let mut references = Vec::new();
    for (index, workload) in snapshot.workloads().iter().enumerate() {
        let subject = format!("workload.{}", index + 1);
        graph.nodes.push(Node::Workload {
            id: subject.clone(),
            domain_id: DOMAIN.into(),
        });
        scopes.insert(workload.scope);
        for selector in snapshot.selectors(index) {
            let position = references.len() + 1;
            let anchor = Anchor::new(
                workload.scope,
                selector.secret,
                selector.key,
                &subject,
                format!("observation.reference.{position:04}"),
            );
            graph.observations.push(anchor.observation(
                at,
                Method::StaticReference,
                rule(selector.location),
            ));
            let secret_index = supplied.get(&(workload.scope, selector.secret)).copied();
            references.push((
                format!("request.{position:04}"),
                anchor,
                selector,
                (index, secret_index),
            ));
        }
    }
    graph
        .nodes
        .extend(scopes.into_iter().map(|scope| Node::Resource {
            id: format!("scope.{scope}"),
            domain_id: DOMAIN.into(),
        }));
    let tls_secrets = tls_secrets(snapshot, &mut graph)?;
    for credential in snapshot.registry_credentials() {
        if matches!(credential.evidence, RegistryEvidence::Observed { .. }) {
            graph.observations.push(Observation {
                id: format!("observation.registry.{}", credential.secret),
                scan_run_id: RUN.into(),
                subject_id: format!("asset.{}", credential.secret),
                observed_at: at.into(),
                method: Method::Metadata,
                rule_id: "synthetic-kubernetes.registry-config.v1".into(),
            });
        }
    }
    let base = validate(graph, DOMAIN, ValidationMode::Synthetic).ok()?;
    let bindings: Vec<_> = anchors
        .iter()
        .map(|anchor| Binding {
            scope_id: &anchor.scope,
            key_id: &anchor.key,
            kind: ReferenceKind::ConfigKey,
            target_id: &anchor.subject,
            observation_id: &anchor.evidence,
        })
        .collect();
    let requests: Vec<_> = references
        .iter()
        .map(|(id, anchor, selector, _)| Request {
            id,
            scope_id: &anchor.scope,
            key_id: &anchor.key,
            kind: if selector.location.is_sub_path_expression() {
                ReferenceKind::LocalLocator
            } else {
                ReferenceKind::ConfigKey
            },
            consumer_id: &anchor.subject,
            observation_id: &anchor.evidence,
        })
        .collect();
    let results = references::resolve(&base, &bindings, &requests).ok()?;
    // Both sequences are ordered by zero-padded local request ID.
    let mut findings = Vec::with_capacity(results.len());
    let mut resolved = Vec::new();
    let mut field_references = Vec::new();
    for ((result, query), (_, anchor, selector, (workload_index, secret_index))) in
        results.into_iter().zip(requests).zip(&references)
    {
        let missing = match result.resolution {
            Resolution::Resolved {
                evidence_truncated: false,
                ..
            } => {
                field_references.extend(certificate_field_reference(
                    snapshot,
                    *secret_index,
                    selector,
                    &query,
                    at,
                ));
                resolved.push(query);
                None
            }
            Resolution::Unresolved if selector.location.is_sub_path_expression() => {
                Some(Missing::MountPathUnresolved)
            }
            Resolution::Unresolved => Some(if secret_index.is_some() {
                Missing::KeyNotDeclared
            } else {
                Missing::SecretNotSupplied
            }),
            _ => return None,
        };
        findings.push(Finding {
            result,
            workload: anchor.subject.clone(),
            workload_occurrence: snapshot.workload_occurrence(*workload_index),
            secret_occurrence: secret_index.and_then(|index| snapshot.secret_occurrence(index)),
            service_account: (selector.location == Location::ServiceAccountImagePull)
                .then(|| snapshot.service_account_origin(*workload_index))
                .flatten(),
            location: selector.location,
            optional: selector.optional,
            missing,
        });
    }
    let mut graph = if resolved.is_empty() {
        base
    } else {
        references::preview(&base, &bindings, &resolved, at).ok()?
    };
    if !field_references.is_empty() {
        let mut with_fields = graph.graph().clone();
        with_fields.relationships.extend(field_references);
        graph = validate(with_fields, DOMAIN, ValidationMode::Synthetic).ok()?;
    }
    let object_occurrences = if snapshot.object_sources().is_some() {
        Some(ObjectOccurrences {
            secrets: (0..snapshot.secrets().len())
                .map(|index| snapshot.secret_occurrence(index))
                .collect::<Option<_>>()?,
            workloads: (0..snapshot.workloads().len())
                .map(|index| snapshot.workload_occurrence(index))
                .collect::<Option<_>>()?,
        })
    } else {
        None
    };
    let registry_secrets = registry_secrets(snapshot, &findings)?;
    Some(Inspection {
        graph,
        findings: Findings {
            secrets: snapshot.secrets().len(),
            workloads: snapshot.workloads().len(),
            skipped_objects: snapshot.skipped_objects(),
            recorded_sources: snapshot.recorded_sources().cloned(),
            object_occurrences,
            tls_secrets,
            registry_secrets,
            requests: findings,
        },
    })
}
