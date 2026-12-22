//! Shared evidence for joining a recorded TLS configuration to its certificate.
use super::{
    projection::BUNDLE_RUN, workloads::append_file_membership, CertificatePosition, VerifiedPath,
    VerifiedUsage, X509Snapshot,
};
use crate::{
    file_objects::history::Capture,
    formats::lineage::{FileReference, RecordedFormatSources},
    graph::{
        Confidence, Coverage, Graph, Method, Node, Observation, Relation, Relationship, ScanRun,
        SourceType,
    },
    scan_lineage::reference_page::{timestamp_ns, ReviewRequest, MAX_REVIEW_REQUEST_BYTES},
    snapshot::DOMAIN,
    wire::Object,
    RunId,
};
use serde::{Deserialize, Serialize};

pub const WORKLOAD_REQUEST_BYTES: usize = MAX_REVIEW_REQUEST_BYTES + 128;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsKeyRole {
    PrivateKey,
    KeyPassphraseFile,
    SessionTicketKey,
    ProxyPrivateKey,
    ProxyKeyPassphraseFile,
}

impl TlsKeyRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::PrivateKey => "Server private key",
            Self::KeyPassphraseFile => "Key passphrase file",
            Self::SessionTicketKey => "Session ticket key file",
            Self::ProxyPrivateKey => "Proxy client private key",
            Self::ProxyKeyPassphraseFile => "Proxy key passphrase file",
        }
    }

    fn rule(self) -> &'static str {
        match self {
            Self::PrivateKey => "private-key-file",
            Self::KeyPassphraseFile => "key-passphrase-file",
            Self::SessionTicketKey => "session-ticket-key-file",
            Self::ProxyPrivateKey => "proxy-private-key-file",
            Self::ProxyKeyPassphraseFile => "proxy-key-passphrase-file",
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TlsFileTarget {
    Selected { ordinal: u32, node_id: String },
    Unselected,
    Deferred,
    Empty,
}

impl TlsFileTarget {
    pub(crate) fn from_reference(
        file: FileReference,
        sources: &RecordedFormatSources,
        node_id: impl FnOnce(u16, u32) -> String,
    ) -> Option<Self> {
        Some(match file {
            FileReference::Selected { occurrence } => {
                let ordinal = sources.ordinal(occurrence)?;
                Self::Selected {
                    ordinal,
                    node_id: node_id(occurrence, ordinal),
                }
            }
            FileReference::Unselected {} => Self::Unselected,
            FileReference::Deferred {} => Self::Deferred,
            FileReference::Empty {} => Self::Empty,
        })
    }
}

#[derive(Serialize)]
pub struct DeclaredTlsKeyFile<S> {
    pub declaration: u16,
    pub scope: S,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block: Option<u16>,
    pub role: TlsKeyRole,
    pub target: TlsFileTarget,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TlsKeyDeclarationCounts {
    pub in_certificate_file: usize,
    pub in_separate_files: usize,
    pub unselected: usize,
    pub deferred: usize,
    pub empty: usize,
}

#[derive(Serialize)]
pub struct TlsKeyDeclarationChange {
    pub role: TlsKeyRole,
    pub earlier: TlsKeyDeclarationCounts,
    pub later: TlsKeyDeclarationCounts,
}

pub(super) fn key_declaration_changes<S>(
    earlier: (&[DeclaredTlsKeyFile<S>], u32),
    later: (&[DeclaredTlsKeyFile<S>], u32),
) -> Vec<TlsKeyDeclarationChange> {
    fn counts<S>(
        (files, certificate_ordinal): (&[DeclaredTlsKeyFile<S>], u32),
        role: TlsKeyRole,
    ) -> TlsKeyDeclarationCounts {
        let mut counts = TlsKeyDeclarationCounts::default();
        for file in files.iter().filter(|file| file.role == role) {
            match file.target {
                TlsFileTarget::Selected { ordinal, .. } if ordinal == certificate_ordinal => {
                    counts.in_certificate_file += 1;
                }
                TlsFileTarget::Selected { .. } => counts.in_separate_files += 1,
                TlsFileTarget::Unselected => counts.unselected += 1,
                TlsFileTarget::Deferred => counts.deferred += 1,
                TlsFileTarget::Empty => counts.empty += 1,
            }
        }
        counts
    }

    [
        TlsKeyRole::PrivateKey,
        TlsKeyRole::KeyPassphraseFile,
        TlsKeyRole::SessionTicketKey,
        TlsKeyRole::ProxyPrivateKey,
        TlsKeyRole::ProxyKeyPassphraseFile,
    ]
    .into_iter()
    .filter_map(|role| {
        let earlier = counts(earlier, role);
        let later = counts(later, role);
        (earlier != later).then_some(TlsKeyDeclarationChange {
            role,
            earlier,
            later,
        })
    })
    .collect()
}

impl<S> DeclaredTlsKeyFile<S> {
    pub(super) fn append_dependencies(
        &self,
        graph: &mut Graph,
        from: &[&str],
        configuration: &Observation,
        prefix: &str,
    ) {
        let TlsFileTarget::Selected { node_id, .. } = &self.target else {
            return;
        };
        if !graph.nodes.iter().any(|node| node.id() == node_id) {
            graph.nodes.push(Node::Resource {
                id: node_id.clone(),
                domain_id: DOMAIN.into(),
            });
        }
        let position = self.declaration;
        let observation = format!("observation.{prefix}.key-declaration.{position}");
        let selection = format!("observation.{prefix}.key-selection.{position}");
        for (id, method, rule_id) in [
            (
                observation.clone(),
                Method::StaticReference,
                format!("synthetic.{prefix}-{}.v1", self.role.rule()),
            ),
            (
                selection.clone(),
                Method::SyntheticTest,
                format!("synthetic.{prefix}-key-selection.v1"),
            ),
        ] {
            graph.observations.push(Observation {
                id,
                scan_run_id: configuration.scan_run_id.clone(),
                subject_id: node_id.clone(),
                method,
                observed_at: configuration.observed_at.clone(),
                rule_id,
            });
        }
        for (index, &from) in from.iter().enumerate() {
            graph.relationships.push(declaration(
                format!("dependency.{prefix}.key-declaration.{position}.{index}"),
                from.into(),
                node_id.clone(),
                Relation::DependsOn,
                vec![observation.clone(), selection.clone()],
                &configuration.observed_at,
            ));
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRequest {
    schema_version: u8,
    certificate_report: String,
    effective_at: Option<String>,
    known_at: Option<String>,
    pub references_through: Option<i64>,
}

impl WorkloadRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > WORKLOAD_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        request.valid().then_some(request)
    }

    pub(crate) fn valid(&self) -> bool {
        self.schema_version == 1
            && self.certificate_report().is_some()
            && self.request(None).is_some()
    }

    pub fn certificate_report(&self) -> Option<RunId> {
        RunId::parse(&self.certificate_report)
    }

    pub(super) fn at_observations(
        &self,
        configuration: &str,
        proof: &str,
    ) -> Option<ReviewRequest> {
        let default = if timestamp_ns(configuration)? >= timestamp_ns(proof)? {
            configuration
        } else {
            proof
        };
        self.request(Some(default))
    }

    pub(super) fn pinned_at(
        &self,
        effective_at: &str,
        known_at: &str,
        through: i64,
    ) -> Option<Self> {
        let matches_time = |requested: Option<&str>, resolved: &str| {
            timestamp_ns(resolved).is_some_and(|resolved| {
                requested.is_none_or(|requested| timestamp_ns(requested) == Some(resolved))
            })
        };
        if !self.valid()
            || through < 0
            || self
                .references_through
                .is_some_and(|cutoff| cutoff != through)
            || !matches_time(self.effective_at.as_deref(), effective_at)
            || !matches_time(self.known_at.as_deref(), known_at)
        {
            return None;
        }
        Some(Self {
            effective_at: Some(effective_at.to_owned()),
            known_at: Some(known_at.to_owned()),
            references_through: Some(through),
            ..self.clone()
        })
    }

    fn request(&self, default: Option<&str>) -> Option<ReviewRequest> {
        ReviewRequest::new(
            self.effective_at.as_deref().or(default).map(str::to_owned),
            self.known_at.as_deref().or(default).map(str::to_owned),
            self.references_through,
        )
    }
}

pub(super) fn server_leaf_at<'a>(
    proof: &'a X509Snapshot,
    capture: &Capture,
    ordinal: u32,
) -> Option<(CertificatePosition, &'a VerifiedPath)> {
    let sources = proof.recorded_sources()?;
    let verified = server_path(proof, capture)?;
    let leaf = *verified.path.first()?;
    let position = sources.positions().find(|position| {
        position.ordinal == ordinal
            && position.in_file == 0
            && usize::from(position.certificate) == leaf
    })?;
    Some((position, verified))
}

pub(super) fn server_path<'a>(
    proof: &'a X509Snapshot,
    capture: &Capture,
) -> Option<&'a VerifiedPath> {
    path_for_usage(proof, capture, None)
}

pub(super) fn path_for_usage<'a>(
    proof: &'a X509Snapshot,
    capture: &Capture,
    usage: Option<VerifiedUsage>,
) -> Option<&'a VerifiedPath> {
    let sources = proof.recorded_sources()?;
    let verified = proof.verified_path()?;
    if sources.capture != *capture || verified.usage != usage || proof.references().is_some() {
        return None;
    }
    proof.validate()?;
    Some(verified)
}

pub(super) struct ConfigurationEvidence {
    pub source: &'static str,
    pub run: &'static str,
    pub observation: &'static str,
}

impl ConfigurationEvidence {
    pub(super) fn append(&self, graph: &mut Graph, configuration: &str, at: &str, rule: &str) {
        graph.nodes.extend([
            Node::Source {
                id: self.source.into(),
                source_type: SourceType::Filesystem,
                domain_id: DOMAIN.into(),
            },
            Node::Resource {
                id: configuration.into(),
                domain_id: DOMAIN.into(),
            },
        ]);
        graph.scan_runs.push(ScanRun {
            id: self.run.into(),
            source_id: self.source.into(),
            started_at: at.into(),
            completed_at: Some(at.into()),
            coverage: Coverage::Partial,
        });
        graph.observations.push(Observation {
            id: self.observation.into(),
            scan_run_id: self.run.into(),
            subject_id: configuration.into(),
            method: Method::SyntheticTest,
            observed_at: at.into(),
            rule_id: rule.into(),
        });
    }
}

pub(super) fn append_certificate_file(
    graph: &mut Graph,
    file: &str,
    locator: &str,
    leaf: &str,
    at: &str,
) {
    graph.nodes.push(Node::Resource {
        id: file.into(),
        domain_id: DOMAIN.into(),
    });
    graph.observations.push(Observation {
        id: format!("observation.{file}"),
        scan_run_id: BUNDLE_RUN.into(),
        subject_id: file.into(),
        method: Method::SyntheticTest,
        observed_at: at.into(),
        rule_id: "x509.file-capture.v1".into(),
    });
    append_file_membership(graph, BUNDLE_RUN, at, file, locator, leaf, Some(at));
}

pub(super) fn declaration(
    id: String,
    from_id: String,
    to_id: String,
    relation: Relation,
    observation_ids: Vec<String>,
    at: &str,
) -> Relationship {
    Relationship {
        id,
        from_id,
        to_id,
        relation,
        confidence: Confidence::Declared,
        observation_ids,
        observed_at: at.into(),
        valid_from: Some(at.into()),
        valid_to: None,
    }
}
