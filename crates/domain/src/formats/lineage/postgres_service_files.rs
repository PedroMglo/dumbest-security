//! Declared libpq service dependencies with numeric file and password row positions.
use super::{
    apply_file_evidence, CredentialValueKind, FileReference, Format, FormatEvidence, FormatLineage,
    FormatSnapshot,
};
use crate::{
    graph::{Confidence, Graph, GraphError, Method, Node, Relation, Relationship},
    snapshot::DOMAIN,
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_SERVICES: usize = 32;
pub const MAX_PASSWORD_RECORDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    PasswordFile,
    RootCertificate,
    ClientCertificate,
    ClientKey,
    RevocationList,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::PasswordFile => "Password file",
            Self::RootCertificate => "Root certificate",
            Self::ClientCertificate => "Client certificate",
            Self::ClientKey => "Client private key",
            Self::RevocationList => "Revocation list",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InlinePassword {
    Absent,
    Empty,
    Present,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordKind {
    Empty,
    Literal,
}

impl PasswordKind {
    pub fn evidence(self) -> CredentialValueKind {
        match self {
            Self::Empty => CredentialValueKind::Empty,
            Self::Literal => CredentialValueKind::Literal,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum PasswordSelection {
    Unchecked {},
    NoMatch {
        records: u8,
    },
    FirstMatch {
        records: u8,
        record: u8,
        kind: PasswordKind,
    },
}

pub fn password_record_id(position: u16, record: u8) -> String {
    format!("pgpass.{position:02}.record.{record:02}")
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub role: Role,
    pub file: FileReference,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub inline_password: InlinePassword,
    pub has_ldap: bool,
    pub password_selection: PasswordSelection,
    #[serde(deserialize_with = "wire::records")]
    pub settings: Vec<Setting>,
}

impl Service {
    fn targets(&self) -> impl Iterator<Item = u16> {
        self.settings
            .iter()
            .filter_map(|setting| setting.file.occurrence())
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    pub fn password_file(&self) -> Option<u16> {
        self.settings
            .iter()
            .find(|setting| setting.role == Role::PasswordFile)?
            .file
            .occurrence()
    }

    fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        let has = |position, kind| {
            format
                .content_observations_at(position)
                .any(|observation| observation == FormatEvidence::CredentialValue(kind))
        };
        let inline_kind = match self.inline_password {
            InlinePassword::Absent => None,
            InlinePassword::Empty => Some(CredentialValueKind::Empty),
            InlinePassword::Present => Some(CredentialValueKind::Literal),
        };
        if inline_kind.is_some_and(|kind| !has(0, kind))
            || self.has_ldap && !has(0, CredentialValueKind::Reference)
            || self.settings.iter().any(|setting| {
                !has(
                    0,
                    match setting.file {
                        FileReference::Empty {} => CredentialValueKind::Empty,
                        _ => CredentialValueKind::Reference,
                    },
                )
            })
            || self
                .settings
                .windows(2)
                .any(|pair| pair[0].role >= pair[1].role)
            || !self
                .targets()
                .all(|position| (1..format.samples.len()).contains(&usize::from(position)))
        {
            return None;
        }
        let (records, matched) = match self.password_selection {
            PasswordSelection::Unchecked {} => return Some(()),
            PasswordSelection::NoMatch { records } => (records, None),
            PasswordSelection::FirstMatch {
                records,
                record,
                kind,
            } => (records, Some((record, kind))),
        };
        if self.has_ldap
            || self.inline_password != InlinePassword::Absent
            || !(1..=MAX_PASSWORD_RECORDS).contains(&usize::from(records))
        {
            return None;
        }
        let position = self.password_file()?;
        (format.samples.get(usize::from(position))?.format() == Format::Pgpass
            && matched.is_none_or(|(record, kind)| {
                (1..=records).contains(&record) && has(usize::from(position), kind.evidence())
            }))
        .then_some(())
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresServiceFiles {
    #[serde(deserialize_with = "wire::records")]
    pub services: Vec<Service>,
}

impl PostgresServiceFiles {
    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.services
            .iter()
            .enumerate()
            .flat_map(|(index, service)| {
                service
                    .targets()
                    .map(move |position| (index as u16 + 1, position))
            })
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        ((1..=MAX_SERVICES).contains(&self.services.len())
            && format.samples.first()?.format() == Format::PostgresServiceConfig
            && format.tree_coverage().is_none()
            && (0..format.samples.len()).all(|position| !format.is_prefix(position))
            && self
                .services
                .iter()
                .all(|service| service.validate(format).is_some()))
        .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets().map(|(workload, position)| {
                (workload, position, "synthetic.postgres-service-file.v1")
            }),
            "observation.postgres-service-source",
            "synthetic.postgres-service-source.v1",
        )?;
        let mut recorded = BTreeSet::new();
        for (index, service) in self.services.iter().enumerate() {
            let PasswordSelection::FirstMatch { record, .. } = service.password_selection else {
                continue;
            };
            let workload = index + 1;
            let position = service.password_file().ok_or(GraphError::InvalidEvidence)?;
            let record_id = password_record_id(position, record);
            let file_evidence = format!("observation.format.{position:02}");
            let file = graph
                .observations
                .iter()
                .find(|observation| observation.id == file_evidence)
                .cloned()
                .ok_or(GraphError::InvalidEvidence)?;
            let observed_at = file.observed_at.clone();
            let record_evidence = format!("observation.{record_id}");
            if recorded.insert((position, record)) {
                graph.nodes.push(Node::Resource {
                    id: record_id.clone(),
                    domain_id: DOMAIN.into(),
                });
                graph.observations.push(crate::graph::Observation {
                    id: record_evidence.clone(),
                    subject_id: record_id.clone(),
                    method: Method::SyntheticTest,
                    rule_id: "synthetic.pgpass-record-position.v1".into(),
                    ..file
                });
                graph.relationships.push(Relationship {
                    id: format!("membership.{record_id}"),
                    from_id: record_id.clone(),
                    to_id: format!("sample.{position:02}"),
                    relation: Relation::DependsOn,
                    confidence: Confidence::Confirmed,
                    observation_ids: vec![file_evidence, record_evidence.clone()],
                    observed_at: observed_at.clone(),
                    valid_from: Some(observed_at.clone()),
                    valid_to: None,
                });
            }
            graph.relationships.push(Relationship {
                id: format!("reference.service.{workload}.{record_id}"),
                from_id: format!("workload.{workload}"),
                to_id: record_id,
                relation: Relation::References,
                confidence: Confidence::Declared,
                observation_ids: vec![
                    format!("declaration.{workload}.{position:05}"),
                    record_evidence,
                ],
                observed_at: observed_at.clone(),
                valid_from: Some(observed_at),
                valid_to: None,
            });
        }
        Ok(())
    }
}

impl FormatLineage {
    pub fn from_postgres_service_files(
        format: FormatSnapshot,
        files: PostgresServiceFiles,
    ) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        Self {
            schema_version: 33,
            format,
            references,
            systemd: None,
            systemd_names: None,
            environment_files: None,
            compose_secrets: None,
            compose_builds: None,
            compose_mounts: None,
            compose_environment: None,
            compose_configs: None,
            npm_registry_files: None,
            kubeconfig_files: None,
            maven_server_files: None,
            pip_tls_files: None,
            java_tls_files: None,
            ssh_config_files: None,
            aws_profiles: None,
            gnupg_files: None,
            gradle_files: None,
            cargo_registry: None,
            apache_auth_files: None,
            apache_tls_files: None,
            nginx_tls_files: None,
            postgres_tls_files: None,
            postgres_service_files: Some(files),
            google_external_account: None,
            git_credential_files: None,
            ansible_vault_files: None,
            openvpn_files: None,
            networkmanager_files: None,
            recorded_sources: None,
        }
        .canonicalized()
    }

    pub fn postgres_service_files(&self) -> Option<&PostgresServiceFiles> {
        self.postgres_service_files.as_ref()
    }
}
