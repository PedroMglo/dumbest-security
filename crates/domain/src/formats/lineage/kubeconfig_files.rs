//! Portable file settings and context bindings from a single kubeconfig.
use super::{FileReference, Format, FormatLineage, FormatSnapshot, MAX_REFERENCES};
use crate::{
    graph::{Graph, GraphError, Method},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "source", rename_all = "snake_case")]
pub enum FileSetting {
    File {
        #[serde(deserialize_with = "wire::record")]
        binding: FileReference,
    },
    Inline {},
}

impl FileSetting {
    fn occurrence(self) -> Option<u16> {
        match self {
            Self::File { binding } => binding.occurrence(),
            Self::Inline {} => None,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterFiles {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub authority: Option<FileSetting>,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UserFiles {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate: Option<FileSetting>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub key: Option<FileSetting>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_file: Option<FileSetting>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<FileSetting>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "snake_case")]
pub enum EntryReference {
    Linked { entry: u16 },
    Missing {},
    Unset {},
}

impl EntryReference {
    pub fn entry(self) -> Option<usize> {
        match self {
            Self::Linked { entry } => Some(usize::from(entry)),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContextFiles {
    #[serde(deserialize_with = "wire::record")]
    pub cluster: EntryReference,
    #[serde(deserialize_with = "wire::record")]
    pub user: EntryReference,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KubeconfigFiles {
    #[serde(deserialize_with = "wire::records")]
    pub clusters: Vec<ClusterFiles>,
    #[serde(deserialize_with = "wire::records")]
    pub users: Vec<UserFiles>,
    #[serde(deserialize_with = "wire::records")]
    pub contexts: Vec<ContextFiles>,
}

impl KubeconfigFiles {
    pub fn settings(&self, context: &ContextFiles) -> [(&'static str, Option<FileSetting>); 4] {
        let cluster = context
            .cluster
            .entry()
            .and_then(|index| self.clusters.get(index));
        let user = context.user.entry().and_then(|index| self.users.get(index));
        [
            (
                "certificate-authority",
                cluster.and_then(|files| files.authority),
            ),
            (
                "client-certificate",
                user.and_then(|files| files.certificate),
            ),
            ("client-key", user.and_then(|files| files.key)),
            ("token-file", user.and_then(|files| files.token_file)),
        ]
    }

    pub(super) fn bindings(&self) -> BTreeMap<(u16, u16), Vec<&'static str>> {
        let mut bindings: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (index, context) in self.contexts.iter().enumerate() {
            let workload = index as u16 + 1;
            for (role, setting) in self.settings(context) {
                if let Some(position) = setting.and_then(FileSetting::occurrence) {
                    bindings.entry((workload, position)).or_default().push(role);
                }
            }
        }
        bindings
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if format.samples.first()?.format() != Format::Kubeconfig
            || format.tree_coverage().is_some()
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
            || [self.clusters.len(), self.users.len(), self.contexts.len()]
                .into_iter()
                .any(|count| count > MAX_ENTRIES)
            || (self.clusters.is_empty() && self.users.is_empty() && self.contexts.is_empty())
        {
            return None;
        }
        let valid_setting = |setting: FileSetting| {
            setting
                .occurrence()
                .is_none_or(|position| (1..format.samples.len()).contains(&usize::from(position)))
        };
        (self
            .clusters
            .iter()
            .filter_map(|files| files.authority)
            .all(valid_setting)
            && self
                .users
                .iter()
                .flat_map(|files| {
                    [files.certificate, files.key, files.token_file]
                        .into_iter()
                        .flatten()
                })
                .all(valid_setting)
            && self
                .users
                .iter()
                .all(|files| !matches!(files.token_file, Some(FileSetting::Inline {})))
            && self.contexts.iter().all(|context| {
                context
                    .cluster
                    .entry()
                    .is_none_or(|index| index < self.clusters.len())
                    && context
                        .user
                        .entry()
                        .is_none_or(|index| index < self.users.len())
            }))
        .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        let config = graph
            .observations
            .iter()
            .find(|observation| observation.id == "observation.format.00")
            .cloned()
            .ok_or(GraphError::InvalidEvidence)?;
        let roles: BTreeMap<_, _> = self
            .bindings()
            .into_iter()
            .map(|((workload, position), roles)| (format!("{workload}.{position:05}"), roles))
            .collect();
        for observation in &mut graph.observations {
            if observation
                .id
                .strip_prefix("declaration.")
                .is_some_and(|id| roles.contains_key(id))
            {
                observation.method = Method::StaticReference;
                observation.rule_id = "synthetic.kubeconfig-context-reference.v1".into();
            }
        }
        for reference in &mut graph.relationships {
            let Some((id, roles)) = reference
                .id
                .strip_prefix("reference.")
                .and_then(|id| Some((id, roles.get(id)?)))
            else {
                continue;
            };
            for role in roles {
                let mut observation = config.clone();
                observation.id = format!("observation.kubeconfig.{id}.{role}");
                observation.subject_id = reference.from_id.clone();
                observation.method = Method::StaticReference;
                observation.rule_id = format!("synthetic.kubeconfig-{role}.v1");
                reference.observation_ids.push(observation.id.clone());
                graph.observations.push(observation);
            }
        }
        Ok(())
    }
}

impl FormatLineage {
    pub fn from_kubeconfig_files(format: FormatSnapshot, files: KubeconfigFiles) -> Option<Self> {
        files.validate(&format)?;
        let bindings = files.bindings();
        if bindings.len() > MAX_REFERENCES {
            return None;
        }
        let references = Self::at_capture(&format, bindings.into_keys())?;
        Self {
            schema_version: 11,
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
            kubeconfig_files: Some(files),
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
            postgres_service_files: None,
            google_external_account: None,
            git_credential_files: None,
            ansible_vault_files: None,
            openvpn_files: None,
            networkmanager_files: None,
            recorded_sources: None,
        }
        .canonicalized()
    }

    pub fn kubeconfig_files(&self) -> Option<&KubeconfigFiles> {
        self.kubeconfig_files.as_ref()
    }

    pub(super) fn validate_kubeconfig_files(
        &self,
        files: &KubeconfigFiles,
        captured: i64,
    ) -> Option<()> {
        files.validate(&self.format)?;
        self.validate_reference_targets(files.bindings().into_keys().collect(), captured)
    }
}
