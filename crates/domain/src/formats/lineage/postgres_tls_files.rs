//! TLS file references from one PostgreSQL configuration fragment.
use super::{apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot};
use crate::{
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Certificate,
    PrivateKey,
    ClientCa,
    RevocationList,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::Certificate => "Server certificate",
            Self::PrivateKey => "Server private key",
            Self::ClientCa => "Client CA",
            Self::RevocationList => "Revocation list",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclaredTls {
    #[default]
    Unspecified,
    Enabled,
    Disabled,
    Unresolved,
}

impl DeclaredTls {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "TLS setting absent",
            Self::Enabled => "TLS enabled in fragment",
            Self::Disabled => "TLS disabled in fragment",
            Self::Unresolved => "TLS setting unresolved",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub role: Role,
    pub file: FileReference,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresTlsFiles {
    pub tls: DeclaredTls,
    pub has_includes: bool,
    #[serde(deserialize_with = "wire::records")]
    pub settings: Vec<Setting>,
}

impl PostgresTlsFiles {
    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> {
        self.settings
            .iter()
            .filter_map(|setting| setting.file.occurrence())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|occurrence| (1, occurrence))
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        (!self.settings.is_empty()
            && self
                .settings
                .windows(2)
                .all(|pair| pair[0].role < pair[1].role)
            && format.samples.first()?.format() == Format::PostgresTlsConfig
            && format.tree_coverage().is_none()
            && (0..format.samples.len()).all(|position| !format.is_prefix(position))
            && self
                .targets()
                .all(|(_, position)| (1..format.samples.len()).contains(&usize::from(position))))
        .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets()
                .map(|(workload, position)| (workload, position, "synthetic.postgres-tls-file.v1")),
            "observation.postgres-tls-config-source",
            "synthetic.postgres-tls-config-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_postgres_tls_files(
        format: FormatSnapshot,
        files: PostgresTlsFiles,
    ) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        Self {
            schema_version: 31,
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
            postgres_tls_files: Some(files),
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

    pub fn postgres_tls_files(&self) -> Option<&PostgresTlsFiles> {
        self.postgres_tls_files.as_ref()
    }
}
