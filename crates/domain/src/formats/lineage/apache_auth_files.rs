//! Static Apache AuthUserFile declarations at positions in one capture.
use super::{
    apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot, MAX_REFERENCES,
};
use crate::{
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Global,
    Directory,
    Location,
    Files,
    VirtualHost,
    Conditional,
    Other,
}

impl Scope {
    pub fn label(self) -> &'static str {
        match self {
            Self::Global => "Global",
            Self::Directory => "Directory",
            Self::Location => "Location",
            Self::Files => "Files",
            Self::VirtualHost => "Virtual host",
            Self::Conditional => "Conditional",
            Self::Other => "Other section",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub scope: Scope,
    pub file: FileReference,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApacheAuthFiles {
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<Declaration>,
}

impl ApacheAuthFiles {
    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.declarations
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                Some((u16::try_from(index + 1).ok()?, item.file.occurrence()?))
            })
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if !(1..=MAX_REFERENCES).contains(&self.declarations.len())
            || format.samples.first()?.format() != Format::ApacheAuthConfig
            || format.tree_coverage().is_some()
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
        {
            return None;
        }
        for (_, target) in self.targets() {
            if target == 0 || format.samples.get(usize::from(target))?.format() != Format::Htpasswd
            {
                return None;
            }
        }
        Some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets().map(|(workload, position)| {
                (
                    workload,
                    position,
                    "synthetic.apache-auth-user-file-reference.v1",
                )
            }),
            "observation.apache-auth-config-source",
            "synthetic.apache-auth-config-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_apache_auth_files(format: FormatSnapshot, files: ApacheAuthFiles) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        Self {
            schema_version: 29,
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
            apache_auth_files: Some(files),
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

    pub fn apache_auth_files(&self) -> Option<&ApacheAuthFiles> {
        self.apache_auth_files.as_ref()
    }
}
