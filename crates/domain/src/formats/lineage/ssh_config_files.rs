//! Static file roles in an explicitly selected OpenSSH configuration.
use super::{apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot};
use crate::{
    formats::{CredentialValueKind, FormatEvidence, SSH_SERVER_KEY_POLICY_RULE_VERSION},
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SSH_CONFIG_SCOPES: usize = 129;
pub const MAX_SSH_CONFIG_FILE_DECLARATIONS: usize = 128;
pub const MAX_SSH_CONFIG_INCLUDE_DECLARATIONS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Global,
    Host,
    Match,
}

impl ScopeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Global => "Global",
            Self::Host => "Host",
            Self::Match => "Match",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    Identity,
    Certificate,
    UserKnownHosts,
    GlobalKnownHosts,
    AuthorizedKeys,
    TrustedUserCaKeys,
    RevokedKeys,
}

impl FileRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Identity => "IdentityFile",
            Self::Certificate => "CertificateFile",
            Self::UserKnownHosts => "UserKnownHostsFile",
            Self::GlobalKnownHosts => "GlobalKnownHostsFile",
            Self::AuthorizedKeys => "AuthorizedKeysFile",
            Self::TrustedUserCaKeys => "TrustedUserCAKeys",
            Self::RevokedKeys => "RevokedKeys",
        }
    }

    pub fn credential(self) -> bool {
        matches!(
            self,
            Self::Identity | Self::Certificate | Self::AuthorizedKeys | Self::TrustedUserCaKeys
        )
    }

    pub fn server_key_policy(self) -> bool {
        matches!(self, Self::TrustedUserCaKeys | Self::RevokedKeys)
    }

    fn server(self) -> bool {
        self == Self::AuthorizedKeys || self.server_key_policy()
    }

    pub(crate) fn rule(self) -> &'static str {
        match self {
            Self::Identity => "synthetic.ssh-identity-file.v1",
            Self::Certificate => "synthetic.ssh-certificate-file.v1",
            Self::UserKnownHosts => "synthetic.ssh-user-known-hosts-file.v1",
            Self::GlobalKnownHosts => "synthetic.ssh-global-known-hosts-file.v1",
            Self::AuthorizedKeys => "synthetic.ssh-authorized-keys-file.v1",
            Self::TrustedUserCaKeys => "synthetic.ssh-trusted-user-ca-keys-file.v1",
            Self::RevokedKeys => "synthetic.ssh-revoked-keys-file.v1",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileDeclaration {
    pub role: FileRole,
    #[serde(deserialize_with = "wire::record")]
    pub file: FileReference,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub kind: ScopeKind,
    #[serde(deserialize_with = "wire::records")]
    pub files: Vec<FileDeclaration>,
    pub deferred_includes: u16,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfigFiles {
    #[serde(deserialize_with = "wire::records")]
    pub scopes: Vec<Scope>,
}

impl SshConfigFiles {
    pub(crate) fn has_server_key_policy(&self) -> bool {
        self.scopes.iter().any(|scope| {
            scope
                .files
                .iter()
                .any(|declaration| declaration.role.server_key_policy())
        })
    }

    pub(super) fn schema_version(&self, format: &FormatSnapshot) -> Option<u8> {
        match format.samples.first()?.format() {
            Format::SshClientConfig => Some(19),
            Format::SshServerConfig => Some(
                if (1..format.samples.len()).any(|position| format.is_prefix(position)) {
                    61
                } else if self.has_server_key_policy() {
                    59
                } else {
                    57
                },
            ),
            _ => None,
        }
    }

    pub(crate) fn targets(&self) -> impl Iterator<Item = (u16, u16, FileRole)> + '_ {
        self.scopes.iter().enumerate().flat_map(|(index, scope)| {
            let workload = index as u16 + 1;
            scope
                .files
                .iter()
                .filter_map(move |item| Some((workload, item.file.occurrence()?, item.role)))
        })
    }

    fn reference_targets(&self) -> BTreeSet<(u16, u16)> {
        self.targets()
            .map(|(workload, position, _)| (workload, position))
            .collect()
    }

    fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        let version = self.schema_version(format)?;
        let server = version != 19;
        if self.scopes.len() > MAX_SSH_CONFIG_SCOPES
            || self.scopes.first()?.kind != ScopeKind::Global
            || self.scopes[1..]
                .iter()
                .any(|scope| scope.kind == ScopeKind::Global)
            || self
                .scopes
                .iter()
                .map(|scope| scope.files.len())
                .sum::<usize>()
                > MAX_SSH_CONFIG_FILE_DECLARATIONS
            || self
                .scopes
                .iter()
                .map(|scope| usize::from(scope.deferred_includes))
                .sum::<usize>()
                > MAX_SSH_CONFIG_INCLUDE_DECLARATIONS
            || format.tree_coverage().is_some()
            || (matches!(version, 59 | 61)
                && format.rule_version < SSH_SERVER_KEY_POLICY_RULE_VERSION)
            || format.is_prefix(0)
            || self
                .targets()
                .any(|(_, position, _)| !(1..format.samples.len()).contains(&usize::from(position)))
        {
            return None;
        }
        if self.scopes.iter().any(|scope| {
            (server && scope.kind == ScopeKind::Host)
                || scope.files.iter().any(|file| file.role.server() != server)
        }) {
            return None;
        }
        for (position, sample) in format.samples.iter().enumerate().skip(1) {
            if !format.is_prefix(position) {
                continue;
            }
            let mut roles = self
                .targets()
                .filter_map(|(_, target, role)| (usize::from(target) == position).then_some(role));
            if version != 61
                || sample.format() != Format::SshKrlHeader
                || roles.next() != Some(FileRole::RevokedKeys)
                || roles.any(|role| role != FileRole::RevokedKeys)
            {
                return None;
            }
        }
        let credential_declaration = self
            .scopes
            .iter()
            .flat_map(|scope| &scope.files)
            .any(|item| item.role.credential() && item.file != (FileReference::Empty {}));
        (credential_declaration
            == format
                .sample_evidence(0)?
                .observations
                .contains(&FormatEvidence::CredentialValue(CredentialValueKind::Reference).label()))
        .then_some(())
    }

    pub(super) fn apply_evidence(
        &self,
        graph: &mut Graph,
        format: Format,
    ) -> Result<(), GraphError> {
        let mut rules = BTreeMap::new();
        for (workload, position, role) in self.targets() {
            rules
                .entry((workload, position))
                .and_modify(|rule| {
                    if *rule != role.rule() {
                        *rule = "synthetic.ssh-file-with-multiple-roles.v1";
                    }
                })
                .or_insert_with(|| role.rule());
        }
        let (source, rule) = if format == Format::SshServerConfig {
            (
                "observation.ssh-server-config-source",
                "synthetic.ssh-server-config-source.v1",
            )
        } else {
            (
                "observation.ssh-client-config-source",
                "synthetic.ssh-client-config-source.v1",
            )
        };
        apply_file_evidence(
            graph,
            rules
                .into_iter()
                .map(|((workload, position), rule)| (workload, position, rule)),
            source,
            rule,
        )
    }
}

impl FormatLineage {
    pub fn from_ssh_config_files(format: FormatSnapshot, files: SshConfigFiles) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.reference_targets())?;
        Self {
            schema_version: files.schema_version(&format)?,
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
            ssh_config_files: Some(files),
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

    pub fn ssh_config_files(&self) -> Option<&SshConfigFiles> {
        self.ssh_config_files.as_ref()
    }

    pub(crate) fn ssh_configuration_format(&self) -> Option<Format> {
        self.ssh_config_files()?;
        self.ssh_file_format(0)
    }

    pub(crate) fn ssh_file_format(&self, position: u16) -> Option<Format> {
        Some(self.format.samples.get(usize::from(position))?.format())
    }

    pub(super) fn validate_ssh_config_files(
        &self,
        files: &SshConfigFiles,
        captured: i64,
    ) -> Option<()> {
        files.validate(&self.format)?;
        self.validate_reference_targets(files.reference_targets(), captured)
    }
}
