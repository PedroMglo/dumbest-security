//! Declared private key files at opaque positions in one Maven settings capture.
use super::{
    apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot, MAX_REFERENCES,
};
use crate::{
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};

const KEY_RULE: &str = "synthetic.maven-private-key-file.v1";

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerKey {
    pub server: u16,
    #[serde(deserialize_with = "wire::record")]
    pub private_key: FileReference,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MavenServerFiles {
    pub servers: u16,
    #[serde(deserialize_with = "wire::records")]
    pub keys: Vec<ServerKey>,
}

impl MavenServerFiles {
    pub(super) fn bindings(&self) -> impl Iterator<Item = (u16, u16, &'static str)> + '_ {
        self.keys
            .iter()
            .filter_map(|key| Some((key.server, key.private_key.occurrence()?, KEY_RULE)))
    }

    fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.bindings()
            .map(|(server, position, _)| (server, position))
    }

    fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        use super::{CredentialValueKind, FormatEvidence};

        if usize::from(self.servers) > MAX_REFERENCES
            || self.keys.len() > usize::from(self.servers)
            || format.samples.first()?.format() != Format::MavenSettings
            || format.tree_coverage().is_some()
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
            || self
                .keys
                .windows(2)
                .any(|pair| pair[0].server >= pair[1].server)
        {
            return None;
        }
        let has = |kind| {
            format
                .content_observations_at(0)
                .any(|observation| observation == FormatEvidence::CredentialValue(kind))
        };
        let reference = has(CredentialValueKind::Reference);
        let empty = has(CredentialValueKind::Empty);
        let deferred = reference || has(CredentialValueKind::Unclassified);
        self.keys
            .iter()
            .all(|key| {
                (1..=self.servers).contains(&key.server)
                    && match key.private_key {
                        FileReference::Selected { occurrence } => {
                            reference
                                && (1..format.samples.len()).contains(&usize::from(occurrence))
                        }
                        FileReference::Unselected {} => reference,
                        FileReference::Deferred {} => deferred,
                        FileReference::Empty {} => empty,
                    }
            })
            .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.bindings(),
            "observation.maven-server-source",
            "synthetic.maven-configuration-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_maven_server_files(
        format: FormatSnapshot,
        files: MavenServerFiles,
    ) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        Self {
            schema_version: 13,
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
            maven_server_files: Some(files),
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

    pub fn maven_server_files(&self) -> Option<&MavenServerFiles> {
        self.maven_server_files.as_ref()
    }

    pub(super) fn validate_maven_server_files(
        &self,
        files: &MavenServerFiles,
        captured: i64,
    ) -> Option<()> {
        files.validate(&self.format)?;
        self.validate_reference_targets(files.targets().collect(), captured)
    }
}
