//! Static references between one Cargo manifest and selected credential files.
use super::{apply_file_evidence, Format, FormatLineage, FormatSnapshot, MAX_REFERENCES};
use crate::{
    formats::{CredentialValueKind, FormatEvidence},
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialFile {
    pub position: u16,
    pub empty_tokens: u16,
    pub literal_tokens: u16,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CargoRegistrySources {
    pub unmatched: u16,
    pub ambiguous: u16,
    #[serde(deserialize_with = "wire::records")]
    pub files: Vec<CredentialFile>,
}

impl CargoRegistrySources {
    fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.files.iter().map(|file| (1, file.position))
    }

    fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if format.samples.first()?.format() != Format::Toml
            || format.tree_coverage().is_some()
            || format
                .samples
                .iter()
                .skip(1)
                .any(|sample| sample.format() != Format::CargoRegistryCredentials)
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
            || self
                .files
                .windows(2)
                .any(|pair| pair[0].position >= pair[1].position)
        {
            return None;
        }
        let mut total = usize::from(self.unmatched) + usize::from(self.ambiguous);
        for file in &self.files {
            let count = usize::from(file.empty_tokens) + usize::from(file.literal_tokens);
            if count == 0 || !(1..format.samples.len()).contains(&usize::from(file.position)) {
                return None;
            }
            let sample = format.sample_evidence(u8::try_from(file.position).ok()?)?;
            for (count, kind) in [
                (file.empty_tokens, CredentialValueKind::Empty),
                (file.literal_tokens, CredentialValueKind::Literal),
            ] {
                if count > 0
                    && !sample
                        .observations
                        .contains(&FormatEvidence::CredentialValue(kind).label())
                {
                    return None;
                }
            }
            total += count;
        }
        (1..=MAX_REFERENCES).contains(&total).then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets().map(|(workload, position)| {
                (workload, position, "synthetic.cargo-registry-reference.v1")
            }),
            "observation.cargo-manifest-source",
            "synthetic.cargo-manifest-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_cargo_registry(
        format: FormatSnapshot,
        sources: CargoRegistrySources,
    ) -> Option<Self> {
        sources.validate(&format)?;
        let references = Self::at_capture(&format, sources.targets())?;
        Self {
            schema_version: 27,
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
            cargo_registry: Some(sources),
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

    pub fn cargo_registry(&self) -> Option<&CargoRegistrySources> {
        self.cargo_registry.as_ref()
    }

    pub(super) fn validate_cargo_registry(
        &self,
        sources: &CargoRegistrySources,
        captured: i64,
    ) -> Option<()> {
        sources.validate(&self.format)?;
        self.validate_reference_targets(sources.targets().collect(), captured)
    }
}
