//! Declared client certificate and key files in a recorded npm configuration.
use super::{Format, FormatLineage, FormatSnapshot, MAX_REFERENCES};
use crate::{
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};

pub use super::FileReference;

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryFiles {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub certfile: Option<FileReference>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub keyfile: Option<FileReference>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<FileReference>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NpmRegistryFiles {
    #[serde(deserialize_with = "wire::records")]
    pub registries: Vec<RegistryFiles>,
}

impl NpmRegistryFiles {
    fn bindings(&self) -> impl Iterator<Item = (u16, u16, &'static str)> + '_ {
        self.registries
            .iter()
            .enumerate()
            .flat_map(|(index, files)| {
                let workload = index as u16 + 1;
                let cert = files.certfile.and_then(FileReference::occurrence);
                let key = files.keyfile.and_then(FileReference::occurrence);
                let cert_rule = if cert == key {
                    "synthetic.npm-client-certificate-and-key-file.v1"
                } else {
                    "synthetic.npm-client-certificate-file.v1"
                };
                [
                    cert.map(|position| (workload, position, cert_rule)),
                    key.filter(|position| Some(*position) != cert)
                        .map(|position| (workload, position, "synthetic.npm-client-key-file.v1")),
                ]
                .into_iter()
                .flatten()
            })
    }

    fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.bindings()
            .map(|(workload, position, _)| (workload, position))
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if !(1..=MAX_REFERENCES).contains(&self.registries.len())
            || format.samples.first()?.format() != Format::NpmRegistryAuth
            || format.tree_coverage().is_some()
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
        {
            return None;
        }
        let mut declarations = 0;
        for files in &self.registries {
            let count =
                usize::from(files.certfile.is_some()) + usize::from(files.keyfile.is_some());
            if count == 0 {
                return None;
            }
            declarations += count;
        }
        (declarations <= MAX_REFERENCES
            && self
                .targets()
                .all(|(_, position)| (1..format.samples.len()).contains(&usize::from(position))))
        .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        super::apply_file_evidence(
            graph,
            self.bindings(),
            "observation.npm-registry-source",
            "synthetic.npm-configuration-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_npm_registry_files(
        format: FormatSnapshot,
        files: NpmRegistryFiles,
    ) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        Self {
            schema_version: 9,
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
            npm_registry_files: Some(files),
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

    pub fn npm_registry_files(&self) -> Option<&NpmRegistryFiles> {
        self.npm_registry_files.as_ref()
    }

    pub(super) fn validate_npm_registry_files(
        &self,
        files: &NpmRegistryFiles,
        captured: i64,
    ) -> Option<()> {
        files.validate(&self.format)?;
        self.validate_reference_targets(files.targets().collect(), captured)
    }
}
