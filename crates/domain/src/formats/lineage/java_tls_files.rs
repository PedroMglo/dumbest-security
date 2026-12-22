//! File roles declared in one Java argument or properties file.
use super::{apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot};
use crate::{
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum JavaTlsSource {
    #[default]
    Arguments,
    Properties,
}

impl JavaTlsSource {
    fn from_format(format: Format) -> Option<Self> {
        match format {
            Format::JavaTlsArguments => Some(Self::Arguments),
            Format::JavaTlsProperties => Some(Self::Properties),
            _ => None,
        }
    }

    pub(crate) fn is_arguments(&self) -> bool {
        *self == Self::Arguments
    }

    pub(crate) fn id_component(self) -> &'static str {
        match self {
            Self::Arguments => "java-launcher",
            Self::Properties => "java-properties",
        }
    }

    pub(crate) fn rule(self) -> &'static str {
        match self {
            Self::Arguments => "synthetic.java-launcher-source.v1",
            Self::Properties => "synthetic.java-properties-source.v1",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JavaTlsFiles {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub key_store: Option<FileReference>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub trust_store: Option<FileReference>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<FileReference>, D::Error> {
    wire::record(d).map(Some)
}

impl JavaTlsFiles {
    fn bindings(&self) -> impl Iterator<Item = (u16, u16, &'static str)> {
        let key = self.key_store.and_then(FileReference::occurrence);
        let trust = self.trust_store.and_then(FileReference::occurrence);
        let key_rule = if key == trust {
            "synthetic.java-key-and-trust-store-file.v1"
        } else {
            "synthetic.java-key-store-file.v1"
        };
        [
            key.map(|position| (1, position, key_rule)),
            trust
                .filter(|position| Some(*position) != key)
                .map(|position| (1, position, "synthetic.java-trust-store-file.v1")),
        ]
        .into_iter()
        .flatten()
    }

    fn targets(&self) -> impl Iterator<Item = (u16, u16)> {
        self.bindings()
            .map(|(workload, position, _)| (workload, position))
    }

    fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        ((self.key_store.is_some() || self.trust_store.is_some())
            && JavaTlsSource::from_format(format.samples.first()?.format()).is_some()
            && format.tree_coverage().is_none()
            && (0..format.samples.len()).all(|position| !format.is_prefix(position))
            && self
                .targets()
                .all(|(_, position)| (1..format.samples.len()).contains(&usize::from(position))))
        .then_some(())
    }

    pub(super) fn apply_evidence(
        &self,
        graph: &mut Graph,
        source: JavaTlsSource,
    ) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.bindings(),
            &format!("observation.{}-source", source.id_component()),
            source.rule(),
        )
    }
}

impl FormatLineage {
    pub fn from_java_tls_files(format: FormatSnapshot, files: JavaTlsFiles) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        Self {
            schema_version: 17,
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
            java_tls_files: Some(files),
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

    pub fn java_tls_files(&self) -> Option<&JavaTlsFiles> {
        self.java_tls_files.as_ref()
    }

    pub(crate) fn java_tls_source(&self) -> Option<JavaTlsSource> {
        self.java_tls_files()?;
        JavaTlsSource::from_format(self.format.samples.first()?.format())
    }

    pub(super) fn validate_java_tls_files(
        &self,
        files: &JavaTlsFiles,
        captured: i64,
    ) -> Option<()> {
        files.validate(&self.format)?;
        self.validate_reference_targets(files.targets().collect(), captured)
    }
}
