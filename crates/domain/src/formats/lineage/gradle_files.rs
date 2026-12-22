//! Static file roles in one Gradle properties sample.
use super::{
    apply_file_evidence, FileReference, Format, FormatEvidence, FormatLineage, FormatSnapshot,
};
use crate::{
    formats::CredentialValueKind,
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileRole {
    Configuration {},
    SystemPropertyKeyStore {},
    SystemPropertyTrustStore {},
    JvmKeyStore {},
    JvmTrustStore {},
    SigningKeyring {},
}

impl FileRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Configuration {} => "configuration",
            Self::SystemPropertyKeyStore {} => "system-property-key-store",
            Self::SystemPropertyTrustStore {} => "system-property-trust-store",
            Self::JvmKeyStore {} => "jvm-key-store",
            Self::JvmTrustStore {} => "jvm-trust-store",
            Self::SigningKeyring {} => "signing-keyring",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GradleFiles {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub system_key_store: Option<FileReference>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub system_trust_store: Option<FileReference>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub jvm_key_store: Option<FileReference>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub jvm_trust_store: Option<FileReference>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub signing_keyring: Option<FileReference>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<FileReference>, D::Error> {
    wire::record(d).map(Some)
}

impl GradleFiles {
    pub(super) fn declarations(&self) -> impl Iterator<Item = (FileRole, FileReference)> {
        [
            (FileRole::SystemPropertyKeyStore {}, self.system_key_store),
            (
                FileRole::SystemPropertyTrustStore {},
                self.system_trust_store,
            ),
            (FileRole::JvmKeyStore {}, self.jvm_key_store),
            (FileRole::JvmTrustStore {}, self.jvm_trust_store),
            (FileRole::SigningKeyring {}, self.signing_keyring),
        ]
        .into_iter()
        .filter_map(|(role, file)| Some((role, file?)))
    }

    fn targets(&self) -> impl Iterator<Item = (u16, u16)> {
        self.declarations()
            .filter_map(|(_, file)| file.occurrence())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|position| (1, position))
    }

    fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        let literal_file = self.declarations().any(|(_, file)| {
            matches!(
                file,
                FileReference::Selected { .. } | FileReference::Unselected {}
            )
        });
        if literal_file
            && !format
                .sample_evidence(0)?
                .observations
                .contains(&FormatEvidence::CredentialValue(CredentialValueKind::Reference).label())
        {
            return None;
        }
        (self.declarations().next().is_some()
            && format.samples.first()?.format() == Format::GradleProperties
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
            self.targets().map(|(workload, position)| {
                (workload, position, "synthetic.gradle-file-reference.v1")
            }),
            "observation.gradle-properties-source",
            "synthetic.gradle-properties-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_gradle_files(format: FormatSnapshot, files: GradleFiles) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        Self {
            schema_version: 25,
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
            gradle_files: Some(files),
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

    pub fn gradle_files(&self) -> Option<&GradleFiles> {
        self.gradle_files.as_ref()
    }

    pub(super) fn validate_gradle_files(&self, files: &GradleFiles, captured: i64) -> Option<()> {
        files.validate(&self.format)?;
        self.validate_reference_targets(files.targets().collect(), captured)
    }
}
