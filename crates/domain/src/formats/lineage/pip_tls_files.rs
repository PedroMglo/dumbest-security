//! Static TLS file declarations from the recognized sections of a pip configuration.
use super::{apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot};
use crate::{
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PipSection {
    Global,
    Install,
    Download,
    Wheel,
    Index,
    List,
}

impl PipSection {
    const ALL: [Self; 6] = [
        Self::Global,
        Self::Install,
        Self::Download,
        Self::Wheel,
        Self::Index,
        Self::List,
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|section| section.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Install => "install",
            Self::Download => "download",
            Self::Wheel => "wheel",
            Self::Index => "index",
            Self::List => "list",
        }
    }

    pub(super) fn from_workload(workload: u16) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|section| section.workload() == workload)
    }

    pub(super) fn workload(self) -> u16 {
        match self {
            Self::Global => 1,
            Self::Install => 2,
            Self::Download => 3,
            Self::Wheel => 4,
            Self::Index => 5,
            Self::List => 6,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PipTlsSettings {
    pub section: PipSection,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cert: Option<FileReference>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_cert: Option<FileReference>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<FileReference>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PipTlsFiles {
    #[serde(deserialize_with = "wire::records")]
    pub sections: Vec<PipTlsSettings>,
}

impl PipTlsFiles {
    fn bindings(&self) -> impl Iterator<Item = (u16, u16, &'static str)> + '_ {
        self.sections.iter().flat_map(|settings| {
            let workload = settings.section.workload();
            let authority = settings.cert.and_then(FileReference::occurrence);
            let client = settings.client_cert.and_then(FileReference::occurrence);
            let authority_rule = if authority == client {
                "synthetic.pip-ca-bundle-and-client-certificate-file.v1"
            } else {
                "synthetic.pip-ca-bundle-file.v1"
            };
            [
                authority.map(|position| (workload, position, authority_rule)),
                client
                    .filter(|position| Some(*position) != authority)
                    .map(|position| {
                        (
                            workload,
                            position,
                            "synthetic.pip-client-certificate-file.v1",
                        )
                    }),
            ]
            .into_iter()
            .flatten()
        })
    }

    fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.bindings()
            .map(|(workload, position, _)| (workload, position))
    }

    fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if self.sections.is_empty()
            || self
                .sections
                .windows(2)
                .any(|p| p[0].section >= p[1].section)
            || self
                .sections
                .iter()
                .any(|settings| settings.cert.is_none() && settings.client_cert.is_none())
            || format.samples.first()?.format() != Format::PipIndexConfig
            || format.tree_coverage().is_some()
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
        {
            return None;
        }
        self.targets()
            .all(|(_, position)| (1..format.samples.len()).contains(&usize::from(position)))
            .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.bindings(),
            "observation.pip-configuration-source",
            "synthetic.pip-configuration-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_pip_tls_files(format: FormatSnapshot, files: PipTlsFiles) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        Self {
            schema_version: 15,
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
            pip_tls_files: Some(files),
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

    pub fn pip_tls_files(&self) -> Option<&PipTlsFiles> {
        self.pip_tls_files.as_ref()
    }

    pub(super) fn validate_pip_tls_files(&self, files: &PipTlsFiles, captured: i64) -> Option<()> {
        files.validate(&self.format)?;
        self.validate_reference_targets(files.targets().collect(), captured)
    }
}
