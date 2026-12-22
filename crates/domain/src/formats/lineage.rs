//! Static workload references to samples in one exact format capture.
pub mod ansible_vault_files;
pub mod ansible_vault_workloads;
pub mod apache_auth_files;
pub mod apache_auth_workloads;
pub mod apache_tls_files;
pub(crate) mod apache_tls_workloads;
pub mod aws_profile_workloads;
pub mod aws_profiles;
pub mod cargo_registry;
pub mod cargo_registry_workloads;
pub mod compose_builds;
pub mod compose_comparison;
pub mod compose_configs;
pub mod compose_environment;
pub mod compose_mounts;
pub mod compose_secrets;
pub mod compose_workloads;
pub mod environment_files;
pub mod file_workloads;
pub mod git_credential_files;
pub mod git_credential_workloads;
pub mod gnupg_files;
pub mod google_external_account;
pub mod google_external_account_workloads;
pub mod gradle_files;
pub mod gradle_workloads;
pub mod java_tls_files;
pub mod kubeconfig_files;
pub mod kubeconfig_workloads;
pub mod maven_files;
pub mod maven_workloads;
pub mod networkmanager_comparison;
pub mod networkmanager_files;
pub mod networkmanager_workloads;
pub mod nginx_proxy_tls_workloads;
pub mod nginx_tls_files;
pub(crate) mod nginx_tls_workloads;
pub mod npm_registry;
pub mod npm_workloads;
pub mod openvpn_files;
pub mod openvpn_workloads;
mod paired_references;
pub(crate) use paired_references::scoped_graph;
pub mod pip_tls_files;
pub mod pip_tls_workloads;
pub mod postgres_service_files;
pub mod postgres_tls_files;
pub mod ssh_config_files;
pub mod ssh_config_workloads;
pub mod systemd_comparison;
pub mod systemd_workloads;
pub mod transfer;

use super::{CredentialValueKind, Format, FormatEvidence, FormatSnapshot, MAX_SNAPSHOT_BYTES};
use crate::{
    file_objects::history::Capture,
    graph::{self, timestamp, Confidence, GraphError, Method, ValidatedGraph, ValidationMode},
    scan_lineage::{
        append_references, sort_references, Declaration, MAX_REFERENCES, MAX_REFERENCE_BYTES,
    },
    snapshot::DOMAIN,
    wire::{self, Object},
    RunId,
};
use ansible_vault_files::AnsibleVaultFiles;
use apache_auth_files::ApacheAuthFiles;
use apache_tls_files::ApacheTlsFiles;
use aws_profiles::AwsProfiles;
use cargo_registry::CargoRegistrySources;
use compose_builds::ComposeBuild;
use compose_configs::ComposeConfigs;
use compose_environment::ComposeEnvironment;
use compose_mounts::ComposeMounts;
use compose_secrets::ComposeSecrets;
use environment_files::EnvironmentFiles;
use git_credential_files::GitCredentialFiles;
use gnupg_files::GnuPgFiles;
use google_external_account::GoogleExternalAccountFiles;
use gradle_files::GradleFiles;
use java_tls_files::JavaTlsFiles;
use kubeconfig_files::KubeconfigFiles;
use maven_files::MavenServerFiles;
use networkmanager_files::NetworkManagerFiles;
use nginx_tls_files::NginxTlsFiles;
use npm_registry::NpmRegistryFiles;
use openvpn_files::OpenVpnFiles;
use pip_tls_files::PipTlsFiles;
use postgres_service_files::PostgresServiceFiles;
use postgres_tls_files::PostgresTlsFiles;
use serde::{Deserialize, Serialize};
use ssh_config_files::SshConfigFiles;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = MAX_SNAPSHOT_BYTES + MAX_REFERENCE_BYTES + 128;
pub const MAX_INPUT_BYTES: usize = MAX_SNAPSHOT_BYTES + 1 + MAX_REFERENCE_BYTES;
pub const MAX_SYSTEMD_SERVICES: usize = 32;
pub const MAX_SYSTEMD_DIRECTIVES: usize = 128;

/// A declared path matched only against an explicitly selected set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "snake_case")]
pub enum FileReference {
    Selected { occurrence: u16 },
    Unselected {},
    Deferred {},
    Empty {},
}

impl FileReference {
    pub(super) fn occurrence(self) -> Option<u16> {
        match self {
            Self::Selected { occurrence } => Some(occurrence),
            _ => None,
        }
    }
}

fn apply_file_evidence(
    graph: &mut graph::Graph,
    bindings: impl Iterator<Item = (u16, u16, &'static str)>,
    source_prefix: &str,
    source_rule: &str,
) -> Result<(), GraphError> {
    let config = graph
        .observations
        .iter()
        .find(|observation| observation.id == "observation.format.00")
        .cloned()
        .ok_or(GraphError::InvalidEvidence)?;
    let rules: BTreeMap<_, _> = bindings
        .map(|(workload, position, rule)| (format!("{workload}.{position:05}"), rule))
        .collect();
    for observation in &mut graph.observations {
        if let Some(&rule) = observation
            .id
            .strip_prefix("declaration.")
            .and_then(|id| rules.get(id))
        {
            observation.method = Method::StaticReference;
            observation.rule_id = rule.into();
        }
    }
    let mut sources = BTreeSet::new();
    for reference in &mut graph.relationships {
        if !reference
            .id
            .strip_prefix("reference.")
            .is_some_and(|id| rules.contains_key(id))
        {
            continue;
        }
        let id = format!("{source_prefix}.{}", reference.from_id);
        if sources.insert(id.clone()) {
            let mut source = config.clone();
            source.id = id.clone();
            source.subject_id = reference.from_id.clone();
            source.rule_id = source_rule.into();
            graph.observations.push(source);
        }
        reference.observation_ids.push(id);
    }
    Ok(())
}

/// Counts for one service fragment in the initial positions of the capture.
/// Repeated references to one selected file produce one relationship.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdServiceCoverage {
    pub unmatched_absolute: u16,
    pub deferred: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdNameCoverage {
    pub unmatched: u16,
    pub ambiguous: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdNameBinding {
    pub workload: u16,
    pub occurrence: u16,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdNames {
    #[serde(deserialize_with = "wire::records")]
    pub services: Vec<SystemdNameCoverage>,
    #[serde(deserialize_with = "wire::records")]
    pub bindings: Vec<SystemdNameBinding>,
}

/// Producer-scoped scan positions in the same order as the format samples.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedFormatSources {
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    pub ordinals: Vec<u32>,
}

impl RecordedFormatSources {
    fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        self.validate_capture(format.observed_at(), format.samples.len())
    }

    pub(crate) fn validate_capture(&self, observed_at: &str, samples: usize) -> Option<()> {
        let mut seen = BTreeSet::new();
        (self.capture.valid()
            && timestamp(&self.capture.completed_at).ok()? <= timestamp(observed_at).ok()?
            && self.ordinals.len() == samples
            && self
                .ordinals
                .iter()
                .all(|&ordinal| ordinal < self.capture.candidates && seen.insert(ordinal)))
        .then_some(())
    }

    pub fn ordinal(&self, sample: u16) -> Option<u32> {
        self.ordinals.get(usize::from(sample)).copied()
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Wire")]
pub struct FormatLineage {
    schema_version: u8,
    format: FormatSnapshot,
    references: Vec<Declaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    systemd: Option<Vec<SystemdServiceCoverage>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    systemd_names: Option<SystemdNames>,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment_files: Option<EnvironmentFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compose_secrets: Option<ComposeSecrets>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compose_builds: Option<Vec<ComposeBuild>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compose_mounts: Option<ComposeMounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compose_environment: Option<ComposeEnvironment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compose_configs: Option<ComposeConfigs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    npm_registry_files: Option<NpmRegistryFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kubeconfig_files: Option<KubeconfigFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maven_server_files: Option<MavenServerFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pip_tls_files: Option<PipTlsFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    java_tls_files: Option<JavaTlsFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_config_files: Option<SshConfigFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    aws_profiles: Option<AwsProfiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gnupg_files: Option<GnuPgFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gradle_files: Option<GradleFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cargo_registry: Option<CargoRegistrySources>,
    #[serde(skip_serializing_if = "Option::is_none")]
    apache_auth_files: Option<ApacheAuthFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    apache_tls_files: Option<ApacheTlsFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nginx_tls_files: Option<NginxTlsFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postgres_tls_files: Option<PostgresTlsFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postgres_service_files: Option<PostgresServiceFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    google_external_account: Option<GoogleExternalAccountFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    git_credential_files: Option<GitCredentialFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ansible_vault_files: Option<AnsibleVaultFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openvpn_files: Option<OpenVpnFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    networkmanager_files: Option<NetworkManagerFiles>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recorded_sources: Option<RecordedFormatSources>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    format: FormatSnapshot,
    #[serde(deserialize_with = "wire::records")]
    references: Vec<Declaration>,
    #[serde(default, deserialize_with = "read_systemd")]
    systemd: Option<Vec<SystemdServiceCoverage>>,
    #[serde(default, deserialize_with = "read_systemd_names")]
    systemd_names: Option<SystemdNames>,
    #[serde(default, deserialize_with = "read_environment_files")]
    environment_files: Option<EnvironmentFiles>,
    #[serde(default, deserialize_with = "read_compose_secrets")]
    compose_secrets: Option<ComposeSecrets>,
    #[serde(default, deserialize_with = "read_compose_builds")]
    compose_builds: Option<Vec<ComposeBuild>>,
    #[serde(default, deserialize_with = "read_compose_mounts")]
    compose_mounts: Option<ComposeMounts>,
    #[serde(default, deserialize_with = "read_compose_environment")]
    compose_environment: Option<ComposeEnvironment>,
    #[serde(default, deserialize_with = "wire::optional_record")]
    compose_configs: Option<ComposeConfigs>,
    #[serde(default, deserialize_with = "read_npm_registry_files")]
    npm_registry_files: Option<NpmRegistryFiles>,
    #[serde(default, deserialize_with = "read_kubeconfig_files")]
    kubeconfig_files: Option<KubeconfigFiles>,
    #[serde(default, deserialize_with = "read_maven_server_files")]
    maven_server_files: Option<MavenServerFiles>,
    #[serde(default, deserialize_with = "read_pip_tls_files")]
    pip_tls_files: Option<PipTlsFiles>,
    #[serde(default, deserialize_with = "read_java_tls_files")]
    java_tls_files: Option<JavaTlsFiles>,
    #[serde(default, deserialize_with = "read_ssh_config_files")]
    ssh_config_files: Option<SshConfigFiles>,
    #[serde(default, deserialize_with = "read_aws_profiles")]
    aws_profiles: Option<AwsProfiles>,
    #[serde(default, deserialize_with = "read_gnupg_files")]
    gnupg_files: Option<GnuPgFiles>,
    #[serde(default, deserialize_with = "read_gradle_files")]
    gradle_files: Option<GradleFiles>,
    #[serde(default, deserialize_with = "read_cargo_registry")]
    cargo_registry: Option<CargoRegistrySources>,
    #[serde(default, deserialize_with = "read_apache_auth_files")]
    apache_auth_files: Option<ApacheAuthFiles>,
    #[serde(default, deserialize_with = "read_apache_tls_files")]
    apache_tls_files: Option<ApacheTlsFiles>,
    #[serde(default, deserialize_with = "read_nginx_tls_files")]
    nginx_tls_files: Option<NginxTlsFiles>,
    #[serde(default, deserialize_with = "read_postgres_tls_files")]
    postgres_tls_files: Option<PostgresTlsFiles>,
    #[serde(default, deserialize_with = "read_postgres_service_files")]
    postgres_service_files: Option<PostgresServiceFiles>,
    #[serde(default, deserialize_with = "read_google_external_account")]
    google_external_account: Option<GoogleExternalAccountFiles>,
    #[serde(default, deserialize_with = "read_git_credential_files")]
    git_credential_files: Option<GitCredentialFiles>,
    #[serde(default, deserialize_with = "read_ansible_vault_files")]
    ansible_vault_files: Option<AnsibleVaultFiles>,
    #[serde(default, deserialize_with = "read_openvpn_files")]
    openvpn_files: Option<OpenVpnFiles>,
    #[serde(default, deserialize_with = "read_networkmanager_files")]
    networkmanager_files: Option<NetworkManagerFiles>,
    #[serde(default, deserialize_with = "read_recorded_sources")]
    recorded_sources: Option<RecordedFormatSources>,
}

fn read_git_credential_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<GitCredentialFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_openvpn_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<OpenVpnFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_networkmanager_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<NetworkManagerFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_ansible_vault_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<AnsibleVaultFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_cargo_registry<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<CargoRegistrySources>, D::Error> {
    wire::record(d).map(Some)
}

fn read_apache_auth_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ApacheAuthFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_recorded_sources<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<RecordedFormatSources>, D::Error> {
    wire::record(d).map(Some)
}

fn read_apache_tls_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ApacheTlsFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_nginx_tls_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<NginxTlsFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_postgres_tls_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<PostgresTlsFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_postgres_service_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<PostgresServiceFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_google_external_account<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<GoogleExternalAccountFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_ssh_config_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<SshConfigFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_aws_profiles<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<AwsProfiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_gnupg_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<GnuPgFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_gradle_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<GradleFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_npm_registry_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<NpmRegistryFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_kubeconfig_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<KubeconfigFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_maven_server_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<MavenServerFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_pip_tls_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<PipTlsFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_java_tls_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<JavaTlsFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_systemd<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<SystemdServiceCoverage>>, D::Error> {
    wire::records(d).map(Some)
}

fn read_systemd_names<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<SystemdNames>, D::Error> {
    wire::record(d).map(Some)
}

fn read_environment_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<EnvironmentFiles>, D::Error> {
    wire::record(d).map(Some)
}

fn read_compose_secrets<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ComposeSecrets>, D::Error> {
    wire::record(d).map(Some)
}

fn read_compose_builds<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<ComposeBuild>>, D::Error> {
    wire::records(d).map(Some)
}

fn read_compose_mounts<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ComposeMounts>, D::Error> {
    wire::record(d).map(Some)
}

fn read_compose_environment<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ComposeEnvironment>, D::Error> {
    wire::record(d).map(Some)
}

impl TryFrom<Wire> for FormatLineage {
    type Error = &'static str;

    fn try_from(wire: Wire) -> Result<Self, Self::Error> {
        let reference_version = match (wire.schema_version, &wire.recorded_sources) {
            (10, Some(_)) => 9,
            (12, Some(_)) => 11,
            (14, Some(_)) => 13,
            (16, Some(_)) => 15,
            (18, Some(_)) => 17,
            (20, Some(_)) => 19,
            (22, Some(_)) => 21,
            (24, Some(_)) => 23,
            (26, Some(_)) => 25,
            (28, Some(_)) => 27,
            (30, Some(_)) => 29,
            (32, Some(_)) => 31,
            (34, Some(_)) => 33,
            (35, Some(_)) if wire.compose_mounts.is_some() => 8,
            (36, Some(_)) => 4,
            (38, Some(_)) => 37,
            (40, Some(_)) => 39,
            (42, Some(_)) => 41,
            (44, Some(_)) => 43,
            (46, Some(_)) => 45,
            (48, Some(_)) => 47,
            (52, Some(_)) => 51,
            (54, Some(_)) => 53,
            (56, Some(_)) => 55,
            (58, Some(_)) => 57,
            (60, Some(_)) => 59,
            (62, Some(_)) => 61,
            (50, Some(_))
                if wire.compose_mounts.is_some() && wire.compose_environment.is_some() =>
            {
                49
            }
            (version, None) => version,
            _ => return Err("invalid format lineage version"),
        };
        if (reference_version == 49) != wire.compose_configs.is_some() {
            return Err("invalid Compose config lineage version");
        }
        let shape_version = if reference_version == 49 {
            if wire.compose_environment.is_some() {
                8
            } else if wire.compose_mounts.is_some() {
                7
            } else if wire.compose_builds.is_some() {
                6
            } else {
                5
            }
        } else {
            reference_version
        };
        if (reference_version == 11) != wire.kubeconfig_files.is_some() {
            return Err("invalid kubeconfig lineage version");
        }
        if (reference_version == 13) != wire.maven_server_files.is_some() {
            return Err("invalid Maven settings lineage version");
        }
        if (reference_version == 15) != wire.pip_tls_files.is_some() {
            return Err("invalid pip TLS lineage version");
        }
        if (reference_version == 17) != wire.java_tls_files.is_some() {
            return Err("invalid Java TLS lineage version");
        }
        if matches!(reference_version, 19 | 57 | 59 | 61) != wire.ssh_config_files.is_some() {
            return Err("invalid OpenSSH configuration lineage version");
        }
        if let Some(files) = &wire.ssh_config_files {
            if files.schema_version(&wire.format) != Some(reference_version) {
                return Err("invalid OpenSSH configuration format");
            }
        }
        if (reference_version == 21) != wire.aws_profiles.is_some() {
            return Err("invalid AWS profile lineage version");
        }
        if (reference_version == 23) != wire.gnupg_files.is_some() {
            return Err("invalid GnuPG file lineage version");
        }
        if (reference_version == 25) != wire.gradle_files.is_some() {
            return Err("invalid Gradle file lineage version");
        }
        if (reference_version == 27) != wire.cargo_registry.is_some() {
            return Err("invalid Cargo registry lineage version");
        }
        if (reference_version == 29) != wire.apache_auth_files.is_some() {
            return Err("invalid Apache authentication lineage version");
        }
        if (reference_version == 39) != wire.apache_tls_files.is_some() {
            return Err("invalid Apache TLS lineage version");
        }
        if wire
            .nginx_tls_files
            .as_ref()
            .map(|files| files.schema_version(&wire.format))
            != matches!(reference_version, 41 | 43 | 55).then_some(reference_version)
        {
            return Err("invalid NGINX TLS lineage version");
        }
        if (reference_version == 31) != wire.postgres_tls_files.is_some() {
            return Err("invalid PostgreSQL TLS lineage version");
        }
        if (reference_version == 33) != wire.postgres_service_files.is_some() {
            return Err("invalid PostgreSQL service lineage version");
        }
        if (reference_version == 37) != wire.google_external_account.is_some() {
            return Err("invalid Google external account lineage version");
        }
        if (reference_version == 45) != wire.git_credential_files.is_some() {
            return Err("invalid Git credential file lineage version");
        }
        if (reference_version == 47) != wire.ansible_vault_files.is_some() {
            return Err("invalid Ansible Vault file lineage version");
        }
        if (reference_version == 51) != wire.openvpn_files.is_some() {
            return Err("invalid OpenVPN lineage version");
        }
        if (reference_version == 53) != wire.networkmanager_files.is_some() {
            return Err("invalid NetworkManager lineage version");
        }
        if !matches!(
            (
                shape_version,
                &wire.systemd,
                &wire.systemd_names,
                &wire.environment_files,
                &wire.compose_secrets,
                &wire.compose_builds,
                &wire.compose_mounts,
                &wire.compose_environment,
                &wire.npm_registry_files,
            ),
            (1, None, None, None, None, None, None, None, None)
                | (2, Some(_), None, None, None, None, None, None, None)
                | (3, Some(_), Some(_), None, None, None, None, None, None)
                | (4, Some(_), _, Some(_), None, None, None, None, None)
                | (5, None, None, None, Some(_), None, None, None, None)
                | (6, None, None, None, Some(_), Some(_), None, None, None)
                | (7, None, None, None, Some(_), Some(_), Some(_), None, None)
                | (8, None, None, None, Some(_), _, None, Some(_), None)
                | (
                    8,
                    None,
                    None,
                    None,
                    Some(_),
                    Some(_),
                    Some(_),
                    Some(_),
                    None
                )
                | (9, None, None, None, None, None, None, None, Some(_))
                | (
                    11 | 13
                        | 15
                        | 17
                        | 19
                        | 21
                        | 23
                        | 25
                        | 27
                        | 29
                        | 31
                        | 33
                        | 37
                        | 39
                        | 41
                        | 43
                        | 45
                        | 47
                        | 51
                        | 53
                        | 55
                        | 57
                        | 59
                        | 61,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None
                )
        ) {
            return Err("invalid format lineage version");
        }
        Self {
            schema_version: wire.schema_version,
            format: wire.format,
            references: wire.references,
            systemd: wire.systemd,
            systemd_names: wire.systemd_names,
            environment_files: wire.environment_files,
            compose_secrets: wire.compose_secrets,
            compose_builds: wire.compose_builds,
            compose_mounts: wire.compose_mounts,
            compose_environment: wire.compose_environment,
            compose_configs: wire.compose_configs,
            npm_registry_files: wire.npm_registry_files,
            kubeconfig_files: wire.kubeconfig_files,
            maven_server_files: wire.maven_server_files,
            pip_tls_files: wire.pip_tls_files,
            java_tls_files: wire.java_tls_files,
            ssh_config_files: wire.ssh_config_files,
            aws_profiles: wire.aws_profiles,
            gnupg_files: wire.gnupg_files,
            gradle_files: wire.gradle_files,
            cargo_registry: wire.cargo_registry,
            apache_auth_files: wire.apache_auth_files,
            apache_tls_files: wire.apache_tls_files,
            nginx_tls_files: wire.nginx_tls_files,
            postgres_tls_files: wire.postgres_tls_files,
            postgres_service_files: wire.postgres_service_files,
            google_external_account: wire.google_external_account,
            git_credential_files: wire.git_credential_files,
            ansible_vault_files: wire.ansible_vault_files,
            openvpn_files: wire.openvpn_files,
            networkmanager_files: wire.networkmanager_files,
            recorded_sources: wire.recorded_sources,
        }
        .canonicalized()
        .ok_or("invalid format lineage")
    }
}

impl FormatLineage {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(lineage): Object<Self> = serde_json::from_slice(bytes).ok()?;
        Some(lineage)
    }

    /// Decode one compact format report line followed by a declaration array.
    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_INPUT_BYTES {
            return None;
        }
        let newline = bytes.iter().position(|&b| b == b'\n')?;
        let (format, references) = (&bytes[..newline], &bytes[newline + 1..]);
        if references.len() > MAX_REFERENCE_BYTES {
            return None;
        }
        let format = FormatSnapshot::decode(format)?;
        let references: Vec<Object<Declaration>> = serde_json::from_slice(references).ok()?;
        Self::new(
            format,
            references
                .into_iter()
                .map(|Object(record)| record)
                .collect(),
            None,
            None,
            None,
            None,
            None,
        )
    }

    /// The caller supplies matches from already selected, complete files. Each
    /// pair is a one-based service workload and a zero-based target sample.
    pub fn from_systemd_capture(
        format: FormatSnapshot,
        coverage: Vec<SystemdServiceCoverage>,
        matches: Vec<(u16, u16)>,
    ) -> Option<Self> {
        Self::from_systemd(format, coverage, matches, None, None)
    }

    /// Marks references inferred by name within a capture of selected files.
    pub fn from_systemd_named_capture(
        format: FormatSnapshot,
        coverage: Vec<SystemdServiceCoverage>,
        matches: Vec<(u16, u16)>,
        names: SystemdNames,
    ) -> Option<Self> {
        Self::from_systemd(format, coverage, matches, Some(names), None)
    }

    /// Marks links supported by literal environment-file declarations.
    pub fn from_systemd_environment_capture(
        format: FormatSnapshot,
        coverage: Vec<SystemdServiceCoverage>,
        matches: Vec<(u16, u16)>,
        names: Option<SystemdNames>,
        environment: EnvironmentFiles,
    ) -> Option<Self> {
        Self::from_systemd(format, coverage, matches, names, Some(environment))
    }

    /// Marks static Compose secret sources resolved against a selected capture.
    pub fn from_compose_secrets(format: FormatSnapshot, compose: ComposeSecrets) -> Option<Self> {
        Self::from_compose(format, compose, None)
    }

    /// Also records the selected or unresolved build recipe for every service.
    pub fn from_compose_with_builds(
        format: FormatSnapshot,
        compose: ComposeSecrets,
        builds: Vec<ComposeBuild>,
    ) -> Option<Self> {
        Self::from_compose(format, compose, Some(builds))
    }

    /// Add evidence from literal secret mounts in selected build recipes.
    pub fn with_compose_mounts(mut self, mounts: ComposeMounts) -> Option<Self> {
        if self.schema_version != 6 {
            return None;
        }
        self.schema_version = 7;
        self.compose_mounts = Some(mounts);
        self.canonicalized()
    }

    /// Add literal environment file declarations from the same manifest.
    pub fn with_compose_environment(mut self, environment: ComposeEnvironment) -> Option<Self> {
        self.compose_secrets()?;
        if self.compose_environment.is_some() || self.compose_configs.is_some() {
            return None;
        }
        let targets = self
            .references
            .iter()
            .map(|reference| (reference.workload(), reference.occurrence()))
            .chain(environment.targets())
            .collect::<BTreeSet<_>>();
        self.references = Self::at_capture(&self.format, targets)?;
        self.schema_version = 8;
        self.compose_environment = Some(environment);
        self.canonicalized()
    }

    pub fn with_compose_configs(mut self, configs: ComposeConfigs) -> Option<Self> {
        if !matches!(self.schema_version, 5..=8) {
            return None;
        }
        let targets = self
            .references
            .iter()
            .map(|reference| (reference.workload(), reference.occurrence()))
            .chain(configs.targets())
            .collect::<BTreeSet<_>>();
        self.references = Self::at_capture(&self.format, targets)?;
        self.schema_version = 49;
        self.compose_configs = Some(configs);
        self.canonicalized()
    }

    fn from_compose(
        format: FormatSnapshot,
        compose: ComposeSecrets,
        builds: Option<Vec<ComposeBuild>>,
    ) -> Option<Self> {
        let targets: BTreeSet<_> = compose
            .targets()
            .chain(compose_builds::targets(
                builds.as_deref().unwrap_or_default(),
            ))
            .collect();
        let references = Self::at_capture(&format, targets)?;
        Self::new(format, references, None, None, None, Some(compose), builds)
    }

    fn from_systemd(
        format: FormatSnapshot,
        coverage: Vec<SystemdServiceCoverage>,
        matches: Vec<(u16, u16)>,
        names: Option<SystemdNames>,
        environment: Option<EnvironmentFiles>,
    ) -> Option<Self> {
        let references = Self::at_capture(&format, matches)?;
        Self::new(
            format,
            references,
            Some(coverage),
            names,
            environment,
            None,
            None,
        )
    }

    fn at_capture(
        format: &FormatSnapshot,
        matches: impl IntoIterator<Item = (u16, u16)>,
    ) -> Option<Vec<Declaration>> {
        let captured = timestamp(format.observed_at())
            .ok()?
            .timestamp_nanos_opt()?;
        matches
            .into_iter()
            .map(|(workload, position)| Declaration::at_capture(workload, position, captured))
            .collect()
    }

    fn new(
        format: FormatSnapshot,
        references: Vec<Declaration>,
        systemd: Option<Vec<SystemdServiceCoverage>>,
        systemd_names: Option<SystemdNames>,
        environment_files: Option<EnvironmentFiles>,
        compose_secrets: Option<ComposeSecrets>,
        compose_builds: Option<Vec<ComposeBuild>>,
    ) -> Option<Self> {
        Self::initial(
            format,
            references,
            systemd,
            systemd_names,
            environment_files,
            compose_secrets,
            compose_builds,
        )
        .canonicalized()
    }

    fn initial(
        format: FormatSnapshot,
        references: Vec<Declaration>,
        systemd: Option<Vec<SystemdServiceCoverage>>,
        systemd_names: Option<SystemdNames>,
        environment_files: Option<EnvironmentFiles>,
        compose_secrets: Option<ComposeSecrets>,
        compose_builds: Option<Vec<ComposeBuild>>,
    ) -> Self {
        Self {
            schema_version: if compose_builds.is_some() {
                6
            } else if compose_secrets.is_some() {
                5
            } else if environment_files.is_some() {
                4
            } else if systemd_names.is_some() {
                3
            } else if systemd.is_some() {
                2
            } else {
                1
            },
            format,
            references,
            systemd,
            systemd_names,
            environment_files,
            compose_secrets,
            compose_builds,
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
            postgres_tls_files: None,
            postgres_service_files: None,
            google_external_account: None,
            git_credential_files: None,
            ansible_vault_files: None,
            openvpn_files: None,
            networkmanager_files: None,
            recorded_sources: None,
        }
    }

    fn canonicalized(mut self) -> Option<Self> {
        if self.references.len() > MAX_REFERENCES
            || (self.systemd.is_none()
                && self.compose_secrets.is_none()
                && self.npm_registry_files.is_none()
                && self.kubeconfig_files.is_none()
                && self.maven_server_files.is_none()
                && self.pip_tls_files.is_none()
                && self.java_tls_files.is_none()
                && self.ssh_config_files.is_none()
                && self.aws_profiles.is_none()
                && self.gnupg_files.is_none()
                && self.gradle_files.is_none()
                && self.cargo_registry.is_none()
                && self.apache_auth_files.is_none()
                && self.apache_tls_files.is_none()
                && self.nginx_tls_files.is_none()
                && self.postgres_tls_files.is_none()
                && self.postgres_service_files.is_none()
                && self.google_external_account.is_none()
                && self.git_credential_files.is_none()
                && self.ansible_vault_files.is_none()
                && self.openvpn_files.is_none()
                && self.networkmanager_files.is_none()
                && self.references.is_empty())
        {
            return None;
        }
        self.format.encode()?;
        sort_references(&mut self.references);
        if let Some(names) = &mut self.systemd_names {
            names.bindings.sort_unstable();
        }
        if let Some(files) = &mut self.environment_files {
            files.bindings.sort_unstable_by_key(|binding| binding.key());
        }
        if let Some(compose) = &mut self.compose_secrets {
            compose
                .bindings
                .sort_unstable_by_key(|binding| (binding.occurrence, binding.workload));
        }
        if let Some(mounts) = &mut self.compose_mounts {
            mounts
                .bindings
                .sort_unstable_by_key(|binding| (binding.occurrence, binding.workload));
        }
        if let Some(files) = &mut self.compose_environment {
            files.bindings.sort_unstable_by_key(|binding| binding.key());
        }
        if let Some(files) = &mut self.compose_configs {
            files.bindings.sort_unstable_by_key(|binding| binding.key());
        }
        self.graph().ok()?;
        if self.compose_mounts.is_some()
            || self.compose_environment.is_some()
            || self.compose_configs.is_some()
            || self.npm_registry_files.is_some()
            || self.kubeconfig_files.is_some()
            || self.maven_server_files.is_some()
            || self.pip_tls_files.is_some()
            || self.java_tls_files.is_some()
            || self.ssh_config_files.is_some()
            || self.aws_profiles.is_some()
            || self.gnupg_files.is_some()
            || self.gradle_files.is_some()
            || self.cargo_registry.is_some()
            || self.apache_auth_files.is_some()
            || self.apache_tls_files.is_some()
            || self.nginx_tls_files.is_some()
            || self.postgres_tls_files.is_some()
            || self.postgres_service_files.is_some()
            || self.google_external_account.is_some()
            || self.git_credential_files.is_some()
            || self.ansible_vault_files.is_some()
            || self.openvpn_files.is_some()
            || self.networkmanager_files.is_some()
        {
            self.encode()?;
        }
        Some(self)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let lineage = Self::decode(bytes)?;
        (lineage.encode()? == bytes).then_some(lineage)
    }

    pub fn format(&self) -> &FormatSnapshot {
        &self.format
    }

    pub fn with_recorded_sources(mut self, sources: RecordedFormatSources) -> Option<Self> {
        let version = match self.schema_version {
            9 => 10,
            11 => 12,
            13 => 14,
            15 => 16,
            17 => 18,
            19 => 20,
            21 => 22,
            23 => 24,
            25 => 26,
            27 => 28,
            29 => 30,
            31 => 32,
            33 => 34,
            8 if self.compose_mounts.is_some() => 35,
            4 => 36,
            37 => 38,
            39 => 40,
            41 => 42,
            43 => 44,
            45 => 46,
            47 => 48,
            49 if self.compose_mounts.is_some() && self.compose_environment.is_some() => 50,
            51 => 52,
            53 => 54,
            55 => 56,
            57 => 58,
            59 => 60,
            61 => 62,
            _ => return None,
        };
        sources.validate(&self.format)?;
        self.schema_version = version;
        self.recorded_sources = Some(sources);
        self.encode()?;
        Some(self)
    }

    pub fn recorded_sources(&self) -> Option<&RecordedFormatSources> {
        self.recorded_sources.as_ref()
    }

    pub fn systemd_coverage(&self) -> Option<&[SystemdServiceCoverage]> {
        self.systemd.as_deref()
    }

    pub fn reference_count(&self) -> usize {
        self.gnupg_files()
            .map_or_else(|| self.references.len(), |files| files.selected_links())
    }

    pub fn systemd_names(&self) -> Option<&SystemdNames> {
        self.systemd_names.as_ref()
    }

    pub fn environment_files(&self) -> Option<&EnvironmentFiles> {
        self.environment_files.as_ref()
    }

    pub fn compose_secrets(&self) -> Option<&ComposeSecrets> {
        self.compose_secrets.as_ref()
    }

    pub fn compose_builds(&self) -> Option<&[ComposeBuild]> {
        self.compose_builds.as_deref()
    }

    pub fn compose_mounts(&self) -> Option<&ComposeMounts> {
        self.compose_mounts.as_ref()
    }

    pub fn compose_environment(&self) -> Option<&ComposeEnvironment> {
        self.compose_environment.as_ref()
    }

    pub fn compose_configs(&self) -> Option<&ComposeConfigs> {
        self.compose_configs.as_ref()
    }

    pub fn into_format(self) -> FormatSnapshot {
        self.format
    }

    pub fn graph(&self) -> Result<ValidatedGraph, GraphError> {
        let captured = timestamp(&self.format.observed_at)?
            .timestamp_nanos_opt()
            .filter(|&ns| ns >= 0)
            .ok_or(GraphError::InvalidEvidence)?;
        let mut graph = self.format.graph()?.graph().clone();
        if let Some(coverage) = &self.systemd {
            self.validate_systemd(coverage, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(compose) = self.compose_secrets() {
            self.validate_compose(compose, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.npm_registry_files() {
            self.validate_npm_registry_files(files, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.kubeconfig_files() {
            self.validate_kubeconfig_files(files, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.maven_server_files() {
            self.validate_maven_server_files(files, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.pip_tls_files() {
            self.validate_pip_tls_files(files, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.java_tls_files() {
            self.validate_java_tls_files(files, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.gradle_files() {
            self.validate_gradle_files(files, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(sources) = self.cargo_registry() {
            self.validate_cargo_registry(sources, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.apache_auth_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.postgres_tls_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.apache_tls_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.postgres_service_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.nginx_tls_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.google_external_account() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.git_credential_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.ansible_vault_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.openvpn_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.networkmanager_files() {
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            self.validate_reference_targets(files.targets().collect(), captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(files) = self.ssh_config_files() {
            self.validate_ssh_config_files(files, captured)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if let Some(profiles) = self.aws_profiles() {
            if !self.references.is_empty() {
                return Err(GraphError::InvalidEvidence);
            }
            profiles
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            profiles.apply_evidence(&mut graph, self.format.observed_at());
        }
        if let Some(files) = self.gnupg_files() {
            if !self.references.is_empty() {
                return Err(GraphError::InvalidEvidence);
            }
            files
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
            files.apply_evidence(&mut graph, self.format.observed_at());
        }
        if let Some(sources) = self.recorded_sources() {
            sources
                .validate(&self.format)
                .ok_or(GraphError::InvalidEvidence)?;
        }
        if !self.references.is_empty() {
            append_references(
                &mut graph,
                &self.references,
                captured,
                self.format.samples.len(),
                |position| {
                    (
                        format!("sample.{position:02}"),
                        format!("observation.format.{position:02}"),
                    )
                },
            )?;
            if self.systemd.is_some() {
                self.apply_systemd_evidence(&mut graph);
            }
            if let Some(compose) = self.compose_secrets() {
                self.apply_compose_evidence(compose, &mut graph)?;
            }
            if let Some(files) = self.npm_registry_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.kubeconfig_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.maven_server_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.pip_tls_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.java_tls_files() {
                let source = self.java_tls_source().ok_or(GraphError::InvalidEvidence)?;
                files.apply_evidence(&mut graph, source)?;
            }
            if let Some(files) = self.gradle_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(sources) = self.cargo_registry() {
                sources.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.apache_auth_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.apache_tls_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.nginx_tls_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.postgres_tls_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.postgres_service_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.google_external_account() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.git_credential_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.ansible_vault_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.openvpn_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.networkmanager_files() {
                files.apply_evidence(&mut graph)?;
            }
            if let Some(files) = self.ssh_config_files() {
                let format = self
                    .format
                    .samples
                    .first()
                    .ok_or(GraphError::InvalidEvidence)?
                    .format();
                files.apply_evidence(&mut graph, format)?;
            }
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic)
    }

    fn validate_compose(&self, compose: &ComposeSecrets, captured: i64) -> Option<()> {
        compose.validate(&self.format)?;
        let builds = self.compose_builds().unwrap_or_default();
        if self.compose_builds().is_some() && builds.len() != compose.services.len() {
            return None;
        }
        if let Some(mounts) = self.compose_mounts() {
            mounts.validate(&self.format, compose, builds)?;
        }
        let mut targets: BTreeSet<_> = compose.targets().collect();
        for (workload, occurrence) in compose_builds::targets(builds) {
            if !(1..self.format.samples.len()).contains(&usize::from(occurrence)) {
                return None;
            }
            targets.insert((workload, occurrence));
        }
        if let Some(files) = self.compose_environment() {
            files.validate(compose.services.len(), self.format.samples.len())?;
            targets.extend(files.targets());
        }
        if let Some(files) = self.compose_configs() {
            files.validate(compose.services.len(), self.format.samples.len())?;
            targets.extend(files.targets());
        }
        self.validate_reference_targets(targets, captured)
    }

    fn validate_reference_targets(
        &self,
        mut targets: BTreeSet<(u16, u16)>,
        captured: i64,
    ) -> Option<()> {
        (targets.len() == self.references.len()
            && self.references.iter().all(|reference| {
                reference.starts_at_capture(captured)
                    && targets.remove(&(reference.workload(), reference.occurrence()))
            }))
        .then_some(())
    }

    fn apply_compose_evidence(
        &self,
        compose: &ComposeSecrets,
        graph: &mut graph::Graph,
    ) -> Result<(), GraphError> {
        let manifest = graph
            .observations
            .iter()
            .find(|observation| observation.id == "observation.format.00")
            .cloned()
            .ok_or(GraphError::InvalidEvidence)?;
        let suffix = |workload, occurrence| format!("{workload}.{occurrence:05}");
        let mut rules: BTreeMap<_, _> = compose
            .bindings
            .iter()
            .map(|binding| {
                (
                    suffix(binding.workload, binding.occurrence),
                    (binding.usage.rule_id(), false),
                )
            })
            .collect();
        const RECIPE: &str = "synthetic.compose-dockerfile.v1";
        for (workload, occurrence) in
            compose_builds::targets(self.compose_builds().unwrap_or_default())
        {
            rules
                .entry(suffix(workload, occurrence))
                .and_modify(|(_, combined)| *combined = true)
                .or_insert((RECIPE, false));
        }
        let environment: BTreeMap<_, _> = self
            .compose_environment()
            .into_iter()
            .flat_map(|files| &files.bindings)
            .map(|binding| (suffix(binding.workload, binding.occurrence), binding.rule()))
            .collect();
        let mut combined_environment = BTreeSet::new();
        for (suffix, &rule) in &environment {
            rules
                .entry(suffix.clone())
                .and_modify(|_| {
                    combined_environment.insert(suffix.as_str());
                })
                .or_insert((rule, false));
        }
        let mut combined_configs = BTreeSet::new();
        for (workload, occurrence) in self
            .compose_configs()
            .into_iter()
            .flat_map(ComposeConfigs::targets)
        {
            let key = suffix(workload, occurrence);
            match rules.entry(key) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert((compose_configs::RULE, false));
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    combined_configs.insert(slot.key().clone());
                }
            }
        }
        let mounted: BTreeSet<_> = self
            .compose_mounts()
            .into_iter()
            .flat_map(|mounts| &mounts.bindings)
            .map(|binding| suffix(binding.workload, binding.occurrence))
            .collect();
        let mut additional = Vec::new();
        for observation in &mut graph.observations {
            let Some(suffix) = observation.id.strip_prefix("declaration.") else {
                continue;
            };
            let Some(&(rule, combined)) = rules.get(suffix) else {
                continue;
            };
            observation.method = Method::StaticReference;
            observation.rule_id = rule.into();
            if combined {
                let mut recipe = observation.clone();
                recipe.id = format!("compose-dockerfile.{suffix}");
                recipe.rule_id = RECIPE.into();
                additional.push(recipe);
            }
            if mounted.contains(suffix) {
                let mut mount = observation.clone();
                mount.id = format!("compose-secret-mount.{suffix}");
                mount.rule_id = compose_mounts::RULE.into();
                additional.push(mount);
            }
            if combined_environment.contains(suffix) {
                let mut file = observation.clone();
                file.id = format!("compose-environment-file.{suffix}");
                file.rule_id = environment
                    .get(suffix)
                    .ok_or(GraphError::InvalidEvidence)?
                    .to_string();
                additional.push(file);
            }
            if combined_configs.contains(suffix) {
                let mut file = observation.clone();
                file.id = format!("compose-config-file.{suffix}");
                file.rule_id = compose_configs::RULE.into();
                additional.push(file);
            }
        }
        graph.observations.extend(additional);
        let mut sources = BTreeSet::new();
        for reference in &mut graph.relationships {
            let Some(suffix) = reference.id.strip_prefix("reference.") else {
                continue;
            };
            let Some(&(_, combined)) = rules.get(suffix) else {
                continue;
            };
            let id = format!("observation.compose-source.{}", reference.from_id);
            if sources.insert(id.clone()) {
                let mut source = manifest.clone();
                source.id = id.clone();
                source.subject_id = reference.from_id.clone();
                source.rule_id = "synthetic.compose-manifest-source.v1".into();
                graph.observations.push(source);
            }
            reference.observation_ids.push(id);
            if combined {
                reference
                    .observation_ids
                    .push(format!("compose-dockerfile.{suffix}"));
            }
            if mounted.contains(suffix) {
                reference
                    .observation_ids
                    .push(format!("compose-secret-mount.{suffix}"));
            }
            if combined_environment.contains(suffix) {
                reference
                    .observation_ids
                    .push(format!("compose-environment-file.{suffix}"));
            }
            if combined_configs.contains(suffix) {
                reference
                    .observation_ids
                    .push(format!("compose-config-file.{suffix}"));
            }
        }
        Ok(())
    }

    fn apply_systemd_evidence(&self, graph: &mut graph::Graph) {
        let suffix = |workload, occurrence| format!("{workload}.{occurrence:05}");
        let named: BTreeSet<_> = self
            .systemd_names()
            .into_iter()
            .flat_map(|names| &names.bindings)
            .map(|pair| suffix(pair.workload, pair.occurrence))
            .collect();
        let environment: BTreeMap<_, _> = self
            .environment_files()
            .into_iter()
            .flat_map(|files| &files.bindings)
            .map(|pair| (suffix(pair.workload, pair.occurrence), pair))
            .collect();
        let mut additional = Vec::new();
        for observation in &mut graph.observations {
            let Some(suffix) = observation.id.strip_prefix("declaration.") else {
                continue;
            };
            observation.method = Method::StaticReference;
            observation.rule_id = if named.contains(suffix) {
                "synthetic.systemd-credential-name.v1"
            } else {
                "synthetic.systemd-credential-path.v1"
            }
            .into();
            if let Some(file) = environment.get(suffix) {
                if file.environment_only {
                    observation.rule_id = file.requirement.rule_id().into();
                } else {
                    let mut evidence = observation.clone();
                    evidence.id = format!("environment-file.{suffix}");
                    evidence.rule_id = file.requirement.rule_id().into();
                    additional.push(evidence);
                }
            }
        }
        graph.observations.extend(additional);
        for reference in &mut graph.relationships {
            let Some(suffix) = reference.id.strip_prefix("reference.") else {
                continue;
            };
            if let Some(file) = environment.get(suffix) {
                if !file.environment_only {
                    reference
                        .observation_ids
                        .push(format!("environment-file.{suffix}"));
                }
            } else if named.contains(suffix) {
                reference.confidence = Confidence::Inferred;
            }
        }
    }

    fn validate_systemd(&self, coverage: &[SystemdServiceCoverage], captured: i64) -> Option<()> {
        if !(1..=MAX_SYSTEMD_SERVICES).contains(&coverage.len())
            || coverage.len() > self.format.samples.len()
            || self.format.tree_coverage().is_some()
            || (0..self.format.samples.len()).any(|position| self.format.is_prefix(position))
            || self.format.samples[..coverage.len()]
                .iter()
                .any(|sample| sample.format() != Format::SystemdService)
        {
            return None;
        }
        let mut matched = vec![0; coverage.len()];
        let mut environment_matched = vec![0; coverage.len()];
        let contains_reference = |workload, occurrence| {
            self.references.iter().any(|reference| {
                reference.workload() == workload && reference.occurrence() == occurrence
            })
        };
        if let Some(files) = self.environment_files() {
            if files.services.len() != coverage.len()
                || files.bindings.len() > self.references.len()
                || files.bindings.windows(2).any(|p| p[0].key() == p[1].key())
                || files
                    .bindings
                    .iter()
                    .any(|pair| !contains_reference(pair.workload, pair.occurrence))
            {
                return None;
            }
        }
        if self
            .format
            .samples
            .iter()
            .enumerate()
            .any(|(position, sample)| {
                sample.format() == Format::SystemdEnvironmentFile
                    && self.environment_files().is_none_or(|files| {
                        files
                            .bindings
                            .iter()
                            .all(|pair| usize::from(pair.occurrence) != position)
                    })
            })
        {
            return None;
        }
        if let Some(names) = self.systemd_names() {
            if names.services.len() != coverage.len()
                || names.bindings.len() > self.references.len()
                || names.bindings.windows(2).any(|p| p[0] == p[1])
                || names.bindings.iter().any(|pair| {
                    !contains_reference(pair.workload, pair.occurrence)
                        || self
                            .environment_files()
                            .and_then(|files| files.binding((pair.workload, pair.occurrence)))
                            .is_some_and(|file| file.environment_only)
                })
            {
                return None;
            }
        }
        for reference in &self.references {
            let position = usize::from(reference.occurrence());
            if position < coverage.len() || !reference.starts_at_capture(captured) {
                return None;
            }
            let service = usize::from(reference.workload()) - 1;
            let file = self
                .environment_files()
                .and_then(|files| files.binding((reference.workload(), reference.occurrence())));
            if !file.is_some_and(|file| file.environment_only) {
                *matched.get_mut(service)? += 1;
            }
            if file.is_some() {
                *environment_matched.get_mut(service)? += 1;
            }
        }
        let label = FormatEvidence::CredentialValue(CredentialValueKind::Reference).label();
        for (position, (entry, links)) in coverage.iter().zip(matched).enumerate() {
            let names = self
                .systemd_names()
                .map(|names| names.services[position])
                .unwrap_or_default();
            let total = links
                + usize::from(entry.unmatched_absolute)
                + usize::from(entry.deferred)
                + usize::from(names.unmatched)
                + usize::from(names.ambiguous);
            let environment = self
                .environment_files()
                .map(|files| files.services[position])
                .unwrap_or_default();
            let environment_total = environment_matched[position]
                + usize::from(environment.unmatched_required)
                + usize::from(environment.unmatched_optional)
                + usize::from(environment.deferred);
            if total + environment_total > MAX_SYSTEMD_DIRECTIVES
                || (total > 0
                    && !self
                        .format
                        .sample_evidence(u8::try_from(position).ok()?)?
                        .observations
                        .contains(&label))
            {
                return None;
            }
        }
        Some(())
    }
}

pub trait Store {
    type Error;

    fn put_format_lineage(
        &mut self,
        run: &RunId,
        lineage: &FormatLineage,
    ) -> Result<(), Self::Error>;
    fn read_format_lineage(&mut self, run: &RunId) -> Result<Option<FormatLineage>, Self::Error>;
}
