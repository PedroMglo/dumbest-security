//! Join recorded Compose file references to the original capture's workload declarations.
use super::{
    compose_builds::{self, ComposeBuild},
    compose_configs::ComposeConfigs,
    compose_environment::ComposeEnvironment,
    compose_mounts::ComposeMounts,
    compose_secrets::{ComposeSecretUse, ComposeSecrets},
    environment_files::EnvironmentFileRequirement,
    file_workloads::{self, Role, Selection},
    FormatLineage,
};
use crate::{file_objects::history::Capture, scan_lineage::reference_page::ReferenceSummary};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::COMPOSE }>;

#[derive(Serialize)]
pub struct Setting {
    pub service: u16,
    pub role: &'static str,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub matched_references: usize,
    pub compose_secrets: &'a ComposeSecrets,
    pub compose_builds: Option<&'a [ComposeBuild]>,
    pub compose_mounts: Option<&'a ComposeMounts>,
    pub compose_environment: Option<&'a ComposeEnvironment>,
    pub compose_configs: Option<&'a ComposeConfigs>,
    pub files: Vec<file_workloads::FileReview<'a, Setting>>,
    pub declaration_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let lineage = self.lineage();
        let (dates, files) = self.file_report(|role| {
            Some(Setting {
                service: role.entry,
                role: role.name,
            })
        })?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            matched_references: lineage.reference_count(),
            compose_secrets: lineage.compose_secrets()?,
            compose_builds: lineage.compose_builds(),
            compose_mounts: lineage.compose_mounts(),
            compose_environment: lineage.compose_environment(),
            compose_configs: lineage.compose_configs(),
            files,
            declaration_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}

pub(super) fn selection(lineage: &FormatLineage) -> Option<Selection> {
    let mut files = Selection::from([(0, Vec::new())]);
    let mut add = |sample, service, role| {
        files.entry(sample).or_default().push(Role {
            entry: service,
            name: role,
        });
    };
    for binding in &lineage.compose_secrets()?.bindings {
        if matches!(
            binding.usage,
            ComposeSecretUse::Service | ComposeSecretUse::ServiceAndBuild
        ) {
            add(binding.occurrence, binding.workload, "service_secret");
        }
        if binding.usage.includes_build() {
            add(binding.occurrence, binding.workload, "build_secret");
        }
    }
    for (service, sample) in compose_builds::targets(lineage.compose_builds().unwrap_or_default()) {
        add(sample, service, "dockerfile");
    }
    if let Some(mounts) = lineage.compose_mounts() {
        for binding in &mounts.bindings {
            add(
                binding.occurrence,
                binding.workload,
                "dockerfile_secret_mount",
            );
        }
    }
    if let Some(environment) = lineage.compose_environment() {
        for binding in &environment.bindings {
            let role = match binding.requirement {
                EnvironmentFileRequirement::Required => "required_environment_file",
                EnvironmentFileRequirement::Optional => "optional_environment_file",
            };
            add(binding.occurrence, binding.workload, role);
        }
    }
    if let Some(configs) = lineage.compose_configs() {
        for (service, sample) in configs.targets() {
            add(sample, service, "config_file");
        }
    }
    Some(files)
}
