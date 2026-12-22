use super::{compose_builds::ComposeBuild, compose_secrets::ComposeSecrets};
use crate::{
    formats::{CredentialValueKind, Format, FormatEvidence, FormatSnapshot},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_MOUNTS_PER_SERVICE: usize = 256;
pub(super) const RULE: &str = "synthetic.compose-dockerfile-secret-mount.v1";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeMountCoverage {
    pub assessed: bool,
    pub undeclared: u16,
    pub unavailable_source: u16,
    pub deferred: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeMountBinding {
    pub workload: u16,
    pub occurrence: u16,
    pub mounts: u16,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeMounts {
    #[serde(deserialize_with = "wire::records")]
    pub services: Vec<ComposeMountCoverage>,
    #[serde(deserialize_with = "wire::records")]
    pub bindings: Vec<ComposeMountBinding>,
}

impl ComposeMounts {
    pub(super) fn validate(
        &self,
        format: &FormatSnapshot,
        secrets: &ComposeSecrets,
        builds: &[ComposeBuild],
    ) -> Option<()> {
        if self.services.len() != builds.len() || self.bindings.len() > secrets.bindings.len() {
            return None;
        }
        let mut available: BTreeSet<_> = secrets
            .bindings
            .iter()
            .filter(|binding| binding.usage.includes_build())
            .map(|binding| (binding.workload, binding.occurrence))
            .collect();
        let mut matched = vec![0; builds.len()];
        for binding in &self.bindings {
            let service = usize::from(binding.workload.checked_sub(1)?);
            if binding.mounts == 0 || !available.remove(&(binding.workload, binding.occurrence)) {
                return None;
            }
            *matched.get_mut(service)? += usize::from(binding.mounts);
        }
        let reference = FormatEvidence::CredentialValue(CredentialValueKind::Reference).label();
        for ((entry, matched), build) in self.services.iter().zip(matched).zip(builds) {
            let total = matched
                + usize::from(entry.undeclared)
                + usize::from(entry.unavailable_source)
                + usize::from(entry.deferred);
            if !entry.assessed {
                if total != 0 {
                    return None;
                }
                continue;
            }
            let ComposeBuild::Selected { occurrence } = *build else {
                return None;
            };
            if format.samples.get(usize::from(occurrence))?.format() != Format::Dockerfile
                || total > MAX_MOUNTS_PER_SERVICE
                || (total > 0
                    && !format
                        .sample_evidence(occurrence as u8)?
                        .observations
                        .contains(&reference))
            {
                return None;
            }
        }
        Some(())
    }
}
