use super::environment_files::{EnvironmentFileCoverage, EnvironmentFileRequirement};
use crate::{scan_lineage::MAX_REFERENCES, wire};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentBinding {
    pub workload: u16,
    pub occurrence: u16,
    pub requirement: EnvironmentFileRequirement,
}

impl EnvironmentBinding {
    pub(super) fn key(self) -> (u16, u16) {
        (self.workload, self.occurrence)
    }

    pub(super) fn rule(self) -> &'static str {
        match self.requirement {
            EnvironmentFileRequirement::Required => {
                "synthetic.compose-required-environment-file.v1"
            }
            EnvironmentFileRequirement::Optional => {
                "synthetic.compose-optional-environment-file.v1"
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeEnvironment {
    #[serde(deserialize_with = "wire::records")]
    pub services: Vec<EnvironmentFileCoverage>,
    #[serde(deserialize_with = "wire::records")]
    pub bindings: Vec<EnvironmentBinding>,
}

impl ComposeEnvironment {
    pub(super) fn validate(&self, services: usize, samples: usize) -> Option<()> {
        let unresolved: usize = self
            .services
            .iter()
            .map(|row| {
                usize::from(row.unmatched_required)
                    + usize::from(row.unmatched_optional)
                    + usize::from(row.deferred)
            })
            .sum();
        (self.services.len() == services
            && self.bindings.len() + unresolved <= MAX_REFERENCES
            && self
                .bindings
                .windows(2)
                .all(|pair| pair[0].key() < pair[1].key())
            && self.bindings.iter().all(|binding| {
                (1..=services).contains(&usize::from(binding.workload))
                    && (1..samples).contains(&usize::from(binding.occurrence))
            }))
        .then_some(())
    }

    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.bindings.iter().map(|binding| binding.key())
    }
}
