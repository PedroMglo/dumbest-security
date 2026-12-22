use crate::wire;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentFileCoverage {
    pub unmatched_required: u16,
    pub unmatched_optional: u16,
    pub deferred: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentFileRequirement {
    Required,
    Optional,
}

impl EnvironmentFileRequirement {
    pub(super) fn rule_id(self) -> &'static str {
        match self {
            Self::Required => "synthetic.systemd-required-environment-file.v1",
            Self::Optional => "synthetic.systemd-optional-environment-file.v1",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentFileBinding {
    pub workload: u16,
    pub occurrence: u16,
    pub requirement: EnvironmentFileRequirement,
    pub environment_only: bool,
}

impl EnvironmentFileBinding {
    pub(super) fn key(self) -> (u16, u16) {
        (self.workload, self.occurrence)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentFiles {
    #[serde(deserialize_with = "wire::records")]
    pub services: Vec<EnvironmentFileCoverage>,
    #[serde(deserialize_with = "wire::records")]
    pub bindings: Vec<EnvironmentFileBinding>,
}

impl EnvironmentFiles {
    pub(super) fn binding(&self, key: (u16, u16)) -> Option<&EnvironmentFileBinding> {
        let index = self
            .bindings
            .binary_search_by_key(&key, |binding| binding.key())
            .ok()?;
        self.bindings.get(index)
    }
}
