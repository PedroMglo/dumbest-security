use super::{compose_secrets::ComposeUnresolved, MAX_REFERENCES};
use crate::wire;
use serde::{Deserialize, Serialize};

pub(super) const RULE: &str = "synthetic.compose-config-file.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigBinding {
    pub workload: u16,
    pub occurrence: u16,
}

impl ConfigBinding {
    pub(super) fn key(self) -> (u16, u16) {
        (self.workload, self.occurrence)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeConfigs {
    #[serde(deserialize_with = "wire::records")]
    pub services: Vec<ComposeUnresolved>,
    #[serde(deserialize_with = "wire::records")]
    pub bindings: Vec<ConfigBinding>,
}

impl ComposeConfigs {
    pub(super) fn validate(&self, services: usize, samples: usize) -> Option<()> {
        (self.services.len() == services
            && self.bindings.len() + self.services.iter().map(|row| row.total()).sum::<usize>()
                <= MAX_REFERENCES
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
