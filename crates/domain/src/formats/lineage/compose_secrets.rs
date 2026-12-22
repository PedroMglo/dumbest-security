use super::{Format, FormatEvidence, FormatSnapshot, MAX_REFERENCES};
use crate::{formats::CredentialValueKind, wire};
use serde::{Deserialize, Serialize};

pub const MAX_COMPOSE_SERVICES: usize = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeUnresolved {
    pub missing_definition: u16,
    pub unselected_file: u16,
    pub deferred: u16,
}

impl ComposeUnresolved {
    pub(super) fn total(self) -> usize {
        usize::from(self.missing_definition)
            + usize::from(self.unselected_file)
            + usize::from(self.deferred)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeServiceCoverage {
    pub service: ComposeUnresolved,
    pub build: ComposeUnresolved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComposeSecretUse {
    Service,
    Build,
    ServiceAndBuild,
}

impl ComposeSecretUse {
    pub(super) fn includes_build(self) -> bool {
        matches!(self, Self::Build | Self::ServiceAndBuild)
    }

    pub(super) fn rule_id(self) -> &'static str {
        match self {
            Self::Service => "synthetic.compose-service-secret-file.v1",
            Self::Build => "synthetic.compose-build-secret-file.v1",
            Self::ServiceAndBuild => "synthetic.compose-service-and-build-secret-file.v1",
        }
    }

    fn count(self) -> usize {
        match self {
            Self::Service | Self::Build => 1,
            Self::ServiceAndBuild => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeSecretBinding {
    pub workload: u16,
    pub occurrence: u16,
    pub usage: ComposeSecretUse,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeSecrets {
    #[serde(deserialize_with = "wire::records")]
    pub services: Vec<ComposeServiceCoverage>,
    #[serde(deserialize_with = "wire::records")]
    pub bindings: Vec<ComposeSecretBinding>,
}

impl ComposeSecrets {
    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if !(1..=MAX_COMPOSE_SERVICES).contains(&self.services.len())
            || format.samples.first()?.format() != Format::ComposeManifest
            || format.tree_coverage().is_some()
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
            || self.bindings.windows(2).any(|pair| {
                (pair[0].workload, pair[0].occurrence) == (pair[1].workload, pair[1].occurrence)
            })
        {
            return None;
        }
        let mut total: usize = self
            .services
            .iter()
            .map(|service| service.service.total() + service.build.total())
            .sum();
        for binding in &self.bindings {
            if !(1..=self.services.len()).contains(&usize::from(binding.workload))
                || !(1..format.samples.len()).contains(&usize::from(binding.occurrence))
            {
                return None;
            }
            total += binding.usage.count();
        }
        let label = FormatEvidence::CredentialValue(CredentialValueKind::Reference).label();
        (total <= MAX_REFERENCES
            && (self.bindings.is_empty()
                || format.sample_evidence(0)?.observations.contains(&label)))
        .then_some(())
    }

    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.bindings
            .iter()
            .map(|binding| (binding.workload, binding.occurrence))
    }
}
