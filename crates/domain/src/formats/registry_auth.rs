//! Redacted facts about exact selectors inside a local registry configuration.
use super::{CredentialValueKind, CredentialValueKinds, Format};
use crate::wire;
use serde::{Deserialize, Serialize};

pub const MAX_REPORTED_REGISTRIES: usize = 12;
const MAX_SELECTORS_PER_MAP: u16 = 128;
pub(super) const MAX_REGISTRY_DETAIL_BYTES: usize = 1400;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryAuthDetails {
    pub registry_count: u16,
    pub auth_entries: u16,
    pub registry_helpers: u16,
    pub default_helper: bool,
    #[serde(deserialize_with = "wire::records")]
    pub entries: Vec<RegistryEntry>,
}

/// One redacted selector. Array positions are scoped to this observation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryEntry {
    pub auth_entry: bool,
    pub auth: CredentialValueKinds,
    pub password: CredentialValueKinds,
    pub identity_token: CredentialValueKinds,
    pub registry_token: CredentialValueKinds,
    pub helper: bool,
}

impl RegistryEntry {
    pub fn fields(self) -> [(&'static str, CredentialValueKinds); 4] {
        [
            ("Encoded auth", self.auth),
            ("Password", self.password),
            ("Identity token", self.identity_token),
            ("Registry token", self.registry_token),
        ]
    }

    fn valid(self, sample_kinds: CredentialValueKinds) -> bool {
        (self.auth_entry || self.helper)
            && self.fields().into_iter().all(|(_, kinds)| {
                (self.auth_entry || kinds.is_empty())
                    && kinds.iter().count() <= 1
                    && kinds
                        .iter()
                        .all(|kind| sample_kinds.iter().any(|sample| sample == kind))
            })
            && !self
                .auth
                .iter()
                .any(|kind| kind == CredentialValueKind::Reference)
    }
}

impl RegistryAuthDetails {
    pub(super) fn valid(&self, format: Format, sample_kinds: CredentialValueKinds) -> bool {
        if self.auth_entries > MAX_SELECTORS_PER_MAP
            || self.registry_helpers > MAX_SELECTORS_PER_MAP
            || usize::from(self.registry_count).min(MAX_REPORTED_REGISTRIES) != self.entries.len()
            || (self.registry_count == 0 && !self.default_helper)
            || self.entries.iter().any(|entry| !entry.valid(sample_kinds))
            || ((self.default_helper || self.registry_helpers > 0)
                && !sample_kinds
                    .iter()
                    .any(|kind| kind == CredentialValueKind::Reference))
        {
            return false;
        }
        let omitted = self.registry_count - self.entries.len() as u16;
        let shown_auth = self.entries.iter().filter(|entry| entry.auth_entry).count() as u16;
        let shown_helpers = self.entries.iter().filter(|entry| entry.helper).count() as u16;
        let (Some(hidden_auth), Some(hidden_helpers)) = (
            self.auth_entries.checked_sub(shown_auth),
            self.registry_helpers.checked_sub(shown_helpers),
        ) else {
            return false;
        };
        hidden_auth <= omitted
            && hidden_helpers <= omitted
            && hidden_auth + hidden_helpers >= omitted
            && match format {
                Format::RegistryAuthJson => true,
                Format::DockerCfgJson => {
                    !self.default_helper
                        && self.registry_helpers == 0
                        && (omitted > 0 || self.entries.iter().any(|entry| !entry.auth.is_empty()))
                }
                _ => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::{
        occurrence_review::transfer::Observation, FormatSnapshot, SampleEvidence,
    };

    #[test]
    fn recorded_registry_details_fit_sample_budget_and_validate_roles() {
        let literal = CredentialValueKind::Literal.into();
        let entry = RegistryEntry {
            auth_entry: true,
            auth: literal,
            password: literal,
            identity_token: literal,
            registry_token: literal,
            helper: true,
        };
        let mut kinds = literal;
        kinds |= CredentialValueKind::Reference.into();
        let details = RegistryAuthDetails {
            registry_count: 128,
            auth_entries: 128,
            registry_helpers: 128,
            default_helper: true,
            entries: vec![entry; MAX_REPORTED_REGISTRIES],
        };
        assert!(serde_json::to_vec(&details).unwrap().len() <= MAX_REGISTRY_DETAIL_BYTES);
        let hint = FormatSnapshot::with_credential_values(
            "2099-06-05T00:00:00Z",
            vec![(Format::RegistryAuthJson, kinds)],
            None,
        )
        .unwrap()
        .with_registry_auth(details)
        .unwrap();
        assert!(FormatSnapshot::decode_stored(&hint.encode().unwrap()).is_some());
        let sample = hint.sample_evidence(0).unwrap();
        let stored = Observation {
            ordinal: 0,
            source_sequence: 1,
            sample: sample.clone(),
        };
        assert!(stored.sample_bytes().is_some());
        let mut invalid = serde_json::to_value(sample).unwrap();
        invalid["registry_auth"]["entries"][0]["auth"] = serde_json::json!(2);
        assert!(serde_json::from_value::<SampleEvidence>(invalid).is_err());
        let mut invalid = serde_json::to_value(hint).unwrap();
        invalid["registry_auth"]["registry_helpers"] = serde_json::json!(0);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }
}
