//! Redacted positions within one Terraform state in one file observation.
use super::{CredentialValueKind, CredentialValueKinds, MAX_TERRAFORM_STATE_BYTES};
use crate::wire;
use serde::{Deserialize, Serialize};

pub const MAX_REPORTED_RESOURCES: usize = 32;
pub(super) const MAX_RESOURCE_DETAIL_BYTES: usize = 1400;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerraformResources {
    pub resource_count: u32,
    pub marked_count: u32,
    pub empty_count: u32,
    pub literal_count: u32,
    pub unclassified_count: u32,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<TerraformResource>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerraformResource {
    pub position: u32,
    pub kinds: CredentialValueKinds,
}

impl TerraformResources {
    pub fn from_resources(resources: Vec<CredentialValueKinds>) -> Option<Self> {
        if resources.len() > MAX_TERRAFORM_STATE_BYTES {
            return None;
        }
        let mut result = Self {
            resource_count: resources.len() as u32,
            ..Self::default()
        };
        for (position, kinds) in resources.into_iter().enumerate() {
            if kinds.is_empty() {
                continue;
            }
            result.marked_count += 1;
            for kind in kinds.iter() {
                match kind {
                    CredentialValueKind::Empty => result.empty_count += 1,
                    CredentialValueKind::Literal => result.literal_count += 1,
                    CredentialValueKind::Unclassified => result.unclassified_count += 1,
                    CredentialValueKind::Reference => return None,
                }
            }
            if result.items.len() < MAX_REPORTED_RESOURCES {
                result.items.push(TerraformResource {
                    position: position as u32,
                    kinds,
                });
            }
        }
        Some(result)
    }

    pub fn count(&self, kind: CredentialValueKind) -> u32 {
        match kind {
            CredentialValueKind::Empty => self.empty_count,
            CredentialValueKind::Literal => self.literal_count,
            CredentialValueKind::Unclassified => self.unclassified_count,
            CredentialValueKind::Reference => 0,
        }
    }

    pub(super) fn valid(&self, sample_kinds: CredentialValueKinds) -> bool {
        if self.resource_count as usize > MAX_TERRAFORM_STATE_BYTES
            || self.marked_count > self.resource_count
            || self.items.len() != (self.marked_count as usize).min(MAX_REPORTED_RESOURCES)
            || self
                .items
                .windows(2)
                .any(|pair| pair[0].position >= pair[1].position)
            || self.items.iter().any(|entry| {
                entry.position >= self.resource_count
                    || entry.kinds.is_empty()
                    || entry
                        .kinds
                        .iter()
                        .any(|kind| kind == CredentialValueKind::Reference)
            })
        {
            return false;
        }
        let omitted = self.marked_count - self.items.len() as u32;
        if self
            .items
            .last()
            .is_some_and(|last| self.resource_count - last.position - 1 < omitted)
        {
            return false;
        }
        let counts = [
            CredentialValueKind::Empty,
            CredentialValueKind::Literal,
            CredentialValueKind::Unclassified,
        ];
        let recorded_slots = self
            .items
            .iter()
            .map(|item| item.kinds.iter().count() as u32)
            .sum::<u32>();
        counts.into_iter().all(|kind| {
            let reported = self
                .items
                .iter()
                .filter(|item| item.kinds.iter().any(|value| value == kind))
                .count() as u32;
            let count = self.count(kind);
            (reported..=reported + omitted).contains(&count)
                && (count == 0 || sample_kinds.iter().any(|value| value == kind))
        }) && self.empty_count + self.literal_count + self.unclassified_count
            >= recorded_slots + omitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        file_objects::history::{Capture, Position},
        formats::{
            occurrence_review::{
                transfer::Observation as Transfer, Coverage, Entry, Observation, Page, Window,
                PAGE_SIZE,
            },
            CredentialPatterns, Format, FormatSnapshot,
        },
        snapshot::Profile,
    };

    #[test]
    fn bounded_detail_replays_a_full_page_and_rejects_wrong_positions() {
        let at = "2099-06-05T00:00:00Z";
        let mut kinds: CredentialValueKinds = CredentialValueKind::Empty.into();
        kinds |= CredentialValueKind::Literal.into();
        kinds |= CredentialValueKind::Unclassified.into();
        let mut resources = TerraformResources::from_resources(vec![kinds; 40]).unwrap();
        resources.resource_count = 1_000_000;
        for item in &mut resources.items {
            item.position += 999_960;
        }
        let mut all_kinds = kinds;
        all_kinds |= CredentialValueKind::Reference.into();
        let snapshot = FormatSnapshot::with_credential_values(
            at,
            vec![(Format::TerraformStateJson, all_kinds)],
            None,
        )
        .unwrap()
        .with_credential_patterns(vec![CredentialPatterns::try_from(15).unwrap()])
        .unwrap()
        .with_extended_state_read()
        .unwrap()
        .with_terraform_resources(resources.clone())
        .unwrap();
        let sample = snapshot.sample_evidence(0).unwrap();
        assert_eq!(sample.terraform_resources.as_ref(), Some(&resources));
        Transfer {
            ordinal: 0,
            source_sequence: 1,
            sample: sample.clone(),
        }
        .sample_bytes()
        .unwrap();
        let entries = (0..PAGE_SIZE as u32)
            .map(|ordinal| Entry {
                position: Position {
                    ordinal,
                    profile: Profile::UnprofiledFile,
                },
                observation: Observation::Observed {
                    sequence: i64::from(ordinal) + 1,
                    sample: sample.clone(),
                },
            })
            .collect();
        let page = Page::new(
            Capture {
                sequence: 1,
                completed_at: at.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: PAGE_SIZE as u32,
            },
            Coverage {
                observed: PAGE_SIZE as u32,
                ..Coverage::default()
            },
            Window {
                through: PAGE_SIZE as i64,
                ..Window::default()
            },
            entries,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&page).unwrap();
        assert_eq!(Page::decode(&bytes), Some(page));

        let mut wrong = serde_json::to_value(snapshot).unwrap();
        wrong["terraform_resources"]["items"][1]["position"] =
            wrong["terraform_resources"]["items"][0]["position"].clone();
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&wrong).unwrap()).is_none());
    }
}
