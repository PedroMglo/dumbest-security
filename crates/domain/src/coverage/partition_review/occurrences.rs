use super::{Partition, Readiness, ReadinessCounts};
use crate::{
    file_objects::{UntrackedReason, VersionTracking},
    snapshot::{Profile, MAX_PROFILES},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const OCCURRENCE_PAGE_SIZE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReadinessClass {
    WithinReadLimit,
    AboveReadLimit,
    Untracked,
}

impl ReadinessClass {
    pub fn parse(label: &str) -> Option<Self> {
        match label {
            "within-read-limit" => Some(Self::WithinReadLimit),
            "above-read-limit" => Some(Self::AboveReadLimit),
            "untracked" => Some(Self::Untracked),
            _ => None,
        }
    }

    pub fn from_metadata(tracked: bool, within_read_limit: bool) -> Self {
        match (tracked, within_read_limit) {
            (false, _) => Self::Untracked,
            (true, false) => Self::AboveReadLimit,
            (true, true) => Self::WithinReadLimit,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedOccurrence {
    pub ordinal: u32,
    pub profile: Profile,
    pub readiness: ReadinessClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untracked_reason: Option<UntrackedReason>,
    #[serde(
        default,
        deserialize_with = "wire::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub hard_link_group: Option<HardLinkMembership>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardLinkMembership {
    pub first_ordinal: u32,
    pub observed_members: u32,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OccurrencePage {
    pub partition: usize,
    pub class_filter: Option<ReadinessClass>,
    pub after: Option<u32>,
    pub next_after: Option<u32>,
    pub matches_before: u32,
    pub matching_occurrences: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub version_reasons_recorded: bool,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<SavedOccurrence>,
}

impl OccurrencePage {
    pub(super) fn schema_version(&self) -> u8 {
        if self.items.iter().any(|item| item.hard_link_group.is_some()) {
            5
        } else if self.version_reasons_recorded {
            4
        } else {
            3
        }
    }

    pub(super) fn valid(&self, partition: &Partition, readiness: &Readiness) -> bool {
        let Partition::Saved { summary } = partition else {
            return false;
        };
        let Some(row) = readiness.at(self.partition) else {
            return false;
        };
        let counts = row.profile_counts.unwrap_or(row.counts);
        let expected = counts.matching(self.class_filter);
        let start = self.after.map_or(0, |after| u64::from(after) + 1);
        let inventory = summary.unique_candidates;
        if inventory > MAX_PROFILES as u64 || self.items.len() > OCCURRENCE_PAGE_SIZE {
            return false;
        }
        let Some(remaining) = expected.checked_sub(u64::from(self.matches_before)) else {
            return false;
        };
        let page_size = OCCURRENCE_PAGE_SIZE as u64;
        let next = if remaining > page_size {
            self.items.last().map(|item| item.ordinal)
        } else {
            None
        };
        let mut visible = ReadinessCounts::default();
        let mut visible_reasons = VersionTracking::default();
        for item in &self.items {
            visible.record(item.readiness);
            visible_reasons.record(item.untracked_reason);
        }
        let reasons_valid = if self.version_reasons_recorded {
            summary.version_tracking.as_ref().is_some_and(|tracking| {
                visible_reasons.tracked <= tracking.tracked
                    && visible_reasons.untracked.iter().all(|(reason, count)| {
                        tracking
                            .untracked
                            .get(reason)
                            .is_some_and(|total| count <= total)
                    })
                    && self.items.iter().all(|item| {
                        item.untracked_reason.is_some()
                            == (item.readiness == ReadinessClass::Untracked)
                    })
            })
        } else {
            visible_reasons.untracked.is_empty()
        };
        u64::from(self.matching_occurrences) == expected
            && reasons_valid
            && self.valid_hard_link_groups(
                inventory,
                summary
                    .version_tracking
                    .as_ref()
                    .and_then(|tracking| {
                        tracking.untracked.get(&UntrackedReason::MultipleHardLinks)
                    })
                    .copied()
                    .unwrap_or(0),
            )
            && self
                .after
                .is_none_or(|after| u64::from(after) < summary.unique_candidates)
            && u64::from(self.matches_before) <= start
            && remaining <= inventory.saturating_sub(start)
            && counts.includes(visible)
            && self.items.len() as u64 == remaining.min(page_size)
            && self.next_after == next
            && self
                .items
                .windows(2)
                .all(|pair| pair[0].ordinal < pair[1].ordinal)
            && self.items.iter().all(|item| {
                (start..inventory).contains(&u64::from(item.ordinal))
                    && item.profile.available_in(summary.profile_registry_version)
                    && readiness
                        .profile
                        .is_none_or(|profile| profile == item.profile)
                    && self
                        .class_filter
                        .is_none_or(|class| class == item.readiness)
            })
    }

    fn valid_hard_link_groups(&self, inventory: u64, hard_link_occurrences: u64) -> bool {
        let mut groups = BTreeMap::<u32, (u32, u32)>::new();
        for item in &self.items {
            let Some(group) = item.hard_link_group else {
                continue;
            };
            if item.untracked_reason != Some(UntrackedReason::MultipleHardLinks)
                || group.first_ordinal > item.ordinal
                || group.observed_members < 2
                || u64::from(group.first_ordinal) + u64::from(group.observed_members) > inventory
            {
                return false;
            }
            let (declared, seen) = groups
                .entry(group.first_ordinal)
                .or_insert((group.observed_members, 0));
            *seen += 1;
            if *declared != group.observed_members || *seen > *declared {
                return false;
            }
        }
        let all_links_visible = self
            .items
            .iter()
            .filter(|item| item.untracked_reason == Some(UntrackedReason::MultipleHardLinks))
            .count() as u64
            == hard_link_occurrences;
        groups
            .values()
            .map(|(declared, _)| u64::from(*declared))
            .sum::<u64>()
            <= hard_link_occurrences
            && (!all_links_visible || groups.values().all(|(declared, seen)| declared == seen))
            && self.items.iter().all(|item| {
                !groups.contains_key(&item.ordinal)
                    || item
                        .hard_link_group
                        .is_some_and(|group| group.first_ordinal == item.ordinal)
            })
    }
}
