//! Aggregate filename routing for symbolic links omitted by a metadata walk.
use super::Summary;
use crate::{snapshot::Profile, wire, SkipReason};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileVisits {
    pub profile: Profile,
    pub visits: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Breakdown {
    #[serde(deserialize_with = "wire::records")]
    pub profiles: Vec<ProfileVisits>,
    pub unmatched_visits: u64,
}

impl Breakdown {
    pub fn new(total: u64, profiles: Vec<ProfileVisits>) -> Option<Self> {
        let unmatched_visits = unmatched(total, &profiles)?;
        Some(Self {
            profiles,
            unmatched_visits,
        })
    }

    pub(super) fn valid(&self, registry: u32, total: u64) -> bool {
        valid_visits(registry, total, &self.profiles, self.unmatched_visits)
    }
}

fn unmatched(total: u64, profiles: &[ProfileVisits]) -> Option<u64> {
    profiles
        .iter()
        .try_fold(total, |remaining, row| remaining.checked_sub(row.visits))
}

fn valid_visits(
    registry: u32,
    total: u64,
    profiles: &[ProfileVisits],
    unmatched_visits: u64,
) -> bool {
    profiles.iter().all(|row| {
        row.visits > 0
            && row.profile != Profile::UnprofiledFile
            && row.profile.available_in(registry)
    }) && profiles
        .windows(2)
        .all(|rows| rows[0].profile.label() < rows[1].profile.label())
        && unmatched(total, profiles) == Some(unmatched_visits)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    pub summary: Summary,
    #[serde(deserialize_with = "wire::records")]
    pub profiles: Vec<ProfileVisits>,
    pub unmatched_visits: u64,
}

impl Report {
    pub fn new(summary: Summary, profiles: Vec<ProfileVisits>) -> Option<Self> {
        let total = summary
            .skipped
            .get(&SkipReason::Symlink)
            .copied()
            .unwrap_or(0);
        let unmatched_visits = unmatched(total, &profiles)?;
        let report = Self {
            schema_version: 1,
            summary,
            profiles,
            unmatched_visits,
        };
        report.valid().then_some(report)
    }

    pub fn symlink_visits(&self) -> u64 {
        self.summary
            .skipped
            .get(&SkipReason::Symlink)
            .copied()
            .unwrap_or(0)
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.summary.valid()
            && self.symlink_visits() <= self.summary.visited - self.summary.regular_file_visits
            && valid_visits(
                self.summary.profile_registry_version,
                self.symlink_visits(),
                &self.profiles,
                self.unmatched_visits,
            )
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let wire::Object(report): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        report.valid().then_some(report)
    }
}
