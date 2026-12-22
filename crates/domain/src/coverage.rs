//! Portable aggregate coverage with closed registry labels and counts.
pub mod location_comparison;
pub mod partition_review;
pub mod partition_summary;
pub mod symlink_profiles;

use crate::{
    file_objects::VersionTracking, snapshot::Profile, ScanReport, SkipReason,
    UNPROFILED_INVENTORY_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_PLAN_PARTITIONS: usize = 512;
pub const MAX_PLAN_STREAM_PAGES: usize = 4096;
pub const MAX_PLAN_STREAM_PARTITIONS: usize = 99_999;
pub const MAX_SCAN_PATH_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PLAN_BYTES: usize = 2 * MAX_SCAN_PATH_BYTES + 1024 * 1024;
pub const MAX_PLAN_STREAM_BYTES: usize = 2 * MAX_PLAN_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanPage {
    pub index: usize,
    pub pages: usize,
    pub first_partition: usize,
    pub total_partitions: usize,
    pub profile_registry_version: u32,
    pub complete_directory_listing: bool,
}

impl PlanPage {
    pub(crate) fn valid(self, rows: usize) -> bool {
        let Some(offset) = self.first_partition.checked_sub(1) else {
            return false;
        };
        let Some(end) = offset.checked_add(rows) else {
            return false;
        };
        if !(1..=self.pages).contains(&self.index)
            || self.pages > MAX_PLAN_STREAM_PAGES
            || self.total_partitions > MAX_PLAN_STREAM_PARTITIONS
            || rows > MAX_PLAN_PARTITIONS
            || end > self.total_partitions
            || (rows == 0 && self.total_partitions != 0)
            || !(1..=crate::PROFILE_REGISTRY_VERSION).contains(&self.profile_registry_version)
        {
            return false;
        }
        let earlier_pages = self.index - 1;
        let later_pages = self.pages - self.index;
        (earlier_pages..=earlier_pages * MAX_PLAN_PARTITIONS).contains(&offset)
            && (later_pages..=later_pages * MAX_PLAN_PARTITIONS)
                .contains(&(self.total_partitions - end))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStop {
    Cancelled,
    Deadline,
    EntryLimit,
    CandidateLimit,
    LogicalByteLimit,
    PathLengthLimit,
    PathByteLimit,
    SummaryIndexLimit,
    AnchorByteLimit,
    PartitionLimit,
    ScopeChanged,
}

impl ScanStop {
    pub fn skip_reason(self) -> SkipReason {
        match self {
            Self::Cancelled => SkipReason::Cancelled,
            Self::ScopeChanged => SkipReason::InaccessibleOrChanged,
            Self::Deadline
            | Self::EntryLimit
            | Self::CandidateLimit
            | Self::LogicalByteLimit
            | Self::PathLengthLimit
            | Self::PathByteLimit
            | Self::SummaryIndexLimit
            | Self::AnchorByteLimit
            | Self::PartitionLimit => SkipReason::BudgetExhausted,
        }
    }

    pub(crate) fn skip_count(self, skips: &BTreeMap<SkipReason, u64>) -> u64 {
        if self == Self::ScopeChanged {
            skips
                .iter()
                .filter(|(reason, _)| reason.is_metadata_gap())
                .map(|(_, count)| *count)
                .fold(0, u64::saturating_add)
        } else {
            skips.get(&self.skip_reason()).copied().unwrap_or(0)
        }
    }

    pub(crate) fn valid_for_scan(self, skips: &BTreeMap<SkipReason, u64>) -> bool {
        self != Self::PartitionLimit && self.skip_count(skips) > 0
    }
}

pub(crate) fn present_scan_stop<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ScanStop>, D::Error> {
    ScanStop::deserialize(d).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanScope {
    Tree,
    Shallow,
    Files,
}

impl ScanScope {
    pub fn recursive(self) -> bool {
        self == Self::Tree
    }
}

impl From<bool> for ScanScope {
    fn from(recursive: bool) -> Self {
        if recursive {
            Self::Tree
        } else {
            Self::Shallow
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    MetadataSummary,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    mode: Mode,
    schema_version: u32,
    pub profile_registry_version: u32,
    pub visited: u64,
    pub regular_file_visits: u64,
    pub unmatched_regular_file_visits: u64,
    pub unique_candidates: u64,
    #[serde(
        default,
        deserialize_with = "present_count",
        skip_serializing_if = "Option::is_none"
    )]
    pub unprofiled_candidates: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present_filename_profiles",
        skip_serializing_if = "Option::is_none"
    )]
    pub filename_profiles: Option<BTreeMap<Profile, u64>>,
    #[serde(deserialize_with = "crate::wire::unique_map")]
    pub skipped: BTreeMap<SkipReason, u64>,
    #[serde(
        default,
        deserialize_with = "present_scan_stop",
        skip_serializing_if = "Option::is_none"
    )]
    pub stopped_by: Option<ScanStop>,
    #[serde(
        default,
        deserialize_with = "crate::wire::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub version_tracking: Option<VersionTracking>,
    pub complete_within_requested_scope: bool,
    content_examined: bool,
}
fn present_count<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(d).map(Some)
}

fn present_filename_profiles<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<BTreeMap<Profile, u64>>, D::Error> {
    crate::wire::unique_map(d).map(Some)
}

fn valid_filename_profiles(
    counts: &BTreeMap<Profile, u64>,
    registry: u32,
    candidates: u64,
    unprofiled: u64,
) -> bool {
    counts.get(&Profile::UnprofiledFile).copied().unwrap_or(0) == unprofiled
        && counts
            .iter()
            .try_fold(candidates, |remaining, (&profile, &count)| {
                if count == 0 || !profile.available_in(registry) {
                    return None;
                }
                remaining.checked_sub(count)
            })
            == Some(0)
}

impl Summary {
    pub fn from_scan(r: &ScanReport) -> Option<Self> {
        if !r.structurally_valid() {
            return None;
        }
        Self::with_counts(r, r.candidates.len() as u64, r.unprofiled_candidates())
    }

    /// Build coverage from a metadata walk that did not materialize candidate rows.
    pub fn from_counted_scan(r: &ScanReport, candidates: u64, unprofiled: u64) -> Option<Self> {
        if !r.candidates.is_empty() || r.schema_version != 2 {
            return None;
        }
        Self::with_counts(r, candidates, unprofiled)
    }

    fn with_counts(r: &ScanReport, candidates: u64, unprofiled: u64) -> Option<Self> {
        let includes_unprofiled = r.profile_registry_version >= UNPROFILED_INVENTORY_VERSION;
        if !includes_unprofiled && unprofiled != 0 {
            return None;
        }
        let summary = Self {
            mode: Mode::MetadataSummary,
            schema_version: if includes_unprofiled { 2 } else { 1 },
            profile_registry_version: r.profile_registry_version,
            visited: r.visited,
            regular_file_visits: r.regular_file_visits,
            unmatched_regular_file_visits: r.unmatched_regular_file_visits,
            unique_candidates: candidates,
            unprofiled_candidates: includes_unprofiled.then_some(unprofiled),
            filename_profiles: None,
            skipped: r.skipped.clone(),
            stopped_by: r.stopped_by,
            version_tracking: r.version_tracking.clone(),
            complete_within_requested_scope: r.complete_within_requested_scope,
            content_examined: false,
        };
        summary.valid().then_some(summary)
    }

    pub fn with_filename_profiles(mut self, counts: BTreeMap<Profile, u64>) -> Option<Self> {
        self.schema_version = 3;
        self.filename_profiles = Some(counts);
        self.valid().then_some(self)
    }

    pub fn valid(&self) -> bool {
        let includes_unprofiled = self.profile_registry_version >= UNPROFILED_INVENTORY_VERSION;
        let unprofiled = self.unprofiled_candidates.unwrap_or(0);
        let version = match &self.filename_profiles {
            Some(_) => 3,
            None if includes_unprofiled => 2,
            None => 1,
        };
        self.schema_version == version
            && self.unprofiled_candidates.is_some() == includes_unprofiled
            && !self.content_examined
            && (1..=crate::PROFILE_REGISTRY_VERSION).contains(&self.profile_registry_version)
            && self.visited <= 1_000_000
            && self.regular_file_visits <= self.visited
            && self.unmatched_regular_file_visits <= self.regular_file_visits
            && unprofiled <= self.unmatched_regular_file_visits
            && unprofiled <= self.unique_candidates
            && self.unique_candidates - unprofiled
                <= self.regular_file_visits - self.unmatched_regular_file_visits
            && self.complete_within_requested_scope == self.skipped.is_empty()
            && self.skipped.values().all(|n| (1..=1_000_000).contains(n))
            && self
                .stopped_by
                .is_none_or(|stop| stop.valid_for_scan(&self.skipped))
            && self
                .version_tracking
                .as_ref()
                .is_none_or(|tracking| tracking.valid(self.unique_candidates))
            && self.filename_profiles.as_ref().is_none_or(|counts| {
                valid_filename_profiles(
                    counts,
                    self.profile_registry_version,
                    self.unique_candidates,
                    unprofiled,
                )
            })
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 4096 {
            return None;
        }
        let record: Self = serde_json::from_slice(bytes).ok()?;
        record.valid().then_some(record)
    }
}

/// Read-only port common to the local history and the isolated broker.
pub trait CoverageReader {
    type Error;
    fn coverage(&mut self, run: &crate::RunId) -> Result<Option<Summary>, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_repeated_reasons() {
        let mut report = ScanReport::default();
        report.skip(SkipReason::Symlink);
        let record = serde_json::to_string(&Summary::from_scan(&report).unwrap()).unwrap();
        assert!(Summary::decode(record.as_bytes()).is_some());
        let invalid = record.replace(r#""symlink":1"#, r#""symlink":1,"symlink":2"#);
        assert!(Summary::decode(invalid.as_bytes()).is_none());
    }
    #[test]
    fn rejects_extra_fields_and_inconsistent_counts() {
        let mut v =
            serde_json::to_value(Summary::from_scan(&ScanReport::default()).unwrap()).unwrap();
        for (name, value) in [
            ("path", serde_json::json!("SYNTHETIC-CANARY")),
            ("regular_file_visits", serde_json::json!(1)),
            ("content_examined", serde_json::json!(true)),
            ("schema_version", serde_json::json!(1)),
        ] {
            let original = v.clone();
            v[name] = value;
            assert!(Summary::decode(&serde_json::to_vec(&v).unwrap()).is_none());
            v = original;
        }
    }

    #[test]
    fn scan_stop_requires_a_matching_skip() {
        let mut report = ScanReport {
            stopped_by: Some(ScanStop::EntryLimit),
            ..ScanReport::default()
        };
        assert!(Summary::from_scan(&report).is_none());
        report.skip(SkipReason::BudgetExhausted);
        let summary = Summary::from_scan(&report).unwrap();
        let mut value = serde_json::to_value(&summary).unwrap();
        assert_eq!(
            Summary::decode(&serde_json::to_vec(&value).unwrap()),
            Some(summary)
        );
        for invalid in [
            serde_json::json!("cancelled"),
            serde_json::json!("partition_limit"),
            serde_json::Value::Null,
        ] {
            value["stopped_by"] = invalid;
            assert!(Summary::decode(&serde_json::to_vec(&value).unwrap()).is_none());
        }
        value.as_object_mut().unwrap().remove("stopped_by");
        let earlier = Summary::decode(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(earlier.stopped_by.is_none());
        assert_eq!(earlier.skipped, report.skipped);
    }

    #[test]
    fn version_tracking_counts_must_match_retained_candidates() {
        let report = ScanReport {
            version_tracking: Some(VersionTracking::default()),
            ..ScanReport::default()
        };
        let summary = Summary::from_scan(&report).unwrap();
        let mut wire = serde_json::to_value(&summary).unwrap();
        assert_eq!(
            Summary::decode(&serde_json::to_vec(&wire).unwrap()),
            Some(summary)
        );
        for value in [
            serde_json::json!({"tracked":1,"untracked":{}}),
            serde_json::json!({"tracked":0,"untracked":{"multiple_hard_links":0}}),
            serde_json::json!({"tracked":0,"untracked":{"location":0}}),
            serde_json::Value::Null,
        ] {
            wire["version_tracking"] = value;
            assert!(Summary::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
        }
    }
}
