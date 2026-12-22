//! Portable, path-free coverage for a partitioned metadata scan.
pub use super::ScanStop;
use super::{
    present_count, present_filename_profiles, symlink_profiles::Breakdown, valid_filename_profiles,
    Summary,
};
pub use crate::SkipReason;
use crate::{snapshot::Profile, wire, PROFILE_REGISTRY_VERSION, UNPROFILED_INVENTORY_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_BYTES: usize = 16 * 1024;
pub const MAX_PENDING_PATH_BYTES: usize = 8 * 1024 * 1024;
const MAX_VISITS: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    PartitionMetadataSummary,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeSummary {
    mode: Mode,
    schema_version: u32,
    pub profile_registry_version: u32,
    content_examined: bool,
    #[serde(deserialize_with = "wire::record")]
    pub listing: Listing,
    #[serde(deserialize_with = "wire::record")]
    pub partitions: Partitions,
    #[serde(
        default,
        deserialize_with = "wire::unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub partition_stops: BTreeMap<ScanStop, usize>,
    #[serde(deserialize_with = "wire::record")]
    pub totals: Totals,
    #[serde(
        default,
        deserialize_with = "wire::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub refinements: Option<Refinements>,
    #[serde(
        default,
        deserialize_with = "wire::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub symlink_profiles: Option<SymlinkProfiles>,
    #[serde(
        default,
        deserialize_with = "present_filename_profiles",
        skip_serializing_if = "Option::is_none"
    )]
    pub filename_profiles: Option<BTreeMap<Profile, u64>>,
    pub stopped_by: Option<ScanStop>,
    pub complete_within_requested_scope: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listing {
    pub visited: u64,
    #[serde(deserialize_with = "wire::unique_map")]
    pub skipped: BTreeMap<SkipReason, u64>,
    pub stopped_by: Option<ScanStop>,
    pub complete: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partitions {
    pub planned: usize,
    pub complete: usize,
    pub partial: usize,
    pub refused: usize,
    pub unvisited: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    pub visited: u64,
    pub regular_file_visits: u64,
    pub candidate_paths: u64,
    #[serde(
        default,
        deserialize_with = "present_count",
        skip_serializing_if = "Option::is_none"
    )]
    pub unprofiled_candidates: Option<u64>,
    #[serde(deserialize_with = "wire::unique_map")]
    pub skipped: BTreeMap<SkipReason, u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refinements {
    pub attempted: usize,
    pub replaced: usize,
    pub listing_visited: u64,
    #[serde(deserialize_with = "wire::unique_map")]
    pub skipped: BTreeMap<SkipReason, u64>,
    pub unavailable: bool,
    #[serde(
        default,
        deserialize_with = "wire::unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub rejected: BTreeMap<RefinementRejection, usize>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub peak_pending_path_bytes: usize,
}

fn is_zero(bytes: &usize) -> bool {
    *bytes == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefinementRejection {
    ListingUnavailable,
    ListingIncomplete,
    PendingPathByteLimit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymlinkProfiles {
    #[serde(deserialize_with = "wire::record")]
    pub listing: Breakdown,
    #[serde(
        default,
        deserialize_with = "wire::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub refinements: Option<Breakdown>,
    #[serde(deserialize_with = "wire::record")]
    pub scans: Breakdown,
}

impl TreeSummary {
    pub fn new(
        profile_registry_version: u32,
        listing: Listing,
        planned: usize,
        refine: bool,
    ) -> Self {
        Self {
            mode: Mode::PartitionMetadataSummary,
            schema_version: 1,
            profile_registry_version,
            content_examined: false,
            listing,
            partitions: Partitions {
                planned,
                ..Default::default()
            },
            partition_stops: BTreeMap::new(),
            totals: Totals {
                unprofiled_candidates: (profile_registry_version >= UNPROFILED_INVENTORY_VERSION)
                    .then_some(0),
                ..Default::default()
            },
            refinements: refine.then(Refinements::default),
            symlink_profiles: None,
            filename_profiles: None,
            stopped_by: None,
            complete_within_requested_scope: false,
        }
    }

    pub fn complete(&self) -> bool {
        self.complete_within_requested_scope
    }

    pub fn include_filename_profiles(&mut self) {
        self.schema_version = 2;
        self.filename_profiles.get_or_insert_with(BTreeMap::new);
    }

    pub fn record_partition(&mut self, summary: Summary, stop: Option<ScanStop>) {
        if summary.complete_within_requested_scope {
            self.partitions.complete += 1;
        } else {
            self.partitions.partial += 1;
        }
        if let Some(reason) = stop {
            *self.partition_stops.entry(reason).or_default() += 1;
        }
        self.totals.visited += summary.visited;
        self.totals.regular_file_visits += summary.regular_file_visits;
        self.totals.candidate_paths += summary.unique_candidates;
        if let (Some(totals), Some(counts)) =
            (&mut self.filename_profiles, summary.filename_profiles)
        {
            for (profile, count) in counts {
                *totals.entry(profile).or_default() += count;
            }
        }
        if let (Some(total), Some(current)) = (
            &mut self.totals.unprofiled_candidates,
            summary.unprofiled_candidates,
        ) {
            *total += current;
        }
        for (reason, count) in summary.skipped {
            *self.totals.skipped.entry(reason).or_default() += count;
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let wire::Object(report): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        report.valid().then_some(report)
    }

    pub fn valid(&self) -> bool {
        let p = &self.partitions;
        let phases = [p.complete, p.partial, p.refused, p.unvisited];
        let listing_limit = self.refinements.as_ref().map_or(0, |r| r.listing_visited);
        let limit = MAX_VISITS.saturating_sub(self.listing.visited);
        self.schema_version
            == if self.filename_profiles.is_some() {
                2
            } else {
                1
            }
            && !self.content_examined
            && (2..=PROFILE_REGISTRY_VERSION).contains(&self.profile_registry_version)
            && self.listing.valid()
            && listing_limit <= limit
            && p.planned as u64 <= self.listing.visited + listing_limit
            && phases.iter().all(|count| *count <= p.planned)
            && phases.iter().sum::<usize>() == p.planned
            && self.totals.valid(
                self.profile_registry_version,
                (p.complete + p.partial) as u64,
            )
            && self.valid_stops()
            && self.refinements.as_ref().is_none_or(|r| r.valid(p))
            && self
                .symlink_profiles
                .as_ref()
                .is_none_or(|links| self.valid_symlink_profiles(links))
            && self.filename_profiles.as_ref().is_none_or(|counts| {
                valid_filename_profiles(
                    counts,
                    self.profile_registry_version,
                    self.totals.candidate_paths,
                    self.totals.unprofiled_candidates.unwrap_or(0),
                )
            })
            && self.complete()
                == (self.listing.complete
                    && p.complete == p.planned
                    && self
                        .refinements
                        .as_ref()
                        .is_none_or(|r| r.skipped.is_empty()))
    }

    fn valid_stops(&self) -> bool {
        let p = &self.partitions;
        (self.stopped_by.is_some() == (p.unvisited > 0))
            && matches!(
                self.stopped_by,
                None | Some(ScanStop::Cancelled | ScanStop::Deadline)
            )
            && self
                .partition_stops
                .values()
                .all(|count| (1..=p.partial).contains(count))
            && self.partition_stops.values().sum::<usize>() <= p.partial
            && [
                ScanStop::Cancelled,
                ScanStop::ScopeChanged,
                ScanStop::EntryLimit,
            ]
            .into_iter()
            .all(|group| {
                let stops = self
                    .partition_stops
                    .iter()
                    .filter(|(reason, _)| reason.skip_reason() == group.skip_reason())
                    .map(|(_, count)| *count as u64)
                    .sum::<u64>();
                stops <= group.skip_count(&self.totals.skipped)
            })
    }

    fn valid_symlink_profiles(&self, links: &SymlinkProfiles) -> bool {
        let registry = self.profile_registry_version;
        links
            .listing
            .valid(registry, symlinks(&self.listing.skipped))
            && links.scans.valid(registry, symlinks(&self.totals.skipped))
            && match (&links.refinements, &self.refinements) {
                (Some(links), Some(refinements)) => {
                    links.valid(registry, symlinks(&refinements.skipped))
                }
                (None, None) => true,
                _ => false,
            }
    }
}

impl Listing {
    fn valid(&self) -> bool {
        self.visited <= MAX_VISITS
            && symlinks(&self.skipped) <= self.visited
            && self.complete == self.skipped.is_empty()
            && self
                .stopped_by
                .is_none_or(|stop| stop.skip_count(&self.skipped) > 0)
            && self
                .skipped
                .values()
                .all(|count| (1..=2 * MAX_VISITS).contains(count))
    }
}

impl Totals {
    fn valid(&self, registry: u32, scanned: u64) -> bool {
        let cap = scanned * MAX_VISITS;
        self.visited <= cap
            && self.regular_file_visits <= self.visited
            && self.candidate_paths <= self.regular_file_visits
            && self.unprofiled_candidates.is_some() == (registry >= UNPROFILED_INVENTORY_VERSION)
            && self.unprofiled_candidates.unwrap_or(0) <= self.candidate_paths
            && symlinks(&self.skipped) <= self.visited - self.regular_file_visits
            && self.skipped.values().all(|count| (1..=cap).contains(count))
    }
}

impl Refinements {
    fn valid(&self, partitions: &Partitions) -> bool {
        self.replaced <= self.attempted
            && self.attempted as u64 <= MAX_VISITS
            && self.attempted - self.replaced <= partitions.partial
            && self.peak_pending_path_bytes <= MAX_PENDING_PATH_BYTES
            && (self.replaced > 0 || (self.peak_pending_path_bytes == 0 && self.skipped.is_empty()))
            && self
                .skipped
                .values()
                .all(|count| (1..=self.listing_visited).contains(count))
            && (self.rejected.is_empty()
                || (self
                    .rejected
                    .values()
                    .all(|count| (1..=partitions.partial).contains(count))
                    && self.rejected.values().sum::<usize>() == self.attempted - self.replaced))
    }
}

fn symlinks(skips: &BTreeMap<SkipReason, u64>) -> u64 {
    skips.get(&SkipReason::Symlink).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const FIXTURE: &[u8] = include_bytes!("../../../../fixtures/partition-summary-v1.json");

    #[test]
    fn decodes_current_and_earlier_partition_receipts() {
        let report = TreeSummary::decode(FIXTURE).unwrap();
        assert_eq!(report.partitions.planned, 5);
        assert_eq!(report.partitions.unvisited, 1);
        assert_eq!(report.partition_stops[&ScanStop::EntryLimit], 1);
        assert_eq!(
            TreeSummary::decode(&serde_json::to_vec(&report).unwrap()),
            Some(report)
        );

        let mut earlier: Value = serde_json::from_slice(FIXTURE).unwrap();
        earlier.as_object_mut().unwrap().remove("partition_stops");
        let refinements = earlier["refinements"].as_object_mut().unwrap();
        refinements.remove("peak_pending_path_bytes");
        refinements.remove("rejected");
        assert!(TreeSummary::decode(&serde_json::to_vec(&earlier).unwrap()).is_some());
    }

    #[test]
    fn scope_stops_accept_specific_metadata_reasons_and_legacy_counts() {
        let fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
        for reason in [
            "access_denied",
            "path_missing",
            "changed_during_scan",
            "inaccessible_or_changed",
        ] {
            let mut value = fixture.clone();
            value["listing"]["stopped_by"] = json!("scope_changed");
            value["listing"]["skipped"][reason] = json!(1);
            value["partition_stops"] = json!({"scope_changed":1});
            value["totals"]["skipped"][reason] = json!(1);
            assert!(TreeSummary::decode(&serde_json::to_vec(&value).unwrap()).is_some());
            value["totals"]["skipped"]
                .as_object_mut()
                .unwrap()
                .remove(reason);
            assert!(TreeSummary::decode(&serde_json::to_vec(&value).unwrap()).is_none());
        }
    }

    #[test]
    fn rejects_open_fields_and_inconsistent_partition_counts() {
        let source: Value = serde_json::from_slice(FIXTURE).unwrap();
        for (path, value) in [
            ("/mode", json!("scan_partitions")),
            ("/content_examined", json!(true)),
            ("/schema_version", json!(2)),
            ("/profile_registry_version", json!(2)),
            ("/complete_within_requested_scope", json!(true)),
            ("/stopped_by", Value::Null),
            ("/listing", json!([10, {}, null, true])),
            ("/partitions/planned", json!(usize::MAX)),
            ("/partitions/refused", json!(2)),
            ("/totals/regular_file_visits", json!(13)),
            ("/totals/unprofiled_candidates", json!(8)),
            (
                "/refinements/peak_pending_path_bytes",
                json!(MAX_PENDING_PATH_BYTES + 1),
            ),
            ("/refinements/rejected/pending_path_byte_limit", json!(2)),
            ("/partition_stops/entry_limit", json!(2)),
            ("/symlink_profiles/listing/unmatched_visits", json!(1)),
            (
                "/symlink_profiles/scans/profiles/0/profile",
                json!("unprofiled-file"),
            ),
            (
                "/symlink_profiles/scans/profiles/0/profile",
                json!("synthetic-name"),
            ),
        ] {
            let mut mutated = source.clone();
            *mutated.pointer_mut(path).unwrap() = value;
            assert!(
                TreeSummary::decode(&serde_json::to_vec(&mutated).unwrap()).is_none(),
                "{path}"
            );
        }
        let mut inconsistent_stops = source.clone();
        inconsistent_stops["partitions"]["partial"] = json!(2);
        inconsistent_stops["partitions"]["complete"] = json!(1);
        inconsistent_stops["partition_stops"]["candidate_limit"] = json!(1);
        assert!(TreeSummary::decode(&serde_json::to_vec(&inconsistent_stops).unwrap()).is_none());
        let mut extra = source;
        extra["symlink_profiles"]["scans"]["profiles"][0]["path"] = json!("SYNTHETIC-CANARY");
        assert!(TreeSummary::decode(&serde_json::to_vec(&extra).unwrap()).is_none());
        let duplicate = std::str::from_utf8(FIXTURE).unwrap().replace(
            r#""entry_limit": 1"#,
            r#""entry_limit": 1, "entry_limit": 1"#,
        );
        assert!(TreeSummary::decode(duplicate.as_bytes()).is_none());
        let mut oversized = FIXTURE.to_vec();
        oversized.resize(MAX_BYTES + 1, b' ');
        assert!(TreeSummary::decode(&oversized).is_none());
    }
}
