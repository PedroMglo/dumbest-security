//! Metadata coverage for one page of an authenticated saved plan.
mod occurrences;
pub mod readiness_summary;

pub use super::PlanPage;
use super::{ScanStop, Summary};
pub use crate::SkipReason;
use crate::{
    snapshot::Profile,
    wire::{self, Object},
};
pub use occurrences::{
    HardLinkMembership, OccurrencePage, ReadinessClass, SavedOccurrence, OCCURRENCE_PAGE_SIZE,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_BYTES: usize = 512 * 1024;
const MAX_LISTING_SKIPS: u64 = 2_000_000;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Partition {
    Missing {},
    ScopeConflict {},
    Saved {
        #[serde(deserialize_with = "wire::record")]
        summary: Summary,
    },
}

impl Partition {
    pub fn complete(&self) -> bool {
        matches!(self, Self::Saved { summary } if summary.complete_within_requested_scope)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessCounts {
    pub within_read_limit: u32,
    pub above_read_limit: u32,
    pub untracked: u32,
}

impl ReadinessCounts {
    pub fn total(self) -> u64 {
        u64::from(self.within_read_limit)
            + u64::from(self.above_read_limit)
            + u64::from(self.untracked)
    }

    pub fn matching(self, class: Option<ReadinessClass>) -> u64 {
        match class {
            None => self.total(),
            Some(ReadinessClass::WithinReadLimit) => self.within_read_limit.into(),
            Some(ReadinessClass::AboveReadLimit) => self.above_read_limit.into(),
            Some(ReadinessClass::Untracked) => self.untracked.into(),
        }
    }

    fn record(&mut self, class: ReadinessClass) {
        match class {
            ReadinessClass::WithinReadLimit => self.within_read_limit += 1,
            ReadinessClass::AboveReadLimit => self.above_read_limit += 1,
            ReadinessClass::Untracked => self.untracked += 1,
        }
    }

    fn includes(self, selected: Self) -> bool {
        selected.within_read_limit <= self.within_read_limit
            && selected.above_read_limit <= self.above_read_limit
            && selected.untracked <= self.untracked
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            within_read_limit: self
                .within_read_limit
                .checked_add(other.within_read_limit)?,
            above_read_limit: self.above_read_limit.checked_add(other.above_read_limit)?,
            untracked: self.untracked.checked_add(other.untracked)?,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionReadiness {
    pub partition: usize,
    #[serde(deserialize_with = "wire::record")]
    pub counts: ReadinessCounts,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "wire::optional_record"
    )]
    pub profile_counts: Option<ReadinessCounts>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Readiness {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    #[serde(deserialize_with = "wire::records")]
    pub rows: Vec<PartitionReadiness>,
}

impl Readiness {
    pub fn at(&self, partition: usize) -> Option<&PartitionReadiness> {
        let index = self
            .rows
            .binary_search_by_key(&partition, |row| row.partition)
            .ok()?;
        self.rows.get(index)
    }

    fn valid(&self, page: &PlanPage, partitions: &[Partition]) -> bool {
        if self
            .profile
            .is_some_and(|profile| !profile.available_in(page.profile_registry_version))
        {
            return false;
        }
        let mut rows = self.rows.iter();
        for (index, partition) in partitions.iter().enumerate() {
            let Partition::Saved { summary } = partition else {
                continue;
            };
            let Some(row) = rows.next() else {
                return false;
            };
            if row.partition != page.first_partition + index
                || row.counts.total() != summary.unique_candidates
                || summary.version_tracking.as_ref().is_some_and(|tracking| {
                    tracking.tracked != row.counts.total() - u64::from(row.counts.untracked)
                })
                || row.profile_counts.is_some() != self.profile.is_some()
                || row
                    .profile_counts
                    .is_some_and(|counts| !row.counts.includes(counts))
            {
                return false;
            }
        }
        rows.next().is_none()
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    pub page: PlanPage,
    pub scans_through: i64,
    #[serde(deserialize_with = "wire::unique_map")]
    pub listing_skips: BTreeMap<SkipReason, u64>,
    pub listing_stopped_by: Option<ScanStop>,
    #[serde(deserialize_with = "wire::records")]
    pub partitions: Vec<Partition>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "wire::optional_record"
    )]
    readiness: Option<Readiness>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "wire::optional_record"
    )]
    occurrences: Option<OccurrencePage>,
}

impl Snapshot {
    pub fn new(
        page: PlanPage,
        scans_through: i64,
        listing_skips: BTreeMap<SkipReason, u64>,
        listing_stopped_by: Option<ScanStop>,
        partitions: Vec<Partition>,
    ) -> Option<Self> {
        let report = Self {
            schema_version: 1,
            page,
            scans_through,
            listing_skips,
            listing_stopped_by,
            partitions,
            readiness: None,
            occurrences: None,
        };
        report.valid().then_some(report)
    }

    pub fn complete(&self) -> bool {
        self.page.complete_directory_listing && self.partitions.iter().all(Partition::complete)
    }

    pub fn with_readiness(mut self, readiness: Readiness) -> Option<Self> {
        self.schema_version = 2;
        self.readiness = Some(readiness);
        self.valid().then_some(self)
    }

    pub fn readiness(&self) -> Option<&Readiness> {
        self.readiness.as_ref()
    }

    pub fn with_occurrences(mut self, occurrences: OccurrencePage) -> Option<Self> {
        self.schema_version = occurrences.schema_version();
        self.occurrences = Some(occurrences);
        self.valid().then_some(self)
    }

    pub fn occurrences(&self) -> Option<&OccurrencePage> {
        self.occurrences.as_ref()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(report): Object<Self> = serde_json::from_slice(bytes).ok()?;
        report.valid().then_some(report)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn valid_version(&self) -> bool {
        matches!(
            (self.schema_version, &self.readiness, &self.occurrences),
            (1, None, None) | (2, Some(_), None)
        ) || matches!(
            (self.schema_version, &self.readiness, &self.occurrences),
            (3..=5, Some(_), Some(occurrences)) if occurrences.schema_version() == self.schema_version
        )
    }

    fn valid(&self) -> bool {
        self.valid_version()
            && self.page.valid(self.partitions.len())
            && self.scans_through >= 0
            && self.page.complete_directory_listing
                == (self.listing_skips.is_empty() && self.listing_stopped_by.is_none())
            && self
                .listing_skips
                .values()
                .all(|count| (1..=MAX_LISTING_SKIPS).contains(count))
            && self.partitions.iter().all(|partition| match partition {
                Partition::Saved { summary } => {
                    self.scans_through > 0
                        && summary.valid()
                        && summary.profile_registry_version == self.page.profile_registry_version
                }
                Partition::Missing {} | Partition::ScopeConflict {} => true,
            })
            && self
                .readiness
                .as_ref()
                .is_none_or(|readiness| readiness.valid(&self.page, &self.partitions))
            && self.occurrences.as_ref().is_none_or(|occurrences| {
                occurrences
                    .partition
                    .checked_sub(self.page.first_partition)
                    .and_then(|index| self.partitions.get(index))
                    .zip(self.readiness.as_ref())
                    .is_some_and(|(partition, readiness)| occurrences.valid(partition, readiness))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScanReport;
    use serde_json::{json, Value};

    #[test]
    fn validates_metadata_review_page_and_rejects_unscoped_fields() {
        let mut report = ScanReport::default();
        report.skip(SkipReason::AccessDenied);
        let page = Snapshot::new(
            PlanPage {
                index: 2,
                pages: 2,
                first_partition: 4,
                total_partitions: 6,
                profile_registry_version: report.profile_registry_version,
                complete_directory_listing: false,
            },
            7,
            BTreeMap::from([(SkipReason::Symlink, 1)]),
            None,
            vec![
                Partition::Saved {
                    summary: Summary::from_scan(&report).unwrap(),
                },
                Partition::ScopeConflict {},
                Partition::Missing {},
            ],
        )
        .unwrap();
        let bytes = page.encode().unwrap();
        assert!(!page.complete());
        assert_eq!(Snapshot::decode(&bytes), Some(page));
        let original: Value = serde_json::from_slice(&bytes).unwrap();
        for (field, invalid) in [
            ("/scans_through", json!(0)),
            ("/page/index", json!(1)),
            ("/page/total_partitions", json!(5)),
            ("/page/profile_registry_version", json!(4)),
            ("/page/complete_directory_listing", json!(true)),
            ("/listing_skips/symlink", json!(0)),
            (
                "/partitions/0/summary/skipped/access_denied",
                json!(1_000_001),
            ),
            (
                "/partitions/0/summary/complete_within_requested_scope",
                json!(true),
            ),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(field).unwrap() = invalid;
            assert!(
                Snapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none(),
                "{field}"
            );
        }
        let mut changed = original;
        changed["partitions"][1]["path_hex"] = json!("CANARY");
        assert!(Snapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none());
    }
}
