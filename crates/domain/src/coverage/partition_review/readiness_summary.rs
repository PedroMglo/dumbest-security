//! Aggregate readiness across all pages of one saved plan at one scan cutoff.
use super::{Partition, ReadinessCounts, Snapshot, MAX_LISTING_SKIPS};
use crate::{
    coverage::{ScanStop, MAX_PLAN_PARTITIONS, MAX_PLAN_STREAM_PAGES, MAX_PLAN_STREAM_PARTITIONS},
    snapshot::{Profile, MAX_PROFILES},
    wire::{self, Object},
    SkipReason, PROFILE_REGISTRY_VERSION,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

const MAX_LEGACY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BYTES: usize = 12 * 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProfileReadiness(
    #[serde(deserialize_with = "read_profile_entries")] BTreeMap<Profile, ReadinessCounts>,
);

fn read_profile_entries<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<Profile, ReadinessCounts>, D::Error> {
    let rows = wire::unique_map::<D, Profile, Object<ReadinessCounts>>(deserializer)?;
    Ok(rows
        .into_iter()
        .map(|(profile, Object(counts))| (profile, counts))
        .collect())
}

impl ProfileReadiness {
    pub fn entries(&self) -> impl Iterator<Item = (Profile, ReadinessCounts)> + '_ {
        self.0.iter().map(|(&profile, &counts)| (profile, counts))
    }

    pub fn counts(&self, profile: Profile) -> ReadinessCounts {
        self.0.get(&profile).copied().unwrap_or_default()
    }

    pub fn add(&mut self, profile: Profile, counts: ReadinessCounts) -> Option<()> {
        if counts.total() != 0 {
            let current = self.0.entry(profile).or_default();
            *current = current.checked_add(counts)?;
        }
        Some(())
    }

    pub fn merge(&mut self, other: &Self) -> Option<()> {
        for (profile, counts) in other.entries() {
            self.add(profile, counts)?;
        }
        Some(())
    }

    pub fn totals(&self) -> Option<ReadinessCounts> {
        self.0
            .values()
            .copied()
            .try_fold(ReadinessCounts::default(), ReadinessCounts::checked_add)
    }

    fn valid(&self, registry: u32, totals: ReadinessCounts) -> bool {
        self.entries()
            .all(|(profile, counts)| profile.available_in(registry) && counts.total() > 0)
            && self.totals() == Some(totals)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionCounts {
    pub complete: u32,
    pub partial: u32,
    pub missing: u32,
    pub conflicts: u32,
}

impl PartitionCounts {
    pub fn total(self) -> u64 {
        u64::from(self.complete)
            + u64::from(self.partial)
            + u64::from(self.missing)
            + u64::from(self.conflicts)
    }

    fn saved(self) -> u64 {
        u64::from(self.complete) + u64::from(self.partial)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    #[serde(deserialize_with = "wire::record")]
    pub partitions: PartitionCounts,
    #[serde(deserialize_with = "wire::record")]
    pub readiness: ReadinessCounts,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "wire::optional_record"
    )]
    pub profile_readiness: Option<ReadinessCounts>,
}

impl Totals {
    fn add(&mut self, other: Self) -> Option<()> {
        let partitions = &mut self.partitions;
        // The size of each page and of the full plan is bounded before aggregation.
        partitions.complete += other.partitions.complete;
        partitions.partial += other.partitions.partial;
        partitions.missing += other.partitions.missing;
        partitions.conflicts += other.partitions.conflicts;
        self.readiness = self.readiness.checked_add(other.readiness)?;
        self.profile_readiness = match (self.profile_readiness, other.profile_readiness) {
            (Some(current), Some(counts)) => Some(current.checked_add(counts)?),
            (None, None) => None,
            _ => return None,
        };
        Some(())
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub first_partition: u32,
    #[serde(deserialize_with = "wire::record")]
    pub totals: Totals,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "wire::optional_record"
    )]
    pub profiles: Option<ProfileReadiness>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    schema_version: u8,
    pub scans_through: i64,
    pub profile_registry_version: u32,
    pub complete_directory_listing: bool,
    #[serde(deserialize_with = "wire::unique_map")]
    pub listing_skips: BTreeMap<SkipReason, u64>,
    pub listing_stopped_by: Option<ScanStop>,
    pub profile: Option<Profile>,
    #[serde(deserialize_with = "wire::record")]
    pub totals: Totals,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "wire::optional_record"
    )]
    pub profiles: Option<ProfileReadiness>,
    #[serde(deserialize_with = "wire::records")]
    pub pages: Vec<Page>,
}

impl Summary {
    pub fn from_pages(pages: impl IntoIterator<Item = Option<Snapshot>>) -> Option<Self> {
        Self::from_profile_pages(pages.into_iter().map(|page| Some((page?, None))))
    }

    pub fn from_profile_pages(
        pages: impl IntoIterator<Item = Option<(Snapshot, Option<ProfileReadiness>)>>,
    ) -> Option<Self> {
        let mut pages = pages.into_iter().peekable();
        let (first, profiles) = pages.peek()?.as_ref()?;
        let plan = first.page;
        let empty_totals = Totals {
            profile_readiness: first
                .readiness()?
                .profile
                .map(|_| ReadinessCounts::default()),
            ..Totals::default()
        };
        let mut summary = Self {
            schema_version: if profiles.is_some() { 2 } else { 1 },
            scans_through: first.scans_through,
            profile_registry_version: plan.profile_registry_version,
            complete_directory_listing: plan.complete_directory_listing,
            listing_skips: first.listing_skips.clone(),
            listing_stopped_by: first.listing_stopped_by,
            profile: first.readiness()?.profile,
            totals: empty_totals,
            profiles: profiles.as_ref().map(|_| ProfileReadiness::default()),
            pages: Vec::new(),
        };
        for (index, snapshot) in pages.enumerate() {
            let (snapshot, profiles) = snapshot?;
            if !snapshot.valid()
                || snapshot.occurrences().is_some()
                || snapshot.page.index != index + 1
                || snapshot.page.pages != plan.pages
                || snapshot.page.total_partitions != plan.total_partitions
                || snapshot.page.profile_registry_version != summary.profile_registry_version
                || snapshot.page.complete_directory_listing != summary.complete_directory_listing
                || snapshot.scans_through != summary.scans_through
                || snapshot.listing_skips != summary.listing_skips
                || snapshot.listing_stopped_by != summary.listing_stopped_by
                || snapshot.readiness()?.profile != summary.profile
            {
                return None;
            }
            let mut totals = empty_totals;
            for partition in &snapshot.partitions {
                match partition {
                    Partition::Missing {} => totals.partitions.missing += 1,
                    Partition::ScopeConflict {} => totals.partitions.conflicts += 1,
                    Partition::Saved { .. } if partition.complete() => {
                        totals.partitions.complete += 1;
                    }
                    Partition::Saved { .. } => totals.partitions.partial += 1,
                }
            }
            for row in &snapshot.readiness()?.rows {
                totals.readiness = totals.readiness.checked_add(row.counts)?;
                if let Some((current, counts)) =
                    totals.profile_readiness.as_mut().zip(row.profile_counts)
                {
                    *current = current.checked_add(counts)?;
                }
            }
            summary.totals.add(totals)?;
            match (&mut summary.profiles, &profiles) {
                (Some(aggregate), Some(profiles)) => aggregate.merge(profiles)?,
                (None, None) => {}
                _ => return None,
            }
            summary.pages.push(Page {
                first_partition: snapshot.page.first_partition as u32,
                totals,
                profiles,
            });
        }
        (summary.pages.len() == plan.pages
            && summary.totals.partitions.total() == plan.total_partitions as u64
            && summary.valid())
        .then_some(summary)
    }

    pub fn complete(&self) -> bool {
        self.complete_directory_listing
            && self.totals.partitions.total() == u64::from(self.totals.partitions.complete)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(summary): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (bytes.len() <= summary.max_bytes() && summary.valid()).then_some(summary)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= self.max_bytes()).then_some(bytes)
    }

    fn max_bytes(&self) -> usize {
        if self.schema_version == 2 {
            MAX_BYTES
        } else {
            MAX_LEGACY_BYTES
        }
    }

    fn valid(&self) -> bool {
        (1..=MAX_PLAN_STREAM_PAGES).contains(&self.pages.len())
            && matches!(
                (self.schema_version, &self.profiles, self.profile),
                (1, None, _) | (2, Some(_), None)
            )
            && self.scans_through >= 0
            && (1..=PROFILE_REGISTRY_VERSION).contains(&self.profile_registry_version)
            && self
                .profile
                .is_none_or(|profile| profile.available_in(self.profile_registry_version))
            && self.complete_directory_listing
                == (self.listing_skips.is_empty() && self.listing_stopped_by.is_none())
            && self
                .listing_skips
                .values()
                .all(|count| (1..=MAX_LISTING_SKIPS).contains(count))
            && self.valid_pages()
    }

    fn valid_pages(&self) -> bool {
        let mut totals = Totals {
            profile_readiness: self.profile.map(|_| ReadinessCounts::default()),
            ..Totals::default()
        };
        let mut profiles = self.profiles.as_ref().map(|_| ProfileReadiness::default());
        for page in &self.pages {
            let count = page.totals.partitions.total();
            let saved = page.totals.partitions.saved();
            if (count == 0 && self.pages.len() != 1)
                || count > MAX_PLAN_PARTITIONS as u64
                || u64::from(page.first_partition) != totals.partitions.total() + 1
                || (self.scans_through == 0 && saved != 0)
                || page.totals.readiness.total() > saved * MAX_PROFILES as u64
                || page
                    .totals
                    .profile_readiness
                    .is_some_and(|profile| !page.totals.readiness.includes(profile))
                || totals.add(page.totals).is_none()
            {
                return false;
            }
            match (&mut profiles, &page.profiles) {
                (Some(aggregate), Some(profile_counts))
                    if profile_counts
                        .valid(self.profile_registry_version, page.totals.readiness) =>
                {
                    if aggregate.merge(profile_counts).is_none() {
                        return false;
                    }
                }
                (None, None) => {}
                _ => return false,
            }
        }
        totals == self.totals
            && profiles == self.profiles
            && totals.partitions.total() <= MAX_PLAN_STREAM_PARTITIONS as u64
    }
}
