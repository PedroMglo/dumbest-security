//! Bounded queue of coverage gaps and occurrences requiring review.
use crate::{
    coverage::Summary,
    location_review::ReviewEvidence,
    snapshot::{Profile, MAX_PROFILES},
    wire,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, num::NonZeroU32};

pub const PAGE_SIZE: usize = 100;
pub const MAX_CAPTURES_PER_PAGE: usize = 16;
pub const MAX_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cutoffs {
    pub scans: i64,
    pub identities: i64,
    pub reviews: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub scan: i64,
    /// Zero is the coverage entry. Location ordinals start at position one.
    pub position: u32,
}

impl Cursor {
    pub fn valid_at(self, scans: i64) -> bool {
        (1..=scans).contains(&self.scan) && self.position as usize <= MAX_PROFILES
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Membership {
    Unassigned,
    Withdrawn {
        event: NonZeroU32,
    },
    Declared {
        event: NonZeroU32,
        asset: NonZeroU32,
        version: NonZeroU32,
    },
}

impl Membership {
    pub fn declared(self) -> bool {
        matches!(self, Self::Declared { .. })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Item {
    CoverageGap {
        scan: i64,
        #[serde(deserialize_with = "wire::record")]
        summary: Summary,
    },
    Location {
        scan: i64,
        ordinal: u32,
        profile: Profile,
        coverage_complete: bool,
        membership: Membership,
        #[serde(deserialize_with = "wire::record")]
        review: ReviewEvidence,
    },
}

impl Item {
    fn cursor(&self) -> Option<Cursor> {
        match self {
            Self::CoverageGap { scan, .. } => Some(Cursor {
                scan: *scan,
                position: 0,
            }),
            Self::Location { scan, ordinal, .. } => Some(Cursor {
                scan: *scan,
                position: ordinal.checked_add(1)?,
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    schema_version: u8,
    #[serde(
        default,
        deserialize_with = "present_profile",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile_filter: Option<Profile>,
    pub effective_ns: i64,
    #[serde(deserialize_with = "wire::record")]
    pub cutoffs: Cutoffs,
    #[serde(deserialize_with = "cursor")]
    pub after: Option<Cursor>,
    #[serde(deserialize_with = "cursor")]
    pub next_after: Option<Cursor>,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<Item>,
}

/// A triage page from an operator's local catalog, for the anonymous pipe reader.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalMetadataPage {
    #[serde(deserialize_with = "wire::record")]
    local_metadata: Page,
}

impl LocalMetadataPage {
    pub fn new(page: Page) -> Option<Self> {
        page.validate()?;
        let value = Self {
            local_metadata: page,
        };
        (serde_json::to_vec(&value).ok()?.len() < MAX_BYTES).then_some(value)
    }
}

fn present_profile<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Profile>, D::Error> {
    Profile::deserialize(d).map(Some)
}

fn cursor<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Cursor>, D::Error> {
    Option::<wire::Object<Cursor>>::deserialize(d).map(|value| value.map(|item| item.0))
}

impl Page {
    pub fn new(
        effective_ns: i64,
        cutoffs: Cutoffs,
        after: Option<Cursor>,
        next_after: Option<Cursor>,
        items: Vec<Item>,
    ) -> Option<Self> {
        Self::new_filtered(effective_ns, cutoffs, None, after, next_after, items)
    }

    pub fn new_filtered(
        effective_ns: i64,
        cutoffs: Cutoffs,
        profile_filter: Option<Profile>,
        after: Option<Cursor>,
        next_after: Option<Cursor>,
        items: Vec<Item>,
    ) -> Option<Self> {
        let value = Self {
            schema_version: if profile_filter.is_some() { 2 } else { 1 },
            profile_filter,
            effective_ns,
            cutoffs,
            after,
            next_after,
            items,
        };
        value.validate()?;
        (serde_json::to_vec(&value).ok()?.len() < MAX_BYTES).then_some(value)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let wire::Object(value): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        value.validate()?;
        Some(value)
    }

    /// Decode a synthetic page or an explicitly marked local catalog page.
    pub fn decode_snapshot(bytes: &[u8]) -> Option<(Self, bool)> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        if let Some(page) = Self::decode(bytes) {
            return Some((page, true));
        }
        let wire::Object(LocalMetadataPage { local_metadata }) =
            serde_json::from_slice(bytes).ok()?;
        local_metadata.validate()?;
        Some((local_metadata, false))
    }

    pub fn effective_at(&self) -> String {
        chrono::DateTime::from_timestamp_nanos(self.effective_ns).to_rfc3339()
    }

    fn validate(&self) -> Option<()> {
        if !matches!(
            (self.schema_version, self.profile_filter),
            (1, None) | (2, Some(_))
        ) || self.effective_ns < 0
            || self.items.len() > PAGE_SIZE
            || [
                self.cutoffs.scans,
                self.cutoffs.identities,
                self.cutoffs.reviews,
            ]
            .into_iter()
            .any(|value| value < 0)
            || self
                .after
                .is_some_and(|cursor| !cursor.valid_at(self.cutoffs.scans))
            || self.next_after.is_some_and(|cursor| {
                !cursor.valid_at(self.cutoffs.scans) || Some(cursor) <= self.after
            })
        {
            return None;
        }
        let mut previous = self.after;
        let mut seen = BTreeMap::<i64, (bool, Option<u64>)>::new();
        for item in &self.items {
            let key = item.cursor()?;
            if !key.valid_at(self.cutoffs.scans) || Some(key) <= previous {
                return None;
            }
            match item {
                Item::CoverageGap { summary, .. } => {
                    if !summary.valid()
                        || summary.complete_within_requested_scope
                        || summary.unique_candidates > MAX_PROFILES as u64
                        || seen
                            .insert(key.scan, (false, Some(summary.unique_candidates)))
                            .is_some()
                    {
                        return None;
                    }
                }
                Item::Location {
                    ordinal,
                    profile,
                    coverage_complete,
                    membership,
                    review,
                    ..
                } => {
                    if !review.valid()
                        || self.profile_filter.is_some_and(|filter| filter != *profile)
                        || (self.cutoffs.reviews == 0 && review.event.is_some())
                        || (self.cutoffs.identities == 0 && *membership != Membership::Unassigned)
                        || (!review.requires_review(*coverage_complete) && membership.declared())
                    {
                        return None;
                    }
                    let (complete, count) =
                        *seen.entry(key.scan).or_insert((*coverage_complete, None));
                    if complete != *coverage_complete
                        || (!complete
                            && count.is_none()
                            && self.after.map(|cursor| cursor.scan) != Some(key.scan))
                        || count.is_some_and(|count| u64::from(*ordinal) >= count)
                    {
                        return None;
                    }
                }
            }
            previous = Some(key);
        }
        if seen.len() > MAX_CAPTURES_PER_PAGE
            || self.next_after.is_some_and(|cursor| {
                Some(cursor) < previous
                    || seen.get(&cursor.scan).is_some_and(|(_, count)| {
                        count.is_some_and(|count| u64::from(cursor.position) > count)
                    })
            })
        {
            return None;
        }
        Some(())
    }
}
