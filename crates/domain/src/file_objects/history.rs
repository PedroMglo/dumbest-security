//! Path-free observations about one selected occurrence across saved scans.
mod formats;
pub mod transfer;
mod verified_formats;

use crate::{
    graph::timestamp,
    identity_lineage::journal::Decision,
    snapshot::{Profile, Snapshot, MAX_PROFILES},
    wire::{record, records, Object},
    PROFILE_REGISTRY_VERSION,
};
pub use formats::{FormatComparison, FormatHistory, FormatUnavailable, RecordedFormats};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
pub(crate) use verified_formats::{compare_archived_samples, compare_verified_formats};
pub use verified_formats::{VerifiedFormatHistory, VerifiedFormatObservation, VerifiedFormats};

pub const PAGE_SIZE: usize = 16;
const METADATA_MAX_BYTES: usize = 16 * 1024;
const MEMBERSHIP_MAX_BYTES: usize = 32 * 1024;
const DECLARATION_MAX_BYTES: usize = 64 * 1024;
pub const MAX_BYTES: usize = 96 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub sequence: i64,
    pub completed_at: String,
    pub complete: bool,
    pub profile_registry_version: u32,
    pub candidates: u32,
}

impl Capture {
    pub(crate) fn valid(&self) -> bool {
        self.sequence > 0
            && self.completed_at.len() <= 64
            && timestamp(&self.completed_at).is_ok()
            && (1..=PROFILE_REGISTRY_VERSION).contains(&self.profile_registry_version)
            && self.candidates as usize <= MAX_PROFILES
    }

    pub(crate) fn matches_scan(&self, scan: &Snapshot) -> bool {
        let summary = scan.summary();
        timestamp(&self.completed_at)
            .ok()
            .and_then(|at| at.timestamp_nanos_opt())
            == Some(scan.completed_ns())
            && self.complete == summary.complete_within_requested_scope
            && self.profile_registry_version == summary.profile_registry_version
            && u64::from(self.candidates) == summary.unique_candidates
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub ordinal: u32,
    pub profile: Profile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AtPath {
    SameTag,
    DifferentTag,
    Unknown,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Location {
    #[serde(deserialize_with = "record")]
    pub position: Position,
    pub metadata_changed: Option<bool>,
    pub object: AtPath,
}

fn optional_record<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::<Object<T>>::deserialize(d).map(|value| value.map(|Object(value)| value))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unavailable {
    TargetNotLater,
    DifferentProfileRegistry,
    OriginUntracked,
    TargetUntracked,
    DifferentBoot,
    OriginUntagged,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "snake_case")]
pub enum FileObservation {
    Matched {
        #[serde(deserialize_with = "record")]
        position: Position,
        same_path: bool,
        metadata_changed: bool,
        modified_time_changed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version_metadata_changed: Option<bool>,
    },
    NoTagMatch,
    Ambiguous,
    Unavailable {
        reason: Unavailable,
    },
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(deserialize_with = "record")]
    pub capture: Capture,
    #[serde(deserialize_with = "optional_record")]
    pub location: Option<Location>,
    #[serde(deserialize_with = "record")]
    pub object: FileObservation,
    #[serde(
        default,
        deserialize_with = "optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub membership: Option<Membership>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Membership {
    #[serde(deserialize_with = "optional_record")]
    pub original_location: Option<Decision>,
    #[serde(deserialize_with = "optional_record")]
    pub moved_object: Option<Decision>,
}

impl Entry {
    pub fn moved_position(&self) -> Option<Position> {
        match self.object {
            FileObservation::Matched {
                position,
                same_path: false,
                ..
            } => Some(position),
            _ => None,
        }
    }

    fn valid(&self, origin: &Capture) -> bool {
        let same_registry =
            self.capture.profile_registry_version == origin.profile_registry_version;
        if !self.capture.valid()
            || self.location.as_ref().is_some_and(|location| {
                location.position.ordinal >= self.capture.candidates
                    || location.metadata_changed.is_some() != same_registry
                    || !location
                        .position
                        .profile
                        .available_in(self.capture.profile_registry_version)
            })
        {
            return false;
        }
        let (Ok(earlier), Ok(later)) = (
            timestamp(&origin.completed_at),
            timestamp(&self.capture.completed_at),
        ) else {
            return false;
        };
        let location_tag = self.location.as_ref().map(|location| location.object);
        match self.object {
            FileObservation::Unavailable { reason } => {
                location_tag.is_none_or(|tag| tag == AtPath::Unknown)
                    && if later <= earlier {
                        reason == Unavailable::TargetNotLater
                    } else if !same_registry {
                        reason == Unavailable::DifferentProfileRegistry
                    } else {
                        !matches!(
                            reason,
                            Unavailable::TargetNotLater | Unavailable::DifferentProfileRegistry
                        )
                    }
            }
            _ if later <= earlier || !same_registry => false,
            FileObservation::Ambiguous => location_tag.is_none_or(|tag| tag == AtPath::Unknown),
            FileObservation::NoTagMatch => location_tag != Some(AtPath::SameTag),
            FileObservation::Matched {
                position,
                same_path,
                metadata_changed,
                modified_time_changed,
                version_metadata_changed,
            } => {
                position.ordinal < self.capture.candidates
                    && position
                        .profile
                        .available_in(self.capture.profile_registry_version)
                    && version_metadata_changed.is_none_or(|version| {
                        modified_time_changed.is_some_and(|modified| version || !modified)
                    })
                    && if same_path {
                        self.location.as_ref().is_some_and(|location| {
                            location.position == position
                                && location.object == AtPath::SameTag
                                && location.metadata_changed == Some(metadata_changed)
                        })
                    } else {
                        self.location.as_ref().is_none_or(|location| {
                            location.position.ordinal != position.ordinal
                                && location.object != AtPath::SameTag
                        })
                    }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub(super) schema_version: u8,
    #[serde(deserialize_with = "record")]
    pub origin: Capture,
    #[serde(deserialize_with = "record")]
    pub occurrence: Position,
    pub through: i64,
    pub after: i64,
    #[serde(deserialize_with = "records")]
    pub items: Vec<Entry>,
    pub next_after: Option<i64>,
    #[serde(
        default,
        deserialize_with = "optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub origin_decision: Option<Decision>,
    #[serde(
        default,
        deserialize_with = "formats::read_history",
        skip_serializing_if = "Option::is_none"
    )]
    pub format_evidence: Option<FormatHistory>,
    #[serde(
        default,
        deserialize_with = "verified_formats::read_history",
        skip_serializing_if = "Option::is_none"
    )]
    pub verified_formats: Option<VerifiedFormatHistory>,
}

/// A metadata-only history from an operator's local catalog.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalMetadataPage {
    #[serde(deserialize_with = "record")]
    local_metadata: Page,
}

impl LocalMetadataPage {
    pub fn new(page: Page) -> Option<Self> {
        (page.base_schema() == 1 && page.valid_page()).then_some(Self {
            local_metadata: page,
        })
    }
}

#[derive(Default)]
pub struct Annotations {
    pub origin_decision: Option<Decision>,
    pub format_evidence: Option<FormatHistory>,
    pub verified_formats: Option<VerifiedFormatHistory>,
}

#[derive(Serialize)]
pub struct PageView<'a> {
    #[serde(flatten)]
    page: &'a Page,
    #[serde(skip_serializing_if = "Option::is_none")]
    format_comparisons: Option<Vec<formats::FormatRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_format_comparisons: Option<Vec<formats::FormatRow>>,
}

impl Page {
    pub fn from_window(
        origin: Capture,
        occurrence: Position,
        through: i64,
        after: i64,
        items: Vec<Entry>,
    ) -> Option<Self> {
        Self::from_window_with_membership(origin, occurrence, through, after, items, None)
    }

    pub fn from_window_with_membership(
        origin: Capture,
        occurrence: Position,
        through: i64,
        after: i64,
        items: Vec<Entry>,
        origin_decision: Option<Decision>,
    ) -> Option<Self> {
        Self::from_window_with_evidence(
            origin,
            occurrence,
            through,
            after,
            items,
            origin_decision,
            None,
        )
    }

    pub fn from_window_with_evidence(
        origin: Capture,
        occurrence: Position,
        through: i64,
        after: i64,
        items: Vec<Entry>,
        origin_decision: Option<Decision>,
        format_evidence: Option<FormatHistory>,
    ) -> Option<Self> {
        Self::from_window_with_annotations(
            origin,
            occurrence,
            through,
            after,
            items,
            Annotations {
                origin_decision,
                format_evidence,
                verified_formats: None,
            },
        )
    }

    pub fn from_window_with_annotations(
        origin: Capture,
        occurrence: Position,
        through: i64,
        after: i64,
        items: Vec<Entry>,
        annotations: Annotations,
    ) -> Option<Self> {
        let mut page = Self {
            schema_version: 0,
            origin,
            occurrence,
            through,
            after,
            items,
            next_after: None,
            origin_decision: annotations.origin_decision,
            format_evidence: annotations.format_evidence,
            verified_formats: annotations.verified_formats,
        };
        page.schema_version = page.expected_schema();
        if page.items.len() > PAGE_SIZE + 1 || !page.valid_entries() {
            return None;
        }
        if page.items.len() > PAGE_SIZE {
            page.items.truncate(PAGE_SIZE);
            if let Some(history) = &mut page.format_evidence {
                history.items.truncate(PAGE_SIZE);
            }
            if let Some(history) = &mut page.verified_formats {
                history.items.truncate(PAGE_SIZE);
            }
            page.schema_version = page.expected_schema();
            page.next_after = page.items.last().map(|item| item.capture.sequence);
        }
        let fits = serde_json::to_vec(&page).is_ok_and(|bytes| bytes.len() < page.max_bytes());
        fits.then_some(page)
    }

    pub fn view(&self) -> PageView<'_> {
        PageView {
            page: self,
            format_comparisons: self
                .format_evidence
                .as_ref()
                .map(|history| history.comparisons(self)),
            verified_format_comparisons: self
                .verified_formats
                .as_ref()
                .map(|history| history.comparisons(self)),
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(page): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (bytes.len() <= page.max_bytes() && page.valid_page()).then_some(page)
    }

    /// Decode a synthetic page or an explicitly marked local metadata page.
    pub fn decode_snapshot(bytes: &[u8]) -> Option<(Self, bool)> {
        if let Some(page) = Self::decode(bytes) {
            return Some((page, true));
        }
        if bytes.len() > METADATA_MAX_BYTES + 32 {
            return None;
        }
        let Object(LocalMetadataPage { local_metadata }) = serde_json::from_slice(bytes).ok()?;
        let local = LocalMetadataPage::new(local_metadata)?;
        Some((local.local_metadata, false))
    }

    pub(crate) fn valid_page(&self) -> bool {
        self.items.len() <= PAGE_SIZE
            && self.next_after.is_none_or(|cursor| {
                self.items.len() == PAGE_SIZE
                    && self
                        .items
                        .last()
                        .is_some_and(|item| item.capture.sequence == cursor)
                    && cursor < self.through
            })
            && self.valid_entries()
    }

    fn valid_entries(&self) -> bool {
        self.schema_version == self.expected_schema()
            && self.origin.valid()
            && self.occurrence.ordinal < self.origin.candidates
            && self
                .occurrence
                .profile
                .available_in(self.origin.profile_registry_version)
            && self.origin.sequence <= self.after
            && self.after <= self.through
            && self
                .items
                .windows(2)
                .all(|pair| pair[0].capture.sequence < pair[1].capture.sequence)
            && self.items.iter().all(|item| {
                (self.after < item.capture.sequence && item.capture.sequence <= self.through)
                    && item.valid(&self.origin)
            })
            && self.valid_memberships()
            && self
                .format_evidence
                .as_ref()
                .is_none_or(|history| history.valid(self))
            && self
                .verified_formats
                .as_ref()
                .is_none_or(|history| history.valid(self))
    }

    fn expected_schema(&self) -> u8 {
        if self.items.iter().any(|entry| {
            matches!(
                entry.object,
                FileObservation::Matched {
                    version_metadata_changed: Some(_),
                    ..
                }
            )
        }) {
            return 6;
        }
        self.base_schema()
    }

    fn base_schema(&self) -> u8 {
        if self.verified_formats.is_some() {
            5
        } else if let Some(history) = &self.format_evidence {
            history.schema_version()
        } else if self.origin_decision.is_some() {
            2
        } else {
            1
        }
    }

    fn max_bytes(&self) -> usize {
        match self.base_schema() {
            1 => METADATA_MAX_BYTES,
            2 => MEMBERSHIP_MAX_BYTES,
            3 | 4 => DECLARATION_MAX_BYTES,
            _ => MAX_BYTES,
        }
    }

    fn valid_memberships(&self) -> bool {
        let Some(origin) = &self.origin_decision else {
            return self.format_evidence.is_none()
                && self.items.iter().all(|item| item.membership.is_none());
        };
        let mut sequences = BTreeSet::new();
        let mut events = BTreeSet::new();
        let mut valid = |capture: &Capture,
                         position: Option<Position>,
                         decision: Option<&Decision>| match (
            position, decision,
        ) {
            (None, None) => true,
            (Some(position), Some(decision)) => {
                decision.valid()
                    && i64::from(decision.run) == capture.sequence
                    && decision.ordinal == position.ordinal
                    && decision.incomplete_source_coverage != capture.complete
                    && decision.effective_ns == origin.effective_ns
                    && decision.through == origin.through
                    && decision.declaration.is_none_or(|record| {
                        sequences.insert(record.sequence) && events.insert(record.declaration.event)
                    })
            }
            _ => false,
        };
        valid(&self.origin, Some(self.occurrence), Some(origin))
            && self.items.iter().all(|item| {
                item.membership.as_ref().is_some_and(|membership| {
                    valid(
                        &item.capture,
                        item.location.as_ref().map(|location| location.position),
                        membership.original_location.as_ref(),
                    ) && valid(
                        &item.capture,
                        item.moved_position(),
                        membership.moved_object.as_ref(),
                    )
                })
            })
    }
}
