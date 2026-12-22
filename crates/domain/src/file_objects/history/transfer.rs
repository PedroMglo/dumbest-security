//! Resolve the positions of a redacted file history against explicitly bound scans.
use super::{
    Capture, FormatHistory, Membership, Page, Position, VerifiedFormatHistory, METADATA_MAX_BYTES,
};
use crate::{
    graph::timestamp,
    identity_lineage::journal::Decision,
    snapshot::Snapshot,
    wire::{record, records, Object},
};
use serde::Deserialize;
use std::collections::BTreeSet;

pub const MAX_REQUEST_BYTES: usize = METADATA_MAX_BYTES + 2048;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    capture: i64,
    run: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityQuery {
    #[serde(rename = "effective_at", deserialize_with = "effective_time")]
    effective_ns: i64,
    through: Option<i64>,
}

fn effective_time<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
    let text = String::deserialize(deserializer)?;
    timestamp(&text)
        .ok()
        .and_then(|time| time.timestamp_nanos_opt())
        .filter(|&nanos| nanos >= 0)
        .ok_or_else(|| serde::de::Error::custom("invalid identity effective time"))
}

fn read_identity<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<IdentityQuery>, D::Error> {
    record(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FormatQuery {
    through: Option<i64>,
}

fn read_formats<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<FormatQuery>, D::Error> {
    record(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema_version: u8,
    #[serde(deserialize_with = "record")]
    history: Page,
    #[serde(deserialize_with = "records")]
    runs: Vec<Binding>,
    pub through: Option<i64>,
    #[serde(default, deserialize_with = "read_identity")]
    identity: Option<IdentityQuery>,
    #[serde(default, deserialize_with = "read_formats")]
    format_evidence: Option<FormatQuery>,
}

pub struct MembershipHistory {
    pub origin: Decision,
    pub items: Vec<Membership>,
}

pub struct BoundCapture<'a> {
    pub source: &'a Capture,
    pub run: u32,
    // The positions at the original location and at a different location.
    pub positions: [Option<Position>; 2],
}

impl BoundCapture<'_> {
    pub fn matches_scan(&self, scan: &Snapshot) -> bool {
        self.source.matches_scan(scan)
            && self
                .positions
                .into_iter()
                .flatten()
                .all(|position| scan.profile_at(position.ordinal) == Some(position.profile))
    }
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        let page = &request.history;
        if request.schema_version != 1
            || page.schema_version != 1
            || !page.valid_page()
            || request.runs.len() != 1 + page.items.len()
            || request.through.is_some_and(|through| through < 0)
            || (page.after != page.origin.sequence && request.through.is_none())
            || request.identity.as_ref().is_some_and(|identity| {
                identity.through.is_some_and(|through| through < 0)
                    || (page.after != page.origin.sequence && identity.through.is_none())
            })
            || request.format_evidence.as_ref().is_some_and(|query| {
                request.identity.is_none()
                    || query.through.is_some_and(|through| through < 0)
                    || (page.after != page.origin.sequence && query.through.is_none())
            })
        {
            return None;
        }
        let mut runs = BTreeSet::new();
        let valid_bindings = std::iter::once(&page.origin)
            .chain(page.items.iter().map(|item| &item.capture))
            .zip(&request.runs)
            .all(|(source, binding)| {
                source.sequence == binding.capture
                    && binding.run > 0
                    && runs.insert(binding.run)
                    && (request.identity.is_none() || u32::try_from(source.sequence).is_ok())
            });
        valid_bindings.then_some(request)
    }

    pub fn identity(&self) -> Option<(i64, Option<i64>)> {
        self.identity
            .as_ref()
            .map(|query| (query.effective_ns, query.through))
    }

    pub fn format_evidence(&self) -> Option<Option<i64>> {
        self.format_evidence.as_ref().map(|query| query.through)
    }

    pub fn captures(&self) -> impl Iterator<Item = BoundCapture<'_>> {
        let history = &self.history;
        std::iter::once((&history.origin, [Some(history.occurrence), None]))
            .chain(history.items.iter().map(|entry| {
                (
                    &entry.capture,
                    [
                        entry.location.as_ref().map(|location| location.position),
                        entry.moved_position(),
                    ],
                )
            }))
            .zip(&self.runs)
            .map(|((source, positions), binding)| BoundCapture {
                source,
                run: binding.run,
                positions,
            })
    }

    pub fn with_verified_formats(self, formats: VerifiedFormatHistory) -> Option<Page> {
        self.with_evidence(formats, None)
    }

    pub fn with_evidence(
        self,
        formats: VerifiedFormatHistory,
        membership: Option<MembershipHistory>,
    ) -> Option<Page> {
        self.with_annotations(formats, membership, None)
    }

    pub fn with_annotations(
        self,
        formats: VerifiedFormatHistory,
        membership: Option<MembershipHistory>,
        declared: Option<FormatHistory>,
    ) -> Option<Page> {
        let identity = self.identity();
        match (self.format_evidence(), declared.as_ref()) {
            (Some(through), Some(history))
                if through.is_none_or(|through| history.through == through) => {}
            (None, None) => {}
            _ => return None,
        }
        let mut page = self.history;
        match (identity, membership) {
            (Some((at, through)), Some(history))
                if history.items.len() == page.items.len()
                    && history.origin.effective_ns == at
                    && through.is_none_or(|through| history.origin.through == through) =>
            {
                page.origin_decision = Some(history.origin);
                for (entry, membership) in page.items.iter_mut().zip(history.items) {
                    entry.membership = Some(membership);
                }
            }
            (None, None) => {}
            _ => return None,
        }
        page.format_evidence = declared;
        page.verified_formats = Some(formats);
        page.schema_version = page.expected_schema();
        let fits = serde_json::to_vec(&page).is_ok_and(|bytes| bytes.len() < page.max_bytes());
        (fits && page.valid_page()).then_some(page)
    }
}
