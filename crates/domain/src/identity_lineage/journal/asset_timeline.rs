//! Effective membership changes in an asset's recorded identity journal.
pub use super::asset_history::Item;
use super::{asset_history::ReceiptIndex, decode};
use crate::wire::{self, Object};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

pub const PAGE_SIZE: usize = super::asset_history::PAGE_SIZE;
pub const MAX_BYTES: usize = super::asset_history::MAX_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub effective_ns: i64,
    pub sequence: i64,
}

impl Cursor {
    pub fn effective_at(self) -> String {
        super::super::snapshot::date(self.effective_ns)
    }

    fn within(self, start_ns: i64, end_ns: i64, through: i64) -> bool {
        start_ns < self.effective_ns
            && self.effective_ns <= end_ns
            && (1..=through).contains(&self.sequence)
    }
}

fn read_cursor<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Cursor>, D::Error> {
    Ok(Option::<Object<Cursor>>::deserialize(d)?.map(|Object(cursor)| cursor))
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema_version: u8,
    pub asset: u32,
    pub start_ns: i64,
    pub end_ns: i64,
    pub through: Option<i64>,
    #[serde(default, deserialize_with = "read_cursor")]
    pub after: Option<Cursor>,
}

impl Query {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = decode(bytes)?;
        query.valid().then_some(query)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && self.asset != 0
            && self.start_ns >= 0
            && self.start_ns < self.end_ns
            && self.through.is_none_or(|through| through >= 0)
            && self.after.is_none_or(|after| {
                self.through
                    .is_some_and(|through| after.within(self.start_ns, self.end_ns, through))
            })
    }

    pub fn lower_bound(self) -> Cursor {
        self.after.unwrap_or(Cursor {
            effective_ns: self.start_ns,
            sequence: i64::MAX,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Assigned,
    Restored,
    ReassignedIn,
    ReassignedOut,
    Withdrawn,
    VersionChanged,
}

impl Item {
    pub fn effective_cursor(&self) -> Cursor {
        Cursor {
            effective_ns: self.current.declaration.effective_ns,
            sequence: self.current.sequence,
        }
    }

    pub fn effective_change(&self, asset: u32) -> Option<Change> {
        let current = self.current.declaration;
        let previous = self.previous.map(|receipt| receipt.declaration);
        if asset == 0 {
            return None;
        }
        if current.asset == asset {
            return match previous {
                None => Some(Change::Assigned),
                Some(before) if before.asset == 0 => Some(Change::Restored),
                Some(before) if before.asset != asset => Some(Change::ReassignedIn),
                Some(before) if before.version != current.version => Some(Change::VersionChanged),
                Some(_) => None,
            };
        }
        if previous.is_some_and(|before| before.asset == asset) {
            return Some(if current.asset == 0 {
                Change::Withdrawn
            } else {
                Change::ReassignedOut
            });
        }
        None
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub asset: u32,
    pub start_ns: i64,
    pub end_ns: i64,
    pub through: i64,
    #[serde(deserialize_with = "read_cursor")]
    pub after: Option<Cursor>,
    #[serde(deserialize_with = "read_cursor")]
    pub next_after: Option<Cursor>,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<Item>,
}

impl Page {
    pub fn from_window(query: Query, through: i64, mut items: Vec<Item>) -> Option<Self> {
        if !query.valid() || query.through.is_some_and(|asked| asked != through) {
            return None;
        }
        let mut page = Self {
            schema_version: 1,
            asset: query.asset,
            start_ns: query.start_ns,
            end_ns: query.end_ns,
            through,
            after: query.after,
            next_after: None,
            items: Vec::new(),
        };
        if items.len() > PAGE_SIZE + 1 || !page.valid_items(&items) {
            return None;
        }
        if items.len() > PAGE_SIZE {
            items.truncate(PAGE_SIZE);
            page.next_after = Some(items.last()?.effective_cursor());
        }
        page.items = items;
        Some(page)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(page): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (page.items.len() <= PAGE_SIZE
            && page.next_after.is_none_or(|cursor| {
                page.items.len() == PAGE_SIZE
                    && page
                        .items
                        .last()
                        .is_some_and(|item| item.effective_cursor() == cursor)
                    && (cursor.effective_ns < page.end_ns || cursor.sequence < page.through)
            })
            && page.valid_items(&page.items))
        .then_some(page)
    }

    pub fn dates(&self) -> [String; 2] {
        [self.start_ns, self.end_ns].map(super::super::snapshot::date)
    }

    fn valid_items(&self, items: &[Item]) -> bool {
        let query = Query {
            schema_version: self.schema_version,
            asset: self.asset,
            start_ns: self.start_ns,
            end_ns: self.end_ns,
            through: Some(self.through),
            after: self.after,
        };
        if !query.valid() {
            return false;
        }
        let mut last = query.lower_bound();
        let mut receipts = ReceiptIndex::default();
        let mut positions = BTreeMap::new();
        for item in items {
            let cursor = item.effective_cursor();
            let current = item.current;
            let event = current.declaration;
            let position = (event.run, event.ordinal);
            if cursor <= last
                || !cursor.within(self.start_ns, self.end_ns, self.through)
                || item.effective_change(self.asset).is_none()
                || !receipts.remember(current, item.incomplete_source_coverage)
                || item.previous.is_some_and(|previous| {
                    !receipts.remember(previous, item.incomplete_source_coverage)
                        || previous.sequence >= current.sequence
                        || previous.declaration.effective_ns >= event.effective_ns
                        || (previous.declaration.run, previous.declaration.ordinal) != position
                })
            {
                return false;
            }
            if let Some(earlier) = positions.insert(position, current) {
                let Some(before) = item.previous else {
                    return false;
                };
                let earlier_event = earlier.declaration;
                let before_event = before.declaration;
                if earlier_event.effective_ns >= event.effective_ns
                    || before.sequence < earlier.sequence
                    || (before.sequence > earlier.sequence
                        && before_event.effective_ns <= earlier_event.effective_ns)
                    || ((earlier_event.asset == self.asset || before_event.asset == self.asset)
                        && (earlier_event.asset, earlier_event.version)
                            != (before_event.asset, before_event.version))
                {
                    return false;
                }
            }
            last = cursor;
        }
        true
    }
}
