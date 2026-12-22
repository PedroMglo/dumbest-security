//! Recorded declarations that name an asset or supersede a declaration naming it.
use super::{decode, RecordedEvent};
use crate::wire::{self, Object};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

pub const PAGE_SIZE: usize = 32;
pub const MAX_BYTES: usize = 24 * 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema_version: u8,
    pub asset: u32,
    pub through: Option<i64>,
    #[serde(default)]
    pub after: i64,
}

impl Query {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = decode(bytes)?;
        query.valid().then_some(query)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && self.asset != 0
            && self.after >= 0
            && self
                .through
                .map_or(self.after == 0, |through| through >= self.after)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    #[serde(deserialize_with = "wire::record")]
    pub current: RecordedEvent,
    #[serde(deserialize_with = "read_previous")]
    pub previous: Option<RecordedEvent>,
    pub incomplete_source_coverage: bool,
}

#[derive(Default)]
pub(super) struct ReceiptIndex {
    declarations: BTreeMap<u32, RecordedEvent>,
    sequences: BTreeMap<i64, RecordedEvent>,
    coverage: BTreeMap<u32, bool>,
}

impl ReceiptIndex {
    pub(super) fn remember(&mut self, receipt: RecordedEvent, incomplete: bool) -> bool {
        receipt.valid()
            && *self
                .declarations
                .entry(receipt.declaration.event)
                .or_insert(receipt)
                == receipt
            && *self.sequences.entry(receipt.sequence).or_insert(receipt) == receipt
            && *self
                .coverage
                .entry(receipt.declaration.run)
                .or_insert(incomplete)
                == incomplete
    }
}

fn read_previous<'de, D: Deserializer<'de>>(d: D) -> Result<Option<RecordedEvent>, D::Error> {
    Ok(Option::<Object<RecordedEvent>>::deserialize(d)?.map(|Object(record)| record))
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub asset: u32,
    pub after: i64,
    pub through: i64,
    pub next_after: Option<i64>,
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
            after: query.after,
            through,
            next_after: None,
            items: Vec::new(),
        };
        if items.len() > PAGE_SIZE + 1 || !page.valid_items(&items) {
            return None;
        }
        if items.len() > PAGE_SIZE {
            items.truncate(PAGE_SIZE);
            page.next_after = Some(items.last()?.current.sequence);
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
                        .is_some_and(|item| item.current.sequence == cursor)
                    && cursor < page.through
            })
            && page.valid_items(&page.items))
        .then_some(page)
    }

    fn valid_items(&self, items: &[Item]) -> bool {
        if self.schema_version != 1 || self.asset == 0 || !(0..=self.through).contains(&self.after)
        {
            return false;
        }
        let mut last_sequence = self.after;
        let mut receipts = ReceiptIndex::default();
        let mut positions = BTreeMap::new();
        for item in items {
            let current = item.current;
            let event = current.declaration;
            let position = (event.run, event.ordinal);
            let previous_sequence = item.previous.map_or(0, |previous| previous.sequence);
            if current.sequence <= last_sequence
                || current.sequence > self.through
                || !receipts.remember(current, item.incomplete_source_coverage)
                || event.prior != item.previous.map(|previous| previous.declaration.event)
                || (event.asset != self.asset
                    && item
                        .previous
                        .is_none_or(|previous| previous.declaration.asset != self.asset))
                || item.previous.is_some_and(|previous| {
                    !receipts.remember(previous, item.incomplete_source_coverage)
                        || previous.sequence >= current.sequence
                        || (previous.declaration.run, previous.declaration.ordinal) != position
                })
                || positions
                    .insert(position, current.sequence)
                    .is_some_and(|earlier| earlier > previous_sequence)
            {
                return false;
            }
            last_sequence = current.sequence;
        }
        items.iter().all(|item| {
            item.previous.is_none_or(|previous| {
                previous.declaration.asset != self.asset
                    || previous.sequence <= self.after
                    || items
                        .binary_search_by_key(&previous.sequence, |item| item.current.sequence)
                        .is_ok()
            })
        })
    }
}
