//! A bounded append-order view of the synthetic identity journal across captures.
use super::{
    asset_history::{Item, ReceiptIndex},
    decode,
};
use crate::wire::{self, Object};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PAGE_SIZE: usize = super::asset_history::PAGE_SIZE;
pub const MAX_BYTES: usize = super::asset_history::MAX_BYTES;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema_version: u8,
    #[serde(default)]
    pub after: i64,
    pub through: Option<i64>,
}

impl Query {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = decode(bytes)?;
        query.valid().then_some(query)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && self.after >= 0
            && self
                .through
                .map_or(self.after == 0, |through| through >= self.after)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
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
        let remaining = remaining(query.after, through)?;
        if items.len() as i64 != remaining.min((PAGE_SIZE + 1) as i64)
            || !valid_items(query.after, &items)
        {
            return None;
        }
        items.truncate(PAGE_SIZE);
        Some(Self {
            schema_version: 1,
            after: query.after,
            through,
            next_after: continuation(query.after, remaining),
            items,
        })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(page): Object<Self> = serde_json::from_slice(bytes).ok()?;
        let remaining = remaining(page.after, page.through)?;
        (page.schema_version == 1
            && page.items.len() as i64 == remaining.min(PAGE_SIZE as i64)
            && page.next_after == continuation(page.after, remaining)
            && valid_items(page.after, &page.items))
        .then_some(page)
    }
}

pub trait AuditJournal {
    type Error;
    fn audit_page(&self, query: Query) -> Result<Page, Self::Error>;
}

fn remaining(after: i64, through: i64) -> Option<i64> {
    (0..=through).contains(&after).then(|| through - after)
}

fn continuation(after: i64, remaining: i64) -> Option<i64> {
    (remaining > PAGE_SIZE as i64).then(|| after + PAGE_SIZE as i64)
}

fn valid_items(after: i64, items: &[Item]) -> bool {
    let mut receipts = ReceiptIndex::default();
    let mut heads = BTreeMap::new();
    for (offset, item) in items.iter().enumerate() {
        let current = item.current;
        let event = current.declaration;
        let position = (event.run, event.ordinal);
        let previous = item.previous;
        if current.sequence != after + offset as i64 + 1
            || !receipts.remember(current, item.incomplete_source_coverage)
            || event.prior != previous.map(|receipt| receipt.declaration.event)
            || previous.is_some_and(|receipt| {
                !receipts.remember(receipt, item.incomplete_source_coverage)
                    || receipt.sequence >= current.sequence
                    || (receipt.declaration.run, receipt.declaration.ordinal) != position
            })
        {
            return false;
        }
        if let Some(head) = heads.insert(position, current) {
            if previous != Some(head) {
                return false;
            }
        } else if previous.is_some_and(|receipt| receipt.sequence > after) {
            return false;
        }
    }
    true
}
