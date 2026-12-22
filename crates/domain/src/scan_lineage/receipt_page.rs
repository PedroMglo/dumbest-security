//! Bounded replay of the immutable workload attachment journal.
use super::{ScanLineage, MAX_REFERENCES};
use crate::wire::{self, Object};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const PAGE_SIZE: usize = 8;
pub const MAX_REQUEST_BYTES: usize = 256;
pub const MAX_BYTES: usize = 4096;

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    schema_version: u8,
    pub through: Option<i64>,
    #[serde(default)]
    pub after: i64,
}

impl Query {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(query): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (query.schema_version == 1 && query.after >= 0 && query.through.unwrap_or(0) >= query.after)
            .then_some(query)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    sequence: i64,
    capture: i64,
    completed_ns: i64,
    complete: bool,
    references: usize,
}

impl Item {
    pub fn from_lineage(sequence: i64, capture: i64, lineage: &ScanLineage) -> Self {
        let scan = lineage.scan();
        Self {
            sequence,
            capture,
            completed_ns: scan.completed_ns(),
            complete: scan.summary().complete_within_requested_scope,
            references: lineage.references().len(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    schema_version: u8,
    through: i64,
    after: i64,
    #[serde(deserialize_with = "wire::records")]
    receipts: Vec<Item>,
    next_after: Option<i64>,
}

fn valid_window(items: &[Item], after: i64) -> bool {
    let mut captures = BTreeSet::new();
    items.iter().enumerate().all(|(index, item)| {
        after.checked_add(index as i64 + 1) == Some(item.sequence)
            && item.capture > 0
            && captures.insert(item.capture)
            && item.completed_ns >= 0
            && (1..=MAX_REFERENCES).contains(&item.references)
    })
}

impl Page {
    pub fn from_window(query: Query, through: i64, mut items: Vec<Item>) -> Option<Self> {
        if query.after < 0 || query.after > through || query.through.is_some_and(|n| n != through) {
            return None;
        }
        let remaining = through - query.after;
        if items.len() as i64 != remaining.min((PAGE_SIZE + 1) as i64)
            || !valid_window(&items, query.after)
        {
            return None;
        }
        items.truncate(PAGE_SIZE);
        Some(Self {
            schema_version: 1,
            through,
            after: query.after,
            receipts: items,
            next_after: (remaining > PAGE_SIZE as i64).then(|| query.after + PAGE_SIZE as i64),
        })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(page): Object<Self> = serde_json::from_slice(bytes).ok()?;
        if page.schema_version != 1 || page.after < 0 || page.after > page.through {
            return None;
        }
        let remaining = page.through - page.after;
        (page.receipts.len() as i64 == remaining.min(PAGE_SIZE as i64)
            && valid_window(&page.receipts, page.after)
            && page.next_after
                == (remaining > PAGE_SIZE as i64).then(|| page.after + PAGE_SIZE as i64))
        .then_some(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(sequence: i64) -> Item {
        Item {
            sequence,
            capture: 21 - sequence,
            completed_ns: 20,
            complete: true,
            references: 1,
        }
    }

    #[test]
    fn replay_requires_the_complete_prefix_window_and_checks_lookahead() {
        assert!(Query::decode(br#"{"schema_version":1,"after":8}"#).is_none());
        let first = Query::decode(br#"{"schema_version":1}"#).unwrap();
        assert!(Page::from_window(first, 9, (1..=8).map(item).collect()).is_none());
        let mut bad = (1..=9).map(item).collect::<Vec<_>>();
        bad[8].capture = bad[7].capture;
        assert!(Page::from_window(first, 9, bad).is_none());
        let page = Page::from_window(first, 9, (1..=9).map(item).collect()).unwrap();
        assert_eq!(page.next_after, Some(8));
        let mut wire = serde_json::to_value(page).unwrap();
        assert!(Page::decode(&serde_json::to_vec(&wire).unwrap()).is_some());
        wire["next_after"] = serde_json::Value::Null;
        assert!(Page::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
        let next = Query::decode(br#"{"schema_version":1,"through":9,"after":8}"#).unwrap();
        let last = Page::from_window(next, 9, vec![item(9)]).unwrap();
        assert_eq!(last.next_after, None);
        assert!(Page::from_window(next, 10, vec![item(9), item(10)]).is_none());
    }
}
