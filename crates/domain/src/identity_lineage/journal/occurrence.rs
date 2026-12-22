//! Point-in-time decisions and bounded history for one synthetic occurrence.
use super::{decode, Event};
use crate::{
    snapshot::MAX_PROFILES,
    wire::{self, Object},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

pub const HISTORY_PAGE_SIZE: usize = 100;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionQuery {
    pub schema_version: u8,
    pub run: u32,
    pub ordinal: u32,
    pub effective_ns: i64,
    pub through: Option<i64>,
}

impl DecisionQuery {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = decode(bytes)?;
        query.valid().then_some(query)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && valid_occurrence(self.run, self.ordinal)
            && self.effective_ns >= 0
            && self.through.is_none_or(|through| through >= 0)
    }

    pub fn effective_at(self) -> String {
        super::super::snapshot::date(self.effective_ns)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryQuery {
    pub schema_version: u8,
    pub run: u32,
    pub ordinal: u32,
    pub through: Option<i64>,
    #[serde(default)]
    pub after: i64,
}

impl HistoryQuery {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = decode(bytes)?;
        query.valid().then_some(query)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && valid_occurrence(self.run, self.ordinal)
            && self.after >= 0
            && self.through.is_none_or(|through| through >= self.after)
    }
}

pub(super) fn valid_occurrence(run: u32, ordinal: u32) -> bool {
    run > 0 && (ordinal as usize) < MAX_PROFILES
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedEvent {
    pub sequence: i64,
    pub recorded_ns: i64,
    #[serde(deserialize_with = "wire::record")]
    pub declaration: Event,
}

impl RecordedEvent {
    pub fn valid(self) -> bool {
        self.sequence > 0 && self.recorded_ns >= 0 && self.declaration.valid()
    }

    pub fn recorded_at(self) -> String {
        super::super::snapshot::date(self.recorded_ns)
    }

    fn matches(self, run: u32, ordinal: u32, through: i64) -> bool {
        self.valid()
            && self.declaration.run == run
            && self.declaration.ordinal == ordinal
            && self.sequence <= through
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub schema_version: u8,
    pub run: u32,
    pub ordinal: u32,
    pub effective_ns: i64,
    pub through: i64,
    pub incomplete_source_coverage: bool,
    #[serde(deserialize_with = "read_declaration")]
    pub declaration: Option<RecordedEvent>,
}

fn read_declaration<'de, D: Deserializer<'de>>(d: D) -> Result<Option<RecordedEvent>, D::Error> {
    Ok(Option::<Object<RecordedEvent>>::deserialize(d)?.map(|Object(record)| record))
}

impl Decision {
    pub fn new(
        query: DecisionQuery,
        through: i64,
        incomplete_source_coverage: bool,
        declaration: Option<RecordedEvent>,
    ) -> Option<Self> {
        let decision = Self {
            schema_version: 1,
            run: query.run,
            ordinal: query.ordinal,
            effective_ns: query.effective_ns,
            through,
            incomplete_source_coverage,
            declaration,
        };
        decision.answers(query).then_some(decision)
    }

    pub fn effective_at(&self) -> String {
        super::super::snapshot::date(self.effective_ns)
    }

    pub(super) fn answers(&self, query: DecisionQuery) -> bool {
        self.valid()
            && self.schema_version == query.schema_version
            && self.run == query.run
            && self.ordinal == query.ordinal
            && self.effective_ns == query.effective_ns
            && query.through.is_none_or(|asked| self.through == asked)
    }

    pub(crate) fn valid(&self) -> bool {
        self.schema_version == 1
            && valid_occurrence(self.run, self.ordinal)
            && self.effective_ns >= 0
            && self.through >= 0
            && self.declaration.is_none_or(|entry| {
                entry.matches(self.run, self.ordinal, self.through)
                    && entry.declaration.effective_ns <= self.effective_ns
            })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    pub schema_version: u8,
    pub run: u32,
    pub ordinal: u32,
    pub through: i64,
    pub previous_event: Option<u32>,
    pub next_after: Option<i64>,
    pub incomplete_source_coverage: bool,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<RecordedEvent>,
}

impl History {
    pub fn from_window(
        query: HistoryQuery,
        through: i64,
        incomplete_source_coverage: bool,
        previous_event: Option<u32>,
        items: Vec<RecordedEvent>,
    ) -> Option<Self> {
        let mut history = Self {
            schema_version: 1,
            run: query.run,
            ordinal: query.ordinal,
            through,
            previous_event,
            next_after: None,
            incomplete_source_coverage,
            items,
        };
        if query.through.is_some_and(|asked| asked != through)
            || history.items.len() > HISTORY_PAGE_SIZE + 1
            || !history.valid_chain(query.after)
        {
            return None;
        }
        if history.items.len() > HISTORY_PAGE_SIZE {
            history.items.truncate(HISTORY_PAGE_SIZE);
            history.next_after = Some(history.items.last()?.sequence);
        }
        query.valid().then_some(history)
    }

    pub(super) fn valid_page(&self, after: i64) -> bool {
        self.items.len() <= HISTORY_PAGE_SIZE
            && self.next_after.is_none_or(|next| {
                self.items.len() == HISTORY_PAGE_SIZE
                    && self.items.last().is_some_and(|last| last.sequence == next)
                    && next < self.through
            })
            && self.valid_chain(after)
    }

    fn valid_chain(&self, after: i64) -> bool {
        if self.schema_version != 1
            || !valid_occurrence(self.run, self.ordinal)
            || !(0..=self.through).contains(&after)
            || self.previous_event == Some(0)
            || (after == 0 && self.previous_event.is_some())
        {
            return false;
        }
        let mut last_sequence = after;
        let mut prior = self.previous_event;
        let mut seen: BTreeSet<_> = prior.into_iter().collect();
        for item in &self.items {
            if !item.matches(self.run, self.ordinal, self.through)
                || item.sequence <= last_sequence
                || item.declaration.prior != prior
                || !seen.insert(item.declaration.event)
            {
                return false;
            }
            last_sequence = item.sequence;
            prior = Some(item.declaration.event);
        }
        true
    }
}
