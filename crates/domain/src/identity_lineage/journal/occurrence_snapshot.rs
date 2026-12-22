//! One redacted occurrence decision and matching page of journal history.
use super::{decode, occurrence::valid_occurrence, Decision, DecisionQuery, History, HistoryQuery};
use crate::wire::{self, Object};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema_version: u8,
    pub run: u32,
    pub ordinal: u32,
    pub effective_ns: i64,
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
            && valid_occurrence(self.run, self.ordinal)
            && self.effective_ns >= 0
            && self.after >= 0
            && self.through.is_none_or(|through| through >= self.after)
    }

    /// Once the effective decision establishes a cutoff, use it for the history.
    pub fn project<E>(
        self,
        decision: impl FnOnce(DecisionQuery) -> Result<Decision, E>,
        history: impl FnOnce(HistoryQuery) -> Result<History, E>,
    ) -> Result<Option<Snapshot>, E> {
        if !self.valid() {
            return Ok(None);
        }
        let query = DecisionQuery {
            schema_version: 1,
            run: self.run,
            ordinal: self.ordinal,
            effective_ns: self.effective_ns,
            through: self.through,
        };
        let decision = decision(query)?;
        if !decision.answers(query) || self.after > decision.through {
            return Ok(None);
        }
        let history = history(HistoryQuery {
            schema_version: 1,
            run: self.run,
            ordinal: self.ordinal,
            through: Some(decision.through),
            after: self.after,
        })?;
        Ok(Snapshot::new(self.after, decision, history))
    }
}

#[derive(Serialize)]
pub struct Snapshot {
    schema_version: u8,
    after: i64,
    decision: Decision,
    history: History,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u8,
    after: i64,
    #[serde(deserialize_with = "wire::record")]
    decision: Decision,
    #[serde(deserialize_with = "wire::record")]
    history: History,
}

impl Snapshot {
    fn new(after: i64, decision: Decision, history: History) -> Option<Self> {
        let snapshot = Self {
            schema_version: 1,
            after,
            decision,
            history,
        };
        if !snapshot.valid() {
            return None;
        }
        // Account for the newline written by the CLI.
        (serde_json::to_vec(&snapshot).ok()?.len() < MAX_BYTES).then_some(snapshot)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
        let snapshot = Self {
            schema_version: wire.schema_version,
            after: wire.after,
            decision: wire.decision,
            history: wire.history,
        };
        snapshot.valid().then_some(snapshot)
    }

    pub fn decision(&self) -> &Decision {
        &self.decision
    }

    pub fn history(&self) -> &History {
        &self.history
    }

    pub fn after(&self) -> i64 {
        self.after
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.history.valid_page(self.after)
            && consistent(&self.decision, &self.history, self.after)
    }
}

/// Check one decision against the available receipts in a validated page.
pub(super) fn consistent(decision: &Decision, history: &History, after: i64) -> bool {
    if !decision.valid()
        || decision.run != history.run
        || decision.ordinal != history.ordinal
        || decision.through != history.through
        || decision.incomplete_source_coverage != history.incomplete_source_coverage
    {
        return false;
    }
    let effective = history
        .items
        .iter()
        .rev()
        .find(|item| item.declaration.effective_ns <= decision.effective_ns);
    let Some(record) = decision.declaration else {
        return effective.is_none();
    };
    if record.sequence <= after {
        return history.previous_event.is_some()
            && effective.is_none()
            && !history
                .items
                .iter()
                .any(|item| item.declaration.event == record.declaration.event);
    }
    if history
        .next_after
        .is_some_and(|next| record.sequence > next)
    {
        return history.previous_event != Some(record.declaration.event)
            && !history
                .items
                .iter()
                .any(|item| item.declaration.event == record.declaration.event);
    }
    effective == Some(&record)
}
