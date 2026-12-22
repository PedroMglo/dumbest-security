//! Two effective occurrence decisions and one page of their shared journal.
use super::{
    decode, occurrence::valid_occurrence, occurrence_snapshot, Decision, DecisionQuery, History,
    HistoryQuery,
};
use crate::wire::{self, Object};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = occurrence_snapshot::MAX_BYTES;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema_version: u8,
    pub run: u32,
    pub ordinal: u32,
    pub earlier_ns: i64,
    pub later_ns: i64,
    pub through: Option<i64>,
    #[serde(default)]
    pub after: i64,
}

impl Query {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = decode(bytes)?;
        query.valid().then_some(query)
    }

    fn valid(self) -> bool {
        self.schema_version == 1
            && valid_occurrence(self.run, self.ordinal)
            && self.earlier_ns >= 0
            && self.earlier_ns < self.later_ns
            && self.after >= 0
            && self.through.is_none_or(|through| through >= self.after)
    }

    pub fn project<E>(
        self,
        mut decision: impl FnMut(DecisionQuery) -> Result<Decision, E>,
        history: impl FnOnce(HistoryQuery) -> Result<History, E>,
    ) -> Result<Option<Comparison>, E> {
        if !self.valid() {
            return Ok(None);
        }
        let first = DecisionQuery {
            schema_version: 1,
            run: self.run,
            ordinal: self.ordinal,
            effective_ns: self.earlier_ns,
            through: self.through,
        };
        let earlier = decision(first)?;
        if !earlier.answers(first) || earlier.through < self.after {
            return Ok(None);
        }
        let later_query = DecisionQuery {
            effective_ns: self.later_ns,
            through: Some(earlier.through),
            ..first
        };
        let later = decision(later_query)?;
        if !later.answers(later_query) {
            return Ok(None);
        }
        let history = history(HistoryQuery {
            schema_version: 1,
            run: self.run,
            ordinal: self.ordinal,
            through: later_query.through,
            after: self.after,
        })?;
        let comparison = Comparison {
            schema_version: 1,
            after: self.after,
            earlier,
            later,
            history,
        };
        if !comparison.valid() {
            return Ok(None);
        }
        let fits = serde_json::to_vec(&comparison).is_ok_and(|bytes| bytes.len() < MAX_BYTES);
        Ok(fits.then_some(comparison))
    }
}

#[derive(Serialize)]
pub struct Comparison {
    schema_version: u8,
    after: i64,
    earlier: Decision,
    later: Decision,
    history: History,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u8,
    after: i64,
    #[serde(deserialize_with = "wire::record")]
    earlier: Decision,
    #[serde(deserialize_with = "wire::record")]
    later: Decision,
    #[serde(deserialize_with = "wire::record")]
    history: History,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    NoDeclaration,
    SameDeclaration,
    Assigned,
    Withdrawn,
    Restored,
    Reassigned,
    VersionChanged,
    DeclarationUpdated,
}

impl Comparison {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
        let comparison = Self {
            schema_version: wire.schema_version,
            after: wire.after,
            earlier: wire.earlier,
            later: wire.later,
            history: wire.history,
        };
        comparison.valid().then_some(comparison)
    }

    pub fn earlier(&self) -> &Decision {
        &self.earlier
    }

    pub fn later(&self) -> &Decision {
        &self.later
    }

    pub fn history(&self) -> &History {
        &self.history
    }

    pub fn after(&self) -> i64 {
        self.after
    }

    pub fn change(&self) -> Change {
        use Change::*;
        match (self.earlier.declaration, self.later.declaration) {
            (_, None) => NoDeclaration,
            (None, Some(later)) if later.declaration.asset == 0 => Withdrawn,
            (None, Some(_)) => Assigned,
            (Some(earlier), Some(later)) if earlier == later => SameDeclaration,
            (Some(earlier), Some(later)) => {
                let old = earlier.declaration;
                let new = later.declaration;
                match (old.asset, new.asset) {
                    (0, 0) => DeclarationUpdated,
                    (_, 0) => Withdrawn,
                    (0, _) => Restored,
                    (a, b) if a != b => Reassigned,
                    _ if old.version != new.version => VersionChanged,
                    _ => DeclarationUpdated,
                }
            }
        }
    }

    fn valid(&self) -> bool {
        if self.schema_version != 1
            || self.earlier.effective_ns >= self.later.effective_ns
            || !self.history.valid_page(self.after)
            || !occurrence_snapshot::consistent(&self.earlier, &self.history, self.after)
            || !occurrence_snapshot::consistent(&self.later, &self.history, self.after)
        {
            return false;
        }
        // The latest eligible sequence cannot recede as the effective time
        // advances within the same immutable prefix.
        match (self.earlier.declaration, self.later.declaration) {
            (None, None) => true,
            (Some(_), None) => false,
            (None, Some(later)) => later.declaration.effective_ns > self.earlier.effective_ns,
            (Some(earlier), Some(later)) => {
                earlier == later
                    || (later.sequence > earlier.sequence
                        && later.declaration.event != earlier.declaration.event
                        && later.declaration.effective_ns > self.earlier.effective_ns)
            }
        }
    }
}
