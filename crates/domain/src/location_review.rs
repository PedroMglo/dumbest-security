//! Recorded attention for one scoped location.
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pending,
    Investigate,
    Reviewed,
}

impl State {
    pub fn parse(label: &str) -> Option<Self> {
        Some(match label {
            "pending" => Self::Pending,
            "investigate" => Self::Investigate,
            "reviewed" => Self::Reviewed,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Investigate => "investigate",
            Self::Reviewed => "reviewed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewEvidence {
    pub event: Option<NonZeroU32>,
    pub state: State,
    pub owner_known: bool,
    pub carried: bool,
    pub changed: bool,
}

impl ReviewEvidence {
    pub fn requires_review(self, complete: bool) -> bool {
        self.state != State::Reviewed
            || !self.owner_known
            || self.carried
            || self.changed
            || !complete
    }

    pub(crate) fn valid(self) -> bool {
        if self.event.is_none() {
            self.state == State::Pending && !self.owner_known && !self.carried && !self.changed
        } else {
            !self.changed || self.carried
        }
    }
}
