//! Explicit workload alignment between two capture-local declaration sets.
use super::MAX_REFERENCES;
use crate::wire;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadPair {
    pub earlier: u16,
    pub later: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Alignment {
    #[serde(deserialize_with = "wire::records")]
    pub workloads: Vec<WorkloadPair>,
}

impl Alignment {
    pub(crate) fn sort(&mut self) {
        self.workloads.sort_unstable_by_key(|pair| pair.earlier);
    }

    pub(crate) fn valid_pairs(&self) -> bool {
        let mut later = BTreeSet::new();
        self.workloads.len() <= MAX_REFERENCES
            && self
                .workloads
                .windows(2)
                .all(|pair| pair[0].earlier < pair[1].earlier)
            && self
                .workloads
                .iter()
                .all(|pair| pair.earlier != 0 && pair.later != 0 && later.insert(pair.later))
    }

    pub(crate) fn valid(&self, earlier: &BTreeSet<u16>, later: BTreeSet<u16>) -> bool {
        self.valid_pairs()
            && self
                .workloads
                .iter()
                .all(|pair| earlier.contains(&pair.earlier) && later.contains(&pair.later))
    }
}
