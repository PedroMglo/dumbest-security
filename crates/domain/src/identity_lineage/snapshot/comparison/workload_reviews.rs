//! Explicit workload continuity for references to a matched recorded file object.
use super::{Endpoint, Evidence};
use crate::snapshot::MAX_PROFILES;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub mod source;

pub const MAX_WORKLOAD_REVIEWS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadReferenceOrigin {
    pub capture: i64,
    pub workload: u16,
    pub ordinal: u32,
}

impl WorkloadReferenceOrigin {
    pub fn from_reference_id(id: &str) -> Option<Self> {
        let mut parts = id.strip_prefix("reference.")?.split('.');
        let origin = Self {
            capture: parts.next()?.parse().ok()?,
            workload: parts.next()?.parse().ok()?,
            ordinal: parts.next()?.parse().ok()?,
        };
        (origin.valid() && parts.next().is_none() && origin.reference_id() == id).then_some(origin)
    }

    pub fn workload_id(self) -> String {
        format!("workload.{}.{}", self.capture, self.workload)
    }

    pub fn reference_id(self) -> String {
        format!(
            "reference.{}.{}.{:05}",
            self.capture, self.workload, self.ordinal
        )
    }

    fn valid(self) -> bool {
        self.capture > 0 && self.workload != 0 && (self.ordinal as usize) < MAX_PROFILES
    }

    fn key(self) -> super::Reference {
        ((self.capture, self.ordinal), self.workload)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewedObjectLocation {
    SameLocation,
    DifferentLocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadReview {
    #[serde(deserialize_with = "crate::wire::record")]
    pub before: WorkloadReferenceOrigin,
    #[serde(deserialize_with = "crate::wire::record")]
    pub after: WorkloadReferenceOrigin,
    pub observed_ns: i64,
    pub object_location: ReviewedObjectLocation,
}

impl WorkloadReview {
    pub fn observed_at(self) -> String {
        super::super::date(self.observed_ns)
    }
}

pub(super) fn validate(
    reviews: &[WorkloadReview],
    [before, after]: [&Endpoint<'_>; 2],
    evidence: &Evidence<'_>,
) -> Option<()> {
    if reviews.len() > MAX_WORKLOAD_REVIEWS
        || reviews
            .windows(2)
            .any(|pair| pair[0].before >= pair[1].before)
    {
        return None;
    }
    let mut workloads = BTreeSet::new();
    for review in reviews {
        let (first, last) = (review.before, review.after);
        let earlier = evidence.captures.get(&first.capture)?;
        let later = evidence.captures.get(&last.capture)?;
        if !first.valid()
            || !last.valid()
            || first.capture == last.capture
            || earlier.1 >= later.1
            || earlier.3 != later.3
            || !before.references.contains(&first.key())
            || !after.references.contains(&last.key())
            || !workloads.insert((first.capture, first.workload))
            || !workloads.insert((last.capture, last.workload))
            || review.observed_ns < evidence.references.get(&first.key())?.observed_ns()
            || review.observed_ns < evidence.references.get(&last.key())?.observed_ns()
        {
            return None;
        }
    }
    Some(())
}
