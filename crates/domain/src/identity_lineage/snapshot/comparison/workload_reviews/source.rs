//! Portable outcome of a local file object comparison and its two scan bindings.
use super::{ReviewedObjectLocation, WorkloadReferenceOrigin, MAX_WORKLOAD_REVIEWS};
use crate::{
    identity_lineage::journal::ComparisonQuery,
    snapshot::{Snapshot, MAX_BYTES},
    wire::{record, records, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_SOURCE_BYTES: usize = 2 * MAX_BYTES + 1024;
pub const MAX_REVIEW_BYTES: usize = 8192;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub run: u32,
    pub source_capture: i64,
    pub ordinal: u32,
    #[serde(deserialize_with = "record")]
    pub scan: Snapshot,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    schema_version: u8,
    #[serde(deserialize_with = "record")]
    earlier: Endpoint,
    #[serde(deserialize_with = "record")]
    later: Endpoint,
    pub location: ReviewedObjectLocation,
}

impl Source {
    pub fn new(
        earlier: Endpoint,
        later: Endpoint,
        location: ReviewedObjectLocation,
    ) -> Option<Self> {
        let source = Self {
            schema_version: 1,
            earlier,
            later,
            location,
        };
        source.valid().then_some(source)
    }

    pub fn endpoints(&self) -> [&Endpoint; 2] {
        [&self.earlier, &self.later]
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SOURCE_BYTES {
            return None;
        }
        let Object(source): Object<Self> = serde_json::from_slice(bytes).ok()?;
        source.valid().then_some(source)
    }

    fn valid(&self) -> bool {
        let [earlier, later] = self.endpoints();
        self.schema_version == 1
            && earlier.source_capture < later.source_capture
            && earlier.run != later.run
            && earlier.scan.completed_ns() < later.scan.completed_ns()
            && earlier.scan.summary().profile_registry_version
                == later.scan.summary().profile_registry_version
            && [earlier, later].iter().all(|side| {
                side.run > 0
                    && side.source_capture > 0
                    && side.scan.profile_at(side.ordinal).is_some()
                    && side.scan.graph().is_ok()
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    before: String,
    after: String,
    observed_ns: i64,
}

pub struct ReviewSelection {
    pub before: WorkloadReferenceOrigin,
    pub after: WorkloadReferenceOrigin,
    pub observed_ns: i64,
}

pub fn decode_comparison(bytes: &[u8]) -> Option<(ComparisonQuery, Vec<ReviewSelection>)> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        schema_version: u8,
        #[serde(deserialize_with = "record")]
        comparison: ComparisonQuery,
        #[serde(deserialize_with = "records")]
        reviews: Vec<Selection>,
    }

    if let Some(query) = ComparisonQuery::decode(bytes) {
        return Some((query, Vec::new()));
    }
    if bytes.len() > MAX_REVIEW_BYTES {
        return None;
    }
    let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
    if wire.schema_version != 1
        || !wire.comparison.valid()
        || !wire.comparison.includes_references()
        || !(1..=MAX_WORKLOAD_REVIEWS).contains(&wire.reviews.len())
    {
        return None;
    }
    let mut workloads = BTreeSet::new();
    let reviews = wire
        .reviews
        .into_iter()
        .map(|pair| {
            let before = WorkloadReferenceOrigin::from_reference_id(&pair.before)?;
            let after = WorkloadReferenceOrigin::from_reference_id(&pair.after)?;
            if before.capture == after.capture || pair.observed_ns < 0 {
                return None;
            }
            for side in [before, after] {
                u32::try_from(side.capture).ok()?;
                if !workloads.insert((side.capture, side.workload)) {
                    return None;
                }
            }
            Some(ReviewSelection {
                before,
                after,
                observed_ns: pair.observed_ns,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some((wire.comparison, reviews))
}
