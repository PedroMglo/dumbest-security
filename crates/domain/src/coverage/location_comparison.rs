//! Metadata-only location set counts for two groups of recorded captures.
use serde::{Deserialize, Serialize};

pub const MAX_LOCATION_COVERAGE_CAPTURES: usize = 4096;
pub const MAX_COMPARISON_OBSERVATIONS: u64 = 8_000_000;
pub const MAX_COMPARED_PLANS: usize = 64;
pub const MAX_BYTES: usize = 4096;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocationCohort {
    pub captures: usize,
    pub partial_captures: usize,
    pub observations: u64,
    pub distinct_locations: u64,
}

impl LocationCohort {
    fn valid(&self) -> bool {
        (1..=MAX_LOCATION_COVERAGE_CAPTURES).contains(&self.captures)
            && self.partial_captures <= self.captures
            && self.distinct_locations <= self.observations
            && (self.distinct_locations == 0) == (self.observations == 0)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocationCohortDifference {
    pub earlier: LocationCohort,
    pub later: LocationCohort,
    pub shared_locations: u64,
    pub only_observed_earlier: u64,
    pub only_observed_later: u64,
    pub absence_is_not_proof: bool,
}

impl LocationCohortDifference {
    fn valid(&self) -> bool {
        self.earlier.valid()
            && self.later.valid()
            && self.absence_is_not_proof
            && self
                .earlier
                .observations
                .checked_add(self.later.observations)
                .is_some_and(|total| total <= MAX_COMPARISON_OBSERVATIONS)
            && self
                .shared_locations
                .checked_add(self.only_observed_earlier)
                == Some(self.earlier.distinct_locations)
            && self.shared_locations.checked_add(self.only_observed_later)
                == Some(self.later.distinct_locations)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u32,
    metadata_only: bool,
    pub scans_through: i64,
    pub earlier_plans: usize,
    pub earlier_incomplete_listings: usize,
    pub later_plans: usize,
    pub later_incomplete_listings: usize,
    pub comparison: LocationCohortDifference,
}

impl Snapshot {
    pub fn new(
        scans_through: i64,
        earlier_plans: usize,
        earlier_incomplete_listings: usize,
        later_plans: usize,
        later_incomplete_listings: usize,
        comparison: LocationCohortDifference,
    ) -> Option<Self> {
        let snapshot = Self {
            schema_version: 1,
            metadata_only: true,
            scans_through,
            earlier_plans,
            earlier_incomplete_listings,
            later_plans,
            later_incomplete_listings,
            comparison,
        };
        snapshot.valid().then_some(snapshot)
    }

    fn valid(&self) -> bool {
        let comparison = &self.comparison;
        self.schema_version == 1
            && self.metadata_only
            && comparison.valid()
            && self.scans_through
                >= (comparison.earlier.captures + comparison.later.captures) as i64
            && (1..=comparison.earlier.captures).contains(&self.earlier_plans)
            && (1..=comparison.later.captures).contains(&self.later_plans)
            && self.earlier_plans + self.later_plans <= MAX_COMPARED_PLANS
            && self.earlier_incomplete_listings <= self.earlier_plans
            && self.later_incomplete_listings <= self.later_plans
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let snapshot: Self = serde_json::from_slice(bytes).ok()?;
        snapshot.valid().then_some(snapshot)
    }

    pub fn partial(&self) -> bool {
        self.earlier_incomplete_listings > 0
            || self.later_incomplete_listings > 0
            || self.comparison.earlier.partial_captures > 0
            || self.comparison.later.partial_captures > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn a_portable_comparison_accepts_only_consistent_bounded_counts() {
        let report = json!({
            "schema_version":1,
            "metadata_only":true,
            "scans_through":11,
            "earlier_plans":2,
            "earlier_incomplete_listings":0,
            "later_plans":2,
            "later_incomplete_listings":1,
            "comparison":{
                "earlier":{"captures":4,"partial_captures":1,"observations":8,"distinct_locations":6},
                "later":{"captures":6,"partial_captures":0,"observations":7,"distinct_locations":5},
                "shared_locations":3,
                "only_observed_earlier":3,
                "only_observed_later":2,
                "absence_is_not_proof":true
            }
        });
        let bytes = serde_json::to_vec(&report).unwrap();
        let decoded = Snapshot::decode(&bytes).unwrap();
        assert!(decoded.partial());
        assert_eq!(serde_json::to_value(decoded).unwrap(), report);
        for (field, value) in [
            ("/schema_version", json!(2)),
            ("/metadata_only", json!(false)),
            ("/scans_through", json!(9)),
            ("/earlier_plans", json!(0)),
            ("/later_incomplete_listings", json!(3)),
            ("/comparison/earlier/partial_captures", json!(5)),
            (
                "/comparison/earlier/observations",
                json!(MAX_COMPARISON_OBSERVATIONS),
            ),
            ("/comparison/later/distinct_locations", json!(8)),
            ("/comparison/shared_locations", json!(4)),
            ("/comparison/only_observed_later", json!(u64::MAX)),
            ("/comparison/absence_is_not_proof", json!(false)),
        ] {
            let mut changed = report.clone();
            *changed.pointer_mut(field).unwrap() = value;
            assert!(
                Snapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none(),
                "{field}"
            );
        }
        let mut extraneous = report.clone();
        extraneous["comparison"]["earlier"]["path"] = Value::String("/synthetic/CANARY".into());
        assert!(Snapshot::decode(&serde_json::to_vec(&extraneous).unwrap()).is_none());
        let duplicate = String::from_utf8(bytes).unwrap().replace(
            "\"metadata_only\":true",
            "\"metadata_only\":true,\"metadata_only\":true",
        );
        assert!(Snapshot::decode(duplicate.as_bytes()).is_none());
        assert!(Snapshot::decode(&vec![b' '; MAX_BYTES + 1]).is_none());
    }
}
