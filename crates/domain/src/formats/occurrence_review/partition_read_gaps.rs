//! Path-free read coverage for one authenticated partition plan page.
use super::{
    capture_coverage::{CaptureCoverage, ReadCoverage},
    capture_impact::read_profile,
    ReadGap,
};
pub use crate::coverage::PlanPage;
use crate::{
    snapshot::Profile,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cutoffs {
    pub scans: i64,
    pub observations: i64,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Partition {
    Missing {},
    ScopeConflict {},
    Saved {
        #[serde(deserialize_with = "wire::record")]
        coverage: CaptureCoverage,
        #[serde(
            default,
            deserialize_with = "read_profile_reads",
            skip_serializing_if = "Option::is_none"
        )]
        profile_reads: Option<ReadCoverage>,
    },
}

fn read_profile_reads<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ReadCoverage>, D::Error> {
    wire::record(d).map(Some)
}

impl Partition {
    pub fn matching_reads(&self, gap: ReadGap) -> Option<usize> {
        let Self::Saved {
            coverage,
            profile_reads,
        } = self
        else {
            return None;
        };
        let reads = profile_reads.unwrap_or_else(|| coverage.reads());
        gap.matching_count(reads.coverage, reads.prefix_observed)
    }

    fn complete(&self) -> bool {
        matches!(self, Self::Saved { coverage, profile_reads }
            if coverage.capture.complete
                && profile_reads.unwrap_or_else(|| coverage.reads()).content_complete())
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    pub page: PlanPage,
    #[serde(deserialize_with = "wire::record")]
    pub cutoffs: Cutoffs,
    pub reason: ReadGap,
    #[serde(
        default,
        deserialize_with = "read_profile",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile: Option<Profile>,
    #[serde(deserialize_with = "wire::records")]
    pub partitions: Vec<Partition>,
}

impl Snapshot {
    pub fn new(
        page: PlanPage,
        cutoffs: Cutoffs,
        reason: ReadGap,
        profile: Option<Profile>,
        partitions: Vec<Partition>,
    ) -> Option<Self> {
        let snapshot = Self {
            schema_version: 1,
            page,
            cutoffs,
            reason,
            profile,
            partitions,
        };
        snapshot.valid().then_some(snapshot)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(snapshot): Object<Self> = serde_json::from_slice(bytes).ok()?;
        snapshot.valid().then_some(snapshot)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn complete(&self) -> bool {
        self.page.complete_directory_listing && self.partitions.iter().all(Partition::complete)
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && validated_reads(self.page, self.cutoffs, self.profile, &self.partitions).is_some()
    }
}

pub(super) fn validated_reads(
    page: PlanPage,
    cutoffs: Cutoffs,
    profile: Option<Profile>,
    partitions: &[Partition],
) -> Option<(ReadCoverage, Option<ReadCoverage>)> {
    if !page.valid(partitions.len())
        || cutoffs.scans < 0
        || cutoffs.observations < 0
        || profile.is_some_and(|profile| !profile.available_in(page.profile_registry_version))
    {
        return None;
    }
    let mut sequences = BTreeSet::new();
    let mut overall = ReadCoverage::default();
    let mut selected = profile.map(|_| ReadCoverage::default());
    for partition in partitions {
        let Partition::Saved {
            coverage,
            profile_reads,
        } = partition
        else {
            continue;
        };
        if !coverage.valid()
            || coverage.capture.profile_registry_version != page.profile_registry_version
            || coverage.capture.sequence > cutoffs.scans
            || !sequences.insert(coverage.capture.sequence)
            || profile.is_some() != profile_reads.is_some()
            || profile_reads.is_some_and(|reads| !reads.is_subset_of(coverage.reads()))
        {
            return None;
        }
        add_reads(&mut overall, coverage.reads());
        if let Some((total, reads)) = selected.as_mut().zip(*profile_reads) {
            add_reads(total, reads);
        }
    }
    (u64::from(overall.coverage.observed) <= cutoffs.observations as u64)
        .then_some((overall, selected))
}

fn add_reads(total: &mut ReadCoverage, reads: ReadCoverage) {
    // At most MAX_PLAN_PARTITIONS captures of at most MAX_PROFILES each.
    total.coverage.observed += reads.coverage.observed;
    total.coverage.awaiting_observation += reads.coverage.awaiting_observation;
    total.coverage.above_read_limit += reads.coverage.above_read_limit;
    total.coverage.untracked += reads.coverage.untracked;
    total.prefix_observed += reads.prefix_observed;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{file_objects::history::Capture, formats::occurrence_review::Coverage};
    use serde_json::{json, Value};

    #[test]
    fn validates_partition_positions_cutoffs_and_profile_coverage() {
        let snapshot = Snapshot::new(
            PlanPage {
                index: 2,
                pages: 2,
                first_partition: 513,
                total_partitions: 515,
                profile_registry_version: 5,
                complete_directory_listing: true,
            },
            Cutoffs {
                scans: 9,
                observations: 5,
            },
            ReadGap::Any,
            Some(Profile::Dotenv),
            vec![
                Partition::Missing {},
                Partition::ScopeConflict {},
                Partition::Saved {
                    coverage: CaptureCoverage {
                        capture: Capture {
                            sequence: 9,
                            completed_at: "2026-03-01T10:00:00Z".into(),
                            complete: true,
                            profile_registry_version: 5,
                            candidates: 3,
                        },
                        coverage: Coverage {
                            observed: 2,
                            awaiting_observation: 1,
                            ..Coverage::default()
                        },
                        prefix_observed: 1,
                    },
                    profile_reads: Some(ReadCoverage {
                        coverage: Coverage {
                            observed: 1,
                            ..Coverage::default()
                        },
                        prefix_observed: 1,
                    }),
                },
            ],
        )
        .unwrap();
        assert!(!snapshot.complete());
        assert_eq!(snapshot.partitions[2].matching_reads(ReadGap::Any), Some(1));
        assert_eq!(
            snapshot.partitions[2].matching_reads(ReadGap::AwaitingObservation),
            Some(0)
        );
        let bytes = snapshot.encode().unwrap();
        assert_eq!(Snapshot::decode(&bytes), Some(snapshot));
        let original: Value = serde_json::from_slice(&bytes).unwrap();
        for (pointer, value) in [
            ("/page/first_partition", json!(512)),
            ("/page/total_partitions", json!(514)),
            ("/cutoffs/scans", json!(8)),
            ("/cutoffs/observations", json!(1)),
            ("/partitions/2/profile_reads/prefix_observed", json!(2)),
            (
                "/partitions/2/coverage/capture/profile_registry_version",
                json!(4),
            ),
            ("/profile", Value::Null),
        ] {
            let mut altered = original.clone();
            *altered.pointer_mut(pointer).unwrap() = value;
            assert!(
                Snapshot::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
                "{pointer}"
            );
        }
        let mut altered = original;
        altered["partitions"][0]["path"] = json!("synthetic-private");
        assert!(Snapshot::decode(&serde_json::to_vec(&altered).unwrap()).is_none());
    }
}
