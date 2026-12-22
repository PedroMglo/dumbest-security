//! Portable counts for the selected captures at one observation cutoff.
use super::{
    capture_impact::{read_profile, set::MAX_CAPTURES},
    Capture, Coverage, Observation,
};
use crate::{
    snapshot::Profile,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_REQUEST_BYTES: usize = 40 * 1024;

pub struct Request {
    pub runs: Vec<RunId>,
    pub through: Option<i64>,
    pub profile: Option<Profile>,
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Selection {
            schema_version: u8,
            runs: Vec<String>,
            through: Option<i64>,
            #[serde(default, deserialize_with = "read_profile")]
            profile: Option<Profile>,
        }

        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(selection): Object<Selection> = serde_json::from_slice(bytes).ok()?;
        let version = if selection.profile.is_some() { 2 } else { 1 };
        if selection.schema_version != version
            || !(1..=MAX_CAPTURES).contains(&selection.runs.len())
            || selection.through.is_some_and(|through| through < 0)
            || selection.runs.iter().collect::<BTreeSet<_>>().len() != selection.runs.len()
        {
            return None;
        }
        Some(Self {
            runs: selection
                .runs
                .iter()
                .map(|run| RunId::parse(run))
                .collect::<Option<_>>()?,
            through: selection.through,
            profile: selection.profile,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCoverage {
    #[serde(deserialize_with = "wire::record")]
    pub coverage: Coverage,
    pub prefix_observed: u32,
}

impl ReadCoverage {
    pub fn record(&mut self, observation: &Observation) {
        self.coverage.record(observation);
        if matches!(observation, Observation::Observed { sample, .. } if sample.prefix_only) {
            self.prefix_observed += 1;
        }
    }

    pub fn candidates(self) -> u64 {
        self.coverage.total()
    }

    pub fn content_complete(self) -> bool {
        self.candidates() == u64::from(self.coverage.observed) && self.prefix_observed == 0
    }

    pub(super) fn is_subset_of(self, overall: Self) -> bool {
        self.prefix_observed <= self.coverage.observed
            && self.prefix_observed <= overall.prefix_observed
            && overall.coverage.supports(self.coverage)
            && self.coverage.observed - self.prefix_observed
                <= overall.coverage.observed - overall.prefix_observed
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureCoverage {
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    #[serde(deserialize_with = "wire::record")]
    pub coverage: Coverage,
    pub prefix_observed: u32,
}

impl CaptureCoverage {
    pub(super) fn valid(&self) -> bool {
        self.capture.valid()
            && self.coverage.accounts_for(self.capture.candidates)
            && self.prefix_observed <= self.coverage.observed
    }

    pub fn complete(&self) -> bool {
        self.capture.complete && self.content_complete()
    }

    pub fn content_complete(&self) -> bool {
        self.coverage.observed == self.capture.candidates && self.prefix_observed == 0
    }

    pub fn reads(&self) -> ReadCoverage {
        ReadCoverage {
            coverage: self.coverage,
            prefix_observed: self.prefix_observed,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileCoverage {
    profile: Profile,
    #[serde(deserialize_with = "wire::records")]
    reads: Vec<ReadCoverage>,
}

fn read_profile_coverage<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ProfileCoverage>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Snapshot {
    schema_version: u8,
    through: i64,
    captures: Vec<CaptureCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_coverage: Option<ProfileCoverage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotWire {
    schema_version: u8,
    through: i64,
    #[serde(deserialize_with = "wire::records")]
    captures: Vec<CaptureCoverage>,
    #[serde(default, deserialize_with = "read_profile_coverage")]
    profile_coverage: Option<ProfileCoverage>,
}

impl Snapshot {
    pub fn new(through: i64, captures: Vec<CaptureCoverage>) -> Option<Self> {
        let snapshot = Self {
            schema_version: 1,
            through,
            captures,
            profile_coverage: None,
        };
        snapshot.valid().then_some(snapshot)
    }

    pub fn with_profile(mut self, profile: Profile, reads: Vec<ReadCoverage>) -> Option<Self> {
        self.schema_version = if self.is_local_metadata() { 4 } else { 2 };
        self.profile_coverage = Some(ProfileCoverage { profile, reads });
        self.valid().then_some(self)
    }

    pub fn with_local_metadata(mut self) -> Option<Self> {
        self.schema_version = if self.profile_coverage.is_some() {
            4
        } else {
            3
        };
        self.valid().then_some(self)
    }

    pub fn is_local_metadata(&self) -> bool {
        matches!(self.schema_version, 3 | 4)
    }

    fn valid(&self) -> bool {
        let mut sequences = BTreeSet::new();
        (1..=MAX_CAPTURES).contains(&self.captures.len())
            && (!self.is_local_metadata() || self.through == 0)
            && self
                .captures
                .iter()
                .all(|row| row.valid() && sequences.insert(row.capture.sequence))
            && u64::try_from(self.through).is_ok_and(|through| {
                self.captures
                    .iter()
                    .map(|row| u64::from(row.coverage.observed))
                    .sum::<u64>()
                    <= through
            })
            && match (self.schema_version, &self.profile_coverage) {
                (1 | 3, None) => true,
                (2 | 4, Some(profile)) => {
                    profile.reads.len() == self.captures.len()
                        && self
                            .captures
                            .iter()
                            .zip(&profile.reads)
                            .all(|(capture, reads)| {
                                profile
                                    .profile
                                    .available_in(capture.capture.profile_registry_version)
                                    && reads.is_subset_of(capture.reads())
                            })
                }
                _ => false,
            }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(snapshot): Object<SnapshotWire> = serde_json::from_slice(bytes).ok()?;
        let snapshot = Self {
            schema_version: snapshot.schema_version,
            through: snapshot.through,
            captures: snapshot.captures,
            profile_coverage: snapshot.profile_coverage,
        };
        snapshot.valid().then_some(snapshot)
    }

    pub fn encode(&self) -> Option<String> {
        let bytes = serde_json::to_string(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn captures(&self) -> &[CaptureCoverage] {
        &self.captures
    }

    pub fn through(&self) -> i64 {
        self.through
    }

    pub fn profile(&self) -> Option<Profile> {
        self.profile_coverage.as_ref().map(|scope| scope.profile)
    }

    pub fn profile_reads(&self, index: usize) -> Option<ReadCoverage> {
        self.profile_coverage.as_ref()?.reads.get(index).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn coverage_snapshot_refuses_inconsistent_counts_or_capture_identity() {
        let row = || CaptureCoverage {
            capture: Capture {
                sequence: 2,
                completed_at: "2026-03-01T00:00:00Z".into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 5,
            },
            coverage: Coverage {
                observed: 2,
                awaiting_observation: 1,
                above_read_limit: 1,
                untracked: 1,
            },
            prefix_observed: 1,
        };
        assert!(Snapshot::new(1, vec![row()]).is_none());
        assert!(Snapshot::new(4, vec![row(), row()]).is_none());
        let snapshot = Snapshot::new(2, vec![row()]).unwrap();
        let bytes = snapshot.encode().unwrap();
        assert_eq!(Snapshot::decode(bytes.as_bytes()), Some(snapshot));
        let original: Value = serde_json::from_str(&bytes).unwrap();
        for (field, value) in [
            ("/schema_version", json!(2)),
            ("/captures/0/prefix_observed", json!(3)),
            ("/captures/0/capture/candidates", json!(4)),
            ("/captures/0/capture/completed_at", json!("invalid")),
            ("/captures/0/coverage/untracked", json!(u32::MAX)),
            ("/captures/0/coverage", json!([2, 1, 1, 1])),
        ] {
            let mut altered = original.clone();
            *altered.pointer_mut(field).unwrap() = value;
            assert!(Snapshot::decode(&serde_json::to_vec(&altered).unwrap()).is_none());
        }
        let reads = ReadCoverage {
            coverage: Coverage {
                observed: 1,
                ..Coverage::default()
            },
            prefix_observed: 1,
        };
        let scoped = Snapshot::new(2, vec![row()])
            .unwrap()
            .with_profile(Profile::Dotenv, vec![reads])
            .unwrap();
        assert_eq!(scoped.profile_reads(0), Some(reads));
        assert!(!reads.content_complete());
        let bytes = scoped.encode().unwrap();
        assert_eq!(Snapshot::decode(bytes.as_bytes()), Some(scoped));
        for (field, value) in [
            ("/profile_coverage/reads/0/prefix_observed", json!(2)),
            ("/profile_coverage/reads/0/coverage/observed", json!(0)),
            ("/profile_coverage/reads", json!([])),
            ("/profile_coverage/profile", json!("unknown-profile")),
            ("/schema_version", json!(1)),
        ] {
            let mut altered: Value = serde_json::from_str(&bytes).unwrap();
            *altered.pointer_mut(field).unwrap() = value;
            assert!(Snapshot::decode(&serde_json::to_vec(&altered).unwrap()).is_none());
        }
        let mut altered = original;
        altered["captures"][0]["scan"] = json!("local-run");
        assert!(Snapshot::decode(&serde_json::to_vec(&altered).unwrap()).is_none());
    }

    #[test]
    fn coverage_request_requires_explicit_profile_schema() {
        let request = Request::decode(
            br#"{"schema_version":2,"runs":["41","42"],"through":5,"profile":"dotenv"}"#,
        )
        .unwrap();
        assert_eq!(request.profile, Some(Profile::Dotenv));
        assert_eq!(request.through, Some(5));
        for bytes in [
            br#"{"schema_version":2,"runs":["41"]}"#.as_slice(),
            br#"{"schema_version":2,"runs":["41"],"profile":null}"#,
            br#"{"schema_version":1,"runs":["41"],"profile":"dotenv"}"#,
        ] {
            assert!(Request::decode(bytes).is_none());
        }
    }
}
