//! A complete, path-free impact projection of one capture's reference batch.
pub mod comparison;
pub mod set;

use super::{
    evaluate, nanos, read_second_label, write_second_label, Capture, OccurrenceImpact, Position,
    Times, WorkloadReferences,
};
use crate::{
    file_objects::history::VerifiedFormatObservation,
    formats::{read_label, write_label, FormatEvidence},
    scan_lineage::{
        reference_date, reference_page::ReferenceSummary, ReferenceReceipt, MAX_REFERENCES,
    },
    snapshot::Profile,
    wire::{self, Object},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

pub const MAX_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
    pub(super) label: FormatEvidence,
    #[serde(
        default,
        deserialize_with = "read_second_label",
        serialize_with = "write_second_label",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) second_label: Option<FormatEvidence>,
    #[serde(
        default,
        deserialize_with = "read_profile",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) profile: Option<Profile>,
    #[serde(deserialize_with = "wire::record")]
    pub(super) times: Times,
}

impl Query {
    pub fn new(label: FormatEvidence, as_of: &str, known_at: Option<&str>) -> Option<Self> {
        Self::with_labels(label, None, as_of, known_at)
    }

    pub fn with_labels(
        label: FormatEvidence,
        second_label: Option<FormatEvidence>,
        as_of: &str,
        known_at: Option<&str>,
    ) -> Option<Self> {
        if second_label == Some(label) {
            return None;
        }
        Some(Self {
            label,
            second_label,
            profile: None,
            times: Times::parse(as_of, known_at)?,
        })
    }

    pub fn with_profile(mut self, profile: Option<Profile>) -> Self {
        self.profile = profile;
        self
    }

    pub fn matches_profile(self, profile: Profile) -> bool {
        self.profile.is_none_or(|selected| selected == profile)
    }

    pub(super) fn valid_for(self, capture: &Capture) -> bool {
        self.second_label != Some(self.label) && self.times.valid_for(capture)
    }

    fn schema_version(self) -> u8 {
        if self.profile.is_some() {
            3
        } else if self.second_label.is_some() {
            2
        } else {
            1
        }
    }

    fn same_selection(self, other: Self) -> bool {
        self.profile == other.profile
            && ((self.label == other.label && self.second_label == other.second_label)
                || (self.second_label == Some(other.label)
                    && other.second_label == Some(self.label)))
    }
}

pub(crate) fn read_profile<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Profile>, D::Error> {
    Profile::deserialize(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    #[serde(deserialize_with = "wire::record")]
    pub position: Position,
    #[serde(deserialize_with = "observation")]
    pub observation: Option<VerifiedFormatObservation>,
}

fn observation<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<VerifiedFormatObservation>, D::Error> {
    Option::<Object<VerifiedFormatObservation>>::deserialize(d)
        .map(|item| item.map(|Object(value)| value))
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    capture: Capture,
    #[serde(deserialize_with = "wire::record")]
    query: Query,
    through: i64,
    #[serde(deserialize_with = "wire::record")]
    references: WorkloadReferences,
    #[serde(deserialize_with = "wire::records")]
    targets: Vec<Target>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_label: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    pub through: i64,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub effective_at: String,
    pub known_at: String,
    pub referenced_occurrences: usize,
    pub referenced_unobserved: usize,
    pub referenced_observed_after_known_at: usize,
    pub workloads: Vec<u16>,
    pub occurrences: Vec<OccurrenceImpact<'a>>,
    pub absence_is_not_proof: bool,
}

impl Snapshot {
    pub fn capture(&self) -> &Capture {
        &self.capture
    }

    pub fn new(
        capture: Capture,
        query: Query,
        through: i64,
        references_through: i64,
        receipt: Option<ReferenceReceipt>,
        targets: Vec<Target>,
    ) -> Option<Self> {
        let positions = targets
            .iter()
            .map(|target| target.position.ordinal)
            .collect();
        let references = WorkloadReferences::for_positions(references_through, &positions, receipt);
        let snapshot = Self {
            schema_version: query.schema_version(),
            capture,
            query,
            through,
            references,
            targets,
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

    fn valid(&self) -> bool {
        if self.schema_version != self.query.schema_version()
            || !self.capture.valid()
            || !self.query.valid_for(&self.capture)
            || self.through < 0
            || self.references.through < 0
            || self.targets.len() > MAX_REFERENCES
            || self
                .targets
                .windows(2)
                .any(|pair| pair[0].position.ordinal >= pair[1].position.ordinal)
        {
            return false;
        }
        let positions = self
            .targets
            .iter()
            .map(|target| target.position.ordinal)
            .collect();
        let mut sequences = BTreeSet::new();
        self.references
            .batch
            .valid(&self.capture, &positions, self.references.through)
            && self.references.batch.covers_batch(&positions)
            && self.targets.iter().all(|target| {
                let position = target.position;
                position.ordinal < self.capture.candidates
                    && position
                        .profile
                        .available_in(self.capture.profile_registry_version)
                    && target.observation.as_ref().is_none_or(|observation| {
                        self.query.matches_profile(position.profile)
                            && sequences.insert(observation.sequence)
                            && nanos(&observation.sample.observed_at).is_some()
                            && observation.valid_at(&self.capture, position, self.through)
                    })
            })
    }

    fn selected_targets(&self) -> impl Iterator<Item = &Target> {
        self.targets
            .iter()
            .filter(|target| self.query.matches_profile(target.position.profile))
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if !self.valid() {
            return None;
        }
        let entries = self.selected_targets().map(|target| {
            let observation = target
                .observation
                .as_ref()
                .map(|evidence| (evidence.sequence, &evidence.sample));
            (target.position, observation)
        });
        let times = self.query.times;
        let assessment = evaluate(
            self.query.label,
            self.query.second_label,
            times,
            &self.references,
            entries,
        )?;
        Some(Report {
            capture: &self.capture,
            label: self.query.label.label(),
            second_label: self.query.second_label.map(FormatEvidence::label),
            profile: self.query.profile,
            through: self.through,
            references_through: self.references.through,
            reference_coverage: self.references.summary(),
            effective_at: reference_date(times.effective_ns),
            known_at: reference_date(times.known_ns),
            referenced_occurrences: self.selected_targets().count(),
            referenced_unobserved: assessment.unobserved,
            referenced_observed_after_known_at: assessment.observed_after_known_at,
            workloads: assessment.workloads,
            occurrences: assessment.occurrences,
            absence_is_not_proof: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::{CredentialValueKind, Format, FormatSnapshot},
        scan_lineage::Declaration,
        snapshot::{Profile, MAX_PROFILES},
    };

    #[test]
    fn http_credential_list_impact_requires_a_literal_password_on_the_same_occurrence() {
        let at = "2026-03-01T00:00:00Z";
        let ns = super::super::nanos(at).unwrap();
        let list = Format::HttpCredentialUrlList;
        let literal = CredentialValueKind::Literal;
        let capture = Capture {
            sequence: 10,
            completed_at: at.into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 3,
        };
        let rows = [
            (list, literal),
            (list, CredentialValueKind::Empty),
            (Format::JsonObject, literal),
        ];
        let targets = rows
            .into_iter()
            .enumerate()
            .map(|(index, (format, kind))| {
                let ordinal = index as u32;
                let sample =
                    FormatSnapshot::with_credential_values(at, vec![(format, kind.into())], None)
                        .unwrap()
                        .sample_evidence(0)
                        .unwrap();
                Target {
                    position: Position {
                        ordinal,
                        profile: Profile::UnprofiledFile,
                    },
                    observation: Some(VerifiedFormatObservation {
                        sequence: i64::from(ordinal) + 1,
                        capture: capture.sequence,
                        ordinal,
                        sample,
                    }),
                }
            })
            .collect();
        let references = ReferenceReceipt {
            sequence: 1,
            declarations: (0..3)
                .map(|ordinal| Declaration::at_capture(15 + ordinal, ordinal, ns).unwrap())
                .collect(),
        };
        let query = Query::with_labels(
            FormatEvidence::Detected(list),
            Some(FormatEvidence::CredentialValue(literal)),
            at,
            None,
        )
        .unwrap();
        let snapshot = Snapshot::new(capture, query, 3, 1, Some(references), targets).unwrap();
        let reopened = Snapshot::decode(&snapshot.encode().unwrap()).unwrap();
        let report = reopened.report().unwrap();
        assert_eq!(report.workloads, [15]);
        assert_eq!(report.occurrences.len(), 1);
        assert_eq!(report.occurrences[0].position.ordinal, 0);
        assert_eq!(report.referenced_occurrences, 3);
    }

    #[test]
    fn scoped_impact_preserves_the_receipt_and_reports_only_selected_targets() {
        let query = Query::new(
            FormatEvidence::Detected(Format::JsonObject),
            "2026-03-03T00:00:00Z",
            None,
        )
        .unwrap()
        .with_profile(Some(Profile::Dotenv));
        let capture_at = |sequence: i64, at: &str| {
            let capture = Capture {
                sequence,
                completed_at: at.into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 3,
            };
            let targets = [Profile::Dotenv, Profile::UnprofiledFile, Profile::Dotenv]
                .into_iter()
                .enumerate()
                .map(|(index, profile)| {
                    let ordinal = index as u32;
                    Target {
                        position: Position { ordinal, profile },
                        observation: (index == 0).then(|| VerifiedFormatObservation {
                            sequence,
                            capture: sequence,
                            ordinal,
                            sample: FormatSnapshot::new(at, vec![(Format::JsonObject, true)])
                                .unwrap()
                                .sample_evidence(0)
                                .unwrap(),
                        }),
                    }
                })
                .collect();
            let receipt = ReferenceReceipt {
                sequence,
                declarations: (0..3)
                    .map(|ordinal| {
                        Declaration::at_capture(15 + ordinal, ordinal, nanos(at).unwrap()).unwrap()
                    })
                    .collect(),
            };
            Snapshot::new(capture, query, 2, 2, Some(receipt), targets).unwrap()
        };
        let earlier = || capture_at(1, "2026-03-01T00:00:00Z");
        let later = || capture_at(2, "2026-03-02T00:00:00Z");
        let mut wire = serde_json::to_value(earlier()).unwrap();
        assert_eq!(wire["schema_version"], 3);
        let reopen =
            |wire: &serde_json::Value| Snapshot::decode(&serde_json::to_vec(wire).unwrap());
        let snapshot = reopen(&wire).unwrap();
        let report = snapshot.report().unwrap();
        assert_eq!(report.profile, Some(Profile::Dotenv));
        assert_eq!(report.reference_coverage.declared, 3);
        assert_eq!(report.referenced_occurrences, 2);
        assert_eq!(report.referenced_unobserved, 1);
        assert_eq!(report.workloads, [15]);
        wire["targets"][1]["observation"] = wire["targets"][0]["observation"].clone();
        wire["targets"][1]["observation"]["ordinal"] = serde_json::json!(1);
        wire["targets"][1]["observation"]["sequence"] = serde_json::json!(2);
        assert!(reopen(&wire).is_none());
        wire["targets"].as_array_mut().unwrap().remove(1);
        assert!(reopen(&wire).is_none());

        let mut set = set::Builder::new(query, 2, 2, true);
        set.add_capture(earlier()).unwrap();
        set.add_capture(later()).unwrap();
        let set::Output::Snapshot(set) = set.finish().unwrap() else {
            panic!("expected impact snapshots");
        };
        let set = set::SnapshotSet::decode(&set.encode().unwrap()).unwrap();
        let report = serde_json::to_value(set.report().unwrap()).unwrap();
        assert_eq!(report["profile"], "dotenv");
        assert_eq!(report["captures"][1]["workloads"], serde_json::json!([15]));

        let comparison = comparison::Comparison::new(
            earlier(),
            later(),
            comparison::Alignment {
                workloads: Vec::new(),
            },
        )
        .unwrap();
        let bytes = comparison.encode().unwrap();
        let comparison = comparison::Comparison::decode(&bytes).unwrap();
        let report = comparison.report().unwrap();
        assert_eq!(report.profile, Some(Profile::Dotenv));
        assert_eq!(report.workloads.len(), 4);
        let run = crate::RunId::parse("profile-comparison").unwrap();
        let summary = comparison::Comparison::stored_summary(&run, &bytes).unwrap();
        assert_eq!(summary.profile, Some(Profile::Dotenv));
        let page = comparison::storage::Page::from_window(vec![summary]).unwrap();
        assert_eq!(page.schema_version, 3);
    }

    #[test]
    fn replays_all_target_observations_in_a_full_reference_receipt() {
        let at = "2026-03-01T00:00:00Z";
        let sample = FormatSnapshot::new(at, vec![(Format::JsonObject, true)])
            .unwrap()
            .sample_evidence(0)
            .unwrap();
        let ns = super::super::nanos(at).unwrap();
        let first = MAX_PROFILES - MAX_REFERENCES;
        let targets = (first..MAX_PROFILES)
            .map(|ordinal| Target {
                position: Position {
                    ordinal: ordinal as u32,
                    profile: Profile::UnprofiledFile,
                },
                observation: Some(VerifiedFormatObservation {
                    sequence: i64::MAX - MAX_PROFILES as i64 + ordinal as i64,
                    capture: i64::MAX,
                    ordinal: ordinal as u32,
                    sample: sample.clone(),
                }),
            })
            .collect();
        let declarations = (first..MAX_PROFILES)
            .map(|ordinal| {
                Declaration::at_capture(
                    u16::MAX - (MAX_PROFILES - ordinal) as u16,
                    ordinal as u16,
                    ns,
                )
                .unwrap()
            })
            .collect();
        let query = Query::new(FormatEvidence::Detected(Format::JsonObject), at, None).unwrap();
        let snapshot = Snapshot::new(
            Capture {
                sequence: i64::MAX,
                completed_at: at.into(),
                complete: true,
                profile_registry_version: 4,
                candidates: MAX_PROFILES as u32,
            },
            query,
            i64::MAX,
            i64::MAX,
            Some(ReferenceReceipt {
                sequence: i64::MAX,
                declarations,
            }),
            targets,
        )
        .unwrap();
        let reopened = Snapshot::decode(&snapshot.encode().unwrap()).unwrap();
        assert_eq!(reopened, snapshot);
        let report = reopened.report().unwrap();
        assert_eq!(report.workloads.len(), MAX_REFERENCES);
        assert_eq!(report.occurrences.len(), MAX_REFERENCES);
        assert_eq!(report.referenced_occurrences, MAX_REFERENCES);
        assert_eq!(report.referenced_unobserved, 0);
    }
}
