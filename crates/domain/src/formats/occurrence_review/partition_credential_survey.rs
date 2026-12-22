//! Credential assessments for the verified captures on one plan page.
use super::{
    capture_impact::read_profile,
    partition_read_gaps::{validated_reads, Cutoffs, Partition, PlanPage},
    CredentialSurvey, UnassessedReason,
};
use crate::{
    snapshot::Profile,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 320 * 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    pub page: PlanPage,
    #[serde(deserialize_with = "wire::record")]
    pub cutoffs: Cutoffs,
    #[serde(
        default,
        deserialize_with = "read_profile",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile: Option<Profile>,
    #[serde(deserialize_with = "wire::records")]
    pub partitions: Vec<Partition>,
    #[serde(deserialize_with = "wire::record")]
    pub survey: CredentialSurvey,
}

impl Snapshot {
    pub fn new(
        page: PlanPage,
        cutoffs: Cutoffs,
        profile: Option<Profile>,
        partitions: Vec<Partition>,
        survey: CredentialSurvey,
    ) -> Option<Self> {
        let snapshot = Self {
            schema_version: 1,
            page,
            cutoffs,
            profile,
            partitions,
            survey,
        };
        snapshot.valid()?;
        Some(snapshot)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(snapshot): Object<Self> = serde_json::from_slice(bytes).ok()?;
        snapshot.valid()?;
        Some(snapshot)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.valid()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn complete(&self) -> bool {
        self.page.complete_directory_listing
            && self.partitions.iter().all(|partition| {
                matches!(partition, Partition::Saved { coverage, .. } if coverage.capture.complete)
            })
            && !self.survey.has_unassessed()
    }

    fn valid(&self) -> Option<()> {
        if self.schema_version != 1 {
            return None;
        }
        let (overall, selected) =
            validated_reads(self.page, self.cutoffs, self.profile, &self.partitions)?;
        self.survey
            .validate(overall.coverage, selected.map(|reads| reads.coverage), &[])?;
        let rules = self
            .survey
            .capture()
            .iter()
            .map(|rule| (rule, overall.prefix_observed));
        let profile_rules = self
            .survey
            .profile()
            .zip(selected)
            .into_iter()
            .flat_map(|(rules, reads)| rules.iter().map(move |rule| (rule, reads.prefix_observed)));
        rules
            .chain(profile_rules)
            .all(|(rule, prefixes)| {
                let header_only = rule.reason_count(UnassessedReason::PrefixOnly);
                let old_rules = rule.reason_count(UnassessedReason::RuleVersion);
                // A prefix can match, predate the rule, or be unassessed as a
                // header. It cannot support a no-match result.
                header_only <= prefixes
                    && rule.counts().observed + header_only as usize + old_rules as usize
                        >= prefixes as usize
            })
            .then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        file_objects::history::Capture,
        formats::{
            occurrence_review::{
                capture_coverage::{CaptureCoverage, ReadCoverage},
                Coverage,
            },
            FormatEvidence,
        },
    };
    use serde_json::{json, Value};

    #[test]
    fn validates_survey_against_saved_partition_counts() {
        let rules = |pending: u32| {
            FormatEvidence::credential_observations()
                .map(|rule| {
                    let mut reasons = vec![json!({"reason":"prefix_only","count":1})];
                    if pending > 0 {
                        reasons.push(json!({"reason":"awaiting_observation","count":pending}));
                    }
                    json!({
                        "label":rule.label(),
                        "counts":{"observed":0,"no_match":0,"unassessed":1+pending},
                        "unassessed_reasons":reasons,
                    })
                })
                .collect::<Vec<_>>()
        };
        let survey =
            serde_json::from_value(json!({"capture":rules(1),"profile":rules(0)})).unwrap();
        let snapshot = Snapshot::new(
            PlanPage {
                index: 1,
                pages: 1,
                first_partition: 1,
                total_partitions: 2,
                profile_registry_version: 5,
                complete_directory_listing: true,
            },
            Cutoffs {
                scans: 3,
                observations: 1,
            },
            Some(Profile::Dotenv),
            vec![
                Partition::Missing {},
                Partition::Saved {
                    coverage: CaptureCoverage {
                        capture: Capture {
                            sequence: 3,
                            completed_at: "2026-03-01T10:00:00Z".into(),
                            complete: true,
                            profile_registry_version: 5,
                            candidates: 2,
                        },
                        coverage: Coverage {
                            observed: 1,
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
            survey,
        )
        .unwrap();
        let bytes = snapshot.encode().unwrap();
        assert_eq!(Snapshot::decode(&bytes), Some(snapshot));
        let original: Value = serde_json::from_slice(&bytes).unwrap();
        for (field, replacement) in [
            ("/survey/capture/0/counts/unassessed", json!(1)),
            (
                "/survey/capture/0/unassessed_reasons/1/reason",
                json!("above_read_limit"),
            ),
            ("/partitions/1/profile_reads/prefix_observed", json!(0)),
            ("/cutoffs/scans", json!(2)),
            ("/page/total_partitions", json!(3)),
            ("/profile", Value::Null),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(field).unwrap() = replacement;
            assert!(
                Snapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none(),
                "{field}"
            );
        }
        let mut no_prefix = original.clone();
        no_prefix["partitions"][1]["coverage"]["prefix_observed"] = json!(0);
        no_prefix["partitions"][1]["profile_reads"]["prefix_observed"] = json!(0);
        assert!(Snapshot::decode(&serde_json::to_vec(&no_prefix).unwrap()).is_none());
        let mut false_no_match = original.clone();
        false_no_match["survey"]["capture"][0]["counts"] =
            json!({"observed":0,"no_match":1,"unassessed":1});
        false_no_match["survey"]["capture"][0]["unassessed_reasons"] =
            json!([{"reason":"awaiting_observation","count":1}]);
        false_no_match["survey"]["profile"][0]["counts"] =
            json!({"observed":0,"no_match":1,"unassessed":0});
        false_no_match["survey"]["profile"][0]["unassessed_reasons"] = json!([]);
        assert!(Snapshot::decode(&serde_json::to_vec(&false_no_match).unwrap()).is_none());
        let mut added = original;
        added["partitions"][0]["path"] = json!("synthetic-CANARY");
        assert!(Snapshot::decode(&serde_json::to_vec(&added).unwrap()).is_none());
    }
}
