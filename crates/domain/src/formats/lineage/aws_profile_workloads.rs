//! Read declared workload references to the files in a recorded AWS profile selection.
use super::{aws_profiles::ProfileSection, file_workloads};
use crate::{file_objects::history::Capture, scan_lineage::reference_page::ReferenceSummary};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::AWS_PROFILE }>;

#[derive(Serialize)]
pub struct ProfilePosition {
    pub profile: u16,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub profiles: &'a [ProfileSection],
    pub files: Vec<file_workloads::FileReview<'a, ProfilePosition>>,
    pub profile_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let (dates, files) = self.file_report(|role| {
            Some(ProfilePosition {
                profile: role.entry,
            })
        })?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            profiles: &self.lineage().aws_profiles()?.sections,
            files,
            profile_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::{
            lineage::{
                aws_profiles::{AwsProfiles, SourceProfile},
                FormatLineage, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        scan_lineage::{reference_page::timestamp_ns, Declaration, ReferenceReceipt},
    };
    use serde_json::json;

    #[test]
    fn keeps_workload_declarations_at_file_scope_and_pins_the_dates() {
        let captured = "2026-03-01T00:00:00Z";
        let observed = "2026-03-02T00:00:00Z";
        let later = "2026-03-03T00:00:00Z";
        let capture_ns = timestamp_ns(captured).unwrap();
        let lineage = FormatLineage::from_aws_profiles(
            FormatSnapshot::with_credential_values(
                observed,
                vec![
                    (
                        Format::AwsSharedProfile,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::Ini, Default::default()),
                ],
                None,
            )
            .unwrap(),
            AwsProfiles {
                sections: vec![
                    ProfileSection {
                        file: 0,
                        source: Some(SourceProfile::Selected { profile: 1 }),
                    },
                    ProfileSection {
                        file: 1,
                        source: None,
                    },
                    ProfileSection {
                        file: 1,
                        source: None,
                    },
                ],
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: 14,
                completed_at: captured.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 4,
            },
            ordinals: vec![3, 1],
        })
        .unwrap();
        let bytes = lineage.encode().unwrap();
        let receipt = || ReferenceReceipt {
            sequence: 9,
            declarations: vec![
                Declaration::at_capture(29, 0, capture_ns).unwrap(),
                serde_json::from_value(json!({
                    "workload": 19, "occurrence": 1,
                    "observed_ns": timestamp_ns(later).unwrap(), "valid_from_ns": capture_ns,
                }))
                .unwrap(),
                Declaration::at_capture(17, 3, capture_ns).unwrap(),
            ],
        };
        let review = |effective: Option<&str>, known: Option<&str>| {
            Review::new(
                FormatLineage::decode(&bytes).unwrap(),
                &ReviewRequest::new(
                    effective.map(str::to_owned),
                    known.map(str::to_owned),
                    Some(9),
                )
                .unwrap(),
                9,
                Some(receipt()),
            )
            .unwrap()
        };
        let current = review(None, None);
        let report = current.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, Some(9));
        assert_eq!(report.reference_coverage.declared, 3);
        assert_eq!(report.files[0].ordinal, 3);
        assert_eq!(report.files[0].declarations.active[0].workload(), 17);
        assert_eq!(report.files[1].ordinal, 1);
        assert_eq!(report.files[1].settings[1].profile, 2);
        assert_eq!(report.files[1].declared_after_known_at, 1);
        assert!(report.files[1].declarations.active.is_empty());
        assert!(report.runtime_use_unverified);

        let graph = current.graph().unwrap();
        assert!(graph.node("workload.consumer.19").is_none());
        assert!(graph.node("workload.consumer.29").is_none());
        assert!(graph
            .graph()
            .relationships
            .iter()
            .any(|edge| { edge.from_id == "workload.consumer.17" && edge.to_id == "sample.00" }));
        assert!(graph
            .graph()
            .relationships
            .iter()
            .any(|edge| { edge.from_id == "aws.profile.000" && edge.to_id == "aws.profile.001" }));
        assert!(!graph.graph().relationships.iter().any(|edge| {
            edge.from_id.starts_with("workload.") && edge.to_id.starts_with("aws.profile.")
        }));
        let before_profiles = review(Some(captured), Some(later));
        assert!(!before_profiles.report().unwrap().profile_links_effective);
        let graph = before_profiles.graph().unwrap();
        assert!(graph.node("workload.consumer.19").is_some());
        assert!(!graph
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.from_id.starts_with("aws.profile.")));

        let snapshot = current.encode().unwrap();
        assert_eq!(Review::decode(&snapshot).unwrap(), current);
        let mut forged: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
        forged["references"]["items"][0]["occurrence"] = json!(0);
        assert!(Review::decode(&serde_json::to_vec(&forged).unwrap()).is_none());
        assert!(Review::new(
            lineage,
            &ReviewRequest::new(None, None, None).unwrap(),
            8,
            Some(receipt())
        )
        .is_none());
    }
}
