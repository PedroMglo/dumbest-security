//! Compare the declarations visible in two recorded Gradle reviews.
pub mod storage;

use super::Review;
use crate::{
    file_objects::history::Capture,
    formats::lineage::{
        file_workloads::{self, comparison::ReviewEndpoint},
        FileReference,
    },
    scan_lineage::reference_page::ReferenceSummary,
};
use serde::Serialize;
use std::collections::BTreeMap;

pub use file_workloads::comparison::{
    Alignment, Change, DeclarationState, FileEvidence, WorkloadPair, MAX_BYTES,
};

pub use crate::formats::lineage::gradle_files::FileRole;

pub type Comparison = file_workloads::comparison::Comparison<{ file_workloads::GRADLE }>;
pub type FileChange<'a> = file_workloads::comparison::FileChange<'a, FileRole>;
pub type WorkloadChange<'a> = file_workloads::comparison::WorkloadChange<'a, FileRole>;

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub gradle_links_effective: bool,
    pub declarations_outside_selection: usize,
    pub declarations_after_known_at: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub workloads: Vec<WorkloadChange<'a>>,
    pub absence_is_not_proof: bool,
    pub runtime_use_unverified: bool,
}

impl Comparison {
    pub fn report(&self) -> Option<Report<'_>> {
        let projection = self.project(
            [roles(&self.earlier)?, roles(&self.later)?],
            FileRole::Configuration {},
        )?;
        let [earlier, later] = projection.endpoints.map(endpoint);
        Some(Report {
            earlier,
            later,
            workloads: projection.workloads,
            absence_is_not_proof: true,
            runtime_use_unverified: true,
        })
    }
}

fn roles(review: &Review) -> Option<BTreeMap<FileRole, FileReference>> {
    let mut roles = BTreeMap::from([(
        FileRole::Configuration {},
        FileReference::Selected { occurrence: 0 },
    )]);
    roles.extend(review.lineage().gradle_files()?.declarations());
    Some(roles)
}

fn endpoint(review: ReviewEndpoint<'_>) -> Endpoint<'_> {
    let dates = review.dates;
    Endpoint {
        capture: dates.capture,
        observed_at: dates.observed_at,
        effective_at: dates.effective_at,
        known_at: dates.known_at,
        references_through: dates.references_through,
        reference_coverage: dates.reference_coverage,
        gradle_links_effective: dates.links_effective,
        declarations_outside_selection: review.declarations_outside_selection,
        declarations_after_known_at: review.declarations_after_known_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::{
            lineage::{
                gradle_files::GradleFiles, gradle_workloads::ReviewRequest, FormatLineage,
                RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        scan_lineage::{reference_page::timestamp_ns, ReferenceReceipt},
    };
    use serde_json::{json, Value};

    fn review(later: bool, early_effective: bool) -> Review {
        let (capture, captured, observed, positions, workload, receipt) = if later {
            (
                72,
                "2026-03-03T00:00:00Z",
                "2026-03-05T00:00:00Z",
                vec![3, 0, 6],
                12,
                2,
            )
        } else {
            (
                41,
                "2026-03-01T00:00:00Z",
                "2026-03-02T00:00:00Z",
                vec![4, 1, 7],
                7,
                1,
            )
        };
        let captured_ns = timestamp_ns(captured).unwrap();
        let observed_ns = timestamp_ns(observed).unwrap();
        let lineage = FormatLineage::from_gradle_files(
            FormatSnapshot::with_credential_values(
                observed,
                vec![
                    (
                        Format::GradleProperties,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::JksKeystore, Default::default()),
                    (Format::GnuPgKeyboxHeader, Default::default()),
                ],
                None,
            )
            .unwrap(),
            GradleFiles {
                system_key_store: Some(FileReference::Selected { occurrence: 1 }),
                jvm_key_store: Some(if later {
                    FileReference::Unselected {}
                } else {
                    FileReference::Selected { occurrence: 1 }
                }),
                signing_keyring: Some(FileReference::Selected { occurrence: 2 }),
                ..Default::default()
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: capture,
                completed_at: captured.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 8,
            },
            ordinals: positions.clone(),
        })
        .unwrap();
        let mut declarations = vec![
            json!({"workload":workload,"occurrence":positions[0],"observed_ns":captured_ns,"valid_from_ns":captured_ns}),
            json!({"workload":77,"occurrence":positions[0],"observed_ns":captured_ns,"valid_from_ns":captured_ns}),
            json!({"workload":workload,"occurrence":positions[1],"observed_ns":captured_ns,"valid_from_ns":captured_ns}),
        ];
        if later {
            declarations[2]["valid_to_ns"] = json!(observed_ns);
            declarations.push(json!({"workload":workload,"occurrence":positions[2],"observed_ns":observed_ns,"valid_from_ns":observed_ns}));
        }
        declarations.sort_by_key(|row| (row["occurrence"].as_u64(), row["workload"].as_u64()));
        Review::new(
            lineage,
            &ReviewRequest::new(
                early_effective.then(|| captured.into()),
                None,
                Some(receipt),
            )
            .unwrap(),
            receipt,
            Some(ReferenceReceipt {
                sequence: receipt,
                declarations: serde_json::from_value(json!(declarations)).unwrap(),
            }),
        )
        .unwrap()
    }

    #[test]
    fn compares_roles_at_capture_local_positions_and_explicitly_aligned_workloads() {
        let alignment = || Alignment {
            workloads: vec![WorkloadPair {
                earlier: 7,
                later: 12,
            }],
        };
        let pair = Comparison::new(review(false, false), review(true, false), alignment()).unwrap();
        let bytes = pair.encode().unwrap();
        let report = serde_json::to_value(pair.report().unwrap()).unwrap();
        assert_eq!(report["earlier"]["references_through"], 1);
        assert_eq!(report["later"]["references_through"], 2);
        assert_eq!(report["absence_is_not_proof"], true);
        let workloads = report["workloads"].as_array().unwrap();
        assert_eq!(workloads.len(), 3);
        assert_eq!(workloads[1]["earlier_workload"], 77);
        assert!(workloads[1]["later_workload"].is_null());
        assert!(workloads[2]["earlier_workload"].is_null());
        assert_eq!(workloads[2]["later_workload"], 77);
        let files = workloads[0]["files"].as_array().unwrap();
        assert_eq!(files[0]["change"], "active_in_both");
        assert_eq!(files[1]["role"]["kind"], "system_property_key_store");
        assert_eq!(files[1]["earlier"]["ordinal"], 1);
        assert_eq!(files[1]["later"]["ordinal"], 0);
        assert_eq!(files[1]["later"]["state"], "ended");
        assert_eq!(files[1]["change"], "active_earlier_only");
        assert_eq!(files[2]["change"], "file_not_selected");
        assert_eq!(files[2]["later"]["status"], "unselected");
        assert_eq!(files[3]["change"], "active_later_only");

        let graph = pair.graph().unwrap();
        for id in ["earlier.workload.consumer.77", "later.workload.consumer.77"] {
            assert!(graph.graph().nodes.iter().any(|node| node.id() == id));
        }
        assert!(graph.graph().relationships.iter().all(|edge| {
            edge.from_id.split_once('.').unwrap().0 == edge.to_id.split_once('.').unwrap().0
        }));
        assert_eq!(Comparison::decode(&bytes), Some(pair));

        let early = Comparison::new(review(false, true), review(true, false), alignment()).unwrap();
        let report = serde_json::to_value(early.report().unwrap()).unwrap();
        assert_eq!(
            report["workloads"][0]["files"][1]["change"],
            "setting_observed_later"
        );
        assert_eq!(report["earlier"]["gradle_links_effective"], false);
        assert!(Comparison::new(review(true, false), review(false, false), alignment()).is_none());
        let mut bad = alignment();
        bad.workloads.push(WorkloadPair {
            earlier: 77,
            later: 12,
        });
        assert!(Comparison::new(review(false, false), review(true, false), bad).is_none());

        let mut unknown: Value = serde_json::from_slice(&bytes).unwrap();
        unknown["alignment"]["workloads"][0]["later"] = json!(99);
        assert!(Comparison::decode(&serde_json::to_vec(&unknown).unwrap()).is_none());
    }
}
