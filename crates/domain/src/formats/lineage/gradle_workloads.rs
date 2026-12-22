//! Declared workload references for files selected by Gradle properties.
pub mod comparison;

use super::{file_workloads, gradle_files::GradleFiles};
use crate::{file_objects::history::Capture, scan_lineage::reference_page::ReferenceSummary};
use serde::Serialize;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::GRADLE }>;
pub type FileReview<'a> = file_workloads::FileReview<'a, &'static str>;

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub gradle_files: &'a GradleFiles,
    pub files: Vec<FileReview<'a>>,
    pub file_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let (dates, files) = self.file_report(|role| Some(role.name))?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            gradle_files: self.lineage().gradle_files()?,
            files,
            file_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::{
            lineage::{FileReference, FormatLineage, RecordedFormatSources},
            CredentialValueKind, Format, FormatSnapshot,
        },
        scan_lineage::{reference_page::timestamp_ns, ReferenceReceipt},
    };
    use serde_json::{json, Value};

    #[test]
    fn review_uses_recorded_ordinals_and_visible_declarations() {
        let captured = "2026-03-01T00:00:00Z";
        let observed = "2026-03-03T00:00:00Z";
        let later = "2026-03-05T00:00:00Z";
        let captured_ns = timestamp_ns(captured).unwrap();
        let observed_ns = timestamp_ns(observed).unwrap();
        let later_ns = timestamp_ns(later).unwrap();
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
                    (Format::OtherText, Default::default()),
                ],
                None,
            )
            .unwrap(),
            GradleFiles {
                system_key_store: Some(FileReference::Selected { occurrence: 1 }),
                jvm_key_store: Some(FileReference::Selected { occurrence: 1 }),
                signing_keyring: Some(FileReference::Selected { occurrence: 2 }),
                ..Default::default()
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: 17,
                completed_at: captured.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 4,
            },
            ordinals: vec![0, 2, 1, 3],
        })
        .unwrap();
        let line = lineage.encode().unwrap();
        let receipt = || {
            ReferenceReceipt {
            sequence: 3,
            declarations: serde_json::from_value(json!([
                {"workload":7,"occurrence":0,"observed_ns":captured_ns,"valid_from_ns":captured_ns},
                {"workload":9,"occurrence":1,"observed_ns":captured_ns,"valid_from_ns":captured_ns,"valid_to_ns":observed_ns},
                {"workload":10,"occurrence":1,"observed_ns":later_ns,"valid_from_ns":captured_ns},
                {"workload":8,"occurrence":2,"observed_ns":captured_ns,"valid_from_ns":captured_ns},
                {"workload":11,"occurrence":3,"observed_ns":captured_ns,"valid_from_ns":captured_ns}
            ]))
            .unwrap(),
        }
        };
        let request = ReviewRequest::new(None, None, Some(3)).unwrap();
        let review = Review::new(lineage, &request, 3, Some(receipt())).unwrap();
        let report = review.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, Some(3));
        assert_eq!(
            report
                .files
                .iter()
                .map(|file| file.ordinal)
                .collect::<Vec<_>>(),
            [0, 2, 1]
        );
        assert_eq!(report.files[0].declarations.active[0].workload(), 7);
        assert_eq!(
            report.files[1].settings,
            ["system-property-key-store", "jvm-key-store"]
        );
        assert_eq!(report.files[1].declarations.active[0].workload(), 8);
        assert_eq!(report.files[2].settings, ["signing-keyring"]);
        assert_eq!(report.files[2].declarations.ended, 1);
        assert_eq!(report.files[2].declared_after_known_at, 1);
        assert!(report.files[2].declarations.active.is_empty());
        assert!(report.file_links_effective && report.runtime_use_unverified);

        let graph = review.graph().unwrap();
        assert!(graph.graph().relationships.iter().any(|reference| {
            reference.from_id == "workload.consumer.8" && reference.to_id == "sample.01"
        }));
        for id in [
            "workload.consumer.9",
            "workload.consumer.10",
            "workload.consumer.11",
        ] {
            assert!(!graph.graph().nodes.iter().any(|node| node.id() == id));
        }
        let bytes = review.encode().unwrap();
        assert_eq!(Review::decode(&bytes), Some(review));
        let packet: Value = serde_json::from_slice(&bytes).unwrap();
        for (field, value) in [
            ("/schema_version", json!(5)),
            ("/references_through", json!(2)),
            ("/references/items/0/occurrence", json!(3)),
        ] {
            let mut bad = packet.clone();
            *bad.pointer_mut(field).unwrap() = value;
            assert!(
                Review::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
                "{field}"
            );
        }
        let earlier = ReviewRequest::new(Some(captured.into()), None, Some(3)).unwrap();
        let earlier = Review::new(
            FormatLineage::decode(&line).unwrap(),
            &earlier,
            3,
            Some(receipt()),
        )
        .unwrap();
        assert!(!earlier.report().unwrap().file_links_effective);
        assert!(earlier
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .all(|edge| { edge.from_id.starts_with("workload.consumer.") }));
    }
}
