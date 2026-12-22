//! Direct static workload references supported by recorded format evidence.
use crate::{
    catalog::format_observations,
    timeline::{assertion_in_window, assertion_visible_at, Transition},
};
use ds_domain::{
    formats::{
        credential_coverage::Counts, lineage::FormatLineage, FormatEvidence, FormatTreeCoverage,
        FormatTreeSkips, FormatTreeWindow,
    },
    graph::{timestamp, Confidence, Relation, Relationship, ValidatedGraph},
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct MatchedSample {
    pub id: String,
    pub observation_id: String,
    pub active_references: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Workload {
    pub id: String,
    pub references: Vec<Relationship>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub label: &'static str,
    pub effective_at: String,
    pub known_at: String,
    pub capture_observed_at: String,
    pub capture_known: bool,
    pub matched_samples: Vec<MatchedSample>,
    pub workloads: Vec<Workload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_coverage: Option<Counts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_coverage: Option<FormatTreeCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_skips: Option<FormatTreeSkips>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_window: Option<FormatTreeWindow>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

/// Evaluate one bounded attachment. The effective date qualifies the
/// references, while the knowledge date also qualifies the capture itself.
pub fn at(
    lineage: &FormatLineage,
    evidence: FormatEvidence,
    effective_at: &str,
    known_at: Option<&str>,
) -> Option<Report> {
    let known_at = known_at.unwrap_or(effective_at);
    let effective = timestamp(effective_at).ok()?;
    let known = timestamp(known_at).ok()?;
    let format = lineage.format();
    let capture_known = timestamp(format.observed_at()).ok()? <= known;
    let mut matched_samples = BTreeMap::new();
    let mut workloads = BTreeMap::<_, Vec<_>>::new();
    if capture_known {
        let graph = lineage.graph().ok()?;
        matched_samples.extend(format_observations(&graph, evidence).map(|observation| {
            (
                observation.subject_id.clone(),
                MatchedSample {
                    id: observation.subject_id.clone(),
                    observation_id: observation.id.clone(),
                    active_references: 0,
                },
            )
        }));
        for reference in format_references(&graph) {
            let Some(sample) = matched_samples.get_mut(&reference.to_id) else {
                continue;
            };
            if assertion_visible_at(reference, &effective, &known).ok()? {
                workloads
                    .entry(reference.from_id.clone())
                    .or_default()
                    .push(reference.clone());
                sample.active_references += 1;
            }
        }
    }
    Some(Report {
        label: evidence.label(),
        effective_at: effective_at.into(),
        known_at: known_at.into(),
        capture_observed_at: format.observed_at().into(),
        capture_known,
        matched_samples: matched_samples.into_values().collect(),
        workloads: workloads
            .into_iter()
            .map(|(id, references)| Workload { id, references })
            .collect(),
        credential_coverage: if capture_known {
            format
                .credential_coverage(evidence)
                .map(|coverage| coverage.counts)
        } else {
            None
        },
        tree_coverage: capture_known.then(|| format.tree_coverage()).flatten(),
        tree_skips: capture_known.then(|| format.tree_skips()).flatten(),
        tree_window: capture_known.then(|| format.tree_window()).flatten(),
        incomplete_source_coverage: true,
        absence_is_not_proof: true,
    })
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ReferenceChange {
    pub reference: Relationship,
    pub transition: Transition,
    pub learned_after_start: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ComparedWorkload {
    pub id: String,
    pub active_at_start: usize,
    pub active_at_end: usize,
    pub references: Vec<ReferenceChange>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Comparison {
    pub label: &'static str,
    pub start: String,
    pub end: String,
    pub known_at: String,
    pub capture_observed_at: String,
    pub capture_known: bool,
    /// Maps capture-local sample IDs to their exact matching observation IDs.
    pub matched_samples: BTreeMap<String, String>,
    pub workloads: Vec<ComparedWorkload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_coverage: Option<Counts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_coverage: Option<FormatTreeCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_skips: Option<FormatTreeSkips>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_window: Option<FormatTreeWindow>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

/// Compare references in one exact capture using a common knowledge cutoff.
/// References that start and end inside the window are also reported.
pub fn between(
    lineage: &FormatLineage,
    evidence: FormatEvidence,
    start: &str,
    end: &str,
    known_at: Option<&str>,
) -> Option<Comparison> {
    let known_at = known_at.unwrap_or(end);
    let known = timestamp(known_at).ok()?;
    let (a, b) = (timestamp(start).ok()?, timestamp(end).ok()?);
    if a >= b {
        return None;
    }
    let format = lineage.format();
    let capture_known = timestamp(format.observed_at()).ok()? <= known;
    let mut matched_samples = BTreeMap::new();
    let mut workloads = Vec::new();
    if capture_known {
        let graph = lineage.graph().ok()?;
        let mut groups = BTreeMap::new();
        matched_samples.extend(
            format_observations(&graph, evidence)
                .map(|observation| (observation.subject_id.clone(), observation.id.clone())),
        );
        for reference in format_references(&graph) {
            if !matched_samples.contains_key(&reference.to_id) {
                continue;
            }
            let Some((_, item)) = assertion_in_window(reference, &a, &b, &known).ok()? else {
                continue;
            };
            let workload = groups
                .entry(&reference.from_id)
                .or_insert_with(|| ComparedWorkload {
                    id: reference.from_id.clone(),
                    active_at_start: 0,
                    active_at_end: 0,
                    references: Vec::new(),
                });
            workload.active_at_start += usize::from(matches!(
                item.transition,
                Transition::PresentAtBoth | Transition::Ended
            ));
            workload.active_at_end += usize::from(matches!(
                item.transition,
                Transition::PresentAtBoth | Transition::Began
            ));
            workload.references.push(ReferenceChange {
                reference: reference.clone(),
                transition: item.transition,
                learned_after_start: item.learned_after_start,
            });
        }
        workloads.extend(groups.into_values());
    }
    Some(Comparison {
        label: evidence.label(),
        start: start.into(),
        end: end.into(),
        known_at: known_at.into(),
        capture_observed_at: format.observed_at().into(),
        capture_known,
        matched_samples,
        workloads,
        credential_coverage: if capture_known {
            format
                .credential_coverage(evidence)
                .map(|coverage| coverage.counts)
        } else {
            None
        },
        tree_coverage: capture_known.then(|| format.tree_coverage()).flatten(),
        tree_skips: capture_known.then(|| format.tree_skips()).flatten(),
        tree_window: capture_known.then(|| format.tree_window()).flatten(),
        incomplete_source_coverage: true,
        absence_is_not_proof: true,
    })
}

fn format_references(graph: &ValidatedGraph) -> impl Iterator<Item = &Relationship> {
    graph.graph().relationships.iter().filter(|reference| {
        reference.relation == Relation::References
            && matches!(
                reference.confidence,
                Confidence::Declared | Confidence::Inferred
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::formats::{CredentialValueKind, Format};

    #[test]
    fn compares_references_using_one_knowledge_cutoff_and_exact_sample_evidence() {
        let lineage = FormatLineage::from_records(
            br#"{"schema_version":1,"rule_version":15,"observed_at":"2026-03-01T00:00:00Z","samples":[["json_object",true],["json_object",true],["json_object",false]],"credential_value_kinds":[4,4,0]}
            [
              {"workload":7,"occurrence":0,"observed_ns":1772323200000000000,
               "valid_from_ns":1772323200000000000,"valid_to_ns":1772496000000000000},
              {"workload":7,"occurrence":1,"observed_ns":1772323200000000000,
               "valid_from_ns":1772323200000000000},
              {"workload":9,"occurrence":1,"observed_ns":1772323200000000000,
               "valid_from_ns":1772409600000000000,"valid_to_ns":1772452800000000000},
              {"workload":9,"occurrence":0,"observed_ns":1772582400000000000,
               "valid_from_ns":1772496000000000000},
              {"workload":11,"occurrence":2,"observed_ns":1772323200000000000,
               "valid_from_ns":1772323200000000000}
            ]"#,
        )
        .unwrap();
        let evidence = FormatEvidence::CredentialValue(CredentialValueKind::Literal);
        let start = "2026-03-01T00:00:00Z";
        let end = "2026-03-02T19:00:00-05:00";
        let comparison = between(&lineage, evidence, start, end, None).unwrap();
        assert_eq!(comparison.known_at, end);
        assert_eq!(comparison.matched_samples.len(), 2);
        assert_eq!(
            comparison.matched_samples["sample.01"],
            "observation.credential-value-literal.01"
        );
        let [first, second] = comparison.workloads.as_slice() else {
            panic!("expected two matching workload groups");
        };
        assert_eq!(first.id, "workload.7");
        assert_eq!((first.active_at_start, first.active_at_end), (2, 1));
        assert_eq!(first.references[0].transition, Transition::Ended);
        assert_eq!(first.references[1].transition, Transition::PresentAtBoth);
        assert_eq!(second.id, "workload.9");
        assert_eq!((second.active_at_start, second.active_at_end), (0, 0));
        assert_eq!(second.references.len(), 1);
        assert_eq!(second.references[0].transition, Transition::Transient);

        let learned =
            between(&lineage, evidence, start, end, Some("2026-03-04T00:00:00Z")).unwrap();
        let second = &learned.workloads[1];
        assert_eq!((second.active_at_start, second.active_at_end), (0, 1));
        assert_eq!(second.references[0].transition, Transition::Began);
        assert!(second.references[0].learned_after_start);

        let unavailable =
            between(&lineage, evidence, start, end, Some("2026-02-28T00:00:00Z")).unwrap();
        assert!(!unavailable.capture_known);
        assert!(unavailable.matched_samples.is_empty() && unavailable.workloads.is_empty());
        assert!(unavailable.credential_coverage.is_none());
        assert!(between(&lineage, evidence, "2026-03-03T00:00:00Z", end, None).is_none());
        assert!(between(&lineage, evidence, start, end, Some("invalid")).is_none());
    }

    #[test]
    fn groups_exact_evidence_by_workload_at_both_time_cutoffs() {
        let lineage = FormatLineage::decode(
            br#"{
          "schema_version": 1,
          "format": {
            "schema_version": 2, "rule_version": 15, "observed_at": "2026-03-01T00:00:00Z",
            "samples": [["json_object",true],["json_object",true],["json_object",false]],
            "credential_value_kinds": [4,4,0],
            "tree_coverage": {
              "entries_visited": 4, "files_classified": 3,
              "skipped_oversized": 1, "skipped_sample_limit": 0
            }
          },
          "references": [
            {"workload":7,"occurrence":0,"observed_ns":1772323200000000000,
             "valid_from_ns":1772323200000000000,"valid_to_ns":1772496000000000000},
            {"workload":9,"occurrence":0,"observed_ns":1772582400000000000,
             "valid_from_ns":1772496000000000000},
            {"workload":7,"occurrence":1,"observed_ns":1772323200000000000,
             "valid_from_ns":1772323200000000000}
          ]
        }"#,
        )
        .unwrap();

        let json_object = FormatEvidence::Detected(Format::JsonObject);
        let first = at(&lineage, json_object, "2026-03-01T00:00:00Z", None).unwrap();
        assert_eq!(
            first
                .matched_samples
                .iter()
                .map(|sample| sample.active_references)
                .collect::<Vec<_>>(),
            [1, 1, 0]
        );
        assert_eq!(
            first.matched_samples[0].observation_id,
            "observation.format.00"
        );
        assert_eq!(first.workloads.len(), 1);
        assert_eq!(first.workloads[0].id, "workload.7");
        assert_eq!(first.workloads[0].references.len(), 2);
        assert_eq!(first.tree_coverage.unwrap().skipped_oversized, 1);
        assert!(first.incomplete_source_coverage && first.absence_is_not_proof);

        let boundary = "2026-03-02T19:00:00-05:00";
        let literal = FormatEvidence::CredentialValue(CredentialValueKind::Literal);
        let at_boundary = at(&lineage, literal, boundary, None).unwrap();
        assert_eq!(at_boundary.workloads.len(), 1);
        assert_eq!(at_boundary.workloads[0].references[0].to_id, "sample.01");
        assert_eq!(at_boundary.matched_samples[0].active_references, 0);
        assert_eq!(
            at_boundary.credential_coverage.as_ref().unwrap().observed,
            2
        );
        let backdated = at(&lineage, literal, boundary, Some("2026-03-04T00:00:00Z")).unwrap();
        assert_eq!(backdated.workloads.len(), 2);
        assert_eq!(backdated.workloads[1].id, "workload.9");
        assert_eq!(backdated.workloads[1].references[0].to_id, "sample.00");
        assert_eq!(backdated.matched_samples[0].active_references, 1);

        let before_capture = at(&lineage, literal, boundary, Some("2026-02-28T00:00:00Z")).unwrap();
        assert!(!before_capture.capture_known);
        assert!(before_capture.matched_samples.is_empty() && before_capture.workloads.is_empty());
        assert!(
            before_capture.credential_coverage.is_none() && before_capture.tree_coverage.is_none()
        );
        assert!(at(&lineage, literal, boundary, Some("2026-02-29T00:00:00Z")).is_none());
    }
}
