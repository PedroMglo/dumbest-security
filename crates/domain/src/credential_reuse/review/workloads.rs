//! Capture-scoped workload evidence for equal recorded occurrences.
use super::{ReuseSnapshot, Review};
use crate::{
    graph::timestamp,
    scan_lineage::{
        reference_page::{Batch, EffectiveReferences, ReferenceSummary},
        ReferenceReceipt,
    },
    wire,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct References {
    pub(super) through: i64,
    #[serde(deserialize_with = "wire::record")]
    earlier: CaptureBatch,
    #[serde(deserialize_with = "wire::record")]
    later: CaptureBatch,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CaptureBatch {
    capture: i64,
    #[serde(deserialize_with = "wire::record")]
    batch: Batch,
}

pub(super) fn required_object<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<References>, D::Error> {
    wire::record(deserializer).map(Some)
}

#[derive(Serialize)]
pub struct WorkloadReport<'a> {
    pub through: i64,
    pub known_at: &'a str,
    pub captures: [CaptureWorkloads<'a>; 2],
}

#[derive(Serialize)]
pub struct CaptureWorkloads<'a> {
    pub capture: i64,
    pub effective_at: &'a str,
    pub coverage: ReferenceSummary,
    pub occurrences: Vec<OccurrenceWorkloads<'a>>,
}

#[derive(Serialize)]
pub struct OccurrenceWorkloads<'a> {
    pub slot: u8,
    pub ordinal: u32,
    pub references: EffectiveReferences<'a>,
    pub observed_after_comparison: usize,
}

impl References {
    pub(super) fn valid(&self, report: &ReuseSnapshot) -> bool {
        let Some(origins) = report.recorded_origins() else {
            return false;
        };
        let Some(split) = report.split() else {
            return false;
        };
        let positions = matched_positions(report, split);
        self.through >= 0
            && self
                .earlier
                .batch
                .summary
                .receipt
                .is_none_or(|first| self.later.batch.summary.receipt != Some(first))
            && [
                (&self.earlier, &origins.earlier),
                (&self.later, &origins.later),
            ]
            .into_iter()
            .zip(positions)
            .zip([0, split as u8])
            .all(|(((capture, origin), positions), slot)| {
                capture.capture == origin.sequence
                    && report.specimen_observed_ns(slot).is_some_and(|completed| {
                        capture.batch.valid_at(
                            completed,
                            origin.candidates,
                            &positions,
                            self.through,
                        )
                    })
            })
    }
}

fn matched_positions(report: &ReuseSnapshot, split: usize) -> [BTreeSet<u32>; 2] {
    let mut positions = [BTreeSet::new(), BTreeSet::new()];
    if let Some(origins) = report.recorded_origins() {
        for (later, &later_ordinal) in origins.later.ordinals.iter().enumerate() {
            for (earlier, &earlier_ordinal) in origins.earlier.ordinals.iter().enumerate() {
                if report.pair_matches(earlier, split + later) {
                    positions[0].insert(earlier_ordinal);
                    positions[1].insert(later_ordinal);
                }
            }
        }
    }
    positions
}

impl Review {
    pub fn with_workload_references(
        mut self,
        through: i64,
        [earlier, later]: [Option<ReferenceReceipt>; 2],
    ) -> Option<Self> {
        if self.data.schema_version != 2 {
            return None;
        }
        let report = &self.data.report;
        let origins = report.recorded_origins()?;
        let [first, second] = matched_positions(report, report.split()?);
        self.data.schema_version = 3;
        self.data.workload_references = Some(References {
            through,
            earlier: CaptureBatch {
                capture: origins.earlier.sequence,
                batch: Batch::for_positions(earlier, &first),
            },
            later: CaptureBatch {
                capture: origins.later.sequence,
                batch: Batch::for_positions(later, &second),
            },
        });
        self.valid().then_some(self)
    }

    pub fn workload_report(&self) -> Option<WorkloadReport<'_>> {
        let references = self.data.workload_references.as_ref()?;
        let report = &self.data.report;
        let dates = report.captures.as_ref()?;
        let known_ns = timestamp(self.compared_at()).ok()?.timestamp_nanos_opt()?;
        let split = report.split()?;
        let positions = matched_positions(report, split);
        let capture = |index: usize, start: usize, end: usize| {
            let capture = [&references.earlier, &references.later][index];
            let effective_at = [&dates.earlier_observed_at, &dates.later_observed_at][index];
            let effective_ns = report.specimen_observed_ns(start as u8)?;
            let occurrences = self
                .bindings()
                .get(start..end)?
                .iter()
                .filter_map(|binding| {
                    let ordinal = binding.decision.ordinal;
                    if !positions[index].contains(&ordinal) {
                        return None;
                    }
                    let declarations = capture.batch.for_ordinal(ordinal);
                    Some(OccurrenceWorkloads {
                        slot: binding.slot,
                        ordinal,
                        references: EffectiveReferences::at(declarations, effective_ns, known_ns),
                        observed_after_comparison: declarations
                            .iter()
                            .filter(|item| item.observed_ns() > known_ns)
                            .count(),
                    })
                })
                .collect();
            Some(CaptureWorkloads {
                capture: capture.capture,
                effective_at,
                coverage: capture.batch.summary,
                occurrences,
            })
        };
        Some(WorkloadReport {
            through: references.through,
            known_at: self.compared_at(),
            captures: [
                capture(0, 0, split)?,
                capture(1, split, self.bindings().len())?,
            ],
        })
    }
}
