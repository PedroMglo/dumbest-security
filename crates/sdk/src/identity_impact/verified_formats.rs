//! Declared workload references to occurrences with archived format observations.
use super::{declared_memberships, format_workloads, DeclaredFormatWorkload};
use crate::{FormatEvidence, IdentitySnapshotContext, Response, Session, VerifiedOccurrences};
use ds_domain::{
    file_objects::history::VerifiedFormatObservation,
    formats::SampleEvidence,
    graph::{timestamp, Coverage, Relationship, ValidationMode},
    identity_lineage::occurrence_id,
};
use serde::Serialize;
use std::collections::BTreeMap;

/// Select evidence on one archived sample, optionally limiting its observation date.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedEvidence {
    label: FormatEvidence,
    second: Option<FormatEvidence>,
    observed_by_effective_time: bool,
}

impl VerifiedEvidence {
    pub fn new(label: FormatEvidence) -> Self {
        Self {
            label,
            second: None,
            observed_by_effective_time: false,
        }
    }

    pub fn with_second(mut self, second: FormatEvidence) -> Option<Self> {
        if self.second.is_some() || self.label == second {
            return None;
        }
        self.second = Some(second);
        Some(self)
    }

    pub fn observed_by_effective_time(mut self) -> Self {
        self.observed_by_effective_time = true;
        self
    }

    pub fn label(self) -> FormatEvidence {
        self.label
    }

    pub fn second(self) -> Option<FormatEvidence> {
        self.second
    }

    pub(super) fn initial_delayed_count(self) -> Option<usize> {
        self.observed_by_effective_time.then_some(0)
    }

    pub(super) fn records(self, sample: &SampleEvidence) -> bool {
        sample.observations.contains(&self.label.label())
            && self
                .second
                .is_none_or(|label| sample.observations.contains(&label.label()))
    }
}

#[derive(Serialize)]
pub struct VerifiedFormatMember<'graph, 'evidence> {
    pub observation: &'evidence VerifiedFormatObservation,
    pub membership: &'graph Relationship,
}

#[derive(Serialize)]
pub struct VerifiedFormatImpact<'graph, 'evidence> {
    pub context: IdentitySnapshotContext,
    pub label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_label: Option<&'static str>,
    pub verified_formats_through: i64,
    pub page_member_count: usize,
    pub observed_member_count: usize,
    pub prefix_only_member_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_after_effective_time: Option<usize>,
    pub members: BTreeMap<String, VerifiedFormatMember<'graph, 'evidence>>,
    pub workload_count: usize,
    pub workloads: Vec<DeclaredFormatWorkload<'graph>>,
    pub next_after_workload: Option<&'graph str>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

impl<'graph> Session<'graph> {
    /// Membership and reference selection use effective time. Observations
    /// use their own sequence cutoff and can have later observation dates.
    pub fn impact_by_verified_format_evidence<'evidence>(
        &self,
        context: IdentitySnapshotContext,
        reports: &'evidence VerifiedOccurrences,
        evidence: FormatEvidence,
        after_workload: Option<&str>,
    ) -> Option<Response<VerifiedFormatImpact<'graph, 'evidence>>> {
        self.impact_by_verified_selection(
            context,
            reports,
            VerifiedEvidence::new(evidence),
            after_workload,
        )
    }

    pub fn impact_by_verified_selection<'evidence>(
        &self,
        context: IdentitySnapshotContext,
        reports: &'evidence VerifiedOccurrences,
        selection: VerifiedEvidence,
        after_workload: Option<&str>,
    ) -> Option<Response<VerifiedFormatImpact<'graph, 'evidence>>> {
        context.references_through?;
        let graph = self.graph;
        if graph.mode() != ValidationMode::Synthetic || !reports.valid() {
            return None;
        }
        let memberships = declared_memberships(graph)?;
        let captures: BTreeMap<_, _> = graph
            .graph()
            .scan_runs
            .iter()
            .filter_map(|run| {
                let sequence = run.id.strip_prefix("scan.")?.parse::<i64>().ok()?;
                Some((sequence, run))
            })
            .collect();
        let mut members = BTreeMap::new();
        let mut prefix_only_member_count = 0;
        let mut observed_after_effective_time = selection.initial_delayed_count();
        for observation in reports.observations() {
            let id = occurrence_id(observation.capture, observation.ordinal);
            let membership = *memberships.get(id.as_str())?;
            let capture = captures.get(&observation.capture)?;
            let completed = timestamp(capture.completed_at.as_deref()?).ok()?;
            let observed = timestamp(&observation.sample.observed_at).ok()?;
            if observed < completed {
                return None;
            }
            prefix_only_member_count += usize::from(observation.sample.prefix_only);
            if let Some(delayed) = &mut observed_after_effective_time {
                if observed.timestamp_nanos_opt()? > context.effective_ns {
                    *delayed += 1;
                    continue;
                }
            }
            if selection.records(&observation.sample) {
                members.insert(
                    id,
                    VerifiedFormatMember {
                        observation,
                        membership,
                    },
                );
            }
        }
        let workloads = format_workloads(graph, &members, after_workload)?;
        Some(
            self.response(VerifiedFormatImpact {
                context,
                label: selection.label().label(),
                second_label: selection.second().map(FormatEvidence::label),
                verified_formats_through: reports.through(),
                page_member_count: memberships.len(),
                observed_member_count: reports.observations().len(),
                prefix_only_member_count,
                observed_after_effective_time,
                members,
                workload_count: workloads.count,
                workloads: workloads.items,
                next_after_workload: workloads.next_after,
                incomplete_source_coverage: captures.is_empty()
                    || captures
                        .values()
                        .any(|capture| capture.coverage != Coverage::Complete),
                absence_is_not_proof: true,
            }),
        )
    }
}
