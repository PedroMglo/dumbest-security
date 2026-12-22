//! Read-only rotation review over one recorded credential comparison.
use super::ReviewStep;
use ds_domain::{
    credential_reuse::review::{
        Binding, CredentialKind, OccurrenceWorkloads, ReferenceSummary, Relationship, Review,
    },
    graph::Confidence,
    identity_lineage::journal::Decision,
    scan_lineage::Declaration,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum Equality {
    Compared,
    SharedComparison { witness_slot: u8 },
}

#[derive(Serialize)]
pub struct CaptureCoverage {
    pub capture: u32,
    pub effective_at: String,
    pub candidates: u32,
    pub compared_occurrences: usize,
    pub incomplete_source_coverage: bool,
    pub reference_coverage: Option<ReferenceSummary>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReferenceCoverage {
    NotProjected,
    NoReceipt,
    Reviewed {
        receipt: i64,
        active: usize,
        ended: usize,
        not_yet_effective: usize,
        observed_after_comparison: usize,
    },
}

#[derive(Serialize)]
pub struct Occurrence<'a> {
    pub slot: u8,
    pub identity: &'a Decision,
    pub references: ReferenceCoverage,
}

#[derive(Serialize)]
pub struct Peer<'a> {
    pub occurrence: Occurrence<'a>,
    pub equality: Equality,
    pub identity_relationship: Option<Relationship>,
}

#[derive(Serialize)]
pub struct Workload<'a> {
    pub capture: u32,
    pub number: u16,
    pub confidence: Confidence,
    pub declarations: Vec<WorkloadDeclaration<'a>>,
}

#[derive(Serialize)]
pub struct WorkloadDeclaration<'a> {
    pub slot: u8,
    pub reference: &'a Declaration,
}

#[derive(Serialize)]
pub struct Assessment<'a> {
    pub kind: CredentialKind,
    pub compared_at: &'a str,
    pub through: i64,
    pub references_through: Option<i64>,
    pub captures: [CaptureCoverage; 2],
    pub target: Occurrence<'a>,
    pub peers: Vec<Peer<'a>>,
    pub workloads: Vec<Workload<'a>>,
    pub review: Vec<ReviewStep>,
    pub read_only: bool,
    pub absence_is_not_proof: bool,
}

pub fn assess<'a>(review: &'a Review, slot: u8) -> Option<Assessment<'a>> {
    let origins = review.recorded_origins()?;
    let target = review.binding(slot)?;
    let reports = review.workload_report();
    let references: BTreeMap<_, _> = reports
        .iter()
        .flat_map(|report| &report.captures)
        .flat_map(|capture| {
            capture
                .occurrences
                .iter()
                .map(move |item| (item.slot, (capture.coverage, item)))
        })
        .collect();
    let captures = [&origins.earlier, &origins.later];
    let coverage = |index: usize, first_position: usize| {
        let origin = captures[index];
        let decision = &review.bindings()[first_position].decision;
        CaptureCoverage {
            capture: decision.run,
            effective_at: decision.effective_at(),
            candidates: origin.candidates,
            compared_occurrences: origin.ordinals.len(),
            incomplete_source_coverage: decision.incomplete_source_coverage,
            reference_coverage: reports
                .as_ref()
                .map(|report| report.captures[index].coverage),
        }
    };
    let captures = [coverage(0, 0), coverage(1, origins.earlier.ordinals.len())];
    let mut workloads = BTreeMap::new();
    let mut occurrence = |binding: &'a Binding| {
        let identity = &binding.decision;
        let references = match references.get(&binding.slot) {
            Some((coverage, item)) => match coverage.receipt {
                Some(receipt) => push_references(&mut workloads, binding, receipt, item),
                None => ReferenceCoverage::NoReceipt,
            },
            None => ReferenceCoverage::NotProjected,
        };
        Occurrence {
            slot: binding.slot,
            identity,
            references,
        }
    };
    let target = occurrence(target);
    let equal = peer_evidence(review, slot);
    let peers = review
        .bindings()
        .iter()
        .filter_map(|binding| {
            Some(Peer {
                equality: *equal.get(&binding.slot)?,
                identity_relationship: review.declared_relationship(slot, binding.slot),
                occurrence: occurrence(binding),
            })
        })
        .collect::<Vec<_>>();
    let mut steps = Vec::new();
    if captures.iter().any(|capture| {
        capture.incomplete_source_coverage
            || capture.compared_occurrences < capture.candidates as usize
            || capture
                .reference_coverage
                .is_none_or(|coverage| coverage.receipt.is_none())
    }) || matches!(target.references, ReferenceCoverage::NotProjected)
    {
        steps.push(ReviewStep::ResolveCoverageGaps);
    }
    steps.push(ReviewStep::ConfirmRotationScope);
    if !workloads.is_empty()
        || peers
            .iter()
            .any(|peer| peer.identity_relationship.is_none())
    {
        steps.push(ReviewStep::CheckUnconfirmedPaths);
    }
    steps.extend([ReviewStep::ConsultOwners, ReviewStep::VerifyRecoveryPlan]);
    Some(Assessment {
        kind: review.credential_kind(slot)?,
        compared_at: review.compared_at(),
        through: review.through(),
        references_through: reports.as_ref().map(|report| report.through),
        captures,
        target,
        peers,
        workloads: workloads.into_values().collect(),
        review: steps,
        read_only: true,
        absence_is_not_proof: true,
    })
}

fn peer_evidence(review: &Review, slot: u8) -> BTreeMap<u8, Equality> {
    let direct: BTreeSet<_> = review
        .pairs()
        .filter_map(|pair| match (pair.first_slot, pair.second_slot) {
            (first, second) if first == slot => Some(second),
            (first, second) if second == slot => Some(first),
            _ => None,
        })
        .collect();
    let mut peers: BTreeMap<_, _> = direct
        .iter()
        .map(|&peer| (peer, Equality::Compared))
        .collect();
    for pair in review.pairs() {
        for (candidate, witness) in [
            (pair.first_slot, pair.second_slot),
            (pair.second_slot, pair.first_slot),
        ] {
            if candidate != slot && direct.contains(&witness) {
                peers
                    .entry(candidate)
                    .or_insert(Equality::SharedComparison {
                        witness_slot: witness,
                    });
            }
        }
    }
    peers
}

fn push_references<'a>(
    workloads: &mut BTreeMap<(u32, u16), Workload<'a>>,
    binding: &Binding,
    receipt: i64,
    item: &OccurrenceWorkloads<'a>,
) -> ReferenceCoverage {
    let capture = binding.decision.run;
    let references = &item.references;
    for &reference in &references.active {
        let number = reference.workload();
        workloads
            .entry((capture, number))
            .or_insert_with(|| Workload {
                capture,
                number,
                confidence: Confidence::Declared,
                declarations: Vec::new(),
            })
            .declarations
            .push(WorkloadDeclaration {
                slot: binding.slot,
                reference,
            });
    }
    ReferenceCoverage::Reviewed {
        receipt,
        active: references.active.len(),
        ended: references.ended,
        not_yet_effective: references.not_yet_effective,
        observed_after_comparison: item.observed_after_comparison,
    }
}
