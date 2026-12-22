//! Compare declared workload references with their effective version evidence.
mod transitions;

use super::{
    assertions::reached_assertions, page_impact, ComparisonSnapshot, FormatDeclaration,
    VerifiedEvidence, WorkloadReview,
};
use ds_domain::{
    file_objects::history::VerifiedFormatObservation,
    formats::FormatEvidence,
    graph::{timestamp, NodeKind, Relation},
    identity_lineage::{
        occurrence_id,
        snapshot::{Context, IdentitySnapshot},
    },
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use transitions::{explain, EndpointDeclarations, ReferenceWindow};
pub use transitions::{
    MembershipChange, MembershipChangeKind, OccurrenceMembership, ReferenceBoundary,
    ReferenceBoundaryKind, ReferenceFormatChange, WorkloadReferenceChange,
};

const PAGE_SIZE: usize = 32;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct WorkloadReference {
    pub version_id: String,
    pub occurrence_id: String,
    pub reference_id: String,
    pub membership_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_sequence: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_format_sequence: Option<i64>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct WorkloadVersions {
    pub versions: Vec<String>,
    pub references: Vec<WorkloadReference>,
}

impl WorkloadVersions {
    fn new(mut references: Vec<WorkloadReference>) -> Self {
        references.sort_unstable();
        let mut versions: Vec<_> = references
            .iter()
            .map(|reference| reference.version_id.clone())
            .collect();
        versions.dedup();
        Self {
            versions,
            references,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadChangeKind {
    EarlierOnly,
    LaterOnly,
    VersionsChanged,
    EvidenceChanged,
}

#[derive(Serialize)]
pub struct WorkloadChange {
    pub workload_id: String,
    pub kind: WorkloadChangeKind,
    pub before: WorkloadVersions,
    pub after: WorkloadVersions,
    pub reference_changes: Vec<WorkloadReferenceChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_review: Option<WorkloadReview>,
}

#[derive(Serialize)]
pub struct WorkloadEndpoint {
    pub context: Context,
    pub traversal_truncated: bool,
    pub incomplete_source_coverage: bool,
}

pub struct WorkloadComparison {
    pub before: WorkloadEndpoint,
    pub after: WorkloadEndpoint,
    changes: Option<Vec<WorkloadChange>>,
    evidence: Option<WorkloadEvidenceFilter>,
    verified_evidence: Option<WorkloadVerifiedFilter>,
}

#[derive(Clone, Copy, Serialize)]
pub struct WorkloadEvidenceFilter {
    pub label: &'static str,
    pub formats_through: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WorkloadFormatFilter {
    Declared(FormatEvidence),
    Verified(FormatEvidence),
    VerifiedSelection(VerifiedEvidence),
}

impl WorkloadFormatFilter {
    fn verified(self) -> Option<VerifiedEvidence> {
        match self {
            Self::Declared(_) => None,
            Self::Verified(label) => Some(VerifiedEvidence::new(label)),
            Self::VerifiedSelection(selection) => Some(selection),
        }
    }
}

#[derive(Clone, Copy, Default, Serialize)]
pub struct VerifiedFormatCoverage {
    pub members: usize,
    pub observed: usize,
    pub prefix_only: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_after_effective_time: Option<usize>,
}

#[derive(Clone, Copy, Serialize)]
pub struct WorkloadVerifiedFilter {
    pub label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_label: Option<&'static str>,
    pub verified_formats_through: i64,
    pub before: VerifiedFormatCoverage,
    pub after: VerifiedFormatCoverage,
}

#[derive(Serialize)]
pub struct WorkloadComparisonPage<'a> {
    pub before: &'a WorkloadEndpoint,
    pub after: &'a WorkloadEndpoint,
    pub items: Option<&'a [WorkloadChange]>,
    pub next_after: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<WorkloadEvidenceFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_evidence: Option<WorkloadVerifiedFilter>,
}

type References = BTreeMap<String, Vec<WorkloadReference>>;

#[derive(Default)]
struct Evidence {
    references: References,
    memberships: BTreeMap<String, OccurrenceMembership>,
    windows: BTreeMap<String, ReferenceWindow>,
    formats: BTreeMap<String, FormatDeclaration>,
    verified: BTreeMap<String, VerifiedFormatObservation>,
    delayed_references: BTreeSet<String>,
    coverage: VerifiedFormatCoverage,
}

impl WorkloadComparison {
    pub fn from_snapshot(snapshot: &ComparisonSnapshot) -> Option<Self> {
        Self::with_filter(snapshot, None)
    }

    /// Compare only references supported by this label at the corresponding instant.
    pub fn by_format_evidence(
        snapshot: &ComparisonSnapshot,
        evidence: FormatEvidence,
    ) -> Option<Self> {
        Self::with_filter(snapshot, Some(WorkloadFormatFilter::Declared(evidence)))
    }

    pub fn by_verified_format_evidence(
        snapshot: &ComparisonSnapshot,
        evidence: FormatEvidence,
    ) -> Option<Self> {
        Self::with_filter(snapshot, Some(WorkloadFormatFilter::Verified(evidence)))
    }

    pub fn declared_labels(snapshot: &ComparisonSnapshot) -> Vec<&'static str> {
        let mut labels = BTreeSet::new();
        for page in snapshot.endpoints().into_iter().flatten() {
            if let Some(formats) = page.format_evidence() {
                for sample in formats
                    .members
                    .into_values()
                    .filter_map(|declaration| declaration.sample)
                {
                    labels.extend(sample.observations);
                }
            }
        }
        labels.into_iter().collect()
    }

    pub fn verified_labels(snapshot: &ComparisonSnapshot) -> Vec<&'static str> {
        snapshot
            .endpoints()
            .into_iter()
            .flatten()
            .filter_map(IdentitySnapshot::verified_formats)
            .flat_map(|formats| formats.observations())
            .flat_map(|observation| observation.sample.observations.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn with_filter(
        snapshot: &ComparisonSnapshot,
        filter: Option<WorkloadFormatFilter>,
    ) -> Option<Self> {
        let [before, after] = snapshot.endpoints();
        before.first()?.context().references_through?;
        let aliases: BTreeMap<_, _> = snapshot
            .workload_reviews()
            .iter()
            .map(|review| (review.after.workload_id(), review.before.workload_id()))
            .collect();
        let evidence = match filter {
            Some(WorkloadFormatFilter::Declared(label)) => Some(WorkloadEvidenceFilter {
                label: label.label(),
                formats_through: before.first()?.formats_through()?,
            }),
            _ => None,
        };
        let (before, prior) = read_endpoint(before, filter, &aliases)?;
        let (after, later) = read_endpoint(after, filter, &aliases)?;
        let verified_evidence = match filter.and_then(WorkloadFormatFilter::verified) {
            Some(selection) => Some(WorkloadVerifiedFilter {
                label: selection.label().label(),
                second_label: selection.second().map(FormatEvidence::label),
                verified_formats_through: snapshot.verified_formats_through()?,
                before: prior.coverage,
                after: later.coverage,
            }),
            _ => None,
        };
        let complete = [&before, &after]
            .into_iter()
            .all(|endpoint| endpoint.context.next_after.is_none() && !endpoint.traversal_truncated);
        let changes = if complete {
            let mut rows = compare(
                prior,
                later,
                before.context.effective_ns,
                after.context.effective_ns,
            )?;
            if let Some(items) = snapshot
                .membership_decisions()
                .and_then(|section| section.items.as_ref())
            {
                let decisions: BTreeMap<_, _> = items
                    .iter()
                    .map(|&item| (occurrence_id(item.capture, item.ordinal), item))
                    .collect();
                for change in rows.iter_mut().flat_map(|row| &mut row.reference_changes) {
                    if let Some(membership) = &mut change.membership {
                        membership.outside_membership =
                            decisions.get(&change.occurrence_id).copied();
                    }
                }
            }
            for review in snapshot.workload_reviews() {
                let id = review.before.workload_id();
                if let Ok(index) = rows.binary_search_by(|row| row.workload_id.cmp(&id)) {
                    rows[index].workload_review = Some(*review);
                }
            }
            Some(rows)
        } else {
            None
        };
        Some(Self {
            before,
            after,
            changes,
            evidence,
            verified_evidence,
        })
    }

    pub fn changes(&self) -> Option<&[WorkloadChange]> {
        self.changes.as_deref()
    }

    pub fn verified_evidence(&self) -> Option<WorkloadVerifiedFilter> {
        self.verified_evidence
    }

    /// Continue after a workload ID returned by this comparison.
    pub fn page(&self, after: Option<&str>) -> Option<WorkloadComparisonPage<'_>> {
        let mut page = WorkloadComparisonPage {
            before: &self.before,
            after: &self.after,
            items: None,
            next_after: None,
            evidence: self.evidence,
            verified_evidence: self.verified_evidence,
        };
        let Some(changes) = self.changes() else {
            return after.is_none().then_some(page);
        };
        let start = match after {
            Some(id) => {
                changes
                    .binary_search_by(|change| change.workload_id.as_str().cmp(id))
                    .ok()?
                    + 1
            }
            None => 0,
        };
        let end = (start + PAGE_SIZE).min(changes.len());
        let window = &changes[start..end];
        page.items = Some(window);
        if end < changes.len() {
            page.next_after = window.last().map(|change| change.workload_id.as_str());
        }
        Some(page)
    }
}

fn read_endpoint(
    pages: &[IdentitySnapshot],
    filter: Option<WorkloadFormatFilter>,
    aliases: &BTreeMap<String, String>,
) -> Option<(WorkloadEndpoint, Evidence)> {
    let mut endpoint = WorkloadEndpoint {
        context: pages.first()?.context(),
        traversal_truncated: false,
        incomplete_source_coverage: false,
    };
    let root = format!("asset.{}", endpoint.context.asset);
    let mut evidence = Evidence::default();
    let verified = filter.and_then(WorkloadFormatFilter::verified);
    evidence.coverage.observed_after_effective_time =
        verified.and_then(VerifiedEvidence::initial_delayed_count);
    for page in pages {
        let graph = page.graph()?;
        let mut delayed_samples = BTreeSet::new();
        if matches!(filter, Some(WorkloadFormatFilter::Declared(_))) {
            evidence.formats.extend(page.format_evidence()?.members);
        }
        if let Some(selection) = verified {
            let observations = page.verified_formats()?.observations();
            evidence.coverage.members += graph
                .graph()
                .nodes
                .iter()
                .filter(|node| node.kind() == NodeKind::Occurrence)
                .count();
            evidence.coverage.observed += observations.len();
            for observation in observations {
                let sample = &observation.sample;
                evidence.coverage.prefix_only += usize::from(sample.prefix_only);
                if let Some(delayed) = &mut evidence.coverage.observed_after_effective_time {
                    if timestamp(&sample.observed_at).ok()?.timestamp_nanos_opt()?
                        > endpoint.context.effective_ns
                    {
                        *delayed += 1;
                        if selection.records(sample) {
                            delayed_samples
                                .insert(occurrence_id(observation.capture, observation.ordinal));
                        }
                        continue;
                    }
                }
                if selection.records(sample) {
                    let id = occurrence_id(observation.capture, observation.ordinal);
                    evidence.verified.insert(id, observation.clone());
                }
            }
        }
        let impact = page_impact(&graph, &root)?;
        endpoint.context.next_after = page.context().next_after;
        endpoint.traversal_truncated |= impact.truncated;
        endpoint.incomplete_source_coverage |= impact.incomplete_source_coverage;

        let mut memberships = BTreeMap::new();
        let mut declared = Vec::new();
        for claim in reached_assertions(&graph, &impact.links) {
            match claim.relation {
                Relation::OccurrenceOf => {
                    if memberships.insert(claim.from_id.as_str(), claim).is_some() {
                        return None;
                    }
                }
                Relation::References => declared.push(claim),
                _ => {}
            }
        }
        for reference in declared {
            // Both assertions must be reached within this page. A different
            // capture or a numeric workload match cannot supply membership.
            let membership = memberships.get(reference.to_id.as_str())?;
            let (format_sequence, verified_format_sequence) = match filter {
                Some(WorkloadFormatFilter::Declared(label)) => {
                    let Some(format) = evidence
                        .formats
                        .get(&reference.to_id)
                        .filter(|format| format.records(label))
                    else {
                        continue;
                    };
                    (Some(format.sequence), None)
                }
                Some(
                    WorkloadFormatFilter::Verified(_) | WorkloadFormatFilter::VerifiedSelection(_),
                ) => {
                    if delayed_samples.contains(&reference.to_id) {
                        evidence.delayed_references.insert(reference.id.clone());
                    }
                    let Some(observation) = evidence.verified.get(&reference.to_id) else {
                        continue;
                    };
                    (None, Some(observation.sequence))
                }
                None => (None, None),
            };
            evidence
                .references
                .entry(
                    aliases
                        .get(&reference.from_id)
                        .unwrap_or(&reference.from_id)
                        .clone(),
                )
                .or_default()
                .push(WorkloadReference {
                    version_id: membership.to_id.clone(),
                    occurrence_id: reference.to_id.clone(),
                    reference_id: reference.id.clone(),
                    membership_id: membership.id.clone(),
                    format_sequence,
                    verified_format_sequence,
                });
            let window = ReferenceWindow {
                begins: reference.valid_from.clone()?,
                ends: reference.valid_to.clone(),
            };
            if evidence
                .windows
                .insert(reference.id.clone(), window)
                .is_some()
            {
                return None;
            }
        }
        for (occurrence, membership) in memberships {
            let record = OccurrenceMembership {
                version_id: membership.to_id.clone(),
                membership_id: membership.id.clone(),
            };
            if evidence
                .memberships
                .insert(occurrence.to_owned(), record)
                .is_some()
            {
                return None;
            }
        }
    }
    Some((endpoint, evidence))
}

fn compare(
    mut earlier: Evidence,
    mut later: Evidence,
    before_ns: i64,
    after_ns: i64,
) -> Option<Vec<WorkloadChange>> {
    let prior = EndpointDeclarations {
        at: before_ns,
        memberships: &earlier.memberships,
        windows: &earlier.windows,
        formats: &earlier.formats,
        delayed_references: &earlier.delayed_references,
    };
    let current = EndpointDeclarations {
        at: after_ns,
        memberships: &later.memberships,
        windows: &later.windows,
        formats: &later.formats,
        delayed_references: &later.delayed_references,
    };
    let workloads: BTreeSet<_> = earlier
        .references
        .keys()
        .chain(later.references.keys())
        .cloned()
        .collect();
    let mut changes = Vec::new();
    for workload_id in workloads {
        let before =
            WorkloadVersions::new(earlier.references.remove(&workload_id).unwrap_or_default());
        let after =
            WorkloadVersions::new(later.references.remove(&workload_id).unwrap_or_default());
        if before == after {
            continue;
        }
        let kind = if before.versions.is_empty() {
            WorkloadChangeKind::LaterOnly
        } else if after.versions.is_empty() {
            WorkloadChangeKind::EarlierOnly
        } else if before.versions != after.versions {
            WorkloadChangeKind::VersionsChanged
        } else {
            WorkloadChangeKind::EvidenceChanged
        };
        let mut reference_changes = explain(&before, &after, &prior, &current)?;
        for change in &mut reference_changes {
            change.verified_format = earlier
                .verified
                .get(&change.occurrence_id)
                .or_else(|| later.verified.get(&change.occurrence_id))
                .cloned();
        }
        changes.push(WorkloadChange {
            workload_id,
            kind,
            before,
            after,
            reference_changes,
            workload_review: None,
        });
    }
    Some(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(capture: u32, workload: u32, version: u32, receipt: u32) -> WorkloadReference {
        WorkloadReference {
            version_id: format!("version.7.{version}"),
            occurrence_id: format!("occ.{capture}.00000"),
            reference_id: format!("reference.{capture}.{workload}.00000"),
            membership_id: format!("membership.occurrence.{receipt}"),
            format_sequence: None,
            verified_format_sequence: None,
        }
    }

    fn evidence(references: References) -> Evidence {
        let mut endpoint = Evidence::default();
        for reference in references.values().flatten() {
            endpoint.windows.insert(
                reference.reference_id.clone(),
                ReferenceWindow {
                    begins: "2023-11-14T22:13:22Z".into(),
                    ends: None,
                },
            );
            endpoint.memberships.insert(
                reference.occurrence_id.clone(),
                OccurrenceMembership {
                    version_id: reference.version_id.clone(),
                    membership_id: reference.membership_id.clone(),
                },
            );
        }
        endpoint.references = references;
        endpoint
    }

    const BEFORE: i64 = 1700000003000000000;
    const AFTER: i64 = 1700000005000000000;

    #[test]
    fn separates_version_changes_evidence_changes_and_capture_scopes() {
        let earlier = References::from([
            ("workload.1.9".into(), vec![reference(1, 9, 1, 1)]),
            ("workload.2.9".into(), vec![reference(2, 9, 1, 2)]),
            ("workload.4.9".into(), vec![reference(4, 9, 1, 3)]),
        ]);
        let later = References::from([
            ("workload.1.9".into(), vec![reference(1, 9, 2, 4)]),
            ("workload.2.9".into(), vec![reference(2, 9, 1, 5)]),
            ("workload.3.9".into(), vec![reference(3, 9, 1, 6)]),
        ]);
        let changes = compare(evidence(earlier), evidence(later), BEFORE, AFTER).unwrap();
        assert_eq!(changes.len(), 4);
        assert!(changes[0].kind == WorkloadChangeKind::VersionsChanged);
        assert_eq!(changes[0].before.versions, ["version.7.1"]);
        assert_eq!(changes[0].after.versions, ["version.7.2"]);
        assert_eq!(
            changes[0].after.references[0].membership_id,
            "membership.occurrence.4"
        );
        assert!(changes[1].kind == WorkloadChangeKind::EvidenceChanged);
        assert_eq!(
            changes[1].reference_changes[0]
                .membership
                .as_ref()
                .unwrap()
                .kind,
            MembershipChangeKind::EvidenceChanged
        );
        assert!(changes[2].kind == WorkloadChangeKind::LaterOnly);
        assert_eq!(changes[2].workload_id, "workload.3.9");
        assert!(changes[3].kind == WorkloadChangeKind::EarlierOnly);
        assert_eq!(changes[3].workload_id, "workload.4.9");
        assert_eq!(
            changes[3].reference_changes[0]
                .membership
                .as_ref()
                .unwrap()
                .kind,
            MembershipChangeKind::Left
        );
        assert!(changes[3].reference_changes[0].boundary.is_none());
    }

    #[test]
    fn reports_an_interval_end_alongside_a_new_occurrence_version() {
        let mut earlier = evidence(References::from([(
            "workload.1.9".into(),
            vec![reference(1, 9, 1, 1)],
        )]));
        earlier.windows.get_mut("reference.1.9.00000").unwrap().ends =
            Some("2023-11-14T22:13:25Z".into());
        let mut later = Evidence::default();
        later.memberships.insert(
            "occ.1.00000".into(),
            OccurrenceMembership {
                version_id: "version.7.2".into(),
                membership_id: "membership.occurrence.2".into(),
            },
        );
        let changes = compare(earlier, later, BEFORE, AFTER).unwrap();
        let cause = &changes[0].reference_changes[0];
        assert_eq!(
            cause.boundary.as_ref().unwrap().kind,
            ReferenceBoundaryKind::Ended
        );
        let membership = cause.membership.as_ref().unwrap();
        assert_eq!(membership.kind, MembershipChangeKind::VersionChanged);
        assert_eq!(membership.after.as_ref().unwrap().version_id, "version.7.2");
    }

    #[test]
    fn a_new_format_receipt_updates_support_for_the_same_reference_and_version() {
        let snapshot = ComparisonSnapshot::decode(include_bytes!(
            "../../../../fixtures/identity-comparison-v2.json"
        ))
        .unwrap();
        let mut first = snapshot.endpoints()[0][0]
            .format_evidence()
            .unwrap()
            .members
            .remove("occ.1.00000")
            .unwrap();
        let endpoint = |format: FormatDeclaration| {
            let mut reference = reference(1, 9, 1, format.membership_sequence as u32);
            reference.format_sequence = Some(format.sequence);
            let mut result = evidence(References::from([("workload.1.9".into(), vec![reference])]));
            result.formats.insert("occ.1.00000".into(), format);
            result
        };
        let earlier = endpoint(first.clone());
        first.sequence += 1;
        first.effective_ns = AFTER;
        let later = endpoint(first);
        let changes = compare(earlier, later, BEFORE, AFTER).unwrap();
        assert_eq!(changes.len(), 1);
        let change = &changes[0];
        assert!(change.kind == WorkloadChangeKind::EvidenceChanged);
        assert_eq!(change.before.versions, change.after.versions);
        let support = &change.reference_changes[0];
        assert!(support.boundary.is_none() && support.membership.is_none());
        let format = support.format_evidence.as_ref().unwrap();
        let before = format.before.as_ref().unwrap();
        let after = format.after.as_ref().unwrap();
        assert_eq!(before.sample, after.sample);
        assert_eq!(before.sequence + 1, after.sequence);
    }

    #[test]
    fn pages_in_workload_order_and_refuses_an_unknown_cursor() {
        let snapshot = ComparisonSnapshot::decode(include_bytes!(
            "../../../../fixtures/identity-comparison-v1.json"
        ))
        .unwrap();
        let [before, after] = snapshot.endpoints();
        let endpoint = |page: &IdentitySnapshot| WorkloadEndpoint {
            context: page.context(),
            traversal_truncated: false,
            incomplete_source_coverage: true,
        };
        let later = (100..133)
            .map(|workload| {
                (
                    format!("workload.1.{workload}"),
                    vec![reference(1, workload, 1, 1)],
                )
            })
            .collect();
        let comparison = WorkloadComparison {
            before: endpoint(&before[0]),
            after: endpoint(&after[0]),
            changes: compare(Evidence::default(), evidence(later), BEFORE, AFTER),
            evidence: None,
            verified_evidence: None,
        };
        let first = comparison.page(None).unwrap();
        assert_eq!(first.items.unwrap().len(), PAGE_SIZE);
        assert_eq!(first.next_after, Some("workload.1.131"));
        let next = comparison.page(first.next_after).unwrap();
        assert_eq!(next.items.unwrap()[0].workload_id, "workload.1.132");
        assert!(next.next_after.is_none());
        assert!(comparison.page(Some("workload.2.131")).is_none());
    }
}
