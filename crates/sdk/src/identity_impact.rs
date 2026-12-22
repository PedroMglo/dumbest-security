//! Potential impact for pages reconstructed from the identity journal.
mod assertions;
mod declared_formats;
mod inspection;
mod verified_formats;
mod workloads;

use assertions::AssertionIndex;
pub use assertions::{AssertionChange, AssertionChangeKind, AssertionSupport};
pub use declared_formats::{DeclaredFormatImpact, DeclaredFormatMember};
pub use ds_domain::graph::{Method, Relation};
pub use ds_domain::identity_lineage::snapshot::comparison::{
    ComparisonSnapshot, ReviewedObjectLocation, WorkloadReview,
};
pub use ds_domain::identity_lineage::snapshot::{
    FormatChangeKind, FormatChanges, FormatDeclaration,
};
pub use ds_domain::identity_lineage::{
    occurrence_id,
    snapshot::comparison::{AbsentAt, OutsideMembership},
};
use ds_domain::{
    graph::{Confidence, NodeKind, Relationship, ValidatedGraph},
    identity_lineage::{
        snapshot::{
            comparison::{MAX_IMPACT_LINKS, MAX_PAGES},
            Context, IdentitySnapshot,
        },
        MAX_REFERENCED_MEMBERS,
    },
    scan_lineage::MAX_REFERENCES,
};
use ds_lineage::{timeline::ImpactChanges, Limits, QueryResult};
pub use ds_lineage::{ImpactPath, Link};
pub use inspection::{
    AssertionEndpoint, AssertionEvidence, AssertionInspection, PathEndpoint, PathInspection,
};
use serde::Serialize;
use std::collections::BTreeMap;
pub use verified_formats::{VerifiedEvidence, VerifiedFormatImpact, VerifiedFormatMember};
pub use workloads::{
    MembershipChange, MembershipChangeKind, OccurrenceMembership, ReferenceBoundary,
    ReferenceBoundaryKind, ReferenceFormatChange, VerifiedFormatCoverage, WorkloadChange,
    WorkloadChangeKind, WorkloadComparison, WorkloadComparisonPage, WorkloadEndpoint,
    WorkloadEvidenceFilter, WorkloadFormatFilter, WorkloadReference, WorkloadReferenceChange,
    WorkloadVerifiedFilter, WorkloadVersions,
};

const WORKLOAD_PAGE_SIZE: usize = 32;

#[derive(Serialize)]
pub struct DeclaredFormatWorkload<'graph> {
    pub id: &'graph str,
    pub references: Vec<&'graph Relationship>,
}

struct FormatWorkloads<'graph> {
    count: usize,
    items: Vec<DeclaredFormatWorkload<'graph>>,
    next_after: Option<&'graph str>,
}

fn declared_memberships(graph: &ValidatedGraph) -> Option<BTreeMap<&str, &Relationship>> {
    let mut memberships = BTreeMap::new();
    for claim in &graph.graph().relationships {
        if claim.confidence == Confidence::Declared
            && claim.relation == Relation::OccurrenceOf
            && memberships.insert(claim.from_id.as_str(), claim).is_some()
        {
            return None;
        }
    }
    Some(memberships)
}

fn format_workloads<'graph, T>(
    graph: &'graph ValidatedGraph,
    members: &BTreeMap<String, T>,
    after: Option<&str>,
) -> Option<FormatWorkloads<'graph>> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for reference in &graph.graph().relationships {
        if reference.relation == Relation::References
            && reference.confidence == Confidence::Declared
            && members.contains_key(&reference.to_id)
            && graph.node(&reference.from_id)?.kind() == NodeKind::Workload
        {
            groups
                .entry(reference.from_id.as_str())
                .or_default()
                .push(reference);
        }
    }
    if after.is_some_and(|id| !groups.contains_key(id)) {
        return None;
    }
    let count = groups.len();
    let mut items: Vec<_> = groups
        .into_iter()
        .filter(|(id, _)| after.is_none_or(|after| *id > after))
        .take(WORKLOAD_PAGE_SIZE + 1)
        .map(|(id, references)| DeclaredFormatWorkload { id, references })
        .collect();
    let next_after = if items.len() > WORKLOAD_PAGE_SIZE {
        items.pop();
        items.last().map(|workload| workload.id)
    } else {
        None
    };
    Some(FormatWorkloads {
        count,
        items,
        next_after,
    })
}

pub fn page_impact(graph: &ValidatedGraph, root: &str) -> Option<QueryResult> {
    if graph.graph().nodes.is_empty() {
        return Some(QueryResult {
            root: root.into(),
            reached: Vec::new(),
            links: Vec::new(),
            truncated: false,
            incomplete_source_coverage: true,
            includes_unversioned_structure: true,
            absence_is_not_proof: true,
        });
    }
    ds_lineage::impact(graph, root, impact_limits()).ok()
}

fn impact_limits() -> Limits {
    Limits {
        nodes: 1 + MAX_REFERENCED_MEMBERS * (MAX_REFERENCES + 2),
        ..Limits::default()
    }
}

pub struct ImpactPages {
    impact: QueryResult,
    count: usize,
}

impl ImpactPages {
    pub fn new(impact: QueryResult) -> Self {
        Self { impact, count: 1 }
    }

    pub fn push(&mut self, page: QueryResult) -> bool {
        if !self.can_push(&page) {
            return false;
        }
        self.append(page);
        true
    }

    fn can_push(&self, page: &QueryResult) -> bool {
        self.count < MAX_PAGES
            && self.impact.links.len() + page.links.len() <= MAX_IMPACT_LINKS
            && self.impact.root == page.root
    }

    fn append(&mut self, page: QueryResult) {
        self.count += 1;
        self.impact.links.extend(page.links);
        self.impact.reached.extend(page.reached);
        self.impact.truncated |= page.truncated;
        self.impact.incomplete_source_coverage |= page.incomplete_source_coverage;
    }

    pub fn finish(self) -> QueryResult {
        let Self { mut impact, .. } = self;
        // Every path runs through a version and an occurrence selected
        // together on one page. Shared versions and workloads keep the
        // best path support across those pages.
        impact.reached.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        impact.reached.dedup_by(|duplicate, retained| {
            if duplicate.id != retained.id {
                return false;
            }
            retained.min_hops = retained.min_hops.min(duplicate.min_hops);
            retained.confirmed_path_found |= duplicate.confirmed_path_found;
            true
        });
        impact.links.sort_unstable();
        impact.links.dedup();
        impact
    }
}

pub struct IdentityImpactPages {
    pages: ImpactPages,
    assertions: AssertionIndex,
}

impl IdentityImpactPages {
    pub fn new(graph: &ValidatedGraph, root: &str) -> Option<Self> {
        let impact = page_impact(graph, root)?;
        let mut assertions = AssertionIndex::default();
        assertions.include(graph, &impact.links);
        Some(Self {
            pages: ImpactPages::new(impact),
            assertions,
        })
    }

    pub fn push(&mut self, graph: &ValidatedGraph) -> Option<bool> {
        let impact = page_impact(graph, &self.pages.impact.root)?;
        if !self.pages.can_push(&impact) {
            return Some(false);
        }
        self.assertions.include(graph, &impact.links);
        self.pages.append(impact);
        Some(true)
    }

    pub fn finish(self) -> ImpactEvidence {
        ImpactEvidence {
            impact: self.pages.finish(),
            assertions: self.assertions,
        }
    }
}

pub struct ImpactEvidence {
    impact: QueryResult,
    assertions: AssertionIndex,
}

impl ImpactEvidence {
    pub fn impact(&self) -> &QueryResult {
        &self.impact
    }

    /// A page or traversal limit can hide any later assertion that supports
    /// the same topology, so compare only when both endpoint searches finish.
    pub fn compare(&self, later: &Self, needs_more_pages: bool) -> Option<ImpactComparison> {
        if needs_more_pages {
            return None;
        }
        Some(ImpactComparison {
            nodes: ImpactChanges::between(&self.impact, &later.impact)?,
            assertions: self.assertions.changes(&later.assertions),
        })
    }
}

pub struct ImpactComparison {
    pub nodes: ImpactChanges,
    pub assertions: Vec<AssertionChange>,
}

#[derive(Serialize)]
pub struct EndpointImpact {
    pub context: Context,
    pub impact: QueryResult,
}

#[derive(Serialize)]
pub struct ComparisonImpact {
    pub before: EndpointImpact,
    pub after: EndpointImpact,
    pub changes: Option<ImpactChanges>,
    pub assertion_changes: Option<Vec<AssertionChange>>,
    pub comparison_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_evidence: Option<FormatChanges>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_formats_through: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub workload_reviews: Vec<WorkloadReview>,
}

impl ComparisonImpact {
    pub fn from_snapshot(snapshot: &ComparisonSnapshot) -> Option<Self> {
        let [before, after] = snapshot.endpoints();
        let (before_context, before) = read_endpoint(before)?;
        let (after_context, after) = read_endpoint(after)?;
        let more = before_context.next_after.is_some() || after_context.next_after.is_some();
        let (changes, assertion_changes) = before
            .compare(&after, more)
            .map_or((None, None), |comparison| {
                (Some(comparison.nodes), Some(comparison.assertions))
            });
        Some(Self {
            comparison_complete: changes.is_some(),
            before: EndpointImpact {
                context: before_context,
                impact: before.impact,
            },
            after: EndpointImpact {
                context: after_context,
                impact: after.impact,
            },
            changes,
            assertion_changes,
            format_evidence: snapshot.format_changes(),
            verified_formats_through: snapshot.verified_formats_through(),
            workload_reviews: snapshot.workload_reviews().to_vec(),
        })
    }
}

fn read_endpoint(pages: &[IdentitySnapshot]) -> Option<(Context, ImpactEvidence)> {
    let (first, rest) = pages.split_first()?;
    let mut context = first.context();
    let root = format!("asset.{}", context.asset);
    let mut impact = IdentityImpactPages::new(&first.graph()?, &root)?;
    for page in rest {
        if !impact.push(&page.graph()?)? {
            return None;
        }
        context.next_after = page.context().next_after;
    }
    Some((context, impact.finish()))
}
