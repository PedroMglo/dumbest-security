//! Two effective views of one synthetic asset under the same journal cutoffs.
mod member_decisions;
pub mod storage;
mod workload_reviews;
pub use member_decisions::{
    AbsentAt, MembershipDecisionQuery, MembershipDecisions, MembershipReceipt, OutsideMembership,
};
pub use workload_reviews::source as workload_source;
pub use workload_reviews::{
    ReviewedObjectLocation, WorkloadReferenceOrigin, WorkloadReview, MAX_WORKLOAD_REVIEWS,
};

use super::{Context, FormatChanges, FormatDeclaration, IdentitySnapshot, Member};
use crate::{
    file_objects::history::VerifiedFormatObservation,
    graph::Coverage,
    scan_lineage::Declaration,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PAGES: usize = 8;
pub const MAX_IMPACT_LINKS: usize = 16_384;
pub const MAX_BYTES: usize = 6 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(try_from = "ComparisonWire")]
pub struct ComparisonSnapshot {
    schema_version: u8,
    before: Vec<IdentitySnapshot>,
    after: Vec<IdentitySnapshot>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    workload_reviews: Vec<WorkloadReview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    membership_decisions: Option<MembershipDecisions>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComparisonWire {
    schema_version: u8,
    #[serde(deserialize_with = "wire::records")]
    before: Vec<IdentitySnapshot>,
    #[serde(deserialize_with = "wire::records")]
    after: Vec<IdentitySnapshot>,
    #[serde(default, deserialize_with = "wire::records")]
    workload_reviews: Vec<WorkloadReview>,
    #[serde(default, deserialize_with = "read_membership_decisions")]
    membership_decisions: Option<MembershipDecisions>,
}

fn read_membership_decisions<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<MembershipDecisions>, D::Error> {
    Ok(Option::<Object<MembershipDecisions>>::deserialize(d)?.map(|Object(decisions)| decisions))
}

type Occurrence = (i64, u32);
type Reference = (Occurrence, u16);

#[derive(Default)]
struct Evidence<'a> {
    captures: BTreeMap<i64, (i64, i64, Coverage, u32)>,
    memberships: BTreeMap<i64, (i64, &'a Member)>,
    references: BTreeMap<Reference, &'a Declaration>,
    formats: BTreeMap<i64, &'a FormatDeclaration>,
    verified: BTreeMap<i64, &'a VerifiedFormatObservation>,
}

struct Endpoint<'a> {
    context: Context,
    formats_through: Option<i64>,
    verified_formats_through: Option<i64>,
    memberships: BTreeMap<Occurrence, i64>,
    references: BTreeSet<Reference>,
    formats: BTreeMap<i64, &'a FormatDeclaration>,
    verified: BTreeMap<Occurrence, &'a VerifiedFormatObservation>,
}

impl TryFrom<ComparisonWire> for ComparisonSnapshot {
    type Error = &'static str;

    fn try_from(wire: ComparisonWire) -> Result<Self, Self::Error> {
        let snapshot = Self {
            schema_version: wire.schema_version,
            before: wire.before,
            after: wire.after,
            workload_reviews: wire.workload_reviews,
            membership_decisions: wire.membership_decisions,
        };
        snapshot.validate().ok_or("invalid identity comparison")?;
        Ok(snapshot)
    }
}

impl ComparisonSnapshot {
    pub fn new(before: Vec<IdentitySnapshot>, after: Vec<IdentitySnapshot>) -> Option<Self> {
        Self::with_workload_reviews(before, after, Vec::new())
    }

    pub fn with_workload_reviews(
        before: Vec<IdentitySnapshot>,
        after: Vec<IdentitySnapshot>,
        mut workload_reviews: Vec<WorkloadReview>,
    ) -> Option<Self> {
        workload_reviews.sort_unstable_by_key(|review| review.before);
        let schema_version = comparison_version(before.first()?, &workload_reviews);
        let snapshot = Self {
            schema_version,
            before,
            after,
            workload_reviews,
            membership_decisions: None,
        };
        snapshot.validate()?;
        (serde_json::to_vec(&snapshot).ok()?.len() < MAX_BYTES).then_some(snapshot)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(snapshot): Object<Self> = serde_json::from_slice(bytes).ok()?;
        Some(snapshot)
    }

    pub fn endpoints(&self) -> [&[IdentitySnapshot]; 2] {
        [&self.before, &self.after]
    }

    pub fn verified_formats_through(&self) -> Option<i64> {
        Some(self.before.first()?.verified_formats()?.through())
    }

    pub fn workload_reviews(&self) -> &[WorkloadReview] {
        &self.workload_reviews
    }

    pub fn membership_decisions(&self) -> Option<&MembershipDecisions> {
        self.membership_decisions.as_ref()
    }

    /// Fetch only the counterpart decisions for one-sided members.
    pub fn project_membership_decisions<E>(
        &self,
        read: impl FnOnce(&[MembershipDecisionQuery]) -> Result<Vec<Option<MembershipReceipt>>, E>,
    ) -> Result<Option<MembershipDecisions>, E> {
        if !self.membership_pages_complete() {
            return Ok(Some(MembershipDecisions { items: None }));
        }
        let contexts = [self.before[0].context(), self.after[0].context()];
        let positions = [self.before.as_slice(), self.after.as_slice()].map(|pages| {
            pages
                .iter()
                .flat_map(|page| &page.captures)
                .flat_map(|capture| {
                    capture
                        .members
                        .iter()
                        .map(|member| ((capture.sequence, member.ordinal), ()))
                })
                .collect::<BTreeMap<_, _>>()
        });
        let targets = member_decisions::targets([&positions[0], &positions[1]]);
        if targets.is_empty() {
            return Ok(Some(MembershipDecisions {
                items: Some(Vec::new()),
            }));
        }
        let queries: Vec<_> = targets
            .iter()
            .map(|&((capture, ordinal), side)| {
                let context = contexts[usize::from(side == AbsentAt::Later)];
                MembershipDecisionQuery {
                    capture,
                    ordinal,
                    effective_ns: context.effective_ns,
                    through: context.through,
                }
            })
            .collect();
        let receipts = read(&queries)?;
        if receipts.len() != targets.len() {
            return Ok(None);
        }
        let items = targets
            .into_iter()
            .zip(receipts)
            .map(
                |(((capture, ordinal), absent_at), receipt)| OutsideMembership {
                    capture,
                    ordinal,
                    absent_at,
                    receipt,
                },
            )
            .collect();
        Ok(Some(MembershipDecisions { items: Some(items) }))
    }

    pub fn with_membership_decisions(mut self, evidence: MembershipDecisions) -> Option<Self> {
        self.schema_version = 5;
        self.membership_decisions = Some(evidence);
        self.validate()?;
        (serde_json::to_vec(&self).ok()?.len() < MAX_BYTES).then_some(self)
    }

    fn membership_pages_complete(&self) -> bool {
        self.endpoints().iter().all(|pages| {
            pages
                .last()
                .is_some_and(|page| page.context().next_after.is_none())
        })
    }

    pub fn format_changes(&self) -> Option<FormatChanges> {
        // All pages and both endpoints have the same opt-in and cutoff.
        let through = self.before.first()?.formats.as_ref()?.through;
        let collect = |pages: &[IdentitySnapshot]| {
            let mut records = BTreeMap::new();
            for page in pages {
                records.extend(page.format_evidence()?.members);
            }
            Some(records)
        };
        let records = if self.endpoints().iter().all(|pages| {
            pages
                .last()
                .is_some_and(|page| page.context().next_after.is_none())
        }) {
            Some([collect(&self.before)?, collect(&self.after)?])
        } else {
            None
        };
        Some(FormatChanges::between(through, records))
    }

    fn validate(&self) -> Option<()> {
        let mut evidence = Evidence::default();
        let before = evidence.read_endpoint(&self.before)?;
        let after = evidence.read_endpoint(&self.after)?;
        if !same_cutoffs(before.context, after.context)
            || before.formats_through != after.formats_through
            || before.verified_formats_through != after.verified_formats_through
            || self.schema_version
                != if self.membership_decisions.is_some() {
                    5
                } else {
                    comparison_version(self.before.first()?, &self.workload_reviews)
                }
            || before.context.effective_ns >= after.context.effective_ns
        {
            return None;
        }
        for (occurrence, sequence) in &before.memberships {
            if let Some(later) = after.memberships.get(occurrence) {
                // Observation selection uses the same archived cutoff at
                // both effective dates, even if the membership changed.
                if before.verified.get(occurrence) != after.verified.get(occurrence)
                    || later < sequence
                    || (later > sequence
                        && evidence.memberships.get(later)?.1.effective_ns
                            <= before.context.effective_ns)
                {
                    return None;
                }
                if later == sequence {
                    let earlier = before.formats.get(sequence).copied();
                    let current = after.formats.get(sequence).copied();
                    // A known receipt effective at both instants cannot disappear.
                    // A higher known sequence effective at the earlier instant would
                    // already have superseded the earlier receipt there.
                    if earlier.is_some_and(|earlier| {
                        current.is_none_or(|current| current.sequence < earlier.sequence)
                    }) || current.is_some_and(|current| {
                        current.effective_ns <= before.context.effective_ns
                            && Some(current) != earlier
                    }) {
                        return None;
                    }
                }
            }
        }
        workload_reviews::validate(&self.workload_reviews, [&before, &after], &evidence)?;
        if let Some(decisions) = &self.membership_decisions {
            member_decisions::validate(
                decisions,
                self.membership_pages_complete(),
                &before,
                &after,
                &evidence,
            )?;
        }
        for (key, declaration) in evidence.references {
            for endpoint in [&before, &after] {
                if endpoint.memberships.contains_key(&key.0)
                    && declaration.active_at(endpoint.context.effective_ns)
                    && !endpoint.references.contains(&key)
                {
                    return None;
                }
            }
        }
        Some(())
    }
}

fn comparison_version(first: &IdentitySnapshot, workload_reviews: &[WorkloadReview]) -> u8 {
    if !workload_reviews.is_empty() {
        4
    } else if first.verified_formats().is_some() {
        3
    } else if first.formats_through().is_some() {
        2
    } else {
        1
    }
}

fn same_cutoffs(a: Context, b: Context) -> bool {
    a.asset == b.asset && a.through == b.through && a.references_through == b.references_through
}

impl<'a> Evidence<'a> {
    fn read_endpoint(&mut self, pages: &'a [IdentitySnapshot]) -> Option<Endpoint<'a>> {
        if !(1..=MAX_PAGES).contains(&pages.len()) {
            return None;
        }
        let first = pages.first()?;
        let context = first.context();
        let formats_through = first.formats.as_ref().map(|formats| formats.through);
        let verified_formats_through = first.verified_formats().map(|formats| formats.through());
        let mut after = Some(0);
        let mut link_count = 0;
        let mut memberships = BTreeMap::new();
        let mut references = BTreeSet::new();
        let mut formats = BTreeMap::new();
        let mut verified = BTreeMap::new();
        for page in pages {
            page.validate()?;
            // This comparison contract still represents synthetic endpoints.
            if !page.is_synthetic() {
                return None;
            }
            let current = page.context();
            link_count += page.impact_links();
            if !same_cutoffs(context, current)
                || formats_through != page.formats.as_ref().map(|formats| formats.through)
                || verified_formats_through
                    != page.verified_formats().map(|formats| formats.through())
                || current.effective_ns != context.effective_ns
                || after != Some(current.after)
                || (current.after > 0 && page.captures.is_empty())
                || link_count > MAX_IMPACT_LINKS
            {
                return None;
            }
            after = current.next_after;
            for capture in &page.captures {
                let summary = (
                    capture.started_ns,
                    capture.completed_ns,
                    capture.coverage,
                    capture.members.first()?.registry_version,
                );
                if self
                    .captures
                    .insert(capture.sequence, summary)
                    .is_some_and(|earlier| earlier != summary)
                {
                    return None;
                }
                for member in &capture.members {
                    let record = (capture.sequence, member);
                    if memberships
                        .insert((capture.sequence, member.ordinal), member.sequence)
                        .is_some()
                        || self
                            .memberships
                            .insert(member.sequence, record)
                            .is_some_and(|earlier| earlier != record)
                    {
                        return None;
                    }
                }
            }
            for batch in &page.references {
                for declaration in &batch.declarations {
                    let key = (
                        (batch.sequence, u32::from(declaration.occurrence())),
                        declaration.workload(),
                    );
                    if !references.insert(key)
                        || self
                            .references
                            .insert(key, declaration)
                            .is_some_and(|earlier| earlier != declaration)
                    {
                        return None;
                    }
                }
            }
            if let Some(page) = &page.formats {
                for declaration in &page.declarations {
                    if formats
                        .insert(declaration.membership_sequence, declaration)
                        .is_some()
                        || self
                            .formats
                            .insert(declaration.sequence, declaration)
                            .is_some_and(|earlier| earlier != declaration)
                    {
                        return None;
                    }
                }
            }
            if let Some(page) = page.verified_formats() {
                for observation in page.observations() {
                    if verified
                        .insert((observation.capture, observation.ordinal), observation)
                        .is_some()
                        || self
                            .verified
                            .insert(observation.sequence, observation)
                            .is_some_and(|earlier| earlier != observation)
                    {
                        return None;
                    }
                }
            }
        }
        Some(Endpoint {
            context,
            formats_through,
            verified_formats_through,
            memberships,
            references,
            formats,
            verified,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        graph::ScanRun,
        identity_lineage::{Capture, CaptureReferences},
        snapshot::Profile,
    };
    use serde_json::json;

    #[test]
    fn membership_decisions_require_each_exact_absent_endpoint() {
        let bytes = include_bytes!("../../../../../fixtures/identity-comparison-v5.json");
        let snapshot = ComparisonSnapshot::decode(bytes).unwrap();
        let decisions = snapshot
            .membership_decisions()
            .unwrap()
            .items
            .as_ref()
            .unwrap();
        assert_eq!(decisions[0].receipt.unwrap().asset, 0);
        assert!(decisions[1].receipt.is_none());
        let baseline: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        for (field, invalid) in [
            ("/schema_version", json!(4)),
            ("/membership_decisions/items", json!([])),
            ("/membership_decisions/items/0/ordinal", json!(1)),
            ("/membership_decisions/items/0/absent_at", json!("earlier")),
            (
                "/membership_decisions/items/0/receipt",
                serde_json::Value::Null,
            ),
            ("/membership_decisions/items/0/receipt/sequence", json!(4)),
            (
                "/membership_decisions/items/0/receipt/effective_ns",
                baseline["before"][0]["context"]["effective_ns"].clone(),
            ),
        ] {
            let mut changed = baseline.clone();
            *changed.pointer_mut(field).unwrap() = invalid;
            assert!(
                ComparisonSnapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none(),
                "{field}"
            );
        }
    }

    #[test]
    fn workload_reviews_require_exact_active_references_and_consistent_dates() {
        let bytes = include_bytes!("../../../../../fixtures/identity-comparison-v4.json");
        let snapshot = ComparisonSnapshot::decode(bytes).unwrap();
        let [review] = snapshot.workload_reviews() else {
            panic!("expected one pair")
        };
        assert_eq!(review.before.reference_id(), "reference.1.17.00000");
        assert_eq!(review.after.reference_id(), "reference.2.19.00001");
        let baseline: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        for (field, invalid) in [
            ("/schema_version", json!(1)),
            ("/workload_reviews", json!([])),
            ("/workload_reviews/0/after/ordinal", json!(0)),
            ("/workload_reviews/0/after/workload", json!(17)),
            ("/workload_reviews/0/before/capture", json!(2)),
            (
                "/workload_reviews/0/observed_ns",
                json!(1700000006000000000_i64),
            ),
            ("/workload_reviews/0/object_location", json!("verified")),
        ] {
            let mut changed = baseline.clone();
            *changed.pointer_mut(field).unwrap() = invalid;
            assert!(
                ComparisonSnapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none(),
                "{field}"
            );
        }
        let mut repeated = baseline;
        let pair = repeated["workload_reviews"][0].clone();
        repeated["workload_reviews"]
            .as_array_mut()
            .unwrap()
            .push(pair);
        assert!(ComparisonSnapshot::decode(&serde_json::to_vec(&repeated).unwrap()).is_none());
    }

    #[test]
    fn archived_formats_are_fixed_across_overlapping_endpoint_members() {
        let bytes = include_bytes!("../../../../../fixtures/identity-comparison-v3.json");
        let snapshot = ComparisonSnapshot::decode(bytes).unwrap();
        assert_eq!(snapshot.verified_formats_through(), Some(7));
        let baseline: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        for (field, invalid) in [
            ("/schema_version", json!(2)),
            ("/after/0/verified_formats/through", json!(8)),
            ("/after/0/verified_formats/observations", json!([])),
            (
                "/after/0/verified_formats/observations/0/sequence",
                json!(6),
            ),
            ("/after/0/verified_formats/observations/0/ordinal", json!(0)),
            (
                "/after/0/verified_formats/observations/0/sample/observed_at",
                json!("2023-11-14T22:13:27Z"),
            ),
        ] {
            let mut changed = baseline.clone();
            *changed.pointer_mut(field).unwrap() = invalid;
            assert!(
                ComparisonSnapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none(),
                "{field}"
            );
        }
        let mut missing = baseline;
        missing["after"][0]["schema_version"] = json!(1);
        missing["after"][0]
            .as_object_mut()
            .unwrap()
            .remove("verified_formats");
        assert!(ComparisonSnapshot::decode(&serde_json::to_vec(&missing).unwrap()).is_none());
    }

    #[test]
    fn dense_comparison_enforces_total_impact_limit() {
        let captured = i64::MAX - 4;
        let before = i64::MAX - 3;
        let after = i64::MAX - 2;
        let base = i64::MAX - 128;
        let stamp = super::super::date(captured);
        let declarations: Vec<Declaration> = serde_json::from_value(json!((0..128)
            .map(|index| json!({
                "workload":65_535 - index,
                "occurrence":19_998,
                "observed_ns":captured,
                "valid_from_ns":captured,
                "valid_to_ns":i64::MAX,
            }))
            .collect::<Vec<_>>()))
        .unwrap();
        let endpoint = |count, effective_ns| {
            let sequences: Vec<_> = (1..=count).map(|offset| base + offset).collect();
            let mut cursor = 0;
            sequences
                .chunks(32)
                .map(|sequences_in_page| {
                    let last = *sequences_in_page.last().unwrap();
                    let context = Context {
                        asset: u32::MAX,
                        effective_ns,
                        through: i64::MAX,
                        after: cursor,
                        next_after: (Some(&last) != sequences.last()).then_some(last),
                        references_through: Some(i64::MAX),
                    };
                    cursor = last;
                    let captures = sequences_in_page
                        .iter()
                        .map(|&sequence| Capture {
                            sequence,
                            run: ScanRun {
                                id: "run.sample".into(),
                                source_id: "source.sample".into(),
                                started_at: stamp.clone(),
                                completed_at: Some(stamp.clone()),
                                coverage: Coverage::Complete,
                            },
                            members: vec![Member {
                                ordinal: 19_998,
                                sequence,
                                version: u32::MAX,
                                effective_ns: captured,
                                recorded_ns: captured,
                                profile: Profile::StructuredConfig,
                                registry_version: 2,
                                reviewed_move: true,
                            }],
                        })
                        .collect();
                    let references = sequences_in_page
                        .iter()
                        .map(|&sequence| CaptureReferences {
                            sequence,
                            declarations: declarations.clone(),
                        })
                        .collect();
                    IdentitySnapshot::new(context, captures, references).unwrap()
                })
                .collect()
        };
        let comparison =
            ComparisonSnapshot::new(endpoint(126, before), endpoint(126, after)).unwrap();
        let mut bytes = serde_json::to_vec(&comparison).unwrap();
        bytes.push(b'\n');
        let reopened = ComparisonSnapshot::decode(&bytes).unwrap();
        for pages in reopened.endpoints() {
            assert_eq!(
                pages
                    .iter()
                    .map(IdentitySnapshot::impact_links)
                    .sum::<usize>(),
                16_380
            );
        }
        assert!(ComparisonSnapshot::new(endpoint(128, before), endpoint(126, after)).is_none());
        let earlier: Vec<_> = endpoint(128, before);
        let later: Vec<_> = endpoint(126, after);
        let mut earlier = std::collections::VecDeque::from(earlier);
        let mut later = std::collections::VecDeque::from(later);
        let query = crate::identity_lineage::journal::ComparisonQuery {
            schema_version: 1,
            asset: u32::MAX,
            earlier_ns: before,
            later_ns: after,
            through: Some(i64::MAX),
            with_membership_decisions: false,
            with_references: true,
            references_through: Some(i64::MAX),
            with_format_evidence: false,
            formats_through: None,
            with_verified_formats: false,
            verified_formats_through: None,
        };
        let result = query
            .compare(|query| {
                let pages = if query.effective_ns == before {
                    &mut earlier
                } else {
                    &mut later
                };
                let page = pages.pop_front().unwrap();
                assert_eq!(page.context().after, query.after);
                Ok::<_, ()>(page)
            })
            .unwrap()
            .unwrap();
        let [before, after] = result.endpoints();
        assert_eq!(before.len(), 3);
        assert!(before.last().unwrap().context().next_after.is_some());
        assert_eq!(after.len(), 4);
        assert!(after.last().unwrap().context().next_after.is_none());
        let decisions = result
            .project_membership_decisions(|_| -> Result<_, ()> {
                panic!("an incomplete endpoint cannot identify one-sided members")
            })
            .unwrap()
            .unwrap();
        assert!(decisions.items.is_none());
        let decorated = result.with_membership_decisions(decisions).unwrap();
        let mut wire = serde_json::to_value(&decorated).unwrap();
        wire["membership_decisions"]["items"] = json!([]);
        assert!(ComparisonSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
    }
}
