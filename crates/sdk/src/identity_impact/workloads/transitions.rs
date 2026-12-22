//! Positive temporal evidence for individual workload reference changes.
use super::{FormatDeclaration, WorkloadReference, WorkloadVersions};
use ds_domain::{
    file_objects::history::VerifiedFormatObservation,
    graph::timestamp,
    identity_lineage::snapshot::comparison::{AbsentAt, OutsideMembership},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct ReferenceWindow {
    pub begins: String,
    pub ends: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceBoundaryKind {
    Began,
    Ended,
}

#[derive(Serialize)]
pub struct ReferenceBoundary {
    pub kind: ReferenceBoundaryKind,
    pub effective_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OccurrenceMembership {
    pub version_id: String,
    pub membership_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipChangeKind {
    Entered,
    Left,
    VersionChanged,
    EvidenceChanged,
}

#[derive(Serialize)]
pub struct MembershipChange {
    pub kind: MembershipChangeKind,
    pub before: Option<OccurrenceMembership>,
    pub after: Option<OccurrenceMembership>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outside_membership: Option<OutsideMembership>,
}

#[derive(Serialize)]
pub struct WorkloadReferenceChange {
    pub reference_id: String,
    pub occurrence_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary: Option<ReferenceBoundary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership: Option<MembershipChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_evidence: Option<ReferenceFormatChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_format: Option<VerifiedFormatObservation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_observed_after_effective_time: Option<AbsentAt>,
}

#[derive(Serialize)]
pub struct ReferenceFormatChange {
    pub before: Option<FormatDeclaration>,
    pub after: Option<FormatDeclaration>,
}

pub(super) struct EndpointDeclarations<'a> {
    pub at: i64,
    pub memberships: &'a BTreeMap<String, OccurrenceMembership>,
    pub windows: &'a BTreeMap<String, ReferenceWindow>,
    pub formats: &'a BTreeMap<String, FormatDeclaration>,
    pub delayed_references: &'a BTreeSet<String>,
}

pub(super) fn explain(
    before: &WorkloadVersions,
    after: &WorkloadVersions,
    earlier: &EndpointDeclarations<'_>,
    later: &EndpointDeclarations<'_>,
) -> Option<Vec<WorkloadReferenceChange>> {
    let prior = index(before);
    let current = index(after);
    let ids: BTreeSet<_> = prior.keys().chain(current.keys()).copied().collect();
    let mut changes = Vec::new();
    for id in ids {
        let before = prior.get(id).copied();
        let after = current.get(id).copied();
        if before == after {
            continue;
        }
        let occurrence = &before.or(after)?.occurrence_id;
        let boundary = match (before, after) {
            (Some(_), None) => earlier.windows.get(id)?.ended_by(later.at)?,
            (None, Some(_)) => later.windows.get(id)?.began_after(earlier.at)?,
            (Some(before), Some(after)) if before.occurrence_id == after.occurrence_id => None,
            _ => return None,
        };
        let membership = membership_change(
            earlier.memberships.get(occurrence),
            later.memberships.get(occurrence),
        );
        let before_format = earlier.formats.get(occurrence);
        let after_format = later.formats.get(occurrence);
        let format_evidence = (before_format != after_format).then(|| ReferenceFormatChange {
            before: before_format.cloned(),
            after: after_format.cloned(),
        });
        let delayed = match (before, after) {
            (None, Some(_)) if earlier.delayed_references.contains(id) => Some(AbsentAt::Earlier),
            (Some(_), None) if later.delayed_references.contains(id) => Some(AbsentAt::Later),
            _ => None,
        };
        if boundary.is_none()
            && membership.is_none()
            && format_evidence.is_none()
            && delayed.is_none()
        {
            // A complete, pinned comparison must account for each changed reference.
            return None;
        }
        changes.push(WorkloadReferenceChange {
            reference_id: id.to_owned(),
            occurrence_id: occurrence.clone(),
            boundary,
            membership,
            format_evidence,
            verified_format: None,
            verified_observed_after_effective_time: delayed,
        });
    }
    Some(changes)
}

fn index(versions: &WorkloadVersions) -> BTreeMap<&str, &WorkloadReference> {
    versions
        .references
        .iter()
        .map(|reference| (reference.reference_id.as_str(), reference))
        .collect()
}

impl ReferenceWindow {
    fn ended_by(&self, effective_ns: i64) -> Option<Option<ReferenceBoundary>> {
        let Some(end) = &self.ends else {
            return Some(None);
        };
        let ns = timestamp(end).ok()?.timestamp_nanos_opt()?;
        Some((ns <= effective_ns).then(|| ReferenceBoundary {
            kind: ReferenceBoundaryKind::Ended,
            effective_at: end.clone(),
        }))
    }

    fn began_after(&self, effective_ns: i64) -> Option<Option<ReferenceBoundary>> {
        let ns = timestamp(&self.begins).ok()?.timestamp_nanos_opt()?;
        Some((ns > effective_ns).then(|| ReferenceBoundary {
            kind: ReferenceBoundaryKind::Began,
            effective_at: self.begins.clone(),
        }))
    }
}

fn membership_change(
    before: Option<&OccurrenceMembership>,
    after: Option<&OccurrenceMembership>,
) -> Option<MembershipChange> {
    let kind = match (before, after) {
        (Some(_), None) => MembershipChangeKind::Left,
        (None, Some(_)) => MembershipChangeKind::Entered,
        (Some(a), Some(b)) if a.version_id != b.version_id => MembershipChangeKind::VersionChanged,
        (Some(a), Some(b)) if a.membership_id != b.membership_id => {
            MembershipChangeKind::EvidenceChanged
        }
        _ => return None,
    };
    Some(MembershipChange {
        kind,
        before: before.cloned(),
        after: after.cloned(),
        outside_membership: None,
    })
}
