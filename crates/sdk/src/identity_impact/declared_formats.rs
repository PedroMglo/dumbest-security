//! Active workload references to members with an effective format declaration.
use crate::{Filter, FormatEvidence, IdentityFormatEvidence, IdentitySnapshotContext, Session};
use ds_domain::{
    graph::{Relationship, ValidatedGraph, ValidationMode},
    identity_lineage::{snapshot::FormatDeclaration, MAX_REFERENCED_MEMBERS},
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub struct DeclaredFormatMember<'graph, 'evidence> {
    pub declaration: &'evidence FormatDeclaration,
    pub membership: &'graph Relationship,
}

use super::{declared_memberships, format_workloads, DeclaredFormatWorkload};

#[derive(Serialize)]
pub struct DeclaredFormatImpact<'graph, 'evidence> {
    pub context: IdentitySnapshotContext,
    pub label: &'static str,
    pub formats_through: i64,
    pub members: BTreeMap<String, DeclaredFormatMember<'graph, 'evidence>>,
    pub workload_count: usize,
    pub workloads: Vec<DeclaredFormatWorkload<'graph>>,
    pub next_after_workload: Option<&'graph str>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

impl<'graph> Session<'graph> {
    /// Search a single authorized identity page with both journals included.
    /// The workload cursor applies within the supplied membership page.
    pub fn impact_by_declared_format_evidence<'evidence>(
        &self,
        context: IdentitySnapshotContext,
        declarations: &'evidence IdentityFormatEvidence,
        evidence: FormatEvidence,
        after_workload: Option<&str>,
    ) -> Option<crate::Response<DeclaredFormatImpact<'graph, 'evidence>>> {
        context.references_through?;
        let graph: &'graph ValidatedGraph = self.graph;
        if graph.mode() != ValidationMode::Synthetic {
            return None;
        }
        let page = ds_lineage::catalog::search_declared_format_evidence(
            graph,
            Filter {
                kind: None,
                asset_type: None,
                id_prefix: None,
                after_id: None,
                limit: MAX_REFERENCED_MEMBERS,
            },
            declarations,
            evidence,
        )
        .ok()?;
        if page.next_after_id.is_some() {
            return None;
        }

        let memberships = declared_memberships(graph)?;
        let members = page
            .items
            .into_iter()
            .map(|item| {
                let declaration = declarations.members.get(&item.id)?;
                let membership = *memberships.get(item.id.as_str())?;
                let sequence = membership.id.strip_prefix("membership.occurrence.")?;
                if sequence.parse::<i64>().ok()? != declaration.membership_sequence {
                    return None;
                }
                Some((
                    item.id,
                    DeclaredFormatMember {
                        declaration,
                        membership,
                    },
                ))
            })
            .collect::<Option<BTreeMap<_, _>>>()?;

        let page_workloads = format_workloads(graph, &members, after_workload)?;
        Some(self.response(DeclaredFormatImpact {
            context,
            label: evidence.label(),
            formats_through: declarations.through,
            members,
            workload_count: page_workloads.count,
            workloads: page_workloads.items,
            next_after_workload: page_workloads.next_after,
            incomplete_source_coverage: page.incomplete_source_coverage,
            absence_is_not_proof: page.absence_is_not_proof,
        }))
    }
}
