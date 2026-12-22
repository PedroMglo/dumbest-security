//! Shared graph binding for a recorded revocation check and a selected TLS file.
use super::{projection::BUNDLE_RUN, CrlCheck, RevocationReport, VerifiedUsage, X509Snapshot};
use crate::{
    graph::{Confidence, Graph, Method, Observation, Relation, Relationship},
    scan_lineage::reference_page::timestamp_ns,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Peer {
    Client,
    Upstream,
}

impl Peer {
    pub(super) fn for_check(report: &RevocationReport<'_>) -> Self {
        match report.evidence.usage {
            Some(VerifiedUsage::TlsClientUri) => Self::Client,
            None => Self::Upstream,
        }
    }
}

#[derive(Serialize)]
pub struct Binding<'a> {
    pub sample: u16,
    pub ordinal: u32,
    pub file: String,
    pub in_file: usize,
    pub check: &'a CrlCheck,
}

pub(super) fn bindings<'a>(
    report: &RevocationReport<'a>,
    selected: impl Iterator<Item = (u32, u16)>,
) -> Option<Vec<Binding<'a>>> {
    let sources = report.recorded_sources?;
    report.recorded_crl_files?;
    let selected: BTreeMap<_, _> = selected.collect();
    Some(
        report
            .evidence
            .checks
            .iter()
            .filter_map(|check| {
                let (ordinal, in_file) = report.recorded_crl_position(check.list)?;
                Some(Binding {
                    sample: *selected.get(&ordinal)?,
                    ordinal,
                    file: sources.file_resource_id(ordinal),
                    in_file,
                    check,
                })
            })
            .collect(),
    )
}

pub(super) fn append_proof(
    graph: &mut Graph,
    proof: &X509Snapshot,
    source: &str,
    verification_at: &str,
    configuration_at: &str,
    effective_at: &str,
    bindings: Vec<Binding<'_>>,
) -> Option<()> {
    let proof = proof.project_graph(false)?;
    graph.nodes.extend(proof.nodes);
    graph.scan_runs.extend(proof.scan_runs);
    graph.observations.extend(proof.observations);
    let effective = timestamp_ns(effective_at)?;
    let verified = timestamp_ns(verification_at)?;
    if effective < verified {
        return Some(());
    }
    graph.relationships.extend(proof.relationships);
    let configured = timestamp_ns(configuration_at)?;
    if effective < configured {
        return Some(());
    }
    let at = if configured > verified {
        configuration_at
    } else {
        verification_at
    };
    let mut observed = BTreeSet::new();
    for binding in bindings {
        if !observed.insert(binding.sample) {
            continue;
        }
        let proof_observation = format!("observation.{source}.{:02}", binding.sample);
        graph.observations.push(Observation {
            id: proof_observation.clone(),
            scan_run_id: BUNDLE_RUN.into(),
            observed_at: verification_at.into(),
            subject_id: binding.file.clone(),
            method: Method::SyntheticTest,
            rule_id: "x509.recorded-crl-source.v1".into(),
        });
        graph.relationships.push(Relationship {
            id: format!("{source}.{:02}", binding.sample),
            from_id: format!("sample.{:02}", binding.sample),
            to_id: binding.file,
            relation: Relation::DependsOn,
            confidence: Confidence::Confirmed,
            observation_ids: vec![
                format!("observation.format.{:02}", binding.sample),
                proof_observation,
            ],
            observed_at: at.into(),
            valid_from: Some(at.into()),
            valid_to: None,
        });
    }
    Some(())
}
