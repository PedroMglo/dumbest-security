//! A single synthetic bundle, no cross-bundle identity or trust decisions.
use crate::{inspect, Refusal};
use chrono::{DateTime, Datelike, SecondsFormat};
use ds_domain::graph::{
    validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation, Relationship,
    ScanRun, SourceType, ValidatedGraph, ValidationMode,
};
use ds_isolation::MemoryGuard;

fn instant(seconds: i64) -> Result<String, Refusal> {
    DateTime::from_timestamp(seconds, 0)
        .filter(|t| (1..=9999).contains(&t.year()))
        .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true))
        .ok_or(Refusal::InvalidProjection)
}

/// Construct from parser results only. Public display fields cannot be
/// supplied by a caller as evidence for a graph.
pub fn inspect_synthetic_graph(
    guard: &MemoryGuard,
    bytes: &[u8],
    observed: i64,
) -> Result<ValidatedGraph, Refusal> {
    let at = instant(observed)?;
    let inventory = inspect(guard, bytes, observed)?;
    const DOMAIN: &str = "domain.synthetic";
    const SOURCE: &str = "source.bundle";
    const RUN: &str = "run.bundle";
    let mut graph = Graph {
        schema_version: 1,
        nodes: vec![Node::Source {
            id: SOURCE.into(),
            domain_id: DOMAIN.into(),
            source_type: SourceType::Other,
        }],
        scan_runs: vec![ScanRun {
            id: RUN.into(),
            source_id: SOURCE.into(),
            started_at: at.clone(),
            completed_at: Some(at.clone()),
            coverage: Coverage::Partial,
        }],
        observations: vec![],
        relationships: vec![],
    };
    for (i, cert) in inventory.certificates.iter().enumerate() {
        let version = format!("version.{i}");
        let asset = format!("certificate.{i}");
        // Convert inclusive second-granularity notAfter into an exclusive
        // graph boundary. Refuse an unrepresentable bound.
        let end = cert
            .not_after
            .checked_add(1)
            .ok_or(Refusal::InvalidProjection)?;
        graph.nodes.extend([
            Node::Asset {
                id: asset.clone(),
                asset_type: "certificate".into(),
                domain_id: DOMAIN.into(),
            },
            Node::Version {
                id: version.clone(),
                asset_id: asset,
                ordinal: 1,
                valid_from: Some(instant(cert.not_before)?),
                valid_to: Some(instant(end)?),
            },
            Node::Occurrence {
                id: format!("occurrence.{i}"),
                source_id: SOURCE.into(),
                locator_id: format!("position.{i}"),
                version_id: Some(version.clone()),
            },
        ]);
        graph.observations.push(Observation {
            id: format!("observation.{i}"),
            scan_run_id: RUN.into(),
            subject_id: version.clone(),
            method: Method::SyntheticTest,
            observed_at: at.clone(),
            rule_id: "x509.bundle.v1".into(),
        });
        for j in &cert.matching_signers {
            graph.relationships.push(Relationship {
                id: format!("candidate.{i}.{j}"),
                from_id: version.clone(),
                to_id: format!("version.{j}"),
                relation: Relation::SignedBy,
                confidence: Confidence::Inferred,
                observation_ids: vec![format!("observation.{i}"), format!("observation.{j}")],
                observed_at: at.clone(),
                valid_from: None,
                valid_to: None,
            });
        }
    }
    validate(graph, DOMAIN, ValidationMode::Synthetic).map_err(|_| Refusal::InvalidProjection)
}
