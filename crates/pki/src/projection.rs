//! A single synthetic bundle, no cross-bundle identity or trust decisions.
use crate::{inspect_input, Refusal, MAX_BUNDLE};
use chrono::{DateTime, Datelike, SecondsFormat};
use ds_domain::graph::{
    validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation, Relationship,
    ScanRun, SourceType, ValidatedGraph, ValidationMode,
};
use ds_isolation::{MemoryGuard, PipeGuard};

const MAX_CONTEXT: usize = 4096;

fn instant(seconds: i64) -> Result<String, Refusal> {
    DateTime::from_timestamp(seconds, 0)
        .filter(|t| (1..=9999).contains(&t.year()))
        .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true))
        .ok_or(Refusal::InvalidProjection)
}

/// Construct from parser results only. Public display fields cannot be
/// supplied by a caller as evidence for a graph.
pub fn inspect_synthetic_graph(
    _guard: &MemoryGuard,
    bytes: &[u8],
    observed: i64,
) -> Result<ValidatedGraph, Refusal> {
    project(bytes, observed, None)
}

/// Use an explicit trusted producer and read only synthetic public certificates.
pub fn inspect_synthetic_pipe(guard: PipeGuard<'_>, observed: i64) -> Option<ValidatedGraph> {
    project(&guard.read(MAX_BUNDLE)?, observed, None).ok()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    schema_version: u8,
    stores: Vec<(u16, u8)>,
    deployments: Vec<(u16, u8)>,
}

/// One sealed input bundle with two optional sets of synthetic declarations.
/// Each pair contains a positive local ID and a zero-based certificate position.
/// A store reference carries no assertion of trust or path validation.
pub fn inspect_synthetic_context(
    _guard: &MemoryGuard,
    bytes: &[u8],
    observed: i64,
    context: &[u8],
) -> Result<ValidatedGraph, Refusal> {
    project(bytes, observed, Some(parse_context(context)?))
}

/// A JSON header line followed by the corresponding DER or PEM bundle.
/// All declaration positions are local to the same observation.
pub fn inspect_synthetic_context_pipe(
    guard: PipeGuard<'_>,
    observed: i64,
) -> Option<ValidatedGraph> {
    let message = guard.read(MAX_CONTEXT + 1 + MAX_BUNDLE)?;
    let boundary = message
        .iter()
        .take(MAX_CONTEXT + 1)
        .position(|&b| b == b'\n')?;
    let context = parse_context(&message[..boundary]).ok()?;
    project(&message[boundary + 1..], observed, Some(context)).ok()
}

fn parse_context(context: &[u8]) -> Result<Context, Refusal> {
    if context.len() > MAX_CONTEXT {
        return Err(Refusal::Size);
    }
    if context.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Refusal::Malformed);
    }
    let ctx: Context = serde_json::from_slice(context).map_err(|_| Refusal::Malformed)?;
    if ctx.schema_version != 1 || ctx.stores.len() + ctx.deployments.len() == 0 {
        return Err(Refusal::Malformed);
    }
    if ctx.stores.len() + ctx.deployments.len() > 64 {
        return Err(Refusal::Size);
    }
    Ok(ctx)
}

fn project(
    bytes: &[u8],
    observed: i64,
    context: Option<Context>,
) -> Result<ValidatedGraph, Refusal> {
    let at = instant(observed)?;
    let inventory = inspect_input(bytes, observed)?;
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
    if let Some(ctx) = context {
        for (kind, entries) in [("store", ctx.stores), ("deployment", ctx.deployments)] {
            if entries.is_empty() {
                continue;
            }
            let source = format!("source.{kind}");
            let run = format!("run.{kind}");
            graph.nodes.push(Node::Source {
                id: source.clone(),
                domain_id: DOMAIN.into(),
                source_type: SourceType::Other,
            });
            graph.scan_runs.push(ScanRun {
                id: run.clone(),
                source_id: source,
                started_at: at.clone(),
                completed_at: Some(at.clone()),
                coverage: Coverage::Partial,
            });
            let mut ids = std::collections::BTreeSet::new();
            let mut seen = std::collections::BTreeSet::new();
            for (slot, index) in entries {
                if slot == 0 || usize::from(index) >= inventory.certificates.len() {
                    return Err(Refusal::InvalidProjection);
                }
                if !seen.insert((slot, index)) {
                    return Err(Refusal::Duplicate);
                }
                let id = format!("{kind}.{slot}");
                if ids.insert(slot) {
                    graph.nodes.push(if kind == "store" {
                        Node::Resource {
                            id: id.clone(),
                            domain_id: DOMAIN.into(),
                        }
                    } else {
                        Node::Workload {
                            id: id.clone(),
                            domain_id: DOMAIN.into(),
                        }
                    });
                }
                let observation = format!("observation.{kind}.{slot}.{index}");
                graph.observations.push(Observation {
                    id: observation.clone(),
                    scan_run_id: run.clone(),
                    subject_id: id.clone(),
                    method: Method::SyntheticTest,
                    observed_at: at.clone(),
                    rule_id: format!("x509.{kind}.v1"),
                });
                graph.relationships.push(Relationship {
                    id: format!("reference.{kind}.{slot}.{index}"),
                    from_id: id,
                    to_id: format!("version.{index}"),
                    relation: Relation::References,
                    confidence: Confidence::Declared,
                    observation_ids: vec![observation, format!("observation.{index}")],
                    observed_at: at.clone(),
                    valid_from: None,
                    valid_to: None,
                });
            }
        }
    }
    validate(graph, DOMAIN, ValidationMode::Synthetic).map_err(|_| Refusal::InvalidProjection)
}
