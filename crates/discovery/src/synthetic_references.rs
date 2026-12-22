//! Static configuration references from explicitly supplied synthetic inputs.
//! Names and literal strings stay inside the sealed worker.
use crate::config_value::{is_name, reference};
use ds_domain::wire::{records, Object};
use ds_domain::{
    graph::{
        timestamp, validate, Coverage, Graph, Method, Node, Observation, ScanRun, SourceType,
        ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
};
use ds_isolation::PipeGuard;
use ds_lineage::references::{self, Binding, ReferenceKind, Request, Resolution, ResultItem};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU16,
};

const MAX_BYTES: usize = 64 * 1024;
const MAX_OBJECTS: usize = 64;
const MAX_RECORDS: usize = 256;
const MAX_VALUE_BYTES: usize = 512;
const RUN: &str = "run.config-references";
const SOURCE: &str = "source.config-references";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    schema_version: u8,
    targets: Vec<AssetType>,
    #[serde(deserialize_with = "records")]
    bindings: Vec<Declaration>,
    #[serde(deserialize_with = "records")]
    workloads: Vec<Configuration>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AssetType {
    Password,
    Token,
    PrivateKey,
    Certificate,
    Other,
}

impl AssetType {
    fn label(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Token => "token",
            Self::PrivateKey => "private-key",
            Self::Certificate => "certificate",
            Self::Other => "secret",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    scope: NonZeroU16,
    target: NonZeroU16,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    scope: NonZeroU16,
    values: Vec<String>,
}

#[derive(Serialize)]
pub struct Findings {
    requests: Vec<ResultItem>,
    unsupported_expressions: Vec<String>,
    literal_slots: usize,
}

pub struct Inspection {
    pub graph: ValidatedGraph,
    pub findings: Findings,
}

pub fn inspect_pipe(guard: PipeGuard<'_>, at: &str) -> Option<Inspection> {
    timestamp(at).ok()?;
    let bytes = guard.read(MAX_BYTES)?;
    let Object(batch) = serde_json::from_slice(&bytes).ok()?;
    project(&batch, at)
}

fn key_id<'a>(ids: &mut BTreeMap<&'a str, String>, name: &'a str) -> String {
    let slot = ids.len() + 1;
    ids.entry(name)
        .or_insert_with(|| format!("key.{slot}"))
        .clone()
}

fn observation(id: &str, subject: &str, at: &str, method: Method, rule: &str) -> Observation {
    Observation {
        id: id.into(),
        scan_run_id: RUN.into(),
        subject_id: subject.into(),
        observed_at: at.into(),
        method,
        rule_id: rule.into(),
    }
}

struct Evidence {
    scope_id: String,
    key_id: String,
    subject_id: String,
    observation_id: String,
}

fn project(batch: &Batch, at: &str) -> Option<Inspection> {
    if batch.schema_version != 1
        || batch.targets.len() > MAX_OBJECTS
        || batch.workloads.len() > MAX_OBJECTS
        || batch.bindings.len() > MAX_RECORDS
        || batch
            .workloads
            .iter()
            .map(|w| w.values.len())
            .sum::<usize>()
            > MAX_RECORDS
    {
        return None;
    }

    let scopes: BTreeSet<_> = batch
        .bindings
        .iter()
        .map(|b| b.scope)
        .chain(batch.workloads.iter().map(|w| w.scope))
        .collect();
    let mut nodes = vec![Node::Source {
        id: SOURCE.into(),
        source_type: SourceType::Other,
        domain_id: DOMAIN.into(),
    }];
    nodes.extend(scopes.into_iter().map(|scope| Node::Resource {
        id: format!("scope.{scope}"),
        domain_id: DOMAIN.into(),
    }));
    nodes.extend(
        batch
            .targets
            .iter()
            .enumerate()
            .map(|(i, asset)| Node::Asset {
                id: format!("asset.{}", i + 1),
                asset_type: asset.label().into(),
                domain_id: DOMAIN.into(),
            }),
    );

    let mut observations = Vec::new();
    let mut keys = BTreeMap::new();
    let mut declarations = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, entry) in batch.bindings.iter().enumerate() {
        let name = entry.name.as_str();
        if !is_name(name) || usize::from(entry.target.get()) > batch.targets.len() {
            return None;
        }
        if seen.insert((entry.scope, entry.target, name)) {
            let evidence = Evidence {
                scope_id: format!("scope.{}", entry.scope),
                key_id: key_id(&mut keys, name),
                subject_id: format!("asset.{}", entry.target),
                observation_id: format!("observation.binding.{}", i + 1),
            };
            observations.push(observation(
                &evidence.observation_id,
                &evidence.subject_id,
                at,
                Method::UserDeclaration,
                "synthetic-config-binding.v1",
            ));
            declarations.push(evidence);
        }
    }

    let mut fields = Vec::new();
    let mut unsupported_expressions = Vec::new();
    let mut literal_slots = 0;
    for (i, workload) in batch.workloads.iter().enumerate() {
        let workload_id = format!("workload.{}", i + 1);
        nodes.push(Node::Workload {
            id: workload_id.clone(),
            domain_id: DOMAIN.into(),
        });
        for (j, value) in workload.values.iter().enumerate() {
            if value.len() > MAX_VALUE_BYTES {
                return None;
            }
            let slot = || format!("request.{}.{}", i + 1, j + 1);
            if let Some(name) = reference(value) {
                let evidence = Evidence {
                    scope_id: format!("scope.{}", workload.scope),
                    key_id: key_id(&mut keys, name),
                    subject_id: workload_id.clone(),
                    observation_id: format!("observation.config.{}.{}", i + 1, j + 1),
                };
                observations.push(observation(
                    &evidence.observation_id,
                    &evidence.subject_id,
                    at,
                    Method::StaticReference,
                    "synthetic-config-reference.v1",
                ));
                fields.push((slot(), evidence));
            } else if value.contains('$') {
                unsupported_expressions.push(slot());
            } else {
                literal_slots += 1;
            }
        }
    }

    let base = validate(
        Graph {
            schema_version: 1,
            nodes,
            scan_runs: vec![ScanRun {
                id: RUN.into(),
                source_id: SOURCE.into(),
                started_at: at.into(),
                completed_at: Some(at.into()),
                coverage: Coverage::Unknown,
            }],
            observations,
            relationships: Vec::new(),
        },
        DOMAIN,
        ValidationMode::Synthetic,
    )
    .ok()?;
    let bindings: Vec<_> = declarations
        .iter()
        .map(|b| Binding {
            scope_id: &b.scope_id,
            kind: ReferenceKind::Environment,
            key_id: &b.key_id,
            target_id: &b.subject_id,
            observation_id: &b.observation_id,
        })
        .collect();
    let requests: Vec<_> = fields
        .iter()
        .map(|(id, r)| Request {
            id,
            scope_id: &r.scope_id,
            kind: ReferenceKind::Environment,
            key_id: &r.key_id,
            consumer_id: &r.subject_id,
            observation_id: &r.observation_id,
        })
        .collect();
    let resolved = references::resolve(&base, &bindings, &requests).ok()?;
    let usable: BTreeSet<_> = resolved
        .iter()
        .filter_map(|item| {
            matches!(
                item.resolution,
                Resolution::Resolved {
                    evidence_truncated: false,
                    ..
                }
            )
            .then_some(item.request_id.as_str())
        })
        .collect();
    let selected: Vec<_> = requests
        .into_iter()
        .filter(|r| usable.contains(r.id))
        .collect();
    let graph = if selected.is_empty() {
        base
    } else {
        references::preview(&base, &bindings, &selected, at).ok()?
    };
    Some(Inspection {
        graph,
        findings: Findings {
            requests: resolved,
            unsupported_expressions,
            literal_slots,
        },
    })
}
