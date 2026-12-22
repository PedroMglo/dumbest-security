//! Offline import of a closed synthetic vault/provider metadata envelope.
//! The envelope contains only batch-local positions and bounded metadata.
use ds_domain::wire::{records, Object};
use ds_domain::{
    graph::{
        timestamp, validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation,
        Relationship, ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
};
use ds_isolation::PipeGuard;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU16,
};

const MAX_BYTES: usize = 64 * 1024;
const MAX_ITEMS: usize = 64;
const MAX_VERSIONS_PER_ITEM: usize = 8;
const MAX_RECORDS: usize = 128;
const RUN: &str = "run.vault-snapshot";

pub struct Inspection {
    pub graph: ValidatedGraph,
    pub metadata: Metadata,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    schema_version: u8,
    provider: Provider,
    captured_at: String,
    #[serde(deserialize_with = "records")]
    items: Vec<Item>,
    #[serde(deserialize_with = "records")]
    references: Vec<Reference>,
    #[serde(deserialize_with = "records")]
    leases: Vec<Lease>,
    #[serde(deserialize_with = "records")]
    audit: Vec<Audit>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Provider {
    #[serde(rename = "openbao")]
    OpenBao,
    Infisical,
    SecretManager,
}

impl Provider {
    fn source(self) -> (&'static str, SourceType) {
        match self {
            Self::OpenBao => ("source.openbao", SourceType::Vault),
            Self::Infisical => ("source.infisical", SourceType::Vault),
            Self::SecretManager => ("source.secret-manager", SourceType::Provider),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Item {
    slot: NonZeroU16,
    kind: ItemKind,
    #[serde(deserialize_with = "records")]
    versions: Vec<Version>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ItemKind {
    Password,
    Token,
    PrivateKey,
    Other,
}

impl ItemKind {
    fn asset_type(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Token => "token",
            Self::PrivateKey => "private-key",
            Self::Other => "secret",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Version {
    ordinal: NonZeroU16,
    created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replaces: Option<NonZeroU16>,
}

type Target = (NonZeroU16, NonZeroU16);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    workload: NonZeroU16,
    target: Target,
    declared_at: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    slot: NonZeroU16,
    target: Target,
    issued_at: String,
    expires_at: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    slot: NonZeroU16,
    target: Target,
    at: String,
    operation: RequestedOperation,
}

#[derive(Deserialize, Serialize)]
enum RequestedOperation {
    #[serde(rename = "read_requested")]
    Read,
    #[serde(rename = "issue_requested")]
    Issue,
    #[serde(rename = "renew_requested")]
    Renew,
    #[serde(rename = "revoke_requested")]
    Revoke,
}

pub fn inspect_pipe(guard: PipeGuard<'_>) -> Option<Inspection> {
    let bytes = guard.read(MAX_BYTES)?;
    let Object(metadata) = serde_json::from_slice(&bytes).ok()?;
    let graph = project(&metadata)?;
    Some(Inspection { graph, metadata })
}

fn version_id((item, ordinal): Target) -> String {
    format!("version.{item}.{ordinal}")
}

fn observation_id((item, ordinal): Target) -> String {
    format!("observation.{item}.{ordinal}")
}

fn observation(id: String, subject_id: String, at: &str, rule: &str) -> Observation {
    Observation {
        id,
        scan_run_id: RUN.into(),
        subject_id,
        method: Method::SyntheticTest,
        observed_at: at.into(),
        rule_id: rule.into(),
    }
}

fn project(metadata: &Metadata) -> Option<ValidatedGraph> {
    if metadata.schema_version != 1
        || metadata.items.len() > MAX_ITEMS
        || metadata.references.len() > MAX_RECORDS
        || metadata.leases.len() > MAX_RECORDS
        || metadata.audit.len() > MAX_RECORDS
    {
        return None;
    }
    let captured = timestamp(&metadata.captured_at).ok()?;
    let at = &metadata.captured_at;
    let (source, source_type) = metadata.provider.source();
    let mut graph = Graph {
        schema_version: 1,
        nodes: vec![Node::Source {
            id: source.into(),
            domain_id: DOMAIN.into(),
            source_type,
        }],
        scan_runs: vec![ScanRun {
            id: RUN.into(),
            source_id: source.into(),
            started_at: at.clone(),
            completed_at: Some(at.clone()),
            coverage: Coverage::Partial,
        }],
        observations: vec![observation(
            "observation.source".into(),
            source.into(),
            at,
            "vault.snapshot.v1",
        )],
        relationships: vec![],
    };
    let mut items = BTreeSet::new();
    let mut versions = BTreeMap::new();
    for item in &metadata.items {
        if !items.insert(item.slot) || !(1..=MAX_VERSIONS_PER_ITEM).contains(&item.versions.len()) {
            return None;
        }
        let slot = item.slot;
        let asset = format!("asset.{slot}");
        graph.nodes.push(Node::Asset {
            id: asset.clone(),
            asset_type: item.kind.asset_type().into(),
            domain_id: DOMAIN.into(),
        });
        for version in &item.versions {
            let target = (slot, version.ordinal);
            let created = timestamp(&version.created_at).ok()?;
            if created > captured || versions.insert(target, created).is_some() {
                return None;
            }
            let id = version_id(target);
            graph.nodes.extend([
                Node::Version {
                    id: id.clone(),
                    asset_id: asset.clone(),
                    ordinal: u64::from(version.ordinal.get()),
                    valid_from: Some(version.created_at.clone()),
                    valid_to: version.expires_at.clone(),
                },
                Node::Occurrence {
                    id: format!("occurrence.{slot}.{}", version.ordinal),
                    source_id: source.into(),
                    locator_id: format!("slot.{slot}.{}", version.ordinal),
                    version_id: Some(id.clone()),
                },
            ]);
            graph.observations.push(observation(
                observation_id(target),
                id,
                at,
                "vault.version.v1",
            ));
        }
    }
    for item in &metadata.items {
        for version in &item.versions {
            if let Some(prior) = version.replaces {
                let from = (item.slot, prior);
                let to = (item.slot, version.ordinal);
                if versions.get(&from)? >= versions.get(&to)? {
                    return None;
                }
                graph.relationships.push(Relationship {
                    id: format!("rotation.{}.{}", to.0, to.1),
                    from_id: version_id(from),
                    to_id: version_id(to),
                    relation: Relation::RotatedTo,
                    confidence: Confidence::Declared,
                    observation_ids: vec![observation_id(from), observation_id(to)],
                    observed_at: at.clone(),
                    valid_from: Some(version.created_at.clone()),
                    valid_to: None,
                });
            }
        }
    }
    let mut workloads = BTreeSet::new();
    let mut references = BTreeSet::new();
    for binding in &metadata.references {
        let declared = timestamp(&binding.declared_at).ok()?;
        if !references.insert((binding.workload, binding.target))
            || declared < *versions.get(&binding.target)?
            || declared > captured
        {
            return None;
        }
        let workload = format!("workload.{}", binding.workload);
        if workloads.insert(binding.workload) {
            graph.nodes.push(Node::Workload {
                id: workload.clone(),
                domain_id: DOMAIN.into(),
            });
        }
        let suffix = format!(
            "{}.{}.{}",
            binding.workload, binding.target.0, binding.target.1
        );
        let evidence = format!("observation.reference.{suffix}");
        graph.observations.push(observation(
            evidence.clone(),
            workload.clone(),
            at,
            "vault.reference.v1",
        ));
        graph.relationships.push(Relationship {
            id: format!("reference.{suffix}"),
            from_id: workload,
            to_id: version_id(binding.target),
            relation: Relation::References,
            confidence: Confidence::Declared,
            observation_ids: vec![evidence, observation_id(binding.target)],
            observed_at: at.clone(),
            valid_from: Some(binding.declared_at.clone()),
            valid_to: None,
        });
    }
    // Retain lease/request times as typed metadata. A lease does not end
    // version validity and a request does not establish authentication.
    let mut leases = BTreeSet::new();
    for lease in &metadata.leases {
        let issued = timestamp(&lease.issued_at).ok()?;
        if !leases.insert(lease.slot)
            || issued < *versions.get(&lease.target)?
            || issued > captured
            || timestamp(&lease.expires_at).ok()? <= issued
        {
            return None;
        }
    }
    let mut audits = BTreeSet::new();
    for entry in &metadata.audit {
        let happened = timestamp(&entry.at).ok()?;
        if !audits.insert(entry.slot)
            || happened < *versions.get(&entry.target)?
            || happened > captured
        {
            return None;
        }
    }
    validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
}
