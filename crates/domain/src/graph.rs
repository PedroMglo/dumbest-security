//! Strict Rust transport and semantic validation for graph-v1.
//! No filesystem, network, secret access or automatic identity inference.
//! Validation of shapes is not a proof of truthful evidence or sanitized input.
use crate::wire::{self, Object};
use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_GRAPH_BYTES: usize = 8 * 1024 * 1024;
const MAX_NODES: usize = 20_000;
const MAX_RECORDS: usize = 50_000;
const MAX_EVIDENCE_PER_EDGE: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ValidationMode {
    Catalog,
    Synthetic,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GraphError {
    Malformed,
    UnsupportedVersion,
    Limit,
    InvalidIdentifier,
    DuplicateIdentifier,
    DuplicateVersion,
    UnknownReference,
    InvalidEndpoint,
    DomainMismatch,
    InvalidTime,
    InvalidEvidence,
    SyntheticEvidence,
}

// An optional field may be absent, but explicit JSON null is not in graph-v1.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Node {
    Asset {
        id: String,
        asset_type: String,
        domain_id: String,
    },
    Version {
        id: String,
        asset_id: String,
        ordinal: u64,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        valid_from: Option<String>,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        valid_to: Option<String>,
    },
    Occurrence {
        id: String,
        source_id: String,
        locator_id: String,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        version_id: Option<String>,
    },
    Source {
        id: String,
        source_type: SourceType,
        domain_id: String,
    },
    Identity {
        id: String,
        domain_id: String,
    },
    Resource {
        id: String,
        domain_id: String,
    },
    Workload {
        id: String,
        domain_id: String,
    },
    Activity {
        id: String,
        domain_id: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    Filesystem,
    Vault,
    Provider,
    Repository,
    Runtime,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Asset,
    Version,
    Occurrence,
    Source,
    Identity,
    Resource,
    Workload,
    Activity,
}

impl Node {
    pub fn id(&self) -> &str {
        match self {
            Self::Asset { id, .. }
            | Self::Version { id, .. }
            | Self::Occurrence { id, .. }
            | Self::Source { id, .. }
            | Self::Identity { id, .. }
            | Self::Resource { id, .. }
            | Self::Workload { id, .. }
            | Self::Activity { id, .. } => id,
        }
    }
    pub fn kind(&self) -> NodeKind {
        match self {
            Self::Asset { .. } => NodeKind::Asset,
            Self::Version { .. } => NodeKind::Version,
            Self::Occurrence { .. } => NodeKind::Occurrence,
            Self::Source { .. } => NodeKind::Source,
            Self::Identity { .. } => NodeKind::Identity,
            Self::Resource { .. } => NodeKind::Resource,
            Self::Workload { .. } => NodeKind::Workload,
            Self::Activity { .. } => NodeKind::Activity,
        }
    }
    fn explicit_domain(&self) -> Option<&str> {
        match self {
            Self::Asset { domain_id, .. }
            | Self::Source { domain_id, .. }
            | Self::Identity { domain_id, .. }
            | Self::Resource { domain_id, .. }
            | Self::Workload { domain_id, .. }
            | Self::Activity { domain_id, .. } => Some(domain_id),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Complete,
    Partial,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanRun {
    pub id: String,
    pub source_id: String,
    pub started_at: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub completed_at: Option<String>,
    pub coverage: Coverage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Filename,
    Metadata,
    StaticReference,
    RuntimeAccess,
    ProviderAudit,
    UserDeclaration,
    SyntheticTest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub id: String,
    pub scan_run_id: String,
    pub observed_at: String,
    pub method: Method,
    pub subject_id: String,
    pub rule_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Relation {
    IssuedBy,
    GeneratedBy,
    StoredIn,
    CopiedFrom,
    References,
    ConsumedBy,
    AuthenticatesAs,
    GrantsAccessTo,
    SignedBy,
    RotatedTo,
    DeployedOn,
    ManagedBy,
    DependsOn,
    ReusesValueOf,
    SameEntryAs,
    AccessedBy,
    VersionOf,
    OccurrenceOf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Confirmed,
    Declared,
    Inferred,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relationship {
    pub id: String,
    pub from_id: String,
    pub to_id: String,
    pub relation: Relation,
    pub confidence: Confidence,
    pub observation_ids: Vec<String>,
    pub observed_at: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub valid_from: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub valid_to: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Graph {
    pub schema_version: u32,
    pub nodes: Vec<Node>,
    #[serde(deserialize_with = "wire::records")]
    pub scan_runs: Vec<ScanRun>,
    #[serde(deserialize_with = "wire::records")]
    pub observations: Vec<Observation>,
    #[serde(deserialize_with = "wire::records")]
    pub relationships: Vec<Relationship>,
}

/// Immutable validated graph bound to one explicitly selected security domain.
/// Validity covers contract/integrity rules, not source authenticity.
pub struct ValidatedGraph {
    graph: Graph,
    domain: String,
    mode: ValidationMode,
    nodes: BTreeMap<String, usize>,
}
impl ValidatedGraph {
    pub fn graph(&self) -> &Graph {
        &self.graph
    }
    pub(crate) fn into_graph(self) -> Graph {
        self.graph
    }
    pub fn domain(&self) -> &str {
        &self.domain
    }
    pub fn mode(&self) -> ValidationMode {
        self.mode
    }
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.get(id).map(|i| &self.graph.nodes[*i])
    }
    pub fn has_incomplete_coverage(&self) -> bool {
        self.graph.scan_runs.is_empty()
            || self
                .graph
                .scan_runs
                .iter()
                .any(|r| r.coverage != Coverage::Complete)
    }
}

fn identifier(s: &str, max: usize, colon: bool) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-')
                || (colon && b == b':')
        })
}
fn check_id(s: &str) -> Result<(), GraphError> {
    if identifier(s, 128, true) {
        Ok(())
    } else {
        Err(GraphError::InvalidIdentifier)
    }
}

pub fn timestamp(s: &str) -> Result<DateTime<FixedOffset>, GraphError> {
    if s.len() > 64 {
        return Err(GraphError::InvalidTime);
    }
    DateTime::parse_from_rfc3339(s).map_err(|_| GraphError::InvalidTime)
}

fn graph_timestamp(s: &str) -> Result<DateTime<FixedOffset>, GraphError> {
    let date = timestamp(s)?;
    const DAY_SECONDS: i64 = 24 * 60 * 60;
    // Chrono accepts a space separator, a Unicode minus and second 60 outside
    // the last minute of a UTC day. Graph-v1 uses the JSON Schema date-time form.
    if !s.is_ascii()
        || !matches!(s.as_bytes().get(10), Some(b'T' | b't'))
        || (s.as_bytes().get(17..19) == Some(b"60")
            && date.timestamp().rem_euclid(DAY_SECONDS) != DAY_SECONDS - 1)
    {
        return Err(GraphError::InvalidTime);
    }
    Ok(date)
}

/// Check the declared capture times against the comparison time.
pub fn capture_order(earlier: &str, later: &str, compared: &str) -> Option<()> {
    let earlier = timestamp(earlier).ok()?;
    let later = timestamp(later).ok()?;
    let compared = timestamp(compared).ok()?;
    (earlier < later && later <= compared).then_some(())
}

fn interval(from: Option<&str>, to: Option<&str>) -> Result<(), GraphError> {
    let a = from.map(graph_timestamp).transpose()?;
    let b = to.map(graph_timestamp).transpose()?;
    if let (Some(a), Some(b)) = (a, b) {
        if a >= b {
            return Err(GraphError::InvalidTime);
        }
    }
    Ok(())
}

pub fn decode(
    bytes: &[u8],
    domain: &str,
    mode: ValidationMode,
) -> Result<ValidatedGraph, GraphError> {
    if bytes.len() > MAX_GRAPH_BYTES {
        return Err(GraphError::Limit);
    }
    let Object(graph): Object<Graph> =
        serde_json::from_slice(bytes).map_err(|_| GraphError::Malformed)?;
    validate(graph, domain, mode)
}

fn lookup<'a>(nodes: &BTreeMap<&str, &'a Node>, id: &str) -> Result<&'a Node, GraphError> {
    check_id(id)?;
    nodes.get(id).copied().ok_or(GraphError::UnknownReference)
}
fn expect_kind<'a>(
    nodes: &BTreeMap<&str, &'a Node>,
    id: &str,
    kind: NodeKind,
) -> Result<&'a Node, GraphError> {
    let n = lookup(nodes, id)?;
    if n.kind() != kind {
        return Err(GraphError::InvalidEndpoint);
    }
    Ok(n)
}

fn endpoint_valid(r: &Relationship, from: &Node, to: &Node) -> bool {
    use NodeKind as K;
    use Relation as R;
    let a = from.kind();
    let b = to.kind();
    let material = |k| matches!(k, K::Asset | K::Version | K::Occurrence);
    let logical = |k| matches!(k, K::Asset | K::Version);
    if r.from_id == r.to_id {
        return false;
    }
    match r.relation {
        R::IssuedBy => {
            logical(a)
                && matches!(
                    b,
                    K::Identity | K::Resource | K::Asset | K::Version | K::Activity
                )
        }
        R::GeneratedBy => material(a) && matches!(b, K::Activity | K::Workload | K::Identity),
        R::StoredIn => {
            matches!(from, Node::Occurrence{source_id,..} if source_id == to.id()) && b == K::Source
        }
        R::CopiedFrom => match (from, to) {
            (Node::Occurrence { version_id: x, .. }, Node::Occurrence { version_id: y, .. }) => {
                x.is_none() || y.is_none() || x == y
            }
            _ => false,
        },
        R::References => {
            matches!(a, K::Workload | K::Resource | K::Occurrence)
                && matches!(
                    b,
                    K::Asset | K::Version | K::Occurrence | K::Source | K::Resource
                )
        }
        R::ConsumedBy => material(a) && b == K::Workload,
        R::AuthenticatesAs => logical(a) && b == K::Identity,
        R::GrantsAccessTo => a == K::Identity && b == K::Resource,
        R::SignedBy => logical(a) && logical(b),
        R::RotatedTo => match (from, to) {
            (
                Node::Version {
                    asset_id: x,
                    ordinal: i,
                    ..
                },
                Node::Version {
                    asset_id: y,
                    ordinal: j,
                    ..
                },
            ) => x == y && i < j,
            _ => false,
        },
        R::DeployedOn => matches!(a, K::Workload | K::Occurrence) && b == K::Resource,
        R::ManagedBy => {
            matches!(
                a,
                K::Asset | K::Version | K::Source | K::Workload | K::Resource
            ) && matches!(b, K::Identity | K::Workload | K::Resource)
        }
        R::DependsOn => !matches!(a, K::Activity) && !matches!(b, K::Activity),
        R::ReusesValueOf => a == K::Version && b == K::Version,
        R::SameEntryAs => {
            let keepass_entry = |node: &Node| matches!(node, Node::Asset { asset_type, .. } if asset_type == "keepass-entry");
            keepass_entry(from) && keepass_entry(to)
        }
        R::AccessedBy => a == K::Occurrence && b == K::Workload,
        R::VersionOf => {
            matches!(from, Node::Version{asset_id,..} if asset_id == to.id()) && b == K::Asset
        }
        R::OccurrenceOf => {
            matches!(from, Node::Occurrence{version_id:Some(v),..} if v == to.id())
                && b == K::Version
        }
    }
}

fn evidence_valid(r: &Relationship, methods: &[Method], mode: ValidationMode) -> bool {
    use Confidence as C;
    use Method as M;
    use Relation as R;
    if mode == ValidationMode::Synthetic && methods.contains(&M::SyntheticTest) {
        return true;
    }
    match r.confidence {
        C::Unknown | C::Inferred => true,
        C::Declared => methods.contains(&M::UserDeclaration),
        C::Confirmed => match r.relation {
            // V1 has no dedicated proof of successful authentication, copy,
            // signature verification or equality. Do not promote those claims
            // from generic metadata/audit evidence.
            R::VersionOf | R::OccurrenceOf | R::StoredIn => methods.contains(&M::Metadata),
            R::AccessedBy => methods.contains(&M::RuntimeAccess),
            _ => false,
        },
    }
}

struct SizeBudget(usize);
impl std::io::Write for SizeBudget {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(data.len())
            .filter(|n| *n <= MAX_GRAPH_BYTES)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn validate(
    mut graph: Graph,
    domain: &str,
    mode: ValidationMode,
) -> Result<ValidatedGraph, GraphError> {
    if graph.schema_version != 1 {
        return Err(GraphError::UnsupportedVersion);
    }
    check_id(domain)?;
    if graph.nodes.len() > MAX_NODES
        || graph.scan_runs.len() > MAX_RECORDS
        || graph.observations.len() > MAX_RECORDS
        || graph.relationships.len() > MAX_RECORDS
    {
        return Err(GraphError::Limit);
    }
    // Applies to programmatically constructed graphs as well as decoded
    // input. Count the canonical JSON representation without retaining it.
    serde_json::to_writer(SizeBudget(0), &graph).map_err(|_| GraphError::Limit)?;
    let mut ids = BTreeSet::new();
    let mut register = |id: &str| {
        check_id(id)?;
        if ids.insert(id.to_owned()) {
            Ok(())
        } else {
            Err(GraphError::DuplicateIdentifier)
        }
    };
    let mut nodes = BTreeMap::new();
    let mut versions = BTreeSet::new();
    for n in &graph.nodes {
        register(n.id())?;
        if let Some(d) = n.explicit_domain() {
            check_id(d)?;
            if d != domain {
                return Err(GraphError::DomainMismatch);
            }
        }
        nodes.insert(n.id(), n);
    }
    for n in &graph.nodes {
        match n {
            Node::Asset { asset_type, .. } => {
                if !identifier(asset_type, 64, false) {
                    return Err(GraphError::InvalidIdentifier);
                }
            }
            Node::Version {
                asset_id,
                ordinal,
                valid_from,
                valid_to,
                ..
            } => {
                expect_kind(&nodes, asset_id, NodeKind::Asset)?;
                if *ordinal == 0 {
                    return Err(GraphError::InvalidEndpoint);
                }
                if !versions.insert((asset_id.as_str(), *ordinal)) {
                    return Err(GraphError::DuplicateVersion);
                }
                interval(valid_from.as_deref(), valid_to.as_deref())?;
            }
            Node::Occurrence {
                source_id,
                locator_id,
                version_id,
                ..
            } => {
                expect_kind(&nodes, source_id, NodeKind::Source)?;
                check_id(locator_id)?;
                if let Some(v) = version_id {
                    expect_kind(&nodes, v, NodeKind::Version)?;
                }
            }
            _ => {}
        }
    }
    let mut runs = BTreeMap::new();
    for run in &graph.scan_runs {
        register(&run.id)?;
        expect_kind(&nodes, &run.source_id, NodeKind::Source)?;
        let started = graph_timestamp(&run.started_at)?;
        let ended = run
            .completed_at
            .as_deref()
            .map(graph_timestamp)
            .transpose()?;
        if ended.as_ref().is_some_and(|end| end < &started)
            || (run.coverage == Coverage::Complete && ended.is_none())
        {
            return Err(GraphError::InvalidTime);
        }
        runs.insert(run.id.as_str(), (started, ended));
    }
    let mut observations = BTreeMap::new();
    for o in &graph.observations {
        register(&o.id)?;
        check_id(&o.scan_run_id)?;
        check_id(&o.rule_id)?;
        lookup(&nodes, &o.subject_id)?;
        if o.method == Method::SyntheticTest && mode == ValidationMode::Catalog {
            return Err(GraphError::SyntheticEvidence);
        }
        let at = graph_timestamp(&o.observed_at)?;
        let (start, end) = runs
            .get(o.scan_run_id.as_str())
            .ok_or(GraphError::UnknownReference)?;
        if &at < start || end.as_ref().is_some_and(|e| &at > e) {
            return Err(GraphError::InvalidTime);
        }
        observations.insert(o.id.as_str(), (o, at));
    }
    for r in &graph.relationships {
        register(&r.id)?;
        let a = lookup(&nodes, &r.from_id)?;
        let b = lookup(&nodes, &r.to_id)?;
        if !endpoint_valid(r, a, b) {
            return Err(GraphError::InvalidEndpoint);
        }
        interval(r.valid_from.as_deref(), r.valid_to.as_deref())?;
        let at = graph_timestamp(&r.observed_at)?;
        if r.observation_ids.is_empty() || r.observation_ids.len() > MAX_EVIDENCE_PER_EDGE {
            return Err(GraphError::InvalidEvidence);
        }
        let mut seen = BTreeSet::new();
        let mut methods = Vec::new();
        for id in &r.observation_ids {
            check_id(id)?;
            if !seen.insert(id) {
                return Err(GraphError::InvalidEvidence);
            }
            let (o, t) = observations
                .get(id.as_str())
                .ok_or(GraphError::UnknownReference)?;
            if t > &at {
                return Err(GraphError::InvalidTime);
            }
            if o.subject_id != r.from_id && o.subject_id != r.to_id {
                return Err(GraphError::InvalidEvidence);
            }
            methods.push(o.method);
        }
        if !evidence_valid(r, &methods, mode) {
            return Err(GraphError::InvalidEvidence);
        }
    }
    // Input order is not provenance. Canonicalize set-like collections
    // for deterministic storage and idempotent retry.
    graph.nodes.sort_by(|a, b| a.id().cmp(b.id()));
    graph.scan_runs.sort_by(|a, b| a.id.cmp(&b.id));
    graph.observations.sort_by(|a, b| a.id.cmp(&b.id));
    graph.relationships.sort_by(|a, b| a.id.cmp(&b.id));
    for r in &mut graph.relationships {
        r.observation_ids.sort();
    }
    let index = graph
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id().to_owned(), i))
        .collect();
    Ok(ValidatedGraph {
        graph,
        domain: domain.to_owned(),
        mode,
        nodes: index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &[u8] = include_bytes!("../../../fixtures/graph-v1.json");
    fn raw() -> Graph {
        serde_json::from_slice(FIXTURE).unwrap()
    }
    fn check(g: Graph) -> Result<ValidatedGraph, GraphError> {
        validate(g, "domain.synthetic", ValidationMode::Synthetic)
    }

    #[test]
    fn golden_graph_and_mode_separation() {
        let v = decode(FIXTURE, "domain.synthetic", ValidationMode::Synthetic).unwrap();
        assert_eq!(v.node("asset.a").unwrap().kind(), NodeKind::Asset);
        assert!(v.has_incomplete_coverage());
        assert_eq!(
            decode(FIXTURE, "domain.synthetic", ValidationMode::Catalog).err(),
            Some(GraphError::SyntheticEvidence)
        );
    }

    #[test]
    fn reject_unknown_raw_fields_and_null_optionals() {
        let mut v: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
        v["nodes"][2]["password"] = serde_json::json!("SYNTHETIC-CANARY");
        assert_eq!(
            decode(
                &serde_json::to_vec(&v).unwrap(),
                "domain.synthetic",
                ValidationMode::Synthetic
            )
            .err(),
            Some(GraphError::Malformed)
        );
        let mut v: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
        v["nodes"][6]["valid_from"] = serde_json::Value::Null;
        assert_eq!(
            decode(
                &serde_json::to_vec(&v).unwrap(),
                "domain.synthetic",
                ValidationMode::Synthetic
            )
            .err(),
            Some(GraphError::Malformed)
        );
    }

    #[test]
    fn duplicate_domain_and_dangling_references() {
        let mut g = raw();
        g.nodes.push(g.nodes[0].clone());
        assert_eq!(check(g).err(), Some(GraphError::DuplicateIdentifier));
        let mut g = raw();
        if let Node::Source { domain_id, .. } = &mut g.nodes[0] {
            *domain_id = "domain.other".into();
        }
        assert_eq!(check(g).err(), Some(GraphError::DomainMismatch));
        let mut g = raw();
        g.relationships[0].to_id = "missing".into();
        assert_eq!(check(g).err(), Some(GraphError::UnknownReference));
    }

    #[test]
    fn rejects_duplicate_ordinals_and_invalid_intervals() {
        let mut g = raw();
        if let Node::Version { ordinal, .. } = &mut g.nodes[7] {
            *ordinal = 1;
        }
        assert_eq!(check(g).err(), Some(GraphError::DuplicateVersion));
        let mut g = raw();
        g.relationships[0].valid_from = Some("2026-01-02T00:00:00Z".into());
        g.relationships[0].valid_to = Some("2026-01-01T00:00:00Z".into());
        assert_eq!(check(g).err(), Some(GraphError::InvalidTime));
    }

    #[test]
    fn programmatic_transport_limit_applies() {
        let mut g = raw();
        if let Node::Asset { asset_type, .. } = &mut g.nodes[2] {
            *asset_type = "x".repeat(MAX_GRAPH_BYTES);
        }
        assert_eq!(check(g).err(), Some(GraphError::Limit));
    }

    #[test]
    fn rejects_wrong_rotation_and_future_evidence() {
        let mut g = raw();
        g.relationships[2].to_id = "v.b1".into();
        assert_eq!(check(g).err(), Some(GraphError::InvalidEndpoint));
        let mut g = raw();
        g.relationships[0].observed_at = "2025-12-31T23:59:59Z".into();
        assert_eq!(check(g).err(), Some(GraphError::InvalidTime));
    }

    #[test]
    fn runtime_access_cannot_confirm_consumption() {
        let mut g = raw();
        for o in &mut g.observations {
            o.method = Method::UserDeclaration;
        }
        for r in &mut g.relationships {
            r.confidence = Confidence::Declared;
        }
        g.relationships[4].confidence = Confidence::Confirmed;
        g.observations[4].method = Method::RuntimeAccess;
        assert_eq!(
            validate(g, "domain.synthetic", ValidationMode::Catalog).err(),
            Some(GraphError::InvalidEvidence)
        );
    }
}
