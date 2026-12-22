//! Narrow wire model for *synthetic* filename evidence. No free text, local
//! IDs, paths, sizes, comments, keys or arbitrary relationship fields.
use super::{
    coverage::Summary,
    graph::{self, Graph, GraphError, ValidatedGraph, ValidationMode},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DOMAIN: &str = "domain.synthetic";
/// One of the 20,000 graph slots is reserved for the source.
pub const MAX_PROFILES: usize = 19_999;
pub const MAX_BYTES: usize = 512 * 1024;
macro_rules! profile_labels {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
        pub enum Profile { $(#[serde(rename=$name)] $variant),+ }
        impl Profile {
            pub fn parse(name:&str)->Option<Self> {
                match name { $($name => Some(Self::$variant),)+ _ => None }
            }
            pub fn label(self)->&'static str {
                match self { $(Self::$variant => $name,)+ }
            }
        }
    };
}
profile_labels! {
    Dotenv => "dotenv",
    CredentialConfig => "credential-config",
    ProviderConfig => "provider-config",
    PasswordNotes => "password-notes",
    Keepass => "keepass",
    SshConfig => "ssh-config",
    SshPublic => "ssh-public",
    SshPrivate => "ssh-private",
    Certificate => "certificate",
    CryptoMaterial => "crypto-material",
    X509RevocationList => "x509-revocation-list",
    SshRevocationList => "ssh-revocation-list",
    Pkcs7Bundle => "pkcs7-bundle",
    KeyMaterial => "key-material",
    Keystore => "keystore",
    Openpgp => "openpgp",
    EncryptedFile => "encrypted-file",
    Deployment => "deployment",
    VpnConfig => "vpn-config",
    NetworkManagerConnection => "networkmanager-connection",
    StructuredConfig => "structured-config",
    Database => "database",
    Archive => "archive",
    UnprofiledFile => "unprofiled-file",
}

impl Profile {
    pub fn available_in(self, registry_version: u32) -> bool {
        let earliest = match self {
            Self::UnprofiledFile => crate::UNPROFILED_INVENTORY_VERSION,
            Self::NetworkManagerConnection => crate::NETWORKMANAGER_PROFILE_VERSION,
            Self::X509RevocationList | Self::SshRevocationList | Self::Pkcs7Bundle => {
                crate::REVOCATION_AND_PKCS7_PROFILE_VERSION
            }
            _ => 1,
        };
        (earliest..=crate::PROFILE_REGISTRY_VERSION).contains(&registry_version)
    }

    pub fn method(self) -> graph::Method {
        if self == Self::UnprofiledFile {
            graph::Method::Metadata
        } else {
            graph::Method::Filename
        }
    }

    pub fn from_rule_id(rule_id: &str) -> Option<Self> {
        let (version, label) = rule_id.strip_prefix("profile.v")?.split_once('.')?;
        let number: u32 = version.parse().ok()?;
        if version.starts_with(['0', '+']) {
            return None;
        }
        Self::parse(label).filter(|profile| profile.available_in(number))
    }

    pub fn from_observation(observation: &graph::Observation) -> Option<Self> {
        Self::from_rule_id(&observation.rule_id)
            .filter(|profile| profile.method() == observation.method)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u8,
    summary: Summary,
    started_ns: i64,
    completed_ns: i64,
    profiles: Vec<Profile>,
}
impl Snapshot {
    pub fn from_graph(summary: Summary, g: &ValidatedGraph) -> Option<Self> {
        if g.domain() != DOMAIN || g.mode() != ValidationMode::Catalog {
            return None;
        }
        let scan = g.graph().scan_runs.first()?;
        let completed = scan.completed_at.as_deref()?;
        let ns = |s: &str| graph::timestamp(s).ok()?.timestamp_nanos_opt();
        let prefix = format!("profile.v{}.", summary.profile_registry_version);
        let profiles = g
            .graph()
            .observations
            .iter()
            .map(|o| {
                let label = o.rule_id.strip_prefix(&prefix)?;
                Profile::parse(label)
            })
            .collect::<Option<Vec<_>>>()?;
        let result = Self {
            schema_version: 1,
            summary,
            started_ns: ns(&scan.started_at)?,
            completed_ns: ns(completed)?,
            profiles,
        };
        if !result.valid() {
            return None;
        }
        // Check the exact graph shape at the original timestamp spelling.
        // The wire representation normalizes these instants to UTC on read.
        let expected = filename_graph(
            &result.summary,
            DOMAIN,
            &scan.started_at,
            completed,
            result.profiles.iter().map(|p| p.label()),
        )
        .ok()?;
        if expected.graph() != g.graph() {
            return None;
        }
        Some(result)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let record: Self = serde_json::from_slice(bytes).ok()?;
        record.graph().ok()?;
        Some(record)
    }
    pub fn summary(&self) -> &Summary {
        &self.summary
    }
    pub fn completed_ns(&self) -> i64 {
        self.completed_ns
    }

    pub(crate) fn started_ns(&self) -> i64 {
        self.started_ns
    }

    pub fn profile_at(&self, ordinal: u32) -> Option<Profile> {
        self.profiles.get(ordinal as usize).copied()
    }

    pub fn capture_run(&self) -> graph::ScanRun {
        let date = |n| chrono::DateTime::<chrono::Utc>::from_timestamp_nanos(n).to_rfc3339();
        filename_run(
            &self.summary,
            date(self.started_ns),
            date(self.completed_ns),
        )
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.summary.valid()
            && self.started_ns >= 0
            && self.completed_ns >= self.started_ns
            && self.profiles.len() as u64 == self.summary.unique_candidates
            && self.profiles.len() <= MAX_PROFILES
    }

    pub fn graph(&self) -> Result<ValidatedGraph, GraphError> {
        if !self.valid() {
            return Err(GraphError::InvalidEvidence);
        }
        let date = |n| chrono::DateTime::<chrono::Utc>::from_timestamp_nanos(n).to_rfc3339();
        filename_graph(
            &self.summary,
            DOMAIN,
            &date(self.started_ns),
            &date(self.completed_ns),
            self.profiles.iter().map(|p| p.label()),
        )
    }
}

fn filename_run(summary: &Summary, start: String, end: String) -> graph::ScanRun {
    graph::ScanRun {
        id: "run.scan".into(),
        source_id: "source.scan".into(),
        started_at: start,
        completed_at: Some(end),
        coverage: if summary.complete_within_requested_scope {
            graph::Coverage::Complete
        } else {
            graph::Coverage::Partial
        },
    }
}

/// Common read port implemented by the SQLCipher catalog and the broker.
pub trait SnapshotReader {
    type Error;
    fn read_snapshot(&mut self, run: &RunId) -> Result<Option<Snapshot>, Self::Error>;
}

/// Build the same deterministic metadata graph on either side of IPC.
pub fn filename_graph<'a>(
    summary: &Summary,
    domain: &str,
    start: &str,
    end: &str,
    profiles: impl Iterator<Item = &'a str>,
) -> Result<ValidatedGraph, GraphError> {
    use graph::{validate, Node, SourceType};
    if !summary.valid() || summary.unique_candidates > MAX_PROFILES as u64 {
        return Err(GraphError::InvalidEvidence);
    }
    let mut graph = Graph {
        schema_version: 1,
        nodes: vec![Node::Source {
            id: "source.scan".into(),
            source_type: SourceType::Filesystem,
            domain_id: domain.into(),
        }],
        scan_runs: vec![filename_run(summary, start.into(), end.into())],
        observations: Vec::new(),
        relationships: Vec::new(),
    };
    let mut unprofiled = 0;
    let mut filename_profiles = summary.filename_profiles.as_ref().map(|_| BTreeMap::new());
    for (i, label) in profiles.enumerate() {
        let profile = Profile::parse(label).ok_or(GraphError::InvalidEvidence)?;
        if !profile.available_in(summary.profile_registry_version)
            || i >= summary.unique_candidates as usize
        {
            return Err(GraphError::InvalidEvidence);
        }
        unprofiled += u64::from(profile == Profile::UnprofiledFile);
        if let Some(counts) = &mut filename_profiles {
            *counts.entry(profile).or_default() += 1;
        }
        append_filename_occurrence(
            &mut graph,
            "",
            i as u32,
            profile,
            summary.profile_registry_version,
            end,
        );
    }
    if graph.observations.len() as u64 != summary.unique_candidates
        || unprofiled != summary.unprofiled_candidates.unwrap_or(0)
        || filename_profiles != summary.filename_profiles
    {
        return Err(GraphError::InvalidEvidence);
    }
    validate(graph, domain, ValidationMode::Catalog)
}

pub(crate) fn append_filename_occurrence(
    graph: &mut Graph,
    prefix: &str,
    ordinal: u32,
    profile: Profile,
    registry: u32,
    observed_at: &str,
) {
    let id = format!("{prefix}occ.{ordinal:05}");
    graph.nodes.push(graph::Node::Occurrence {
        id: id.clone(),
        source_id: format!("{prefix}source.scan"),
        locator_id: format!("{prefix}loc.{ordinal:05}"),
        version_id: None,
    });
    graph.observations.push(graph::Observation {
        id: format!("{prefix}obs.{ordinal:05}"),
        scan_run_id: format!("{prefix}run.scan"),
        observed_at: observed_at.into(),
        method: profile.method(),
        subject_id: id,
        rule_id: format!("profile.v{registry}.{}", profile.label()),
    });
}
