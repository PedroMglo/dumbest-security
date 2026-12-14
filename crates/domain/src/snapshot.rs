//! Narrow wire model for *synthetic* filename evidence. No free text, local
//! IDs, paths, sizes, comments, keys or arbitrary relationship fields.
use super::{
    coverage::Summary,
    graph::{self, Graph, GraphError, ValidatedGraph, ValidationMode},
    RunId,
};
use serde::{Deserialize, Serialize};

pub const DOMAIN: &str = "domain.synthetic";
/// One of the 20,000 graph slots is reserved for the source.
pub const MAX_PROFILES: usize = 19_999;
pub const MAX_BYTES: usize = 512 * 1024;
macro_rules! profile_labels {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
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
    KeyMaterial => "key-material",
    Keystore => "keystore",
    Openpgp => "openpgp",
    EncryptedFile => "encrypted-file",
    Deployment => "deployment",
    VpnConfig => "vpn-config",
    StructuredConfig => "structured-config",
    Database => "database",
    Archive => "archive",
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
            completed_ns: ns(scan.completed_at.as_deref()?)?,
            profiles,
        };
        if result.graph().ok()?.graph() != g.graph() {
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

    pub fn graph(&self) -> Result<ValidatedGraph, GraphError> {
        if self.schema_version != 1
            || !self.summary.valid()
            || self.started_ns < 0
            || self.completed_ns < self.started_ns
            || self.profiles.len() as u64 != self.summary.unique_candidates
            || self.profiles.len() > MAX_PROFILES
        {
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

/// Common read port implemented by the SQLCipher catalog and the broker.
pub trait SnapshotReader {
    type Error;
    fn read_snapshot(&mut self, run: &RunId) -> Result<Option<Snapshot>, Self::Error>;
}

/// Build the same deterministic filename-only graph on either side of IPC.
pub fn filename_graph<'a>(
    summary: &Summary,
    domain: &str,
    start: &str,
    end: &str,
    profiles: impl Iterator<Item = &'a str>,
) -> Result<ValidatedGraph, GraphError> {
    use graph::{validate, Coverage, Method, Node, Observation, ScanRun, SourceType};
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
        scan_runs: vec![ScanRun {
            id: "run.scan".into(),
            source_id: "source.scan".into(),
            started_at: start.into(),
            completed_at: Some(end.into()),
            coverage: if summary.complete_within_requested_scope {
                Coverage::Complete
            } else {
                Coverage::Partial
            },
        }],
        observations: Vec::new(),
        relationships: Vec::new(),
    };
    for (i, profile) in profiles.enumerate() {
        if Profile::parse(profile).is_none() || i >= summary.unique_candidates as usize {
            return Err(GraphError::InvalidEvidence);
        }
        let id = format!("occ.{i:05}");
        graph.nodes.push(Node::Occurrence {
            id: id.clone(),
            source_id: "source.scan".into(),
            locator_id: format!("loc.{i:05}"),
            version_id: None,
        });
        graph.observations.push(Observation {
            id: format!("obs.{i:05}"),
            scan_run_id: "run.scan".into(),
            observed_at: end.into(),
            method: Method::Filename,
            subject_id: id,
            rule_id: format!("profile.v{}.{}", summary.profile_registry_version, profile),
        });
    }
    if graph.observations.len() as u64 != summary.unique_candidates {
        return Err(GraphError::InvalidEvidence);
    }
    validate(graph, domain, ValidationMode::Catalog)
}
