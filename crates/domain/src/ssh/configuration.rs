//! Link OpenSSH configuration scopes to inventories from the same capture.

pub mod comparison;

use super::{
    Capture as Side, InputKind, InventoryEntry, RecordedSshSources, SshSnapshot, MAX_SNAPSHOT_BYTES,
};
use crate::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            self,
            ssh_config_files::{FileRole, ScopeKind},
            FileReference, FormatLineage,
        },
        Format,
    },
    graph::{
        validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation, Relationship,
        ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = lineage::MAX_BYTES + MAX_SNAPSHOT_BYTES + 128;
pub const MAX_REQUEST_BYTES: usize = 96;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    KnownHosts,
    Certificates,
    AuthorizedKeys,
    ServerKeyPolicy,
}

impl Kind {
    fn schema_version(self) -> u8 {
        match self {
            Self::KnownHosts => 1,
            Self::Certificates => 2,
            Self::AuthorizedKeys => 3,
            Self::ServerKeyPolicy => 4,
        }
    }

    fn input_kind(self) -> InputKind {
        match self {
            Self::KnownHosts => InputKind::KnownHosts,
            Self::Certificates => InputKind::Certificates,
            Self::AuthorizedKeys => InputKind::AuthorizedKeys,
            Self::ServerKeyPolicy => InputKind::Public,
        }
    }

    fn includes(self, role: FileRole) -> bool {
        match self {
            Self::KnownHosts => {
                matches!(role, FileRole::UserKnownHosts | FileRole::GlobalKnownHosts)
            }
            Self::Certificates => role == FileRole::Certificate,
            Self::AuthorizedKeys => role == FileRole::AuthorizedKeys,
            Self::ServerKeyPolicy => role.server_key_policy(),
        }
    }

    fn entry_relationship(self) -> &'static str {
        match self {
            Self::KnownHosts => "known-hosts",
            Self::Certificates => "certificate-file",
            Self::AuthorizedKeys => "authorized-keys-file",
            Self::ServerKeyPolicy => "server-key-policy-file",
        }
    }

    fn configuration_format(self) -> Format {
        match self {
            Self::KnownHosts | Self::Certificates => Format::SshClientConfig,
            Self::AuthorizedKeys | Self::ServerKeyPolicy => Format::SshServerConfig,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    schema_version: u8,
    pub inventory_run: u32,
}

impl ReviewRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (request.schema_version == 1 && request.inventory_run != 0).then_some(request)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    configuration: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    inventory: SshSnapshot,
}

#[derive(Clone, Copy, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TrustFile {
    Inventoried { ordinal: u32 },
    Selected { ordinal: u32 },
    Unselected,
    Deferred,
    Disabled,
}

impl TrustFile {
    pub fn ordinal(self) -> Option<u32> {
        match self {
            Self::Inventoried { ordinal } | Self::Selected { ordinal } => Some(ordinal),
            Self::Unselected | Self::Deferred | Self::Disabled => None,
        }
    }
}

#[derive(Serialize)]
pub struct Declaration {
    pub role: FileRole,
    pub file: TrustFile,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_format: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub prefix_only: bool,
}

#[derive(Serialize)]
pub struct Block {
    pub workload: String,
    pub kind: ScopeKind,
    pub deferred_includes: u16,
    pub declarations: Vec<Declaration>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub configuration_ordinal: u32,
    pub configuration_observed_at: &'a str,
    #[serde(flatten)]
    inventory_observation: InventoryObservation<'a>,
    pub blocks: Vec<Block>,
    pub entries: Vec<InventoryEntry>,
    #[serde(skip)]
    side: Option<Side>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum InventoryObservation<'a> {
    KnownHosts {
        known_hosts_observed_at: &'a str,
    },
    Certificates {
        certificates_observed_at: &'a str,
    },
    AuthorizedKeys {
        authorized_keys_observed_at: &'a str,
    },
    ServerKeyPolicy {
        server_key_policy_observed_at: &'a str,
    },
}

impl Review {
    /// Both records must come from the same authorized capture in a trusted catalog.
    pub fn new(configuration: FormatLineage, inventory: SshSnapshot) -> Option<Self> {
        Self::new_for(Kind::KnownHosts, configuration, inventory)
    }

    pub fn new_for(
        kind: Kind,
        configuration: FormatLineage,
        inventory: SshSnapshot,
    ) -> Option<Self> {
        let review = Self {
            schema_version: kind.schema_version(),
            configuration,
            inventory,
        };
        review.checked_sources()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode_for(Kind::KnownHosts, bytes)
    }

    pub fn decode_for(kind: Kind, bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        if review.schema_version != kind.schema_version() {
            return None;
        }
        review.checked_sources()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_sources()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn checked_sources(&self) -> Option<Kind> {
        let kind = match self.schema_version {
            1 => Kind::KnownHosts,
            2 => Kind::Certificates,
            3 => Kind::AuthorizedKeys,
            4 => Kind::ServerKeyPolicy,
            _ => return None,
        };
        let configuration = self.configuration.recorded_sources()?;
        let inventory = self.inventory.recorded_sources()?;
        if self.inventory.input_kind() != kind.input_kind()
            || configuration.capture != inventory.capture
            || self.configuration.ssh_configuration_format()? != kind.configuration_format()
        {
            return None;
        }
        if kind == Kind::ServerKeyPolicy {
            let files = self.configuration.ssh_config_files()?;
            if !files.has_server_key_policy() {
                return None;
            }
            for (_, occurrence, role) in files.targets() {
                if role.server_key_policy() {
                    let ordinal = configuration.ordinal(occurrence)?;
                    if inventory.files.iter().any(|file| file.ordinal == ordinal)
                        && self.configuration.ssh_file_format(occurrence)? != Format::SshPublicKeys
                    {
                        return None;
                    }
                }
            }
        }
        self.configuration.encode()?;
        self.inventory.encode()?;
        Some(kind)
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let kind = self.checked_sources()?;
        Report::new(
            kind,
            &self.configuration,
            self.inventory.recorded_sources()?,
            self.inventory.observed_at(),
            self.inventory.inventory_entries()?,
            None,
        )
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let mut graph = self.inventory.graph()?.into_graph();
        self.report()?.append_graph(&mut graph)?;
        validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

impl<'a> Report<'a> {
    pub(super) fn new(
        kind: Kind,
        lineage: &'a FormatLineage,
        inventory: &RecordedSshSources,
        inventory_observed_at: &'a str,
        entries: Vec<InventoryEntry>,
        side: Option<Side>,
    ) -> Option<Self> {
        if lineage.ssh_configuration_format()? != kind.configuration_format() {
            return None;
        }
        let configuration = lineage.recorded_sources()?;
        let inventoried_files: BTreeSet<_> =
            inventory.files.iter().map(|file| file.ordinal).collect();
        let mut blocks = Vec::new();
        for (index, scope) in lineage.ssh_config_files()?.scopes.iter().enumerate() {
            let mut declarations = Vec::new();
            for item in &scope.files {
                if !kind.includes(item.role) {
                    continue;
                }
                let mut observed_format = None;
                let mut prefix_only = false;
                let file = match item.file {
                    FileReference::Selected { occurrence } => {
                        let ordinal = configuration.ordinal(occurrence)?;
                        if kind == Kind::ServerKeyPolicy {
                            observed_format = Some(lineage.ssh_file_format(occurrence)?.label());
                            prefix_only = lineage.format().is_prefix(usize::from(occurrence));
                        }
                        if inventoried_files.contains(&ordinal) {
                            TrustFile::Inventoried { ordinal }
                        } else {
                            TrustFile::Selected { ordinal }
                        }
                    }
                    FileReference::Unselected {} => TrustFile::Unselected,
                    FileReference::Deferred {} => TrustFile::Deferred,
                    FileReference::Empty {} => TrustFile::Disabled,
                };
                declarations.push(Declaration {
                    role: item.role,
                    file,
                    observed_format,
                    prefix_only,
                });
            }
            blocks.push(Block {
                workload: scoped_id("workload", side, &(index + 1).to_string()),
                kind: scope.kind,
                deferred_includes: scope.deferred_includes,
                declarations,
            });
        }
        Some(Report {
            capture: &configuration.capture,
            configuration_ordinal: configuration.ordinal(0)?,
            configuration_observed_at: lineage.format().observed_at(),
            inventory_observation: match kind {
                Kind::KnownHosts => InventoryObservation::KnownHosts {
                    known_hosts_observed_at: inventory_observed_at,
                },
                Kind::Certificates => InventoryObservation::Certificates {
                    certificates_observed_at: inventory_observed_at,
                },
                Kind::AuthorizedKeys => InventoryObservation::AuthorizedKeys {
                    authorized_keys_observed_at: inventory_observed_at,
                },
                Kind::ServerKeyPolicy => InventoryObservation::ServerKeyPolicy {
                    server_key_policy_observed_at: inventory_observed_at,
                },
            },
            blocks,
            entries,
            side,
        })
    }

    pub fn kind(&self) -> Kind {
        match self.inventory_observation {
            InventoryObservation::KnownHosts { .. } => Kind::KnownHosts,
            InventoryObservation::Certificates { .. } => Kind::Certificates,
            InventoryObservation::AuthorizedKeys { .. } => Kind::AuthorizedKeys,
            InventoryObservation::ServerKeyPolicy { .. } => Kind::ServerKeyPolicy,
        }
    }

    pub fn inventory_observed_at(&self) -> &'a str {
        match self.inventory_observation {
            InventoryObservation::KnownHosts {
                known_hosts_observed_at,
            } => known_hosts_observed_at,
            InventoryObservation::Certificates {
                certificates_observed_at,
            } => certificates_observed_at,
            InventoryObservation::AuthorizedKeys {
                authorized_keys_observed_at,
            } => authorized_keys_observed_at,
            InventoryObservation::ServerKeyPolicy {
                server_key_policy_observed_at,
            } => server_key_policy_observed_at,
        }
    }

    pub fn file_id(&self, ordinal: u32) -> String {
        scoped_id("file", self.side, &format!("{ordinal:05}"))
    }

    pub(super) fn append_graph(&self, graph: &mut Graph) -> Option<()> {
        let config = self.kind().configuration_format().label();
        let source_id = scoped_id("source", self.side, config);
        let run_id = scoped_id("run", self.side, config);
        let at = self.configuration_observed_at;
        let configuration = self.file_id(self.configuration_ordinal);
        graph.nodes.extend([
            Node::Source {
                id: source_id.clone(),
                source_type: SourceType::Filesystem,
                domain_id: DOMAIN.into(),
            },
            Node::Resource {
                id: configuration.clone(),
                domain_id: DOMAIN.into(),
            },
        ]);
        graph.scan_runs.push(ScanRun {
            id: run_id.clone(),
            source_id,
            started_at: at.into(),
            completed_at: Some(at.into()),
            coverage: Coverage::Partial,
        });
        let mut files = BTreeSet::new();
        for block in &self.blocks {
            graph.nodes.push(Node::Workload {
                id: block.workload.clone(),
                domain_id: DOMAIN.into(),
            });
            let source = format!("observation.{config}.{}", block.workload);
            graph.observations.push(Observation {
                id: source.clone(),
                scan_run_id: run_id.clone(),
                subject_id: block.workload.clone(),
                method: Method::SyntheticTest,
                observed_at: at.into(),
                rule_id: format!("synthetic.{config}-source.v1"),
            });
            graph.relationships.push(Relationship {
                id: format!("configuration.{}", block.workload),
                from_id: block.workload.clone(),
                to_id: configuration.clone(),
                relation: Relation::References,
                confidence: Confidence::Declared,
                observation_ids: vec![source.clone()],
                observed_at: at.into(),
                valid_from: Some(at.into()),
                valid_to: None,
            });
            let mut declarations = BTreeMap::new();
            for item in &block.declarations {
                let Some(ordinal) = item.file.ordinal() else {
                    continue;
                };
                let rule = item.role.rule();
                declarations
                    .entry(ordinal)
                    .and_modify(|previous| {
                        if *previous != rule {
                            *previous = if self.kind() == Kind::ServerKeyPolicy {
                                "synthetic.ssh-server-key-policy-file.v1"
                            } else {
                                "synthetic.ssh-user-and-global-known-hosts-file.v1"
                            };
                        }
                    })
                    .or_insert(rule);
            }
            for (ordinal, rule) in declarations {
                let file = self.file_id(ordinal);
                files.insert(ordinal);
                let id = format!("{}.{}", block.workload, file);
                let declaration = format!("observation.{id}");
                graph.observations.push(Observation {
                    id: declaration.clone(),
                    scan_run_id: run_id.clone(),
                    subject_id: file.clone(),
                    method: Method::StaticReference,
                    observed_at: at.into(),
                    rule_id: rule.into(),
                });
                graph.relationships.push(Relationship {
                    id: format!("reference.{id}"),
                    from_id: block.workload.clone(),
                    to_id: file,
                    relation: Relation::References,
                    confidence: Confidence::Declared,
                    observation_ids: vec![source.clone(), declaration],
                    observed_at: at.into(),
                    valid_from: Some(at.into()),
                    valid_to: None,
                });
            }
        }
        for ordinal in &files {
            graph.nodes.push(Node::Resource {
                id: self.file_id(*ordinal),
                domain_id: DOMAIN.into(),
            });
        }
        let observed_at = self.inventory_observed_at();
        let relation = self.kind().entry_relationship();
        for entry in &self.entries {
            let position = entry.recorded_position?;
            if files.contains(&position.ordinal) {
                let observation = entry.occurrence.strip_prefix("entry.")?;
                graph.relationships.push(Relationship {
                    id: format!("{relation}.{}", entry.occurrence),
                    from_id: self.file_id(position.ordinal),
                    to_id: entry.occurrence.clone(),
                    relation: Relation::DependsOn,
                    confidence: Confidence::Confirmed,
                    observation_ids: vec![format!("observation.{observation}")],
                    observed_at: observed_at.into(),
                    valid_from: Some(observed_at.into()),
                    valid_to: None,
                });
            }
        }
        Some(())
    }
}

fn scoped_id(kind: &str, side: Option<Side>, label: &str) -> String {
    match side {
        Some(side) => format!("{kind}.{}.{label}", side.label()),
        None => format!("{kind}.{label}"),
    }
}
