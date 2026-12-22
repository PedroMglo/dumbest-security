//! Redacted metadata from a synthetic KeePass inventory.
mod comparison;
pub mod workloads;
pub use comparison::{
    EntryMatch, KeepassComparison, KeepassComparisonPage, KeepassComparisonStore,
    MAX_COMPARISON_BYTES,
};

use crate::{
    file_objects::history::Capture,
    graph::{
        timestamp, validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation,
        Relationship, ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
    wire::{record, records},
    RunId,
};
use chrono::{Datelike, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;
pub const MAX_ATTACHMENTS: usize = 64;
pub const MAX_GROUPS: usize = 64;
pub const MAX_ENTRIES: usize = 64;
pub const MAX_HISTORY: usize = 8;
pub const KEEPASS_PAGE_SIZE: usize = 100;
pub const MIN_MODIFIED_SECONDS: i64 = -62_135_596_800;
pub const MAX_MODIFIED_SECONDS: i64 = 253_402_300_799;

const SOURCE: &str = "source.keepass";
const RUN: &str = "run.keepass";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordField {
    #[default]
    Absent,
    Present,
    Protected,
}

impl PasswordField {
    fn rule(self) -> &'static str {
        match self {
            Self::Absent => "kdbx.entry.v1",
            Self::Present => "kdbx.password-field.v1",
            Self::Protected => "kdbx.protected-password-field.v1",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub password_field: PasswordField,
    pub modified_unix_seconds: Option<i64>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub group: usize,
    #[serde(deserialize_with = "record")]
    pub current: Revision,
    #[serde(deserialize_with = "records")]
    pub history: Vec<Revision>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub parent: Option<usize>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    #[serde(deserialize_with = "records")]
    pub groups: Vec<Group>,
    #[serde(deserialize_with = "records")]
    pub entries: Vec<Entry>,
    pub attachments: usize,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeepassSnapshot {
    schema_version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    integrity: Option<LegacyIntegrity>,
    observed_at: String,
    #[serde(deserialize_with = "record")]
    inventory: Inventory,
    #[serde(
        default,
        deserialize_with = "read_recorded_source",
        skip_serializing_if = "Option::is_none"
    )]
    recorded_source: Option<RecordedKeepassSource>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedKeepassSource {
    #[serde(deserialize_with = "record")]
    pub capture: Capture,
    pub vault_ordinal: u32,
    pub key_file_ordinal: Option<u32>,
}

impl RecordedKeepassSource {
    fn valid(&self, observed_at: &str) -> Option<()> {
        (self.capture.valid()
            && self.vault_ordinal < self.capture.candidates
            && self.key_file_ordinal.is_none_or(|ordinal| {
                ordinal != self.vault_ordinal && ordinal < self.capture.candidates
            })
            && timestamp(&self.capture.completed_at).ok()? <= timestamp(observed_at).ok()?)
        .then_some(())
    }
}

fn read_recorded_source<'de, D: serde::Deserializer<'de>>(
    source: D,
) -> Result<Option<RecordedKeepassSource>, D::Error> {
    record(source).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum LegacyIntegrity {
    Kdbx3PlaintextHashes,
}

fn utc_instant(at: &str) -> Option<String> {
    let at = timestamp(at).ok()?.with_timezone(&Utc);
    (1..=9999)
        .contains(&at.year())
        .then(|| at.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

impl KeepassSnapshot {
    pub fn new(observed_at: &str, inventory: Inventory) -> Option<Self> {
        Self::from_inventory(observed_at, inventory, None)
    }

    pub fn from_legacy_inventory(observed_at: &str, inventory: Inventory) -> Option<Self> {
        Self::from_inventory(
            observed_at,
            inventory,
            Some(LegacyIntegrity::Kdbx3PlaintextHashes),
        )
    }

    fn from_inventory(
        observed_at: &str,
        inventory: Inventory,
        integrity: Option<LegacyIntegrity>,
    ) -> Option<Self> {
        let report = Self {
            schema_version: if integrity.is_some() { 2 } else { 1 },
            integrity,
            observed_at: utc_instant(observed_at)?,
            inventory,
            recorded_source: None,
        };
        report.validate()?;
        Some(report)
    }

    pub fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    pub fn with_recorded_source(mut self, source: RecordedKeepassSource) -> Option<Self> {
        if self.recorded_source.is_some() {
            return None;
        }
        self.validate()?;
        source.valid(&self.observed_at)?;
        self.recorded_source = Some(source);
        self.schema_version = 3 + u8::from(self.integrity.is_some());
        Some(self)
    }

    pub fn recorded_source(&self) -> Option<&RecordedKeepassSource> {
        self.recorded_source.as_ref()
    }

    fn validate(&self) -> Option<()> {
        let Inventory {
            groups,
            entries,
            attachments,
        } = &self.inventory;
        let version =
            1 + u8::from(self.integrity.is_some()) + 2 * u8::from(self.recorded_source.is_some());
        if self.schema_version != version
            || utc_instant(&self.observed_at)? != self.observed_at
            || !(1..=MAX_GROUPS).contains(&groups.len())
            || entries.len() > MAX_ENTRIES
            || *attachments > MAX_ATTACHMENTS
        {
            return None;
        }
        if let Some(source) = &self.recorded_source {
            source.valid(&self.observed_at)?;
        }
        let root = groups.first()?;
        if root.parent.is_some()
            || !groups
                .iter()
                .enumerate()
                .skip(1)
                .all(|(index, group)| group.parent.is_some_and(|parent| parent < index))
        {
            return None;
        }
        entries
            .iter()
            .all(|entry| {
                entry.group < groups.len()
                    && entry.history.len() <= MAX_HISTORY
                    && entry
                        .history
                        .iter()
                        .chain(std::iter::once(&entry.current))
                        .all(|revision| {
                            revision.modified_unix_seconds.is_none_or(|value| {
                                (MIN_MODIFIED_SECONDS..=MAX_MODIFIED_SECONDS).contains(&value)
                            })
                        })
            })
            .then_some(())
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_SNAPSHOT_BYTES).then_some(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return None;
        }
        let report = serde_json::from_slice::<crate::wire::Object<Self>>(bytes)
            .ok()?
            .0;
        report.validate()?;
        Some(report)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let report = Self::decode(bytes)?;
        (report.encode()? == bytes).then_some(report)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<KeepassRunSummary> {
        let report = Self::decode_stored(bytes)?;
        let inventory = report.inventory;
        Some(KeepassRunSummary {
            run: run.as_str().into(),
            observed_at: report.observed_at,
            snapshot_version: report.schema_version,
            groups: inventory.groups.len(),
            entries: inventory.entries.len(),
            historical_revisions: inventory
                .entries
                .iter()
                .map(|entry| entry.history.len())
                .sum(),
            attachments: inventory.attachments,
        })
    }
}

impl KeepassSnapshot {
    pub fn graph(&self) -> Option<ValidatedGraph> {
        self.validate()?;
        validate(self.capture_graph(""), DOMAIN, ValidationMode::Synthetic).ok()
    }

    fn capture_graph(&self, prefix: &str) -> Graph {
        let at = &self.observed_at;
        let run = format!("{prefix}{RUN}");
        let source = format!("{prefix}{SOURCE}");
        let (source_rule, confidence) = match &self.integrity {
            None => ("kdbx.inventory.v1", Confidence::Confirmed),
            Some(LegacyIntegrity::Kdbx3PlaintextHashes) => {
                ("kdbx.legacy-inventory.v1", Confidence::Declared)
            }
        };
        let observe = |id, subject, rule: &str| Observation {
            id,
            scan_run_id: run.clone(),
            observed_at: at.into(),
            subject_id: subject,
            method: Method::SyntheticTest,
            rule_id: rule.into(),
        };
        let mut graph = Graph {
            schema_version: 1,
            nodes: vec![Node::Source {
                id: source.clone(),
                source_type: SourceType::Vault,
                domain_id: DOMAIN.into(),
            }],
            scan_runs: vec![ScanRun {
                id: run.clone(),
                source_id: source.clone(),
                started_at: at.into(),
                completed_at: Some(at.into()),
                coverage: Coverage::Partial,
            }],
            observations: vec![observe(
                format!("{prefix}observation.source"),
                source.clone(),
                source_rule,
            )],
            relationships: vec![],
        };
        for (index, entry) in self.inventory.entries.iter().enumerate() {
            let asset = format!("{prefix}entry.{index:02}");
            graph.nodes.push(Node::Asset {
                id: asset.clone(),
                asset_type: "keepass-entry".into(),
                domain_id: DOMAIN.into(),
            });
            for (position, revision) in entry
                .history
                .iter()
                .chain(std::iter::once(&entry.current))
                .enumerate()
            {
                let ordinal = position + 1;
                let version = format!("{prefix}version.{index:02}.{ordinal:02}");
                let occurrence = format!("{prefix}occ.{index:02}.{ordinal:02}");
                let evidence = format!("{prefix}observation.{index:02}.{ordinal:02}");
                graph.nodes.extend([
                    Node::Version {
                        id: version.clone(),
                        asset_id: asset.clone(),
                        ordinal: ordinal as u64,
                        valid_from: None,
                        valid_to: None,
                    },
                    Node::Occurrence {
                        id: occurrence.clone(),
                        source_id: source.clone(),
                        locator_id: format!(
                            "group.{:02}.entry.{index:02}.{ordinal:02}",
                            entry.group
                        ),
                        version_id: Some(version),
                    },
                ]);
                graph.observations.push(observe(
                    evidence.clone(),
                    occurrence.clone(),
                    revision.password_field.rule(),
                ));
                graph.relationships.push(Relationship {
                    id: format!("{prefix}stored.{index:02}.{ordinal:02}"),
                    from_id: occurrence,
                    to_id: source.clone(),
                    relation: Relation::StoredIn,
                    confidence,
                    observation_ids: vec![evidence],
                    observed_at: at.into(),
                    valid_from: None,
                    valid_to: None,
                });
            }
        }
        if let Some(recorded) = &self.recorded_source {
            let filesystem = format!("{prefix}source.files");
            graph.nodes.push(Node::Source {
                id: filesystem.clone(),
                source_type: SourceType::Filesystem,
                domain_id: DOMAIN.into(),
            });
            for (role, ordinal) in recorded.files() {
                let file = format!("{prefix}{}", role.node_id());
                let evidence = format!("{prefix}observation.{}", role.node_id());
                graph.nodes.push(Node::Occurrence {
                    id: file.clone(),
                    source_id: filesystem.clone(),
                    locator_id: format!("capture.{}.occ.{ordinal:05}", recorded.capture.sequence),
                    version_id: None,
                });
                graph.observations.push(observe(
                    evidence.clone(),
                    file.clone(),
                    role.recorded_rule(),
                ));
                graph.relationships.push(Relationship {
                    id: format!("{prefix}dependency.{}", role.node_id()),
                    from_id: source.clone(),
                    to_id: file,
                    relation: Relation::DependsOn,
                    confidence: Confidence::Declared,
                    observation_ids: vec![evidence],
                    observed_at: at.into(),
                    valid_from: None,
                    valid_to: None,
                });
            }
        }
        graph
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepassRunSummary {
    pub run: String,
    pub observed_at: String,
    pub snapshot_version: u8,
    pub groups: usize,
    pub entries: usize,
    pub historical_revisions: usize,
    pub attachments: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepassPage {
    pub schema_version: u8,
    pub runs: Vec<KeepassRunSummary>,
    pub next_after: Option<String>,
}

impl KeepassPage {
    pub fn from_window(mut runs: Vec<KeepassRunSummary>) -> Option<Self> {
        if runs.len() > KEEPASS_PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > KEEPASS_PAGE_SIZE {
            runs.truncate(KEEPASS_PAGE_SIZE);
            runs.last().map(|run| run.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

pub trait KeepassStore {
    type Error;

    fn put_keepass(&mut self, run: &RunId, snapshot: &KeepassSnapshot) -> Result<(), Self::Error>;
    fn read_keepass(&mut self, run: &RunId) -> Result<Option<KeepassSnapshot>, Self::Error>;
    fn list_keepass(&mut self, after: Option<&RunId>) -> Result<KeepassPage, Self::Error>;
}
