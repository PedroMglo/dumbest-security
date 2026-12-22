//! Redacted assignments from a local GnuPG ownertrust export.
pub mod comparison;
pub mod transfer;

use crate::{
    file_objects::history::Capture,
    graph::{
        self, timestamp, Confidence, Coverage as RunCoverage, Graph, Method, Node, Observation,
        Relation, Relationship, ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    identity_lineage::occurrence_id,
    openpgp::{Inventory, OpenPgpSnapshot, Payload, Role, SingleSnapshot, MAX_SNAPSHOT_BYTES},
    snapshot::{Snapshot, DOMAIN},
    wire::{self, Object},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RECORDS: usize = 256;
pub const MAX_EXPORT_BYTES: usize = 32 * 1024;
pub const MAX_BYTES: usize = MAX_SNAPSHOT_BYTES + 8192;
const SOURCE: &str = "source.gnupg-ownertrust";
const RUN: &str = "run.gnupg-ownertrust";
const RECORDED_SOURCE: &str = "source.gnupg-ownertrust-files";
const RECORDED_RUN: &str = "run.gnupg-ownertrust-files";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Undefined,
    Never,
    Marginal,
    Full,
    Ultimate,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Self::Undefined => "undefined",
            Self::Never => "never",
            Self::Marginal => "marginal",
            Self::Full => "full",
            Self::Ultimate => "ultimate",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub record: u16,
    pub key: u8,
    pub level: Level,
    pub disabled: bool,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub unmatched_records: u16,
    pub ambiguous_records: u16,
    pub unsupported_records: u16,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSources {
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    pub keyring_ordinal: u32,
    pub export_ordinal: u32,
}

impl RecordedSources {
    pub fn ordinals(&self) -> [u32; 2] {
        [self.keyring_ordinal, self.export_ordinal]
    }

    pub fn occurrences(&self) -> [String; 2] {
        self.ordinals()
            .map(|ordinal| occurrence_id(self.capture.sequence, ordinal))
    }

    fn matches_scan(&self, scan: &Snapshot) -> bool {
        self.capture.matches_scan(scan)
            && self
                .ordinals()
                .into_iter()
                .all(|position| scan.profile_at(position).is_some())
    }

    fn valid_at(&self, observed_at: &str) -> Option<()> {
        let [keyring, export] = self.ordinals();
        (self.capture.valid()
            && keyring != export
            && keyring.max(export) < self.capture.candidates
            && timestamp(&self.capture.completed_at).ok()? <= timestamp(observed_at).ok()?)
        .then_some(())
    }
}

fn read_sources<'de, D: Deserializer<'de>>(d: D) -> Result<Option<RecordedSources>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    inventory: OpenPgpSnapshot,
    #[serde(deserialize_with = "wire::records")]
    assignments: Vec<Assignment>,
    #[serde(deserialize_with = "wire::record")]
    coverage: Coverage,
    #[serde(
        default,
        deserialize_with = "read_sources",
        skip_serializing_if = "Option::is_none"
    )]
    sources: Option<RecordedSources>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub observed_at: &'a str,
    pub inventory: Inventory,
    pub assignments: Vec<DeclaredOwnertrust>,
    pub primary_keys_with_supported_fingerprints: usize,
    pub other_primary_keys: usize,
    pub coverage: Coverage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<&'a RecordedSources>,
}

#[derive(Clone, Serialize)]
pub struct DeclaredOwnertrust {
    pub declaration: String,
    pub key: String,
    pub primary_packet: String,
    pub record: u16,
    pub level: Level,
    pub disabled: bool,
}

impl Review {
    pub fn new(
        inventory: OpenPgpSnapshot,
        assignments: Vec<Assignment>,
        coverage: Coverage,
    ) -> Option<Self> {
        let review = Self {
            schema_version: 1,
            inventory,
            assignments,
            coverage,
            sources: None,
        };
        review.checked()?;
        Some(review)
    }

    pub fn with_recorded_sources(mut self, sources: RecordedSources) -> Option<Self> {
        if self.sources.is_some() {
            return None;
        }
        self.schema_version = 2;
        self.sources = Some(sources);
        self.checked()?;
        Some(self)
    }

    pub fn recorded_sources(&self) -> Option<&RecordedSources> {
        self.sources.as_ref()
    }

    pub fn observed_at(&self) -> Option<&str> {
        Some(&self.checked()?.0.observed_at)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.checked()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    fn checked(&self) -> Option<(&SingleSnapshot, BTreeMap<u8, usize>)> {
        let Payload::Single(inventory) = &self.inventory.0 else {
            return None;
        };
        inventory.key_count()?;
        let records = self.assignments.len()
            + usize::from(self.coverage.unmatched_records)
            + usize::from(self.coverage.ambiguous_records)
            + usize::from(self.coverage.unsupported_records);
        match (self.schema_version, &self.sources) {
            (1, None) => {}
            (2, Some(sources)) => sources.valid_at(&inventory.observed_at)?,
            _ => return None,
        }
        if records > MAX_RECORDS
            || self
                .assignments
                .windows(2)
                .any(|records| records[0].record >= records[1].record)
        {
            return None;
        }
        let mut primary = BTreeMap::new();
        for (index, entry) in inventory.entries.iter().enumerate() {
            if entry.role == Role::Primary {
                primary.entry(entry.key).or_insert(index);
            }
        }
        let mut keys = BTreeSet::new();
        for assignment in &self.assignments {
            if usize::from(assignment.record) >= records
                || !keys.insert(assignment.key)
                || inventory.entries[*primary.get(&assignment.key)?].version != 4
            {
                return None;
            }
        }
        Some((inventory, primary))
    }

    pub fn report(&self) -> Option<Report<'_>> {
        self.report_with_inventory(self.inventory.inventory()?, "")
    }

    fn report_with_inventory(&self, inventory: Inventory, prefix: &str) -> Option<Report<'_>> {
        let (local, primary) = self.checked()?;
        let supported = primary
            .values()
            .filter(|&&index| local.entries[index].version == 4)
            .count();
        let assignments = self
            .assignments
            .iter()
            .map(|assignment| {
                let packet = inventory.entries.get(primary[&assignment.key])?;
                Some(DeclaredOwnertrust {
                    declaration: format!("{prefix}ownertrust.{:03}", assignment.record),
                    key: packet.asset.clone(),
                    primary_packet: packet.occurrence.clone(),
                    record: assignment.record,
                    level: assignment.level,
                    disabled: assignment.disabled,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Report {
            observed_at: &local.observed_at,
            inventory,
            assignments,
            primary_keys_with_supported_fingerprints: supported,
            other_primary_keys: primary.len() - supported,
            coverage: self.coverage,
            sources: self.recorded_sources(),
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let report = self.report()?;
        let mut graph = self.inventory.graph()?.into_graph();
        append_review(&mut graph, &report, "")?;
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

fn append_review(graph: &mut Graph, report: &Report<'_>, prefix: &str) -> Option<()> {
    let at = report.observed_at;
    let source_id = format!("{prefix}{SOURCE}");
    let run_id = format!("{prefix}{RUN}");
    graph.nodes.push(Node::Source {
        id: source_id.clone(),
        source_type: SourceType::Other,
        domain_id: DOMAIN.into(),
    });
    graph.scan_runs.push(ScanRun {
        id: run_id.clone(),
        source_id: source_id.clone(),
        started_at: at.into(),
        completed_at: Some(at.into()),
        coverage: RunCoverage::Partial,
    });
    if let Some(sources) = report.sources {
        append_recorded_sources(graph, report, sources, prefix)?;
    }
    for entry in &report.assignments {
        let record = entry.record;
        let level = entry.level.label();
        let flag = if entry.disabled { ".disabled" } else { "" };
        let evidence = format!("{prefix}observation.ownertrust.{record:03}");
        graph.nodes.push(Node::Occurrence {
            id: entry.declaration.clone(),
            source_id: source_id.clone(),
            locator_id: format!("position.{}", entry.declaration),
            version_id: None,
        });
        graph.observations.push(Observation {
            id: evidence.clone(),
            scan_run_id: run_id.clone(),
            observed_at: at.into(),
            method: Method::StaticReference,
            subject_id: entry.declaration.clone(),
            rule_id: format!("synthetic.gnupg-ownertrust.{level}{flag}.v1"),
        });
        let packet = entry.primary_packet.strip_prefix("entry.")?;
        graph.relationships.push(Relationship {
            id: format!("reference.{}", entry.declaration),
            from_id: entry.declaration.clone(),
            to_id: entry.primary_packet.clone(),
            relation: Relation::References,
            confidence: Confidence::Declared,
            observation_ids: vec![evidence, format!("observation.{packet}")],
            observed_at: at.into(),
            valid_from: Some(at.into()),
            valid_to: None,
        });
    }
    Some(())
}

fn append_recorded_sources(
    graph: &mut Graph,
    report: &Report<'_>,
    sources: &RecordedSources,
    prefix: &str,
) -> Option<()> {
    let at = report.observed_at;
    let source_id = format!("{prefix}{RECORDED_SOURCE}");
    let run_id = format!("{prefix}{RECORDED_RUN}");
    graph.nodes.push(Node::Source {
        id: source_id.clone(),
        source_type: SourceType::Filesystem,
        domain_id: DOMAIN.into(),
    });
    graph.scan_runs.push(ScanRun {
        id: run_id.clone(),
        source_id: source_id.clone(),
        started_at: at.into(),
        completed_at: Some(at.into()),
        coverage: RunCoverage::Partial,
    });
    let [keyring, export] = sources.occurrences();
    for (role, file) in [("keyring", &keyring), ("export", &export)] {
        graph.nodes.push(Node::Occurrence {
            id: file.clone(),
            source_id: source_id.clone(),
            locator_id: format!("position.{file}"),
            version_id: None,
        });
        graph.observations.push(Observation {
            id: format!("{prefix}observation.ownertrust-file.{role}"),
            scan_run_id: run_id.clone(),
            observed_at: at.into(),
            method: Method::SyntheticTest,
            subject_id: file.clone(),
            rule_id: "synthetic.gnupg-ownertrust.recorded-file.v1".into(),
        });
    }
    let captures = report.inventory.entries.iter().map(|entry| {
        Some((
            &entry.occurrence,
            format!("observation.{}", entry.occurrence.strip_prefix("entry.")?),
            "keyring",
            &keyring,
        ))
    });
    let declarations = report.assignments.iter().map(|entry| {
        Some((
            &entry.declaration,
            format!("{prefix}observation.ownertrust.{:03}", entry.record),
            "export",
            &export,
        ))
    });
    for source in captures.chain(declarations) {
        let (subject, observation, role, file) = source?;
        graph.relationships.push(Relationship {
            id: format!("origin.{subject}"),
            from_id: subject.clone(),
            to_id: file.clone(),
            relation: Relation::DependsOn,
            confidence: Confidence::Declared,
            observation_ids: vec![
                observation,
                format!("{prefix}observation.ownertrust-file.{role}"),
            ],
            observed_at: at.into(),
            valid_from: Some(at.into()),
            valid_to: None,
        });
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::{Algorithm, Encoding, PacketObservation};
    use serde_json::json;

    #[test]
    fn rejects_claims_for_subkeys_and_other_fingerprint_versions() {
        let inventory = || {
            OpenPgpSnapshot::decode(include_bytes!(
                "../../../../../fixtures/openpgp-snapshot-v1.json"
            ))
            .unwrap()
        };
        let assignment = |record, key| Assignment {
            record,
            key,
            level: Level::Marginal,
            disabled: false,
        };
        assert!(Review::new(inventory(), vec![assignment(0, 1)], Coverage::default()).is_none());
        assert!(Review::new(inventory(), vec![assignment(1, 0)], Coverage::default()).is_none());
        assert!(Review::new(
            inventory(),
            vec![assignment(0, 0), assignment(1, 0)],
            Coverage::default()
        )
        .is_none());

        let v6 = OpenPgpSnapshot::new(
            "2026-03-01T00:00:00Z",
            Encoding::Binary,
            vec![PacketObservation {
                key: 0,
                blob: None,
                packet: 0,
                role: Role::Primary,
                version: 6,
                algorithm: Algorithm::Ed25519,
                created_unix_seconds: 1,
            }],
            None,
        )
        .unwrap();
        assert!(Review::new(v6, vec![assignment(0, 0)], Coverage::default()).is_none());

        let review = Review::new(inventory(), vec![assignment(0, 0)], Coverage::default()).unwrap();
        let mut forged: serde_json::Value =
            serde_json::from_slice(&review.encode().unwrap()).unwrap();
        forged["assignments"][0]["fingerprint"] = json!("synthetic-canary");
        assert!(Review::decode(&serde_json::to_vec(&forged).unwrap()).is_none());
    }

    #[test]
    fn recorded_review_replays_both_file_origins() {
        let inventory = OpenPgpSnapshot::decode(include_bytes!(
            "../../../../../fixtures/openpgp-snapshot-v1.json"
        ))
        .unwrap();
        let review = Review::new(
            inventory,
            vec![Assignment {
                record: 0,
                key: 0,
                level: Level::Marginal,
                disabled: true,
            }],
            Coverage::default(),
        )
        .unwrap()
        .with_recorded_sources(RecordedSources {
            capture: Capture {
                sequence: 7,
                completed_at: "2026-02-28T00:00:00Z".into(),
                complete: false,
                profile_registry_version: 5,
                candidates: 6,
            },
            keyring_ordinal: 4,
            export_ordinal: 2,
        })
        .unwrap();
        let bytes = review.encode().unwrap();
        assert_eq!(Review::decode(&bytes).as_ref(), Some(&review));
        let graph = review.graph().unwrap();
        for (from, to) in [
            ("entry.00", "occ.7.00004"),
            ("ownertrust.000", "occ.7.00002"),
        ] {
            assert!(graph.graph().relationships.iter().any(|edge| {
                edge.from_id == from
                    && edge.to_id == to
                    && edge.relation == Relation::DependsOn
                    && edge.observed_at == "2026-03-01T00:00:00Z"
            }));
        }
        let original: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for (path, value) in [
            ("/schema_version", json!(1)),
            ("/sources", json!(null)),
            ("/sources/export_ordinal", json!(4)),
            ("/sources/export_ordinal", json!(6)),
            (
                "/sources/capture/completed_at",
                json!("2026-03-02T00:00:00Z"),
            ),
        ] {
            let mut forged = original.clone();
            *forged.pointer_mut(path).unwrap() = value;
            assert!(
                Review::decode(&serde_json::to_vec(&forged).unwrap()).is_none(),
                "{path}"
            );
        }
    }
}
