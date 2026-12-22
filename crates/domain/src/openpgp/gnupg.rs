//! Join declared GnuPG keyrings to public-key observations in the same recorded capture.
pub mod comparison;
pub mod ownertrust;

use super::{
    Encoding, Inventory, OpenPgpSnapshot, Payload, RecordedOpenPgpInventory, MAX_SNAPSHOT_BYTES,
};
use crate::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            self,
            gnupg_files::{FileRole, GnuPgFiles},
            FileReference, FormatLineage,
        },
        Format,
    },
    graph::{
        self, timestamp, Confidence, Graph, Relation, Relationship, ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = lineage::MAX_BYTES + MAX_SNAPSHOT_BYTES + 128;
pub const MAX_REQUEST_BYTES: usize = 96;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema_version: u8,
    pub inventory_run: u32,
}

impl Request {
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
    inventory: OpenPgpSnapshot,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub configuration_ordinal: u32,
    pub configuration_observed_at: &'a str,
    pub inventory_observed_at: String,
    pub declarations: &'a GnuPgFiles,
    pub keyrings: Vec<Keyring>,
}

#[derive(Serialize)]
pub struct Keyring {
    pub sample: u16,
    pub ordinal: u32,
    pub roles: BTreeSet<FileRole>,
    #[serde(flatten)]
    pub contents: Contents,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Contents {
    NotInventoried,
    Incompatible { encoding: Encoding },
    Inventoried { inventory: Inventory },
}

impl Review {
    pub fn new(configuration: FormatLineage, inventory: OpenPgpSnapshot) -> Option<Self> {
        let review = Self {
            schema_version: 1,
            configuration,
            inventory,
        };
        review.checked_inventory()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.checked_inventory()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_inventory()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn checked_inventory(&self) -> Option<RecordedOpenPgpInventory> {
        let sources = self.configuration.recorded_sources()?;
        let inventory = self.inventory.recorded_inventory()?;
        (self.schema_version == 1
            && self.configuration.gnupg_files().is_some()
            && sources.capture == inventory.capture)
            .then_some(inventory)
    }

    fn projection(&self) -> Option<(Report<'_>, Option<OpenPgpSnapshot>)> {
        let mut report = Report::select(&self.configuration, self.checked_inventory()?)?;
        let matched = report.inventoried_ordinals();
        if matched.is_empty() {
            return Some((report, None));
        }
        let Payload::Recorded(source) = &self.inventory.0 else {
            return None;
        };
        let (scoped, _) = source.select_files(&matched)?;
        report.replace_inventory(scoped.recorded_inventory()?)?;
        Some((report, Some(scoped)))
    }

    pub fn report(&self) -> Option<Report<'_>> {
        self.projection().map(|(report, _)| report)
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let (report, scoped) = self.projection()?;
        let configuration = self.configuration.graph().ok()?;
        let Some(scoped) = scoped else {
            return Some(configuration);
        };
        let mut graph = configuration.into_graph();
        append_graph(&mut graph, scoped.graph()?.into_graph());
        report.append_key_links(&mut graph, "")?;
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

impl<'a> Report<'a> {
    fn select(
        configuration: &'a FormatLineage,
        inventory: RecordedOpenPgpInventory,
    ) -> Option<Self> {
        let sources = configuration.recorded_sources()?;
        let declarations = configuration.gnupg_files()?;
        if sources.capture != inventory.capture {
            return None;
        }
        let mut files: BTreeMap<_, _> = inventory
            .files
            .into_iter()
            .map(|file| (file.ordinal, file.inventory))
            .collect();
        let mut keyrings = BTreeMap::<u16, BTreeSet<FileRole>>::new();
        if !declarations.no_keyring {
            for declaration in &declarations.declarations {
                if declaration.role != FileRole::TrustDatabase {
                    if let FileReference::Selected { occurrence } = declaration.file {
                        keyrings
                            .entry(occurrence)
                            .or_default()
                            .insert(declaration.role);
                    }
                }
            }
        }
        let mut rows = Vec::new();
        for (sample, roles) in keyrings {
            let ordinal = sources.ordinal(sample)?;
            let contents = match files.remove(&ordinal) {
                Some(inventory) => {
                    let evidence = configuration
                        .format()
                        .sample_evidence(u8::try_from(sample).ok()?)?;
                    let encoding = inventory.encoding;
                    let compatible = match encoding {
                        Encoding::Keybox => Some(Format::GnuPgKeyboxHeader),
                        Encoding::Binary => Some(Format::OpenPgpPublicKeyHeader),
                        Encoding::Armor => None,
                    };
                    if compatible
                        .is_some_and(|format| evidence.observations.contains(&format.label()))
                    {
                        Contents::Inventoried { inventory }
                    } else {
                        Contents::Incompatible { encoding }
                    }
                }
                None => Contents::NotInventoried,
            };
            rows.push(Keyring {
                sample,
                ordinal,
                roles,
                contents,
            });
        }
        Some(Self {
            capture: &sources.capture,
            configuration_ordinal: sources.ordinal(0)?,
            configuration_observed_at: configuration.format().observed_at(),
            inventory_observed_at: inventory.observed_at,
            declarations,
            keyrings: rows,
        })
    }

    fn inventoried_ordinals(&self) -> BTreeSet<u32> {
        self.keyrings
            .iter()
            .filter_map(|row| {
                matches!(row.contents, Contents::Inventoried { .. }).then_some(row.ordinal)
            })
            .collect()
    }

    fn replace_inventory(&mut self, inventory: RecordedOpenPgpInventory) -> Option<()> {
        for file in inventory.files {
            self.keyrings
                .iter_mut()
                .find(|row| row.ordinal == file.ordinal)?
                .contents = Contents::Inventoried {
                inventory: file.inventory,
            };
        }
        Some(())
    }

    fn append_key_links(&self, graph: &mut Graph, prefix: &str) -> Option<()> {
        let at = if timestamp(self.configuration_observed_at).ok()?
            > timestamp(&self.inventory_observed_at).ok()?
        {
            self.configuration_observed_at
        } else {
            &self.inventory_observed_at
        };
        for keyring in &self.keyrings {
            let Contents::Inventoried { inventory } = &keyring.contents else {
                continue;
            };
            for entry in &inventory.entries {
                let position = entry.occurrence.strip_prefix("entry.")?;
                graph.relationships.push(Relationship {
                    id: format!("{prefix}reference.gnupg-keyring.{position}"),
                    from_id: format!("{prefix}sample.{:02}", keyring.sample),
                    to_id: entry.occurrence.clone(),
                    relation: Relation::References,
                    confidence: Confidence::Declared,
                    observation_ids: vec![
                        format!("{prefix}observation.format.{:02}", keyring.sample),
                        format!("observation.{position}"),
                    ],
                    observed_at: at.into(),
                    valid_from: Some(at.into()),
                    valid_to: None,
                });
            }
        }
        Some(())
    }
}

fn append_graph(graph: &mut Graph, other: Graph) {
    graph.nodes.extend(other.nodes);
    graph.scan_runs.extend(other.scan_runs);
    graph.observations.extend(other.observations);
    graph.relationships.extend(other.relationships);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::{
            lineage::{gnupg_files::Declaration, RecordedFormatSources},
            CredentialValueKind, FormatSnapshot,
        },
        openpgp::{Algorithm, KeyboxCoverage, PacketObservation, Role},
    };

    fn configuration(capture: Capture, no_keyring: bool) -> FormatLineage {
        let format = FormatSnapshot::with_credential_values(
            "2026-03-02T00:00:00Z",
            vec![
                (Format::GnuPgConfig, CredentialValueKind::Reference.into()),
                (Format::GnuPgKeyboxHeader, Default::default()),
                (Format::GnuPgKeyboxHeader, Default::default()),
                (Format::GnuPgKeyboxHeader, Default::default()),
                (Format::OpenPgpPublicKeyHeader, Default::default()),
                (Format::OpenPgpPublicKeyHeader, Default::default()),
            ],
            None,
        )
        .unwrap();
        let declarations = [
            (FileRole::Keyring, 1),
            (FileRole::PrimaryKeyring, 1),
            (FileRole::Keyring, 2),
            (FileRole::Keyring, 3),
            (FileRole::Keyring, 4),
            (FileRole::TrustDatabase, 5),
        ]
        .into_iter()
        .map(|(role, occurrence)| Declaration {
            role,
            file: FileReference::Selected { occurrence },
        })
        .collect();
        FormatLineage::from_gnupg_files(
            format,
            GnuPgFiles {
                no_keyring,
                no_default_keyring: true,
                declarations,
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture,
            ordinals: vec![6, 3, 5, 0, 4, 2],
        })
        .unwrap()
    }

    const INVENTORY_AT: &str = "2026-03-03T00:00:00Z";

    fn packet(encoding: Encoding, created_unix_seconds: u32) -> OpenPgpSnapshot {
        let keybox = encoding == Encoding::Keybox;
        OpenPgpSnapshot::new(
            INVENTORY_AT,
            encoding,
            vec![PacketObservation {
                key: 0,
                blob: keybox.then_some(0),
                packet: 0,
                role: Role::Primary,
                version: 4,
                algorithm: Algorithm::Rsa,
                created_unix_seconds,
            }],
            keybox.then_some(KeyboxCoverage {
                openpgp_blobs: 1,
                skipped_deleted_blobs: 0,
                skipped_x509_blobs: 0,
            }),
        )
        .unwrap()
    }

    #[test]
    fn scopes_the_review_to_compatible_declared_keyrings_in_the_exact_capture() {
        let capture = Capture {
            sequence: 14,
            completed_at: "2026-03-01T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 7,
        };
        let inventory = OpenPgpSnapshot::from_recorded_files(
            capture.clone(),
            INVENTORY_AT,
            [
                (2, packet(Encoding::Binary, 1), vec![0]),
                (3, packet(Encoding::Keybox, 2), vec![1]),
                (4, packet(Encoding::Binary, 2), vec![1]),
                (5, packet(Encoding::Binary, 3), vec![2]),
            ],
        )
        .unwrap();
        let review = Review::new(configuration(capture.clone(), false), inventory).unwrap();
        let encoded = review.encode().unwrap();
        assert_eq!(Review::decode(&encoded).unwrap(), review);
        let report = review.report().unwrap();
        assert_eq!(report.configuration_ordinal, 6);
        assert_eq!(report.keyrings.len(), 4);
        let [keybox, mismatch, missing, binary] = report.keyrings.as_slice() else {
            unreachable!();
        };
        assert_eq!(
            (keybox.sample, keybox.ordinal, keybox.roles.len()),
            (1, 3, 2)
        );
        assert!(matches!(
            mismatch.contents,
            Contents::Incompatible {
                encoding: Encoding::Binary
            }
        ));
        assert!(matches!(missing.contents, Contents::NotInventoried));
        for (row, entry_id) in [(keybox, "entry.00"), (binary, "entry.01")] {
            let Contents::Inventoried { inventory } = &row.contents else {
                panic!("expected a matching public keyring");
            };
            assert_eq!(inventory.entries[0].occurrence, entry_id);
            assert_eq!(inventory.entries[0].asset, "key.00");
        }
        let graph = review.graph().unwrap();
        let links: Vec<_> = graph
            .graph()
            .relationships
            .iter()
            .filter(|edge| edge.id.starts_with("reference.gnupg-keyring."))
            .collect();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].from_id, "sample.01");
        assert_eq!(links[0].to_id, "entry.00");
        assert_eq!(links[0].observed_at, INVENTORY_AT);
        assert_eq!(links[0].confidence, Confidence::Declared);
        assert_eq!(links[1].from_id, "sample.04");
        assert!(graph.node("key.01").is_none());

        let mut foreign_capture = capture.clone();
        foreign_capture.sequence += 1;
        let read_inventory =
            || OpenPgpSnapshot::decode(&review.inventory.encode().unwrap()).unwrap();
        assert!(Review::new(configuration(foreign_capture, false), read_inventory()).is_none());
        let disabled = Review::new(configuration(capture, true), read_inventory()).unwrap();
        assert!(disabled.report().unwrap().keyrings.is_empty());
        assert!(disabled.graph().unwrap().node("entry.00").is_none());
    }
}
