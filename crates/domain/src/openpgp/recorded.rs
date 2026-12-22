//! Redacted public keys and bindings at exact catalog file positions.
use super::{
    comparison::{capture, metadata, ComparisonView, KeyMapping, KeyMetadata},
    Inventory, OpenPgpRunSummary, OpenPgpSnapshot, Payload, SingleSnapshot, MAX_INPUT_BYTES,
    MAX_KEYS, MAX_SNAPSHOT_BYTES,
};
use crate::{
    file_objects::history::Capture,
    graph::{capture_order, timestamp, ValidatedGraph},
    public_keys::PublicKeyGraph,
    wire::{record, records},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RECORDED_FILES: usize = 16;

pub fn recorded_sizes_fit(mut sizes: impl ExactSizeIterator<Item = u64>) -> bool {
    (1..=MAX_RECORDED_FILES).contains(&sizes.len())
        && sizes
            .try_fold(0u64, |total, size| {
                total.checked_add(size).filter(|_| size > 0)
            })
            .is_some_and(|size| size <= MAX_INPUT_BYTES as u64)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordedCapture {
    schema_version: u8,
    #[serde(deserialize_with = "record")]
    capture: Capture,
    #[serde(deserialize_with = "records")]
    files: Vec<File>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordedComparison {
    schema_version: u8,
    compared_at: String,
    #[serde(with = "pair_capture")]
    earlier: RecordedCapture,
    #[serde(with = "pair_capture")]
    later: RecordedCapture,
    matches: Vec<[u8; 2]>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    ordinal: u32,
    #[serde(with = "capture")]
    inventory: SingleSnapshot,
    /// Maps each file-local key group to its first occurrence in this batch.
    groups: Vec<u8>,
}

#[derive(Serialize)]
pub struct RecordedOpenPgpInventory {
    pub capture: Capture,
    pub observed_at: String,
    pub distinct_public_keys: usize,
    pub files: Vec<RecordedOpenPgpFile>,
}

#[derive(Serialize)]
pub struct RecordedOpenPgpFile {
    pub ordinal: u32,
    #[serde(flatten)]
    pub inventory: Inventory,
}

#[derive(Serialize)]
pub struct RecordedOpenPgpPair {
    pub compared_at: String,
    pub distinct_public_keys: usize,
    pub earlier: RecordedOpenPgpInventory,
    pub later: RecordedOpenPgpInventory,
}

impl OpenPgpSnapshot {
    pub fn from_recorded_files(
        capture: Capture,
        observed_at: &str,
        files: impl IntoIterator<Item = (u32, Self, Vec<u8>)>,
    ) -> Option<Self> {
        let files = files
            .into_iter()
            .take(MAX_RECORDED_FILES + 1)
            .map(|(ordinal, snapshot, groups)| {
                let Payload::Single(inventory) = snapshot.0 else {
                    return None;
                };
                (inventory.observed_at == observed_at).then_some(File {
                    ordinal,
                    inventory,
                    groups,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let report = Self(Payload::Recorded(RecordedCapture {
            schema_version: 4,
            capture,
            files,
        }));
        report.key_count()?;
        (serde_json::to_vec(&report).ok()?.len() <= MAX_SNAPSHOT_BYTES).then_some(report)
    }

    pub fn recorded_inventory(&self) -> Option<RecordedOpenPgpInventory> {
        let Payload::Recorded(report) = &self.0 else {
            return None;
        };
        report.inventory(0, |key| key)
    }

    pub fn between_recorded(
        earlier: Self,
        later: Self,
        compared_at: &str,
        matches: Vec<[u8; 2]>,
    ) -> Option<Self> {
        let (Payload::Recorded(earlier), Payload::Recorded(later)) = (earlier.0, later.0) else {
            return None;
        };
        let report = Self(Payload::RecordedPair(RecordedComparison {
            schema_version: 5,
            compared_at: compared_at.into(),
            earlier,
            later,
            matches,
        }));
        report.encode()?;
        Some(report)
    }

    pub fn recorded_pair_inventory(&self) -> Option<RecordedOpenPgpPair> {
        let Payload::RecordedPair(report) = &self.0 else {
            return None;
        };
        report.inventory()
    }

    pub(super) fn recorded_pair_matches(&self, inventories: [&Self; 2]) -> bool {
        let Payload::RecordedPair(pair) = &self.0 else {
            return false;
        };
        [&pair.earlier, &pair.later]
            .into_iter()
            .zip(inventories)
            .all(|(expected, supplied)| {
                matches!(&supplied.0, Payload::Recorded(capture) if capture == expected)
            })
    }
}

impl RecordedCapture {
    pub(super) fn select_files(
        &self,
        ordinals: &BTreeSet<u32>,
    ) -> Option<(OpenPgpSnapshot, BTreeMap<u8, u8>)> {
        let mut keys = BTreeMap::new();
        let files = self
            .files
            .iter()
            .filter(|file| ordinals.contains(&file.ordinal))
            .map(|file| {
                let groups = file
                    .groups
                    .iter()
                    .map(|old| {
                        let next = keys.len() as u8;
                        *keys.entry(*old).or_insert(next)
                    })
                    .collect();
                (
                    file.ordinal,
                    OpenPgpSnapshot(Payload::Single(file.inventory.clone())),
                    groups,
                )
            });
        let snapshot =
            OpenPgpSnapshot::from_recorded_files(self.capture.clone(), self.observed_at()?, files)?;
        Some((snapshot, keys))
    }

    pub(super) fn key_count(&self) -> Option<usize> {
        Some(self.key_metadata()?.len())
    }

    fn observed_at(&self) -> Option<&str> {
        Some(&self.files.first()?.inventory.observed_at)
    }

    fn entry_count(&self) -> usize {
        self.files
            .iter()
            .map(|file| file.inventory.entries.len())
            .sum()
    }

    fn binding_count(&self) -> usize {
        self.files
            .iter()
            .map(|file| file.inventory.bindings().len())
            .sum()
    }

    fn key_metadata(&self) -> Option<Vec<KeyMetadata>> {
        let observed_at = self.observed_at()?;
        if self.schema_version != 4
            || self.files.len() > MAX_RECORDED_FILES
            || !self.capture.valid()
            || timestamp(observed_at).ok()? < timestamp(&self.capture.completed_at).ok()?
        {
            return None;
        }
        let mut positions = BTreeSet::new();
        let mut metadata_by_group = Vec::new();
        let mut entries = 0;
        for file in &self.files {
            entries += file.inventory.entries.len();
            if file.ordinal >= self.capture.candidates
                || !positions.insert(file.ordinal)
                || file.inventory.observed_at != observed_at
                || entries > MAX_KEYS
                || file.inventory.key_count()? != file.groups.len()
            {
                return None;
            }
            // The producer may share a group across files, but may not merge
            // two different keys from one file or change the group's metadata.
            let mut in_file = BTreeSet::new();
            for (&group, description) in file.groups.iter().zip(metadata(&file.inventory)) {
                if !in_file.insert(group) {
                    return None;
                }
                let index = usize::from(group);
                if index == metadata_by_group.len() {
                    metadata_by_group.push(description);
                } else if metadata_by_group.get(index) != Some(&description) {
                    return None;
                }
            }
        }
        Some(metadata_by_group)
    }

    pub(super) fn graph(&self) -> Option<ValidatedGraph> {
        self.key_count()?;
        let mut graph = PublicKeyGraph::new(
            self.observed_at()?,
            "source.openpgp-recorded",
            "run.openpgp-recorded",
            "openpgp-public-key",
        )?;
        self.append_capture(&mut graph, 0, |key| key)?;
        graph.finish()
    }

    fn append_capture(
        &self,
        graph: &mut PublicKeyGraph<'_>,
        mut offset: usize,
        key_id: impl Fn(u8) -> u8,
    ) -> Option<()> {
        for file in &self.files {
            file.inventory.append_capture(
                graph,
                offset,
                Some((self.capture.sequence, file.ordinal)),
                |key| key_id(file.groups[usize::from(key)]),
            )?;
            offset += file.inventory.entries.len();
        }
        Some(())
    }

    fn inventory(
        &self,
        mut offset: usize,
        key_id: impl Fn(u8) -> u8,
    ) -> Option<RecordedOpenPgpInventory> {
        let distinct_public_keys = self.key_count()?;
        let files = self
            .files
            .iter()
            .map(|file| {
                let inventory = file.inventory.inventory(file.groups.len(), offset, |key| {
                    key_id(file.groups[usize::from(key)])
                });
                offset += file.inventory.entries.len();
                RecordedOpenPgpFile {
                    ordinal: file.ordinal,
                    inventory,
                }
            })
            .collect();
        Some(RecordedOpenPgpInventory {
            capture: self.capture.clone(),
            observed_at: self.observed_at()?.into(),
            distinct_public_keys,
            files,
        })
    }

    pub(super) fn stored_summary(&self, run: &RunId) -> Option<OpenPgpRunSummary> {
        let first = &self.files.first()?.inventory;
        let bindings = self.binding_count();
        Some(OpenPgpRunSummary {
            run: run.as_str().into(),
            observed_at: first.observed_at.clone(),
            snapshot_version: self.schema_version,
            encoding: first.encoding,
            entries: self.entry_count(),
            distinct_public_keys: self.key_count()?,
            keybox_coverage: None,
            verified_bindings: (bindings != 0).then_some(bindings),
            later_encoding: None,
            recorded_files: Some(self.files.len()),
            later_recorded_files: None,
        })
    }
}

impl RecordedComparison {
    pub(super) fn select_files(
        &self,
        earlier: &BTreeSet<u32>,
        later: &BTreeSet<u32>,
    ) -> Option<Option<OpenPgpSnapshot>> {
        match (earlier.is_empty(), later.is_empty()) {
            (true, true) => Some(None),
            (false, true) => Some(Some(self.earlier.select_files(earlier)?.0)),
            (true, false) => Some(Some(self.later.select_files(later)?.0)),
            (false, false) => {
                let (earlier, earlier_mapping) = self.earlier.select_files(earlier)?;
                let (later, later_mapping) = self.later.select_files(later)?;
                let mut matches: Vec<[u8; 2]> = self
                    .matches
                    .iter()
                    .filter_map(|[before, after]| {
                        Some([*earlier_mapping.get(before)?, *later_mapping.get(after)?])
                    })
                    .collect();
                matches.sort_unstable();
                Some(Some(OpenPgpSnapshot::between_recorded(
                    earlier,
                    later,
                    &self.compared_at,
                    matches,
                )?))
            }
        }
    }

    fn mapping(&self) -> Option<KeyMapping> {
        if self.schema_version != 5 || self.earlier.capture.sequence >= self.later.capture.sequence
        {
            return None;
        }
        capture_order(
            &self.earlier.capture.completed_at,
            &self.later.capture.completed_at,
            self.later.observed_at()?,
        )?;
        capture_order(
            self.earlier.observed_at()?,
            self.later.observed_at()?,
            &self.compared_at,
        )?;
        KeyMapping::new(
            &self.earlier.key_metadata()?,
            &self.later.key_metadata()?,
            &self.matches,
        )
    }

    pub(super) fn key_count(&self) -> Option<usize> {
        Some(self.mapping()?.count())
    }

    pub(super) fn view(&self) -> Option<ComparisonView> {
        Some(self.mapping()?.view(
            [self.earlier.observed_at()?, self.later.observed_at()?],
            &self.compared_at,
            [self.earlier.binding_count(), self.later.binding_count()],
        ))
    }

    pub(super) fn graph(&self) -> Option<ValidatedGraph> {
        let later_keys = self.mapping()?.later_ids();
        let mut graph = PublicKeyGraph::new(
            self.earlier.observed_at()?,
            "source.openpgp-recorded-earlier",
            "run.openpgp-recorded-earlier",
            "openpgp-public-key",
        )?;
        self.earlier.append_capture(&mut graph, 0, |key| key)?;
        graph.start_capture(
            self.later.observed_at()?,
            "source.openpgp-recorded-later",
            "run.openpgp-recorded-later",
        )?;
        self.later
            .append_capture(&mut graph, self.earlier.entry_count(), |key| {
                later_keys[usize::from(key)]
            })?;
        graph.finish()
    }

    fn inventory(&self) -> Option<RecordedOpenPgpPair> {
        let mapping = self.mapping()?;
        let distinct_public_keys = mapping.count();
        let later_keys = mapping.later_ids();
        Some(RecordedOpenPgpPair {
            compared_at: self.compared_at.clone(),
            distinct_public_keys,
            earlier: self.earlier.inventory(0, |key| key)?,
            later: self.later.inventory(self.earlier.entry_count(), |key| {
                later_keys[usize::from(key)]
            })?,
        })
    }

    pub(super) fn stored_summary(&self, run: &RunId) -> Option<OpenPgpRunSummary> {
        let bindings = self.earlier.binding_count() + self.later.binding_count();
        Some(OpenPgpRunSummary {
            run: run.as_str().into(),
            observed_at: self.compared_at.clone(),
            snapshot_version: self.schema_version,
            encoding: self.earlier.files.first()?.inventory.encoding,
            entries: self.earlier.entry_count() + self.later.entry_count(),
            distinct_public_keys: self.key_count()?,
            keybox_coverage: None,
            verified_bindings: (bindings != 0).then_some(bindings),
            later_encoding: Some(self.later.files.first()?.inventory.encoding),
            recorded_files: Some(self.earlier.files.len()),
            later_recorded_files: Some(self.later.files.len()),
        })
    }
}

mod pair_capture {
    use super::*;
    use crate::{
        openpgp::{Encoding, KeyboxCoverage},
        wire::Object,
    };
    use serde::{de::Error, Deserializer, Serializer};

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct CompactCapture {
        #[serde(deserialize_with = "record")]
        capture: Capture,
        observed_at: String,
        #[serde(deserialize_with = "records")]
        files: Vec<CompactFile>,
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct CompactFile {
        ordinal: u32,
        encoding: Encoding,
        entries: Vec<capture::Entry>,
        #[serde(
            default,
            deserialize_with = "present_counts",
            skip_serializing_if = "Option::is_none"
        )]
        keybox_coverage: Option<[u16; 3]>,
        bindings: Vec<capture::Binding>,
        groups: Vec<u8>,
    }

    fn present_counts<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u16; 3]>, D::Error> {
        <[u16; 3]>::deserialize(d).map(Some)
    }

    pub(super) fn serialize<S: Serializer>(
        report: &RecordedCapture,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let observed_at = report
            .observed_at()
            .ok_or_else(|| serde::ser::Error::custom("missing OpenPGP files"))?;
        let files = report
            .files
            .iter()
            .map(|file| {
                let (entries, bindings) = capture::observations(&file.inventory);
                let keybox_coverage = file.inventory.keybox_coverage.map(|coverage| {
                    [
                        coverage.openpgp_blobs,
                        coverage.skipped_deleted_blobs,
                        coverage.skipped_x509_blobs,
                    ]
                });
                CompactFile {
                    ordinal: file.ordinal,
                    encoding: file.inventory.encoding,
                    entries,
                    keybox_coverage,
                    bindings,
                    groups: file.groups.clone(),
                }
            })
            .collect();
        CompactCapture {
            capture: report.capture.clone(),
            observed_at: observed_at.into(),
            files,
        }
        .serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<RecordedCapture, D::Error> {
        let Object(wire) = Object::<CompactCapture>::deserialize(d)?;
        let files = wire
            .files
            .into_iter()
            .map(|file| {
                let keybox_coverage = file.keybox_coverage.map(
                    |[openpgp_blobs, skipped_deleted_blobs, skipped_x509_blobs]| KeyboxCoverage {
                        openpgp_blobs,
                        skipped_deleted_blobs,
                        skipped_x509_blobs,
                    },
                );
                let inventory = capture::inventory(
                    &wire.observed_at,
                    file.encoding,
                    file.entries,
                    keybox_coverage,
                    file.bindings,
                )
                .ok_or_else(|| D::Error::custom("invalid recorded OpenPGP file"))?;
                Ok(File {
                    ordinal: file.ordinal,
                    inventory,
                    groups: file.groups,
                })
            })
            .collect::<Result<Vec<_>, D::Error>>()?;
        Ok(RecordedCapture {
            schema_version: 4,
            capture: wire.capture,
            files,
        })
    }
}
