//! Compare report-local key groups while retaining the two capture boundaries.
use super::{
    Algorithm, BindingObservation, Encoding, Inventory, KeyboxCoverage, OpenPgpRunSummary,
    PacketObservation, Role, SingleSnapshot,
};
use crate::{
    graph::{capture_order, ValidatedGraph},
    public_keys::PublicKeyGraph,
    RunId,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Comparison {
    schema_version: u8,
    compared_at: String,
    #[serde(with = "capture")]
    pub(super) earlier: SingleSnapshot,
    #[serde(with = "capture")]
    pub(super) later: SingleSnapshot,
    matches: Vec<[u8; 2]>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ComparisonView {
    pub earlier_observed_at: String,
    pub later_observed_at: String,
    pub compared_at: String,
    pub both: Vec<String>,
    pub earlier_only: Vec<String>,
    pub later_only: Vec<String>,
    pub earlier_verified_bindings: usize,
    pub later_verified_bindings: usize,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

#[derive(Serialize)]
pub struct PairedInventory {
    pub earlier_observed_at: String,
    pub later_observed_at: String,
    pub compared_at: String,
    pub distinct_public_keys: usize,
    pub earlier: Inventory,
    pub later: Inventory,
}

pub(super) type KeyMetadata = (u8, Algorithm, u32);

pub(super) struct KeyMapping {
    earlier_count: usize,
    later: Vec<Option<u8>>,
    count: usize,
}

impl Comparison {
    pub(super) fn new(
        earlier: SingleSnapshot,
        later: SingleSnapshot,
        compared_at: &str,
        matches: Vec<[u8; 2]>,
    ) -> Option<Self> {
        let report = Self {
            schema_version: 3,
            compared_at: compared_at.into(),
            earlier,
            later,
            matches,
        };
        report.mapping()?;
        Some(report)
    }

    fn mapping(&self) -> Option<KeyMapping> {
        if self.schema_version != 3 {
            return None;
        }
        capture_order(
            &self.earlier.observed_at,
            &self.later.observed_at,
            &self.compared_at,
        )?;
        self.earlier.key_count()?;
        self.later.key_count()?;
        KeyMapping::new(
            &metadata(&self.earlier),
            &metadata(&self.later),
            &self.matches,
        )
    }

    pub(super) fn key_count(&self) -> Option<usize> {
        Some(self.mapping()?.count)
    }

    pub(super) fn view(&self) -> Option<ComparisonView> {
        Some(self.mapping()?.view(
            [&self.earlier.observed_at, &self.later.observed_at],
            &self.compared_at,
            [self.earlier.bindings().len(), self.later.bindings().len()],
        ))
    }

    pub(super) fn graph(&self) -> Option<ValidatedGraph> {
        paired_graph(&self.earlier, &self.later, &self.mapping()?)
    }

    pub(super) fn inventory(&self) -> Option<PairedInventory> {
        let mapping = self.mapping()?;
        let [earlier, later] = paired_inventories(&self.earlier, &self.later, &mapping);
        Some(PairedInventory {
            earlier_observed_at: self.earlier.observed_at.clone(),
            later_observed_at: self.later.observed_at.clone(),
            compared_at: self.compared_at.clone(),
            distinct_public_keys: mapping.count,
            earlier,
            later,
        })
    }

    pub(super) fn stored_summary(&self, run: &RunId) -> Option<OpenPgpRunSummary> {
        let bindings = self.earlier.bindings().len() + self.later.bindings().len();
        Some(OpenPgpRunSummary {
            run: run.as_str().into(),
            observed_at: self.compared_at.clone(),
            snapshot_version: self.schema_version,
            encoding: self.earlier.encoding,
            later_encoding: Some(self.later.encoding),
            entries: self.earlier.entries.len() + self.later.entries.len(),
            distinct_public_keys: self.key_count()?,
            keybox_coverage: None,
            verified_bindings: (bindings != 0).then_some(bindings),
            recorded_files: None,
            later_recorded_files: None,
        })
    }
}

pub(super) fn paired_graph(
    earlier: &SingleSnapshot,
    later: &SingleSnapshot,
    mapping: &KeyMapping,
) -> Option<ValidatedGraph> {
    let later_keys = mapping.later_ids();
    let mut graph = PublicKeyGraph::new(
        &earlier.observed_at,
        "source.openpgp-earlier",
        "run.openpgp-earlier",
        "openpgp-public-key",
    )?;
    earlier.append_capture(&mut graph, 0, None, |key| key)?;
    graph.start_capture(
        &later.observed_at,
        "source.openpgp-later",
        "run.openpgp-later",
    )?;
    later.append_capture(&mut graph, earlier.entries.len(), None, |key| {
        later_keys[usize::from(key)]
    })?;
    graph.finish()
}

pub(super) fn paired_inventories(
    earlier: &SingleSnapshot,
    later: &SingleSnapshot,
    mapping: &KeyMapping,
) -> [Inventory; 2] {
    let later_keys = mapping.later_ids();
    [
        earlier.inventory(mapping.earlier_count, 0, |key| key),
        later.inventory(later_keys.len(), earlier.entries.len(), |key| {
            later_keys[usize::from(key)]
        }),
    ]
}

impl KeyMapping {
    pub(super) fn new(
        earlier: &[KeyMetadata],
        later: &[KeyMetadata],
        matches: &[[u8; 2]],
    ) -> Option<Self> {
        if matches.len() > earlier.len().min(later.len()) {
            return None;
        }
        let mut later_groups = vec![None; later.len()];
        let mut previous = None;
        for &[a, b] in matches {
            let slot = later_groups.get_mut(usize::from(b))?;
            if previous.is_some_and(|prior| prior >= a)
                || slot.is_some()
                || earlier.get(usize::from(a))? != later.get(usize::from(b))?
            {
                return None;
            }
            *slot = Some(a);
            previous = Some(a);
        }
        Some(Self {
            earlier_count: earlier.len(),
            later: later_groups,
            count: earlier.len() + later.len() - matches.len(),
        })
    }

    pub(super) fn count(&self) -> usize {
        self.count
    }

    pub(super) fn view(
        &self,
        [earlier_at, later_at]: [&str; 2],
        compared_at: &str,
        [earlier_verified_bindings, later_verified_bindings]: [usize; 2],
    ) -> ComparisonView {
        let mut both: Vec<_> = self
            .later
            .iter()
            .flatten()
            .map(|&id| usize::from(id))
            .collect();
        both.sort_unstable();
        ComparisonView {
            earlier_observed_at: earlier_at.into(),
            later_observed_at: later_at.into(),
            compared_at: compared_at.into(),
            both: both.iter().map(|id| format!("key.{id:02}")).collect(),
            earlier_only: (0..self.earlier_count)
                .filter(|id| !both.contains(id))
                .map(|id| format!("key.{id:02}"))
                .collect(),
            later_only: (self.earlier_count..self.count)
                .map(|id| format!("key.{id:02}"))
                .collect(),
            earlier_verified_bindings,
            later_verified_bindings,
            incomplete_source_coverage: true,
            absence_is_not_proof: true,
        }
    }

    pub(super) fn later_ids(&self) -> Vec<u8> {
        // The two per-capture limits keep all assignments below 128.
        let mut next = self.earlier_count as u8;
        self.later
            .iter()
            .map(|key| {
                key.unwrap_or_else(|| {
                    let id = next;
                    next += 1;
                    id
                })
            })
            .collect()
    }
}

pub(super) fn metadata(capture: &SingleSnapshot) -> Vec<KeyMetadata> {
    let mut keys = Vec::new();
    for entry in &capture.entries {
        if usize::from(entry.key) == keys.len() {
            keys.push((entry.version, entry.algorithm, entry.created_unix_seconds));
        }
    }
    keys
}

pub(super) mod capture {
    use super::*;
    use crate::wire::Object;
    use serde::{de::Error, Deserializer, Serializer};

    // Keep both maximum captures within the existing 16 KiB storage bound.
    pub(in crate::openpgp) type Entry = (u8, Option<u8>, u8, Role, u8, Algorithm, u32);
    pub(in crate::openpgp) type Binding = (u8, u8, u8, u32, bool);

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct CompactCapture {
        observed_at: String,
        encoding: Encoding,
        entries: Vec<Entry>,
        #[serde(
            default,
            deserialize_with = "super::super::present_coverage",
            skip_serializing_if = "Option::is_none"
        )]
        keybox_coverage: Option<KeyboxCoverage>,
        bindings: Vec<Binding>,
    }

    pub(in crate::openpgp) fn serialize<S: Serializer>(
        report: &SingleSnapshot,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let (entries, bindings) = observations(report);
        CompactCapture {
            observed_at: report.observed_at.clone(),
            encoding: report.encoding,
            entries,
            keybox_coverage: report.keybox_coverage,
            bindings,
        }
        .serialize(s)
    }

    pub(in crate::openpgp) fn observations(report: &SingleSnapshot) -> (Vec<Entry>, Vec<Binding>) {
        let entries = report
            .entries
            .iter()
            .map(|p| {
                (
                    p.key,
                    p.blob,
                    p.packet,
                    p.role,
                    p.version,
                    p.algorithm,
                    p.created_unix_seconds,
                )
            })
            .collect();
        let bindings = report
            .bindings()
            .iter()
            .map(|b| {
                (
                    b.primary,
                    b.subkey,
                    b.signature_packet,
                    b.created_unix_seconds,
                    b.back_signature,
                )
            })
            .collect();
        (entries, bindings)
    }

    pub(in crate::openpgp) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<SingleSnapshot, D::Error> {
        let Object(wire) = Object::<CompactCapture>::deserialize(d)?;
        inventory(
            &wire.observed_at,
            wire.encoding,
            wire.entries,
            wire.keybox_coverage,
            wire.bindings,
        )
        .ok_or_else(|| D::Error::custom("invalid OpenPGP capture"))
    }

    pub(in crate::openpgp) fn inventory(
        observed_at: &str,
        encoding: Encoding,
        entries: Vec<Entry>,
        keybox_coverage: Option<KeyboxCoverage>,
        bindings: Vec<Binding>,
    ) -> Option<SingleSnapshot> {
        let entries = entries
            .into_iter()
            .map(
                |(key, blob, packet, role, version, algorithm, created_unix_seconds)| {
                    PacketObservation {
                        key,
                        blob,
                        packet,
                        role,
                        version,
                        algorithm,
                        created_unix_seconds,
                    }
                },
            )
            .collect();
        let bindings = bindings
            .into_iter()
            .map(
                |(primary, subkey, signature_packet, created_unix_seconds, back_signature)| {
                    BindingObservation {
                        primary,
                        subkey,
                        signature_packet,
                        created_unix_seconds,
                        back_signature,
                    }
                },
            )
            .collect();
        SingleSnapshot::new(observed_at, encoding, entries, keybox_coverage)?
            .with_bindings(bindings)
    }
}
