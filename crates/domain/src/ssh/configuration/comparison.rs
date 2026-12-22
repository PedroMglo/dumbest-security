//! Compare declared OpenSSH file references using one recorded key pair.
use super::super::{Capture as Side, SshSnapshot, MAX_SNAPSHOT_BYTES};
use super::Report;
use crate::{
    formats::lineage::{self, FormatLineage},
    graph::{timestamp, validate, ValidatedGraph, ValidationMode},
    snapshot::DOMAIN,
    ssh::{configuration::Kind, HostRole},
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = 2 * lineage::MAX_BYTES + MAX_SNAPSHOT_BYTES + 128;
pub const MAX_REQUEST_BYTES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ComparisonKind {
    KnownHosts,
    AuthorizedKeys,
}

impl ComparisonKind {
    fn schema_version(self) -> u8 {
        match self {
            Self::KnownHosts => 1,
            Self::AuthorizedKeys => 2,
        }
    }

    fn configuration_kind(self) -> Kind {
        match self {
            Self::KnownHosts => Kind::KnownHosts,
            Self::AuthorizedKeys => Kind::AuthorizedKeys,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompareRequest {
    schema_version: u8,
    pub later_configuration_run: u32,
    pub key_pair_run: u32,
}

impl CompareRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (request.schema_version == 1
            && request.later_configuration_run != 0
            && request.key_pair_run != 0)
            .then_some(request)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    earlier_configuration: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    later_configuration: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    key_pair: SshSnapshot,
}

#[derive(Default, Serialize)]
pub struct KeyState {
    pub entries: usize,
    pub referenced_entries: usize,
    pub blocks: BTreeSet<String>,
    pub referenced_markers: BTreeMap<HostRole, usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries_with_options: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referenced_entries_with_options: Option<usize>,
}

#[derive(Serialize)]
pub struct Key {
    pub asset: String,
    pub earlier: KeyState,
    pub later: KeyState,
}

#[derive(Serialize)]
pub struct ComparisonReport<'a> {
    pub compared_at: &'a str,
    pub earlier: Report<'a>,
    pub later: Report<'a>,
    pub keys: Vec<Key>,
}

impl Comparison {
    /// The catalog must verify both configurations and both sides of the key pair.
    pub fn new(
        earlier_configuration: FormatLineage,
        later_configuration: FormatLineage,
        key_pair: SshSnapshot,
    ) -> Option<Self> {
        Self::new_for(
            ComparisonKind::KnownHosts,
            earlier_configuration,
            later_configuration,
            key_pair,
        )
    }

    pub fn new_for(
        kind: ComparisonKind,
        earlier_configuration: FormatLineage,
        later_configuration: FormatLineage,
        key_pair: SshSnapshot,
    ) -> Option<Self> {
        let comparison = Self {
            schema_version: kind.schema_version(),
            earlier_configuration,
            later_configuration,
            key_pair,
        };
        comparison.check_sources()?;
        Some(comparison)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode_for(ComparisonKind::KnownHosts, bytes)
    }

    pub fn decode_for(kind: ComparisonKind, bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        if comparison.schema_version != kind.schema_version() {
            return None;
        }
        comparison.check_sources()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.check_sources()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn check_sources(&self) -> Option<Kind> {
        let kind = match self.schema_version {
            1 => ComparisonKind::KnownHosts,
            2 => ComparisonKind::AuthorizedKeys,
            _ => return None,
        }
        .configuration_kind();
        if self.key_pair.input_kind() != kind.input_kind() {
            return None;
        }
        self.key_pair.encode()?;
        let sources = &self.key_pair.recorded_pair()?.sources;
        let at = timestamp(self.key_pair.observed_at()).ok()?;
        for (lineage, source) in [&self.earlier_configuration, &self.later_configuration]
            .into_iter()
            .zip(sources)
        {
            if lineage.ssh_configuration_format()? != kind.configuration_format()
                || lineage.recorded_sources()?.capture != source.capture
                || timestamp(lineage.format().observed_at()).ok()? > at
            {
                return None;
            }
            lineage.encode()?;
        }
        Some(kind)
    }

    fn capture_reports(&self) -> Option<[Report<'_>; 2]> {
        let kind = self.check_sources()?;
        let [earlier_at, later_at] = self.key_pair.capture_times()?;
        let [earlier_source, later_source] = &self.key_pair.recorded_pair()?.sources;
        let (earlier_entries, later_entries) = self
            .key_pair
            .inventory_entries()?
            .into_iter()
            .partition(|entry| entry.capture == Some(Side::Earlier));
        Some([
            Report::new(
                kind,
                &self.earlier_configuration,
                earlier_source,
                earlier_at,
                earlier_entries,
                Some(Side::Earlier),
            )?,
            Report::new(
                kind,
                &self.later_configuration,
                later_source,
                later_at,
                later_entries,
                Some(Side::Later),
            )?,
        ])
    }

    pub fn report(&self) -> Option<ComparisonReport<'_>> {
        let [earlier, later] = self.capture_reports()?;
        let authorized = earlier.kind() == Kind::AuthorizedKeys;
        let mut keys = BTreeMap::<String, [KeyState; 2]>::new();
        for (side, capture) in [&earlier, &later].into_iter().enumerate() {
            let mut workloads = BTreeMap::<u32, BTreeSet<&str>>::new();
            for block in &capture.blocks {
                for declaration in &block.declarations {
                    if let super::TrustFile::Inventoried { ordinal } = declaration.file {
                        workloads
                            .entry(ordinal)
                            .or_default()
                            .insert(&block.workload);
                    }
                }
            }
            for entry in &capture.entries {
                let state = &mut keys.entry(entry.asset.clone()).or_insert_with(|| {
                    std::array::from_fn(|_| KeyState {
                        entries_with_options: authorized.then_some(0),
                        referenced_entries_with_options: authorized.then_some(0),
                        ..KeyState::default()
                    })
                })[side];
                state.entries += 1;
                if let Some(count) = &mut state.entries_with_options {
                    *count += usize::from(entry.options_present);
                }
                if let Some(blocks) = workloads.get(&entry.recorded_position?.ordinal) {
                    state.referenced_entries += 1;
                    state
                        .blocks
                        .extend(blocks.iter().map(|block| (*block).to_owned()));
                    if let Some(count) = &mut state.referenced_entries_with_options {
                        *count += usize::from(entry.options_present);
                    } else {
                        *state
                            .referenced_markers
                            .entry(entry.host_role?)
                            .or_default() += 1;
                    }
                }
            }
        }
        Some(ComparisonReport {
            compared_at: self.key_pair.observed_at(),
            earlier,
            later,
            keys: keys
                .into_iter()
                .map(|(asset, [earlier, later])| Key {
                    asset,
                    earlier,
                    later,
                })
                .collect(),
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let mut graph = self.key_pair.graph()?.into_graph();
        for report in self.capture_reports()? {
            report.append_graph(&mut graph)?;
        }
        validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}
