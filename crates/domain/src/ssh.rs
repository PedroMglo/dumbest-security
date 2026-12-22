//! Redacted observations from synthetic OpenSSH captures.
pub mod certificate;
pub mod configuration;
pub mod known_hosts;
pub mod workloads;

use crate::{
    file_objects::history::Capture as RecordedCapture,
    graph::{capture_order, timestamp, ValidatedGraph},
    public_keys::PublicKeyGraph,
    wire::{record, records, Object},
    RunId,
};
use certificate::{CertificateDetails, CertificateGroup, CertificateInventory};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

pub const MAX_RECORDS: usize = 64;
pub const MAX_SNAPSHOT_BYTES: usize = 8192;
pub const SSH_PAGE_SIZE: usize = 100;
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
pub const MAX_RECORDED_FILES: usize = 16;

pub fn recorded_sizes_fit(mut sizes: impl ExactSizeIterator<Item = u64>) -> bool {
    (1..=MAX_RECORDED_FILES).contains(&sizes.len())
        && sizes
            .try_fold(0u64, u64::checked_add)
            .is_some_and(|size| size <= MAX_INPUT_BYTES as u64)
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSshSources {
    #[serde(deserialize_with = "record")]
    pub capture: RecordedCapture,
    #[serde(deserialize_with = "records")]
    pub files: Vec<SshFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshFile {
    pub ordinal: u32,
    /// One-based text line numbers in snapshot entry order.
    pub lines: Vec<u16>,
}

#[derive(Clone, Copy, Serialize)]
pub struct SshPosition {
    pub ordinal: u32,
    pub line: u16,
}

impl SshPosition {
    fn locator_id(self, capture: i64) -> String {
        format!(
            "capture.{capture}.occ.{:05}.line.{}",
            self.ordinal, self.line
        )
    }
}

impl RecordedSshSources {
    fn valid(&self, observed_at: &str, entries: usize, allow_empty_files: bool) -> Option<()> {
        if !self.capture.valid()
            || timestamp(&self.capture.completed_at).ok()? > timestamp(observed_at).ok()?
            || !(1..=MAX_RECORDED_FILES).contains(&self.files.len())
        {
            return None;
        }
        let mut seen = BTreeSet::new();
        let mut total = 0;
        for file in &self.files {
            if file.ordinal >= self.capture.candidates
                || !seen.insert(file.ordinal)
                || (!allow_empty_files && file.lines.is_empty())
                || file.lines.first() == Some(&0)
                || file.lines.windows(2).any(|lines| lines[0] >= lines[1])
                || file.lines.len() > entries - total
            {
                return None;
            }
            total += file.lines.len();
        }
        (total == entries).then_some(())
    }

    pub fn positions(&self) -> impl Iterator<Item = SshPosition> + '_ {
        self.files.iter().flat_map(|file| {
            file.lines.iter().map(|&line| SshPosition {
                ordinal: file.ordinal,
                line,
            })
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    Public,
    AuthorizedKeys,
    KnownHosts,
    Certificates,
}

impl InputKind {
    pub fn parse(kind: &str) -> Option<Self> {
        match kind {
            "public" => Some(Self::Public),
            "authorized-keys" => Some(Self::AuthorizedKeys),
            "known-hosts" => Some(Self::KnownHosts),
            "certificates" => Some(Self::Certificates),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    Ed25519,
    Rsa,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    FidoEd25519,
    FidoEcdsaP256,
}

impl Algorithm {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Rsa => "rsa",
            Self::EcdsaP256 => "ecdsa-p256",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::EcdsaP521 => "ecdsa-p521",
            Self::FidoEd25519 => "fido-ed25519",
            Self::FidoEcdsaP256 => "fido-ecdsa-p256",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyObservation {
    pub key: u8,
    pub algorithm: Algorithm,
    pub options_present: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRole {
    Key,
    CertAuthority,
    Revoked,
}

impl HostRole {
    pub fn rule(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::CertAuthority => "cert-authority-marker",
            Self::Revoked => "revoked-marker",
        }
    }
}

/// A declared marker and whether the record used the hashed host form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct HostEvidence(pub HostRole, pub bool);

impl HostEvidence {
    fn flag(self) -> u8 {
        let role = match self.0 {
            HostRole::Key => 0,
            HostRole::CertAuthority => 1,
            HostRole::Revoked => 2,
        };
        role * 2 + u8::from(self.1)
    }

    fn from_flag(flag: u8) -> Option<Self> {
        let role = [HostRole::Key, HostRole::CertAuthority, HostRole::Revoked]
            .get(usize::from(flag / 2))?;
        Some(Self(*role, flag % 2 == 1))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Capture {
    Earlier,
    Later,
}

impl Capture {
    fn label(self) -> &'static str {
        match self {
            Self::Earlier => "earlier",
            Self::Later => "later",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CapturePair {
    earlier_observed_at: String,
    later_observed_at: String,
    keys: Vec<Algorithm>,
    /// Ordered occurrences as a key index and options-presence flag.
    earlier: Vec<(u8, bool)>,
    later: Vec<(u8, bool)>,
    #[serde(
        default,
        deserialize_with = "read_recorded_pair",
        skip_serializing_if = "Option::is_none"
    )]
    recorded: Option<RecordedPair>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RecordedPair {
    #[serde(deserialize_with = "read_pair_sources")]
    sources: [RecordedSshSources; 2],
    /// One flag per entry. The low bit marks hashed form and the upper bits encode the role.
    #[serde(
        default,
        deserialize_with = "read_host_flags",
        skip_serializing_if = "Option::is_none"
    )]
    host_flags: Option<Vec<u8>>,
}

fn read_recorded_pair<'de, D: Deserializer<'de>>(d: D) -> Result<Option<RecordedPair>, D::Error> {
    record(d).map(Some)
}

fn read_pair_sources<'de, D: Deserializer<'de>>(d: D) -> Result<[RecordedSshSources; 2], D::Error> {
    <[Object<RecordedSshSources>; 2]>::deserialize(d)
        .map(|sources| sources.map(|Object(source)| source))
}

fn read_host_flags<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
    Vec::deserialize(d).map(Some)
}

impl CapturePair {
    fn observations(&self, capture: Capture) -> impl Iterator<Item = KeyObservation> + '_ {
        let entries = match capture {
            Capture::Earlier => &self.earlier,
            Capture::Later => &self.later,
        };
        entries
            .iter()
            .map(|&(key, options_present)| KeyObservation {
                key,
                algorithm: self.keys[usize::from(key)],
                options_present,
            })
    }

    fn key_count(&self, kind: InputKind, compared_at: &str) -> Option<usize> {
        capture_order(
            &self.earlier_observed_at,
            &self.later_observed_at,
            compared_at,
        )?;
        if self.earlier.len() > MAX_RECORDS || self.later.len() > MAX_RECORDS {
            return None;
        }
        let mut count = 0;
        for &(key, options_present) in self.earlier.iter().chain(&self.later) {
            let key = usize::from(key);
            if key > count
                || key >= self.keys.len()
                || (options_present && kind != InputKind::AuthorizedKeys)
            {
                return None;
            }
            if key == count {
                count += 1;
            }
        }
        (count == self.keys.len()).then_some(count)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshSnapshot {
    schema_version: u8,
    observed_at: String,
    input_kind: InputKind,
    #[serde(
        default,
        deserialize_with = "read_entries",
        skip_serializing_if = "Option::is_none"
    )]
    entries: Option<Vec<KeyObservation>>,
    #[serde(
        default,
        deserialize_with = "read_captures",
        skip_serializing_if = "Option::is_none"
    )]
    captures: Option<CapturePair>,
    #[serde(
        default,
        deserialize_with = "read_hosts",
        skip_serializing_if = "Option::is_none"
    )]
    hosts: Option<Vec<HostEvidence>>,
    #[serde(
        default,
        deserialize_with = "read_certificates",
        skip_serializing_if = "Option::is_none"
    )]
    certificates: Option<CertificateInventory>,
    #[serde(
        default,
        deserialize_with = "read_sources",
        skip_serializing_if = "Option::is_none"
    )]
    recorded_sources: Option<RecordedSshSources>,
}

fn read_entries<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<KeyObservation>>, D::Error> {
    records(d).map(Some)
}

fn read_captures<'de, D: Deserializer<'de>>(d: D) -> Result<Option<CapturePair>, D::Error> {
    record(d).map(Some)
}

fn read_hosts<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<HostEvidence>>, D::Error> {
    Vec::deserialize(d).map(Some)
}

fn read_certificates<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<CertificateInventory>, D::Error> {
    record(d).map(Some)
}

fn read_sources<'de, D: Deserializer<'de>>(d: D) -> Result<Option<RecordedSshSources>, D::Error> {
    record(d).map(Some)
}

fn key_algorithms(
    input_kind: InputKind,
    entries: impl Iterator<Item = KeyObservation>,
) -> Option<Vec<Algorithm>> {
    let mut keys = Vec::new();
    for entry in entries {
        if entry.options_present && input_kind != InputKind::AuthorizedKeys {
            return None;
        }
        let key = usize::from(entry.key);
        match keys.get(key) {
            Some(algorithm) if *algorithm == entry.algorithm => (),
            None if key == keys.len() => keys.push(entry.algorithm),
            _ => return None,
        }
    }
    Some(keys)
}

impl SshSnapshot {
    pub fn certificates(
        observed_at: &str,
        groups: Vec<CertificateGroup>,
        entries: Vec<u8>,
    ) -> Option<Self> {
        let report = Self {
            schema_version: 7,
            observed_at: observed_at.into(),
            input_kind: InputKind::Certificates,
            entries: None,
            captures: None,
            hosts: None,
            certificates: Some(CertificateInventory { groups, entries }),
            recorded_sources: None,
        };
        report.key_count()?;
        Some(report)
    }

    pub fn new(
        observed_at: &str,
        input_kind: InputKind,
        entries: Vec<KeyObservation>,
    ) -> Option<Self> {
        Self::single(observed_at, input_kind, entries, None)
    }

    pub fn known_hosts(
        observed_at: &str,
        entries: Vec<KeyObservation>,
        hosts: Vec<HostEvidence>,
    ) -> Option<Self> {
        Self::single(observed_at, InputKind::KnownHosts, entries, Some(hosts))
    }

    fn single(
        observed_at: &str,
        input_kind: InputKind,
        entries: Vec<KeyObservation>,
        hosts: Option<Vec<HostEvidence>>,
    ) -> Option<Self> {
        let report = Self {
            schema_version: if hosts.is_some() { 3 } else { 1 },
            observed_at: observed_at.into(),
            input_kind,
            entries: Some(entries),
            captures: None,
            hosts,
            certificates: None,
            recorded_sources: None,
        };
        report.key_count()?;
        Some(report)
    }

    pub fn between(
        observed_at: &str,
        input_kind: InputKind,
        captures: [(&str, Vec<KeyObservation>); 2],
    ) -> Option<Self> {
        Self::pair(observed_at, input_kind, captures, None)
    }

    /// Host metadata follows the occurrence order of the earlier, then later capture.
    pub fn known_hosts_between(
        observed_at: &str,
        captures: [(&str, Vec<KeyObservation>); 2],
        hosts: Vec<HostEvidence>,
    ) -> Option<Self> {
        Self::pair(observed_at, InputKind::KnownHosts, captures, Some(hosts))
    }

    fn pair(
        observed_at: &str,
        input_kind: InputKind,
        [(earlier_at, earlier), (later_at, later)]: [(&str, Vec<KeyObservation>); 2],
        hosts: Option<Vec<HostEvidence>>,
    ) -> Option<Self> {
        if earlier.len() > MAX_RECORDS || later.len() > MAX_RECORDS {
            return None;
        }
        let keys = key_algorithms(input_kind, earlier.iter().chain(&later).copied())?;
        let compact = |entries: Vec<KeyObservation>| {
            entries
                .into_iter()
                .map(|entry| (entry.key, entry.options_present))
                .collect()
        };
        let report = Self {
            schema_version: if hosts.is_some() { 4 } else { 2 },
            observed_at: observed_at.into(),
            input_kind,
            entries: None,
            captures: Some(CapturePair {
                earlier_observed_at: earlier_at.into(),
                later_observed_at: later_at.into(),
                keys,
                earlier: compact(earlier),
                later: compact(later),
                recorded: None,
            }),
            hosts,
            certificates: None,
            recorded_sources: None,
        };
        report.key_count()?;
        Some(report)
    }

    fn key_count(&self) -> Option<usize> {
        if self.input_kind == InputKind::Certificates {
            let inventory = self.certificates.as_ref()?;
            if self.entries.is_some()
                || self.captures.is_some()
                || self.hosts.is_some()
                || self.schema_version
                    != if self.recorded_sources.is_some() {
                        8
                    } else {
                        7
                    }
            {
                return None;
            }
            timestamp(&self.observed_at).ok()?;
            if let Some(sources) = &self.recorded_sources {
                sources.valid(&self.observed_at, inventory.entries.len(), false)?;
            }
            return inventory.group_count();
        }
        if self.certificates.is_some() {
            return None;
        }
        let host_known = self.input_kind == InputKind::KnownHosts;
        let host_count = self.hosts.as_ref().map(Vec::len);
        let single_version = if host_known { 3 } else { 1 };
        match (&self.entries, &self.captures) {
            (Some(entries), None)
                if self.schema_version
                    == self.recorded_sources.as_ref().map_or(single_version, |_| 5)
                    && (1..=MAX_RECORDS).contains(&entries.len())
                    && host_known == host_count.is_some()
                    && host_count.is_none_or(|count| count == entries.len()) =>
            {
                timestamp(&self.observed_at).ok()?;
                if let Some(sources) = &self.recorded_sources {
                    sources.valid(&self.observed_at, entries.len(), false)?;
                }
                Some(key_algorithms(self.input_kind, entries.iter().copied())?.len())
            }
            (None, Some(captures)) if self.recorded_sources.is_none() => {
                let count = captures.key_count(self.input_kind, &self.observed_at)?;
                let total = captures.earlier.len() + captures.later.len();
                if let Some(recorded) = &captures.recorded {
                    let [earlier, later] = &recorded.sources;
                    if self.schema_version != 6
                        || self.hosts.is_some()
                        || host_known != recorded.host_flags.is_some()
                        || recorded.host_flags.as_ref().is_some_and(|flags| {
                            flags.len() != total
                                || flags
                                    .iter()
                                    .any(|&flag| HostEvidence::from_flag(flag).is_none())
                        })
                        || earlier.capture.sequence >= later.capture.sequence
                    {
                        return None;
                    }
                    earlier.valid(&captures.earlier_observed_at, captures.earlier.len(), true)?;
                    later.valid(&captures.later_observed_at, captures.later.len(), true)?;
                    capture_order(
                        &earlier.capture.completed_at,
                        &later.capture.completed_at,
                        &captures.later_observed_at,
                    )?;
                } else if self.schema_version != single_version + 1
                    || host_known != host_count.is_some()
                    || host_count.is_some_and(|host_count| host_count != total)
                {
                    return None;
                }
                Some(count)
            }
            _ => None,
        }
    }

    pub fn with_recorded_sources(mut self, sources: RecordedSshSources) -> Option<Self> {
        if self.recorded_sources.is_some() {
            return None;
        }
        self.schema_version = if self.input_kind == InputKind::Certificates {
            8
        } else {
            5
        };
        self.recorded_sources = Some(sources);
        self.key_count()?;
        Some(self)
    }

    pub fn recorded_sources(&self) -> Option<&RecordedSshSources> {
        self.recorded_sources.as_ref()
    }

    pub fn with_recorded_captures(mut self, sources: [RecordedSshSources; 2]) -> Option<Self> {
        let pair = self.captures.as_mut()?;
        if pair.recorded.is_some() {
            return None;
        }
        pair.recorded = Some(RecordedPair {
            sources,
            host_flags: self
                .hosts
                .take()
                .map(|hosts| hosts.into_iter().map(HostEvidence::flag).collect()),
        });
        self.schema_version = 6;
        self.key_count()?;
        Some(self)
    }

    fn recorded_pair(&self) -> Option<&RecordedPair> {
        self.captures.as_ref()?.recorded.as_ref()
    }

    pub fn recorded_capture_pair(&self) -> Option<&[RecordedSshSources; 2]> {
        Some(&self.recorded_pair()?.sources)
    }

    pub fn sources(&self) -> impl Iterator<Item = &RecordedSshSources> {
        self.recorded_sources.iter().chain(
            self.recorded_pair()
                .into_iter()
                .flat_map(|pair| &pair.sources),
        )
    }

    fn source_positions(&self) -> impl Iterator<Item = (i64, SshPosition)> + '_ {
        self.sources().flat_map(|source| {
            source
                .positions()
                .map(|position| (source.capture.sequence, position))
        })
    }

    fn host_observations(&self) -> impl Iterator<Item = HostEvidence> + '_ {
        self.hosts.iter().flatten().copied().chain(
            self.recorded_pair()
                .and_then(|pair| pair.host_flags.as_ref())
                .into_iter()
                .flatten()
                .filter_map(|&flag| HostEvidence::from_flag(flag)),
        )
    }

    pub fn capture_times(&self) -> Option<[&str; 2]> {
        let pair = self.captures.as_ref()?;
        Some([&pair.earlier_observed_at, &pair.later_observed_at])
    }

    pub fn observed_at(&self) -> &str {
        &self.observed_at
    }

    pub fn input_kind(&self) -> InputKind {
        self.input_kind
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return None;
        }
        let Object(report) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        report.key_count()?;
        Some(report)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.key_count()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_SNAPSHOT_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let report = Self::decode(bytes)?;
        (report.encode()? == bytes).then_some(report)
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        self.key_count()?;
        if let Some(inventory) = &self.certificates {
            let mut graph = PublicKeyGraph::new(
                &self.observed_at,
                "source.ssh-certificates",
                "run.ssh-certificates",
                "ssh-certificate",
            )?
            .with_asset_prefix("certificate");
            let mut positions = self.source_positions();
            for &entry in &inventory.entries {
                let group = inventory.groups.get(usize::from(entry))?;
                let rule = format!(
                    "ssh.certificate.v1.{}.{}",
                    group.kind.label(),
                    group.algorithm.label()
                );
                let locator = positions
                    .next()
                    .map(|(capture, position)| position.locator_id(capture));
                graph.observe(entry, &rule, locator)?;
            }
            return graph.finish();
        }
        let mut hosts = self.host_observations();
        let mut positions = self.source_positions();
        let mut observe = |graph: &mut PublicKeyGraph<'_>, entry: KeyObservation| {
            let algorithm = entry.algorithm.label();
            let rule = match hosts.next() {
                Some(HostEvidence(role, _)) => {
                    format!("ssh.known-hosts.v1.{}.{algorithm}", role.rule())
                }
                None => format!("ssh.public.v1.{algorithm}"),
            };
            let locator = positions
                .next()
                .map(|(capture, position)| position.locator_id(capture));
            graph.observe(entry.key, &rule, locator)
        };
        if let Some(captures) = &self.captures {
            let mut graph = PublicKeyGraph::new(
                &captures.earlier_observed_at,
                "source.ssh-earlier",
                "run.ssh-earlier",
                "ssh-public-key",
            )?;
            for entry in captures.observations(Capture::Earlier) {
                observe(&mut graph, entry)?;
            }
            graph.start_capture(
                &captures.later_observed_at,
                "source.ssh-later",
                "run.ssh-later",
            )?;
            for entry in captures.observations(Capture::Later) {
                observe(&mut graph, entry)?;
            }
            return graph.finish();
        }
        let mut graph = PublicKeyGraph::new(
            &self.observed_at,
            "source.ssh-public",
            "run.ssh-public",
            "ssh-public-key",
        )?;
        for &entry in self.entries.as_ref()? {
            observe(&mut graph, entry)?;
        }
        graph.finish()
    }

    pub fn inventory(&self) -> Option<Inventory<'_>> {
        let count = self.key_count()?;
        let certificates = self.certificates.is_some();
        Some(Inventory {
            input_kind: self.input_kind,
            distinct_public_keys: if certificates { 0 } else { count },
            distinct_certificates: certificates.then_some(count),
            entries: self.inventory_entries()?,
            recorded_capture: self
                .recorded_sources
                .as_ref()
                .map(|sources| &sources.capture),
            recorded_sources: self.recorded_pair().map(|pair| &pair.sources),
        })
    }

    fn inventory_entries(&self) -> Option<Vec<InventoryEntry>> {
        let mut entries = Vec::new();
        let mut hosts = self.host_observations();
        let mut positions = self.source_positions();
        if let Some(inventory) = &self.certificates {
            for (index, &entry) in inventory.entries.iter().enumerate() {
                let group = *inventory.groups.get(usize::from(entry))?;
                entries.push(InventoryEntry {
                    occurrence: format!("entry.{index:02}"),
                    asset: format!("certificate.{entry:02}"),
                    algorithm: group.algorithm,
                    options_present: false,
                    capture: None,
                    host_role: None,
                    hashed_host: None,
                    certificate: Some(group.into()),
                    recorded_position: positions.next().map(|(_, position)| position),
                });
            }
            return Some(entries);
        }
        let mut record = |entry: KeyObservation, capture| {
            let host = hosts.next();
            entries.push(InventoryEntry {
                occurrence: format!("entry.{:02}", entries.len()),
                asset: format!("key.{:02}", entry.key),
                algorithm: entry.algorithm,
                options_present: entry.options_present,
                capture,
                host_role: host.map(|HostEvidence(role, _)| role),
                hashed_host: host.map(|HostEvidence(_, hashed)| hashed),
                certificate: None,
                recorded_position: positions.next().map(|(_, position)| position),
            });
        };
        if let Some(captures) = &self.captures {
            for capture in [Capture::Earlier, Capture::Later] {
                for entry in captures.observations(capture) {
                    record(entry, Some(capture));
                }
            }
        } else {
            for &entry in self.entries.as_ref()? {
                record(entry, None);
            }
        }
        Some(entries)
    }

    pub fn comparison(&self) -> Option<Comparison> {
        let captures = self.captures.as_ref()?;
        let mut presence = vec![[false; 2]; self.key_count()?];
        for (capture, entries) in [&captures.earlier, &captures.later].into_iter().enumerate() {
            for &(key, _) in entries {
                presence[usize::from(key)][capture] = true;
            }
        }
        let mut result = Comparison {
            earlier_observed_at: captures.earlier_observed_at.clone(),
            later_observed_at: captures.later_observed_at.clone(),
            compared_at: self.observed_at.clone(),
            both: Vec::new(),
            earlier_only: Vec::new(),
            later_only: Vec::new(),
            recorded: None,
        };
        if let Some(pair) = self.recorded_pair() {
            result.recorded = Some(RecordedComparisonEvidence {
                sources: pair.sources.clone(),
                entries: self.inventory_entries()?,
            });
        }
        for (key, in_capture) in presence.into_iter().enumerate() {
            let group = match in_capture {
                [true, true] => &mut result.both,
                [true, false] => &mut result.earlier_only,
                [false, true] => &mut result.later_only,
                [false, false] => return None,
            };
            group.push(format!("key.{key:02}"));
        }
        Some(result)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<SshRunSummary> {
        let report = Self::decode_stored(bytes)?;
        let count = report.key_count()?;
        let certificates = report.certificates.is_some();
        let entries = match (&report.certificates, &report.entries, &report.captures) {
            (Some(certificates), None, None) => certificates.entries.len(),
            (None, Some(entries), None) => entries.len(),
            (None, None, Some(pair)) => pair.earlier.len() + pair.later.len(),
            _ => return None,
        };
        Some(SshRunSummary {
            run: run.as_str().into(),
            distinct_public_keys: if certificates { 0 } else { count },
            distinct_certificates: certificates.then_some(count),
            observed_at: report.observed_at,
            snapshot_version: report.schema_version,
            input_kind: report.input_kind,
            entries,
        })
    }
}

#[derive(Serialize)]
pub struct InventoryEntry {
    pub occurrence: String,
    pub asset: String,
    pub algorithm: Algorithm,
    pub options_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture: Option<Capture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_role: Option<HostRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashed_host: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_position: Option<SshPosition>,
}

#[derive(Serialize)]
pub struct Inventory<'a> {
    input_kind: InputKind,
    distinct_public_keys: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    distinct_certificates: Option<usize>,
    pub entries: Vec<InventoryEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recorded_capture: Option<&'a RecordedCapture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recorded_sources: Option<&'a [RecordedSshSources; 2]>,
}

#[derive(Serialize)]
pub struct Comparison {
    pub earlier_observed_at: String,
    pub later_observed_at: String,
    pub compared_at: String,
    pub both: Vec<String>,
    pub earlier_only: Vec<String>,
    pub later_only: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recorded: Option<RecordedComparisonEvidence>,
}

#[derive(Serialize)]
struct RecordedComparisonEvidence {
    sources: [RecordedSshSources; 2],
    entries: Vec<InventoryEntry>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshRunSummary {
    pub run: String,
    pub observed_at: String,
    pub snapshot_version: u8,
    pub input_kind: InputKind,
    pub entries: usize,
    pub distinct_public_keys: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct_certificates: Option<usize>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshPage {
    pub schema_version: u8,
    pub runs: Vec<SshRunSummary>,
    pub next_after: Option<String>,
}

impl SshPage {
    pub fn from_window(mut runs: Vec<SshRunSummary>) -> Option<Self> {
        if runs.len() > SSH_PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > SSH_PAGE_SIZE {
            runs.truncate(SSH_PAGE_SIZE);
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

pub trait SshStore {
    type Error;

    fn put_ssh(&mut self, run: &RunId, snapshot: &SshSnapshot) -> Result<(), Self::Error>;
    fn read_ssh(&mut self, run: &RunId) -> Result<Option<SshSnapshot>, Self::Error>;
    fn list_ssh(&mut self, after: Option<&RunId>) -> Result<SshPage, Self::Error>;
}
