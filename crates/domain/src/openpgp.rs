//! Closed, redacted public OpenPGP and GnuPG Keybox observations.
mod comparison;
pub mod gnupg;
mod recorded;
pub mod workloads;

use crate::{
    graph::{timestamp, ValidatedGraph},
    public_keys::PublicKeyGraph,
    wire::{record, records, Object},
    RunId,
};
use comparison::Comparison;
pub use comparison::{ComparisonView, PairedInventory};
pub use recorded::{
    recorded_sizes_fit, RecordedOpenPgpFile, RecordedOpenPgpInventory, RecordedOpenPgpPair,
    MAX_RECORDED_FILES,
};
use recorded::{RecordedCapture, RecordedComparison};
use serde::{Deserialize, Deserializer, Serialize};

pub const MAX_KEYS: usize = 64;
pub const MAX_PACKETS: usize = 256;
pub const MAX_BLOBS: usize = 256;
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024;
pub const OPENPGP_PAGE_SIZE: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Binary,
    Armor,
    Keybox,
}

impl Encoding {
    pub fn label(self) -> &'static str {
        match self {
            Self::Binary => "Binary",
            Self::Armor => "ASCII armor",
            Self::Keybox => "Keybox",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Primary,
    Subkey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    Rsa,
    Ecdsa,
    Ecdh,
    LegacyEd25519,
    X25519,
    X448,
    Ed25519,
    Ed448,
}

impl Algorithm {
    fn supports(self, version: u8, role: Role) -> bool {
        match self {
            Self::Rsa | Self::Ecdsa => matches!(version, 4 | 6),
            Self::Ecdh => version == 4 && role == Role::Subkey,
            Self::LegacyEd25519 => version == 4,
            Self::X25519 | Self::X448 => version == 6 && role == Role::Subkey,
            Self::Ed25519 | Self::Ed448 => version == 6,
        }
    }
}

fn present_number<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    u8::deserialize(d).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PacketObservation {
    pub key: u8,
    #[serde(
        default,
        deserialize_with = "present_number",
        skip_serializing_if = "Option::is_none"
    )]
    pub blob: Option<u8>,
    pub packet: u8,
    pub role: Role,
    pub version: u8,
    pub algorithm: Algorithm,
    pub created_unix_seconds: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyboxCoverage {
    pub openpgp_blobs: u16,
    pub skipped_deleted_blobs: u16,
    pub skipped_x509_blobs: u16,
}

fn present_coverage<'de, D: Deserializer<'de>>(d: D) -> Result<Option<KeyboxCoverage>, D::Error> {
    record(d).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BindingObservation {
    /// Positions in entries, local to the same report.
    pub primary: u8,
    pub subkey: u8,
    pub signature_packet: u8,
    pub created_unix_seconds: u32,
    pub back_signature: bool,
}

fn present_bindings<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<BindingObservation>>, D::Error> {
    records(d).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SingleSnapshot {
    schema_version: u8,
    observed_at: String,
    encoding: Encoding,
    #[serde(deserialize_with = "records")]
    entries: Vec<PacketObservation>,
    #[serde(
        default,
        deserialize_with = "present_coverage",
        skip_serializing_if = "Option::is_none"
    )]
    keybox_coverage: Option<KeyboxCoverage>,
    #[serde(
        default,
        deserialize_with = "present_bindings",
        skip_serializing_if = "Option::is_none"
    )]
    verified_bindings: Option<Vec<BindingObservation>>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
enum Payload {
    Single(SingleSnapshot),
    Paired(Comparison),
    Recorded(RecordedCapture),
    RecordedPair(RecordedComparison),
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct OpenPgpSnapshot(Payload);

impl SingleSnapshot {
    fn new(
        observed_at: &str,
        encoding: Encoding,
        entries: Vec<PacketObservation>,
        keybox_coverage: Option<KeyboxCoverage>,
    ) -> Option<Self> {
        let report = Self {
            schema_version: 1,
            observed_at: observed_at.into(),
            encoding,
            entries,
            keybox_coverage,
            verified_bindings: None,
        };
        report.key_count()?;
        Some(report)
    }

    fn with_bindings(mut self, bindings: Vec<BindingObservation>) -> Option<Self> {
        self.schema_version = if bindings.is_empty() { 1 } else { 2 };
        self.verified_bindings = (!bindings.is_empty()).then_some(bindings);
        self.key_count()?;
        Some(self)
    }

    fn bindings(&self) -> &[BindingObservation] {
        self.verified_bindings.as_deref().unwrap_or_default()
    }

    fn check_bindings(&self, observed: i64, packets: &mut [usize; MAX_BLOBS]) -> Option<()> {
        match (self.schema_version, &self.verified_bindings) {
            (1, None) => return Some(()),
            (2, Some(bindings)) if (1..MAX_KEYS).contains(&bindings.len()) => {}
            _ => return None,
        }
        let mut previous = None;
        for binding in self.bindings() {
            let position = usize::from(binding.subkey);
            let primary = usize::from(binding.primary);
            let signer = self.entries.get(primary)?;
            let subkey = self.entries.get(position)?;
            if previous.is_some_and(|last| last >= position)
                || primary >= position
                || signer.blob != subkey.blob
                || signer.role != Role::Primary
                || subkey.role != Role::Subkey
                || signer.key == subkey.key
                || signer.version != subkey.version
                || !matches!(
                    signer.algorithm,
                    Algorithm::Rsa
                        | Algorithm::Ecdsa
                        | Algorithm::LegacyEd25519
                        | Algorithm::Ed25519
                )
                || self.entries[primary + 1..position]
                    .iter()
                    .any(|entry| entry.role == Role::Primary)
                || binding.signature_packet <= subkey.packet
                || self.entries.get(position + 1).is_some_and(|next| {
                    next.blob == subkey.blob && next.packet <= binding.signature_packet
                })
                || i64::from(binding.created_unix_seconds) > observed
                || binding.created_unix_seconds
                    < signer.created_unix_seconds.max(subkey.created_unix_seconds)
            {
                return None;
            }
            match (subkey.algorithm, binding.back_signature) {
                (Algorithm::Rsa, _)
                | (Algorithm::Ecdh | Algorithm::X25519 | Algorithm::X448, false)
                | (Algorithm::Ecdsa | Algorithm::LegacyEd25519 | Algorithm::Ed25519, true) => {}
                _ => return None,
            }
            previous = Some(position);
            let end = &mut packets[usize::from(subkey.blob.unwrap_or(0))];
            *end = (*end).max(usize::from(binding.signature_packet) + 1);
        }
        Some(())
    }

    fn key_count(&self) -> Option<usize> {
        let observed = timestamp(&self.observed_at).ok()?.timestamp();
        if self.entries.len() > MAX_KEYS {
            return None;
        }
        let expected_blocks = match (self.encoding, self.keybox_coverage) {
            (Encoding::Keybox, Some(coverage)) => Some((
                usize::from(coverage.openpgp_blobs),
                usize::from(coverage.openpgp_blobs)
                    + usize::from(coverage.skipped_deleted_blobs)
                    + usize::from(coverage.skipped_x509_blobs),
            )),
            (Encoding::Binary | Encoding::Armor, None) if !self.entries.is_empty() => None,
            _ => return None,
        };
        if expected_blocks.is_some_and(|(_, blobs)| blobs > MAX_BLOBS) {
            return None;
        }
        let mut keys = Vec::new();
        let mut previous: Option<(Option<u8>, u8)> = None;
        let mut blocks = 0;
        let mut packets = [0; MAX_BLOBS];
        for entry in &self.entries {
            let position = (entry.blob, entry.packet);
            if previous.is_some_and(|prior| prior >= position)
                || !entry.algorithm.supports(entry.version, entry.role)
            {
                return None;
            }
            match (entry.blob, expected_blocks) {
                (Some(blob), Some((_, total))) if usize::from(blob) < total => {}
                (None, None) => {}
                _ => return None,
            }
            if previous.is_none_or(|(blob, _)| blob != entry.blob) {
                if entry.packet != 0 || entry.role != Role::Primary {
                    return None;
                }
                blocks += 1;
            } else if entry.blob.is_some() && entry.role != Role::Subkey {
                return None;
            }
            packets[usize::from(entry.blob.unwrap_or(0))] = usize::from(entry.packet) + 1;
            previous = Some(position);
            let metadata = (entry.version, entry.algorithm, entry.created_unix_seconds);
            let key = usize::from(entry.key);
            if key == keys.len() {
                keys.push(metadata);
            } else if keys.get(key) != Some(&metadata) {
                return None;
            }
        }
        self.check_bindings(observed, &mut packets)?;
        if packets.iter().sum::<usize>() > MAX_PACKETS
            || expected_blocks.is_some_and(|(active, _)| active != blocks)
        {
            return None;
        }
        Some(keys.len())
    }

    fn graph(&self) -> Option<ValidatedGraph> {
        self.key_count()?;
        let (source, run) = match self.encoding {
            Encoding::Keybox => ("source.openpgp-keybox", "run.openpgp-keybox"),
            _ => ("source.openpgp", "run.openpgp"),
        };
        let mut graph = PublicKeyGraph::new(&self.observed_at, source, run, "openpgp-public-key")?;
        self.append_capture(&mut graph, 0, None, |key| key)?;
        graph.finish()
    }

    fn append_capture(
        &self,
        graph: &mut PublicKeyGraph<'_>,
        offset: usize,
        source: Option<(i64, u32)>,
        key_id: impl Fn(u8) -> u8,
    ) -> Option<()> {
        for entry in &self.entries {
            let rule = match (entry.blob, entry.role) {
                (Some(_), Role::Primary) => "openpgp.keybox.v1.primary",
                (Some(_), Role::Subkey) => "openpgp.keybox.v1.subkey",
                (None, Role::Primary) => "openpgp.public.v1.primary",
                (None, Role::Subkey) => "openpgp.public.v1.subkey",
            };
            let locator = match (source, entry.blob) {
                (Some((capture, ordinal)), Some(blob)) => Some(format!(
                    "capture.{capture}.occ.{ordinal:05}.blob.{blob:02}.packet.{:02}",
                    entry.packet
                )),
                (Some((capture, ordinal)), None) => Some(format!(
                    "capture.{capture}.occ.{ordinal:05}.packet.{:02}",
                    entry.packet
                )),
                (None, Some(blob)) => Some(format!("blob.{blob:02}.packet.{:02}", entry.packet)),
                (None, None) => None,
            };
            graph.observe(key_id(entry.key), rule, locator)?;
        }
        for binding in self.bindings() {
            let signer = self.entries[usize::from(binding.primary)];
            let subkey = self.entries[usize::from(binding.subkey)];
            let rule = if binding.back_signature {
                "openpgp.binding.v1.cross-signature"
            } else {
                "openpgp.binding.v1.signature"
            };
            graph.signed_by(
                key_id(subkey.key),
                key_id(signer.key),
                u8::try_from(offset + usize::from(binding.subkey)).ok()?,
                rule,
            );
        }
        Some(())
    }

    fn inventory(
        &self,
        distinct_public_keys: usize,
        offset: usize,
        key_id: impl Fn(u8) -> u8,
    ) -> Inventory {
        let entries = self
            .entries
            .iter()
            .enumerate()
            .map(|(index, entry)| InventoryEntry {
                occurrence: format!("entry.{:02}", offset + index),
                asset: format!("key.{:02}", key_id(entry.key)),
                blob: entry.blob,
                packet: entry.packet,
                role: entry.role,
                version: entry.version,
                algorithm: entry.algorithm,
                created_unix_seconds: entry.created_unix_seconds,
            })
            .collect();
        Inventory {
            encoding: self.encoding,
            distinct_public_keys,
            entries,
            keybox_coverage: self.keybox_coverage,
            verified_bindings: self.verified_bindings.clone(),
        }
    }
}

impl OpenPgpSnapshot {
    pub fn new(
        observed_at: &str,
        encoding: Encoding,
        entries: Vec<PacketObservation>,
        keybox_coverage: Option<KeyboxCoverage>,
    ) -> Option<Self> {
        SingleSnapshot::new(observed_at, encoding, entries, keybox_coverage)
            .map(|report| Self(Payload::Single(report)))
    }

    pub fn with_bindings(self, bindings: Vec<BindingObservation>) -> Option<Self> {
        let Payload::Single(report) = self.0 else {
            return None;
        };
        report
            .with_bindings(bindings)
            .map(|report| Self(Payload::Single(report)))
    }

    /// Matches pair a local key group from each input, in earlier key order.
    pub fn between(
        earlier: Self,
        later: Self,
        compared_at: &str,
        matches: Vec<[u8; 2]>,
    ) -> Option<Self> {
        let (Payload::Single(earlier), Payload::Single(later)) = (earlier.0, later.0) else {
            return None;
        };
        Comparison::new(earlier, later, compared_at, matches)
            .map(|pair| Self(Payload::Paired(pair)))
    }

    /// Binding positions for a single capture. For pairs use `paired_bindings`.
    pub fn bindings(&self) -> &[BindingObservation] {
        match &self.0 {
            Payload::Single(report) => report.bindings(),
            Payload::Paired(_) | Payload::Recorded(_) | Payload::RecordedPair(_) => &[],
        }
    }

    pub fn paired_bindings(&self) -> Option<[&[BindingObservation]; 2]> {
        let Payload::Paired(pair) = &self.0 else {
            return None;
        };
        Some([pair.earlier.bindings(), pair.later.bindings()])
    }

    fn key_count(&self) -> Option<usize> {
        match &self.0 {
            Payload::Single(report) => report.key_count(),
            Payload::Paired(pair) => pair.key_count(),
            Payload::Recorded(report) => report.key_count(),
            Payload::RecordedPair(pair) => pair.key_count(),
        }
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.key_count()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_SNAPSHOT_BYTES).then_some(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return None;
        }
        let Object(report) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        report.key_count()?;
        Some(report)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let report = Self::decode(bytes)?;
        (report.encode()? == bytes).then_some(report)
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        match &self.0 {
            Payload::Single(report) => report.graph(),
            Payload::Paired(pair) => pair.graph(),
            Payload::Recorded(report) => report.graph(),
            Payload::RecordedPair(pair) => pair.graph(),
        }
    }

    pub fn inventory(&self) -> Option<Inventory> {
        let Payload::Single(report) = &self.0 else {
            return None;
        };
        Some(report.inventory(report.key_count()?, 0, |key| key))
    }

    pub fn paired_inventory(&self) -> Option<PairedInventory> {
        let Payload::Paired(pair) = &self.0 else {
            return None;
        };
        pair.inventory()
    }

    pub fn comparison(&self) -> Option<ComparisonView> {
        match &self.0 {
            Payload::Paired(pair) => pair.view(),
            Payload::RecordedPair(pair) => pair.view(),
            _ => None,
        }
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<OpenPgpRunSummary> {
        match Self::decode_stored(bytes)?.0 {
            Payload::Single(report) => Some(OpenPgpRunSummary {
                run: run.as_str().to_owned(),
                distinct_public_keys: report.key_count()?,
                snapshot_version: report.schema_version,
                observed_at: report.observed_at,
                encoding: report.encoding,
                entries: report.entries.len(),
                keybox_coverage: report.keybox_coverage,
                verified_bindings: report.verified_bindings.map(|bindings| bindings.len()),
                later_encoding: None,
                recorded_files: None,
                later_recorded_files: None,
            }),
            Payload::Paired(pair) => pair.stored_summary(run),
            Payload::Recorded(report) => report.stored_summary(run),
            Payload::RecordedPair(pair) => pair.stored_summary(run),
        }
    }
}

#[derive(Serialize)]
pub struct InventoryEntry {
    pub occurrence: String,
    pub asset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob: Option<u8>,
    pub packet: u8,
    pub role: Role,
    version: u8,
    algorithm: Algorithm,
    created_unix_seconds: u32,
}

#[derive(Serialize)]
pub struct Inventory {
    pub encoding: Encoding,
    distinct_public_keys: usize,
    pub entries: Vec<InventoryEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keybox_coverage: Option<KeyboxCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_bindings: Option<Vec<BindingObservation>>,
}

impl Inventory {
    pub fn keybox_coverage(&self) -> Option<KeyboxCoverage> {
        self.keybox_coverage
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenPgpRunSummary {
    pub run: String,
    pub observed_at: String,
    pub snapshot_version: u8,
    pub encoding: Encoding,
    pub entries: usize,
    pub distinct_public_keys: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keybox_coverage: Option<KeyboxCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_bindings: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub later_encoding: Option<Encoding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub later_recorded_files: Option<usize>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenPgpPage {
    pub schema_version: u8,
    pub runs: Vec<OpenPgpRunSummary>,
    pub next_after: Option<String>,
}

impl OpenPgpPage {
    pub fn from_window(mut runs: Vec<OpenPgpRunSummary>) -> Option<Self> {
        if runs.len() > OPENPGP_PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > OPENPGP_PAGE_SIZE {
            runs.truncate(OPENPGP_PAGE_SIZE);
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

/// Stores only report-local labels, positions and public-key metadata.
pub trait OpenPgpStore {
    type Error;

    fn put_openpgp(&mut self, run: &RunId, snapshot: &OpenPgpSnapshot) -> Result<(), Self::Error>;
    fn read_openpgp(&mut self, run: &RunId) -> Result<Option<OpenPgpSnapshot>, Self::Error>;
    fn list_openpgp(&mut self, after: Option<&RunId>) -> Result<OpenPgpPage, Self::Error>;
}
