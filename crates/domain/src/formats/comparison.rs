//! Redacted observations from two complete samples paired by the caller.
use super::{
    content_observations, credential_coverage::Status, decode_present, supported_rule_version,
    CredentialPatterns, CredentialValueKinds, Format, FormatEvidence, FormatSnapshot,
    SampleEvidence, SopsProviders, FIELD_VALUE_RULE_VERSION, FORMAT_PAGE_SIZE, MAX_SAMPLES,
    MAX_SNAPSHOT_BYTES,
};
use crate::{
    graph::timestamp,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 1024;
pub const MAX_PAIR_INPUT_BYTES: usize = 2 * (MAX_SNAPSHOT_BYTES + 2);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RulePolicy {
    RequireSame,
    AllowDifferent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum Rules {
    Shared {
        rule_version: u32,
    },
    Different {
        earlier_rule_version: u32,
        later_rule_version: u32,
    },
}

impl Rules {
    fn versions(self) -> [u32; 2] {
        match self {
            Self::Shared { rule_version } => [rule_version; 2],
            Self::Different {
                earlier_rule_version,
                later_rule_version,
            } => [earlier_rule_version, later_rule_version],
        }
    }

    fn schema_version(self) -> u8 {
        match self {
            Self::Shared { .. } => 1,
            Self::Different { .. } => 2,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    observed_at: String,
    position: u8,
    format: Format,
    potential_credential_field: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    credential_value_kinds: Option<CredentialValueKinds>,
    #[serde(default, skip_serializing_if = "CredentialPatterns::is_empty")]
    credential_patterns: CredentialPatterns,
    #[serde(default, skip_serializing_if = "SopsProviders::is_empty")]
    sops_providers: SopsProviders,
}

impl Capture {
    fn from_evidence(sample: &SampleEvidence) -> Option<Self> {
        if sample.prefix_only || !sample.valid() {
            return None;
        }
        let FormatEvidence::Detected(format) = FormatEvidence::from_label(sample.observations[0])?
        else {
            return None;
        };
        let mut kinds = CredentialValueKinds::default();
        let mut patterns = CredentialPatterns::default();
        let mut providers = SopsProviders::default();
        let mut potential_credential_field = false;
        for label in &sample.observations[1..] {
            match FormatEvidence::from_label(label)? {
                FormatEvidence::PotentialCredentialField => potential_credential_field = true,
                FormatEvidence::CredentialValue(kind) => kinds |= kind.into(),
                FormatEvidence::CredentialPattern(pattern) => patterns.insert(pattern),
                FormatEvidence::SopsProvider(provider) => providers.insert(provider),
                _ => return None,
            }
        }
        Some(Self {
            observed_at: sample.observed_at.clone(),
            position: sample.position,
            format,
            potential_credential_field,
            credential_value_kinds: (sample.rule_version >= FIELD_VALUE_RULE_VERSION)
                .then_some(kinds),
            credential_patterns: patterns,
            sops_providers: providers,
        })
    }

    fn from_snapshot(snapshot: &FormatSnapshot, position: u8) -> Option<Self> {
        let index = usize::from(position);
        if !snapshot.valid() || index >= snapshot.samples.len() || snapshot.is_prefix(index) {
            return None;
        }
        let sample = snapshot.samples[index];
        let credential_value_kinds = snapshot
            .credential_value_kinds
            .as_ref()
            .map(|kinds| kinds.as_slice()[index]);
        Some(Self {
            observed_at: snapshot.observed_at.clone(),
            position,
            format: sample.format(),
            potential_credential_field: sample.hint(credential_value_kinds.unwrap_or_default()),
            credential_value_kinds,
            credential_patterns: snapshot
                .credential_patterns
                .as_ref()
                .map_or_else(Default::default, |patterns| patterns.0[index]),
            sops_providers: snapshot.sops_providers_at(index),
        })
    }

    fn valid(&self, version: u32) -> bool {
        usize::from(self.position) < MAX_SAMPLES
            && self
                .format
                .valid_whole_sample(version, self.potential_credential_field)
            && match self.credential_value_kinds {
                None => version < FIELD_VALUE_RULE_VERSION,
                Some(kinds) => {
                    version >= FIELD_VALUE_RULE_VERSION
                        && kinds.matches_sample(
                            self.format,
                            self.potential_credential_field,
                            version,
                        )
                }
            }
            && self.credential_patterns.valid_for(
                version,
                self.format,
                false,
                self.credential_value_kinds.unwrap_or_default(),
            )
            && self.sops_providers.valid_for(version, self.format, false)
    }

    fn observations(&self) -> impl Iterator<Item = FormatEvidence> {
        content_observations(
            self.format,
            self.potential_credential_field,
            self.credential_value_kinds.unwrap_or_default(),
            self.credential_patterns,
            self.sops_providers,
        )
    }

    pub fn observed_at(&self) -> &str {
        &self.observed_at
    }

    pub fn position(&self) -> u8 {
        self.position
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ComparisonSnapshot {
    schema_version: u8,
    #[serde(flatten)]
    rules: Rules,
    earlier: Capture,
    later: Capture,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireComparison {
    schema_version: u8,
    #[serde(default, deserialize_with = "decode_present")]
    rule_version: Option<u32>,
    #[serde(default, deserialize_with = "decode_present")]
    earlier_rule_version: Option<u32>,
    #[serde(default, deserialize_with = "decode_present")]
    later_rule_version: Option<u32>,
    #[serde(deserialize_with = "wire::record")]
    earlier: Capture,
    #[serde(deserialize_with = "wire::record")]
    later: Capture,
}

#[derive(Serialize)]
pub struct Changes<'a> {
    pub rule_version: u32,
    pub earlier: &'a Capture,
    pub later: &'a Capture,
    pub observed_earlier_only: Vec<&'static str>,
    pub observed_later_only: Vec<&'static str>,
    pub observed_in_both: Vec<&'static str>,
    pub credential_evidence_changes: Vec<CredentialEvidenceChange>,
    pub incomplete_source_coverage: bool,
    pub pairing: &'static str,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CredentialEvidenceChange {
    pub label: &'static str,
    pub earlier: Status,
    pub later: Status,
}

#[derive(Serialize)]
pub struct RecordedObservations<'a> {
    pub earlier_rule_version: u32,
    pub later_rule_version: u32,
    pub earlier: &'a Capture,
    pub later: &'a Capture,
    pub recorded_earlier: Vec<&'static str>,
    pub recorded_later: Vec<&'static str>,
    pub comparability: &'static str,
    pub incomplete_source_coverage: bool,
    pub pairing: &'static str,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum View<'a> {
    Comparable(Changes<'a>),
    RecordedOnly(RecordedObservations<'a>),
}

impl Changes<'_> {
    fn record_unilateral(&mut self, evidence: FormatEvidence, observed_earlier: bool) {
        let label = evidence.label();
        if observed_earlier {
            self.observed_earlier_only.push(label);
        } else {
            self.observed_later_only.push(label);
        }
        if evidence.is_credential_observation() {
            self.credential_evidence_changes
                .push(CredentialEvidenceChange {
                    label,
                    earlier: Status::assess(
                        evidence,
                        self.rule_version,
                        self.earlier.format,
                        false,
                        |label| {
                            self.earlier
                                .observations()
                                .any(|recorded| recorded == label)
                        },
                    ),
                    later: Status::assess(
                        evidence,
                        self.rule_version,
                        self.later.format,
                        false,
                        |label| self.later.observations().any(|recorded| recorded == label),
                    ),
                });
        }
    }
}

impl ComparisonSnapshot {
    pub fn from_snapshots(
        earlier: &FormatSnapshot,
        later: &FormatSnapshot,
        positions: [u8; 2],
    ) -> Option<Self> {
        Self::from_snapshots_with_policy(earlier, later, positions, RulePolicy::RequireSame)
    }

    pub(super) fn from_snapshots_with_policy(
        earlier: &FormatSnapshot,
        later: &FormatSnapshot,
        positions: [u8; 2],
        policy: RulePolicy,
    ) -> Option<Self> {
        Self::from_captures(
            Capture::from_snapshot(earlier, positions[0])?,
            Capture::from_snapshot(later, positions[1])?,
            [earlier.rule_version, later.rule_version],
            policy,
        )
    }

    pub(crate) fn from_evidence(earlier: &SampleEvidence, later: &SampleEvidence) -> Option<Self> {
        Self::from_captures(
            Capture::from_evidence(earlier)?,
            Capture::from_evidence(later)?,
            [earlier.rule_version, later.rule_version],
            RulePolicy::AllowDifferent,
        )
    }

    fn from_captures(
        earlier: Capture,
        later: Capture,
        [earlier_rule, later_rule]: [u32; 2],
        policy: RulePolicy,
    ) -> Option<Self> {
        let rules = if earlier_rule == later_rule {
            Rules::Shared {
                rule_version: earlier_rule,
            }
        } else if policy == RulePolicy::AllowDifferent {
            Rules::Different {
                earlier_rule_version: earlier_rule,
                later_rule_version: later_rule,
            }
        } else {
            return None;
        };
        let pair = Self {
            schema_version: rules.schema_version(),
            rules,
            earlier,
            later,
        };
        pair.valid().then_some(pair)
    }

    /// Two compact reports, one per line as emitted by `get-format`.
    pub fn from_report_lines(bytes: &[u8], positions: [u8; 2]) -> Option<Self> {
        Self::from_report_lines_with_policy(bytes, positions, RulePolicy::RequireSame)
    }

    pub fn from_report_lines_with_policy(
        bytes: &[u8],
        positions: [u8; 2],
        policy: RulePolicy,
    ) -> Option<Self> {
        if bytes.len() > MAX_PAIR_INPUT_BYTES {
            return None;
        }
        let bytes = bytes.strip_suffix(b"\n")?;
        let (earlier, later) = bytes.split_at(bytes.iter().position(|byte| *byte == b'\n')?);
        let later = &later[1..];
        if later.contains(&b'\n') {
            return None;
        }
        Self::from_snapshots_with_policy(
            &FormatSnapshot::decode(earlier.strip_suffix(b"\r").unwrap_or(earlier))?,
            &FormatSnapshot::decode(later.strip_suffix(b"\r").unwrap_or(later))?,
            positions,
            policy,
        )
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(wire): Object<WireComparison> = serde_json::from_slice(bytes).ok()?;
        let rules = match (
            wire.schema_version,
            wire.rule_version,
            wire.earlier_rule_version,
            wire.later_rule_version,
        ) {
            (1, Some(rule_version), None, None) => Rules::Shared { rule_version },
            (2, None, Some(earlier_rule_version), Some(later_rule_version))
                if earlier_rule_version != later_rule_version =>
            {
                Rules::Different {
                    earlier_rule_version,
                    later_rule_version,
                }
            }
            _ => return None,
        };
        let pair = Self {
            schema_version: wire.schema_version,
            rules,
            earlier: wire.earlier,
            later: wire.later,
        };
        pair.valid().then_some(pair)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let pair = Self::decode(bytes)?;
        (pair.encode()? == bytes).then_some(pair)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let pair = Self::decode_stored(bytes)?;
        let [earlier, later] = pair.rules.versions();
        let comparable = earlier == later;
        let (earlier_only, later_only) = match pair.changes() {
            Some(changes) => (
                Some(changes.observed_earlier_only.len()),
                Some(changes.observed_later_only.len()),
            ),
            None => (None, None),
        };
        Some(Summary {
            run: run.as_str().to_owned(),
            rule_version: comparable.then_some(earlier),
            earlier_rule_version: (!comparable).then_some(earlier),
            later_rule_version: (!comparable).then_some(later),
            earlier_at: pair.earlier.observed_at,
            later_at: pair.later.observed_at,
            earlier_position: pair.earlier.position,
            later_position: pair.later.position,
            earlier_only,
            later_only,
        })
    }

    fn valid(&self) -> bool {
        let [earlier, later] = self.rules.versions();
        self.schema_version == self.rules.schema_version()
            && supported_rule_version(earlier)
            && supported_rule_version(later)
            && self.earlier.valid(earlier)
            && self.later.valid(later)
            && timestamp(&self.earlier.observed_at)
                .ok()
                .zip(timestamp(&self.later.observed_at).ok())
                .is_some_and(|(earlier, later)| earlier < later)
    }

    pub fn schema_version(&self) -> u8 {
        self.schema_version
    }

    pub fn positions(&self) -> [u8; 2] {
        [self.earlier.position(), self.later.position()]
    }

    pub fn view(&self) -> View<'_> {
        self.view_paired_by("caller_selected")
    }

    pub(crate) fn view_paired_by(&self, pairing: &'static str) -> View<'_> {
        match self.rules {
            Rules::Shared { rule_version } => View::Comparable(self.compare(rule_version, pairing)),
            Rules::Different {
                earlier_rule_version,
                later_rule_version,
            } => View::RecordedOnly(RecordedObservations {
                earlier_rule_version,
                later_rule_version,
                earlier: &self.earlier,
                later: &self.later,
                recorded_earlier: self
                    .earlier
                    .observations()
                    .map(FormatEvidence::label)
                    .collect(),
                recorded_later: self
                    .later
                    .observations()
                    .map(FormatEvidence::label)
                    .collect(),
                comparability: "different_detector_rules",
                incomplete_source_coverage: true,
                pairing,
            }),
        }
    }

    pub fn changes(&self) -> Option<Changes<'_>> {
        let Rules::Shared { rule_version } = self.rules else {
            return None;
        };
        Some(self.compare(rule_version, "caller_selected"))
    }

    fn compare(&self, rule_version: u32, pairing: &'static str) -> Changes<'_> {
        let mut changes = Changes {
            rule_version,
            earlier: &self.earlier,
            later: &self.later,
            observed_earlier_only: Vec::new(),
            observed_later_only: Vec::new(),
            observed_in_both: Vec::new(),
            credential_evidence_changes: Vec::new(),
            incomplete_source_coverage: true,
            pairing,
        };
        for observation in self.earlier.observations() {
            if self.later.observations().any(|other| other == observation) {
                changes.observed_in_both.push(observation.label());
            } else {
                changes.record_unilateral(observation, true);
            }
        }
        for observation in self.later.observations() {
            if !self
                .earlier
                .observations()
                .any(|other| other == observation)
            {
                changes.record_unilateral(observation, false);
            }
        }
        changes
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    pub rule_version: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    pub earlier_rule_version: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    pub later_rule_version: Option<u32>,
    pub earlier_at: String,
    pub later_at: String,
    pub earlier_position: u8,
    pub later_position: u8,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    pub earlier_only: Option<usize>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "decode_present"
    )]
    pub later_only: Option<usize>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub runs: Vec<Summary>,
    pub next_after: Option<String>,
}

impl Page {
    pub fn from_window(mut runs: Vec<Summary>) -> Option<Self> {
        if runs.len() > FORMAT_PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > FORMAT_PAGE_SIZE {
            runs.truncate(FORMAT_PAGE_SIZE);
            Some(runs.last()?.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: if runs.iter().any(|run| run.rule_version.is_none()) {
                2
            } else {
                1
            },
            runs,
            next_after,
        })
    }
}

/// Immutable caller-selected evidence pairs in their own synthetic collection.
pub trait Store {
    type Error;

    fn put_format_comparison(
        &mut self,
        run: &RunId,
        pair: &ComparisonSnapshot,
    ) -> Result<(), Self::Error>;
    fn read_format_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<ComparisonSnapshot>, Self::Error>;
    fn list_format_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
