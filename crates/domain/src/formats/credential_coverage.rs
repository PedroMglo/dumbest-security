//! Applicability of one credential observation rule to a validated format report.

use super::{
    sample_id, CredentialValueKind, Format, FormatEvidence, FormatSnapshot, FormatTreeCoverage,
    FormatTreeSkips, FormatTreeWindow, SampleEvidence, ENCRYPTED_CONTENT_COVERAGE_RULE_VERSION,
    XML_CONNECTION_STRING_RULE_VERSION,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnassessedReason {
    RuleVersion,
    PrefixOnly,
    Opaque,
    Malformed,
    DocumentLimit,
    UnsupportedFormat,
    EncryptedContent,
    AwaitingObservation,
    AboveReadLimit,
    FileVersionUnavailable,
    UnclassifiedValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Status {
    Observed,
    NoMatch,
    Unassessed { reason: UnassessedReason },
}

impl Status {
    pub(super) fn assess(
        evidence: FormatEvidence,
        version: u32,
        format: Format,
        prefix_only: bool,
        recorded: impl Fn(FormatEvidence) -> bool,
    ) -> Self {
        if recorded(evidence) {
            Self::Observed
        } else if let Some(reason) = unassessed(evidence, version, format, prefix_only) {
            Self::Unassessed { reason }
        } else if (matches!(
            format,
            Format::JavaProperties | Format::JavaTlsProperties | Format::TerraformStateJson
        ) || (format == Format::XmlDocument
            && version >= XML_CONNECTION_STRING_RULE_VERSION)
            || (matches!(format, Format::GitCredentialConfig | Format::DockerCfgJson)
                && matches!(
                    evidence,
                    FormatEvidence::CredentialValue(
                        CredentialValueKind::Empty | CredentialValueKind::Literal
                    )
                )))
            && matches!(evidence, FormatEvidence::CredentialValue(kind) if kind != CredentialValueKind::Unclassified)
            && recorded(FormatEvidence::CredentialValue(
                CredentialValueKind::Unclassified,
            ))
        {
            Self::Unassessed {
                reason: UnassessedReason::UnclassifiedValue,
            }
        } else {
            Self::NoMatch
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Sample {
    pub id: String,
    #[serde(flatten)]
    pub status: Status,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub observed: usize,
    pub no_match: usize,
    pub unassessed: usize,
}

impl Counts {
    pub(super) fn include(&mut self, status: Status) {
        match status {
            Status::Observed => self.observed += 1,
            Status::NoMatch => self.no_match += 1,
            Status::Unassessed { .. } => self.unassessed += 1,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CredentialCoverage {
    pub label: &'static str,
    pub observed_at: String,
    pub rule_version: u32,
    pub counts: Counts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_coverage: Option<FormatTreeCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_skips: Option<FormatTreeSkips>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_window: Option<FormatTreeWindow>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
    pub samples: Vec<Sample>,
}

impl FormatSnapshot {
    /// Assess one credential field, value or pattern rule using only this report.
    pub fn credential_coverage(&self, evidence: FormatEvidence) -> Option<CredentialCoverage> {
        if !evidence.is_credential_observation() || !self.valid() {
            return None;
        }

        let mut counts = Counts::default();
        let mut samples = Vec::with_capacity(self.samples.len());
        for (index, sample) in self.samples.iter().enumerate() {
            let status = Status::assess(
                evidence,
                self.rule_version,
                sample.format(),
                self.is_prefix(index),
                |rule| {
                    self.content_observations_at(index)
                        .any(|recorded| recorded == rule)
                },
            );
            counts.include(status);
            samples.push(Sample {
                id: sample_id(index),
                status,
            });
        }
        Some(CredentialCoverage {
            label: evidence.label(),
            observed_at: self.observed_at.clone(),
            rule_version: self.rule_version,
            counts,
            tree_coverage: self.tree_coverage,
            tree_skips: self.tree_skips,
            tree_window: self.tree_window,
            incomplete_source_coverage: true,
            absence_is_not_proof: true,
            samples,
        })
    }
}

impl SampleEvidence {
    pub fn credential_status(&self, evidence: FormatEvidence) -> Option<Status> {
        if !evidence.is_credential_observation() || !self.valid() {
            return None;
        }
        let FormatEvidence::Detected(format) = FormatEvidence::from_label(self.observations[0])?
        else {
            return None;
        };
        Some(Status::assess(
            evidence,
            self.rule_version,
            format,
            self.prefix_only,
            |rule| self.observations.contains(&rule.label()),
        ))
    }
}

fn unassessed(
    evidence: FormatEvidence,
    version: u32,
    format: Format,
    prefix_only: bool,
) -> Option<UnassessedReason> {
    if version < evidence.available_since() {
        return Some(UnassessedReason::RuleVersion);
    }
    if prefix_only {
        return Some(UnassessedReason::PrefixOnly);
    }
    // Unmatched rules cannot assess the sealed values of mixed documents.
    if matches!(format, Format::SopsDocument | Format::AnsibleVaultYaml) {
        return Some(UnassessedReason::EncryptedContent);
    }
    let applicable = match evidence {
        FormatEvidence::PotentialCredentialField => format.supports_field_hints(),
        FormatEvidence::CredentialValue(kind) => {
            format.supports_field_hints() && format.supports_value_kind(kind, version)
        }
        FormatEvidence::CredentialPattern(pattern) => {
            format.text_format()
                && !(pattern.wireguard_key()
                    && matches!(format, Format::Malformed | Format::DocumentLimit))
        }
        _ => false,
    };
    if applicable {
        return None;
    }
    Some(match format {
        Format::Opaque => UnassessedReason::Opaque,
        Format::Malformed => UnassessedReason::Malformed,
        Format::DocumentLimit => UnassessedReason::DocumentLimit,
        Format::AgeHeader
        | Format::AgeArmor
        | Format::AnsibleVaultEnvelope
        | Format::OpensshEncryptedPrivateKey
        | Format::EncryptedPkcs8Der
        | Format::EncryptedPkcs8Pem
        | Format::CertificateWithEncryptedPkcs8KeyPem
            if version >= ENCRYPTED_CONTENT_COVERAGE_RULE_VERSION =>
        {
            UnassessedReason::EncryptedContent
        }
        _ => UnassessedReason::UnsupportedFormat,
    })
}
