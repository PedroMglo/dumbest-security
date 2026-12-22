#![forbid(unsafe_code)]
//! First-party typed, sanitized candidate inventory; no secret values.
pub mod coverage;
pub mod credential_reuse;
pub mod file_objects;
pub mod formats;
pub mod graph;
pub mod identity_lineage;
pub mod keepass;
pub mod kubernetes;
pub mod location_review;
pub mod openpgp;
pub mod public_keys;
pub mod scan_lineage;
pub mod snapshot;
pub mod ssh;
pub mod triage;
pub mod wire;
pub mod x509;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateKind {
    ConfigurationCandidate,
    PasswordVaultCandidate,
    CertificateCandidate,
    CryptoMaterialCandidate,
    PrivateKeyCandidate,
    CryptoContainerCandidate,
    PublicKeyCandidate,
    EncryptedOrKeyCandidate,
    SecurityFileCandidate,
    ArchiveCandidate,
    DatabaseCandidate,
    UnprofiledFile,
}
impl CandidateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfigurationCandidate => "configuration_candidate",
            Self::PasswordVaultCandidate => "password_vault_candidate",
            Self::CertificateCandidate => "certificate_candidate",
            Self::CryptoMaterialCandidate => "crypto_material_candidate",
            Self::PrivateKeyCandidate => "private_key_candidate",
            Self::CryptoContainerCandidate => "crypto_container_candidate",
            Self::PublicKeyCandidate => "public_key_candidate",
            Self::EncryptedOrKeyCandidate => "encrypted_or_key_candidate",
            Self::SecurityFileCandidate => "security_file_candidate",
            Self::ArchiveCandidate => "archive_candidate",
            Self::DatabaseCandidate => "database_candidate",
            Self::UnprofiledFile => "unprofiled_file",
        }
    }
    pub fn from_label(s: &str) -> Option<Self> {
        use CandidateKind::*;
        Some(match s {
            "configuration_candidate" => ConfigurationCandidate,
            "password_vault_candidate" => PasswordVaultCandidate,
            "certificate_candidate" => CertificateCandidate,
            "crypto_material_candidate" => CryptoMaterialCandidate,
            "private_key_candidate" => PrivateKeyCandidate,
            "crypto_container_candidate" => CryptoContainerCandidate,
            "public_key_candidate" => PublicKeyCandidate,
            "encrypted_or_key_candidate" => EncryptedOrKeyCandidate,
            "security_file_candidate" => SecurityFileCandidate,
            "archive_candidate" => ArchiveCandidate,
            "database_candidate" => DatabaseCandidate,
            "unprofiled_file" => UnprofiledFile,
            _ => return None,
        })
    }

    pub fn evidence(self) -> Evidence {
        if self == Self::UnprofiledFile {
            Evidence::MetadataOnly
        } else {
            Evidence::FilenameOnly
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    DeniedPath,
    OperatorExcluded,
    #[serde(rename = "nonlocal_or_unknown_mount")]
    NonlocalMount,
    Symlink,
    SpecialFile,
    DeviceBoundary,
    InaccessibleOrChanged,
    AccessDenied,
    PathMissing,
    ChangedDuringScan,
    DepthLimit,
    NonrecursiveDirectory,
    BudgetExhausted,
    Cancelled,
}
impl SkipReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeniedPath => "denied_path",
            Self::OperatorExcluded => "operator_excluded",
            Self::NonlocalMount => "nonlocal_or_unknown_mount",
            Self::Symlink => "symlink",
            Self::SpecialFile => "special_file",
            Self::DeviceBoundary => "device_boundary",
            Self::InaccessibleOrChanged => "inaccessible_or_changed",
            Self::AccessDenied => "access_denied",
            Self::PathMissing => "path_missing",
            Self::ChangedDuringScan => "changed_during_scan",
            Self::DepthLimit => "depth_limit",
            Self::NonrecursiveDirectory => "nonrecursive_directory",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Cancelled => "cancelled",
        }
    }
    pub fn from_label(s: &str) -> Option<Self> {
        use SkipReason::*;
        Some(match s {
            "denied_path" => DeniedPath,
            "operator_excluded" => OperatorExcluded,
            "nonlocal_or_unknown_mount" => NonlocalMount,
            "symlink" => Symlink,
            "special_file" => SpecialFile,
            "device_boundary" => DeviceBoundary,
            "inaccessible_or_changed" => InaccessibleOrChanged,
            "access_denied" => AccessDenied,
            "path_missing" => PathMissing,
            "changed_during_scan" => ChangedDuringScan,
            "depth_limit" => DepthLimit,
            "nonrecursive_directory" => NonrecursiveDirectory,
            "budget_exhausted" => BudgetExhausted,
            "cancelled" => Cancelled,
            _ => return None,
        })
    }

    pub fn is_metadata_gap(self) -> bool {
        matches!(
            self,
            Self::InaccessibleOrChanged
                | Self::AccessDenied
                | Self::PathMissing
                | Self::ChangedDuringScan
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    FilenameOnly,
    MetadataOnly,
}

impl Evidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FilenameOnly => "filename_only",
            Self::MetadataOnly => "metadata_only",
        }
    }
    pub fn from_label(s: &str) -> Option<Self> {
        match s {
            "filename_only" => Some(Self::FilenameOnly),
            "metadata_only" => Some(Self::MetadataOnly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    // Lossless hex encoding of the local path bytes. Sensitive metadata, not
    // encryption. Never use as a public report or cross-host identifier.
    pub path_hex: String,
    pub kind: CandidateKind,
    pub profile_id: String,
    pub size_bytes: u64,
    pub evidence: Evidence,
}

pub fn path_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 15) as usize] as char);
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanReport {
    pub schema_version: u32,
    pub profile_registry_version: u32,
    pub visited: u64,
    // Visit counts, not distinct paths when authorized scopes overlap.
    pub regular_file_visits: u64,
    pub unmatched_regular_file_visits: u64,
    pub complete_within_requested_scope: bool,
    pub skipped: BTreeMap<SkipReason, u64>,
    #[serde(
        default,
        deserialize_with = "coverage::present_scan_stop",
        skip_serializing_if = "Option::is_none"
    )]
    pub stopped_by: Option<coverage::ScanStop>,
    #[serde(
        default,
        deserialize_with = "wire::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub version_tracking: Option<file_objects::VersionTracking>,
    pub candidates: Vec<Candidate>,
}
pub const UNPROFILED_INVENTORY_VERSION: u32 = 4;
pub const NETWORKMANAGER_PROFILE_VERSION: u32 = 7;
pub const REVOCATION_AND_PKCS7_PROFILE_VERSION: u32 = 8;
pub const PROFILE_REGISTRY_VERSION: u32 = REVOCATION_AND_PKCS7_PROFILE_VERSION;
pub const DEFAULT_PROFILE_REGISTRY_VERSION: u32 = PROFILE_REGISTRY_VERSION;
impl Default for ScanReport {
    fn default() -> Self {
        Self {
            schema_version: 2,
            profile_registry_version: DEFAULT_PROFILE_REGISTRY_VERSION,
            visited: 0,
            regular_file_visits: 0,
            unmatched_regular_file_visits: 0,
            complete_within_requested_scope: true,
            skipped: BTreeMap::new(),
            stopped_by: None,
            version_tracking: None,
            candidates: Vec::new(),
        }
    }
}
impl ScanReport {
    pub fn skip(&mut self, reason: SkipReason) {
        *self.skipped.entry(reason).or_default() += 1;
        self.complete_within_requested_scope = false;
    }
    pub fn normalize(&mut self) {
        self.candidates.sort_by(|a, b| a.path_hex.cmp(&b.path_hex));
    }
    pub(crate) fn unprofiled_candidates(&self) -> u64 {
        self.candidates
            .iter()
            .filter(|candidate| candidate.kind == CandidateKind::UnprofiledFile)
            .count() as u64
    }

    pub fn structurally_valid(&self) -> bool {
        let unprofiled = self.unprofiled_candidates();
        self.schema_version == 2
            && (1..=PROFILE_REGISTRY_VERSION).contains(&self.profile_registry_version)
            && self.visited <= 1_000_000
            && self.regular_file_visits <= self.visited
            && self.unmatched_regular_file_visits <= self.regular_file_visits
            && unprofiled <= self.unmatched_regular_file_visits
            && self.candidates.len() as u64 - unprofiled
                <= self.regular_file_visits - self.unmatched_regular_file_visits
            && self.complete_within_requested_scope == self.skipped.is_empty()
            && self.skipped.values().all(|n| *n > 0 && *n <= 1_000_000)
            && self
                .stopped_by
                .is_none_or(|stop| stop.valid_for_scan(&self.skipped))
            && self
                .version_tracking
                .as_ref()
                .is_none_or(|tracking| tracking.valid(self.candidates.len() as u64))
            && self
                .candidates
                .windows(2)
                .all(|pair| pair[0].path_hex < pair[1].path_hex)
            && self.candidates.iter().all(|c| {
                let fallback = c.kind == CandidateKind::UnprofiledFile;
                c.evidence == c.kind.evidence()
                    && fallback == (c.profile_id == snapshot::Profile::UnprofiledFile.label())
                    && snapshot::Profile::parse(&c.profile_id)
                        .is_none_or(|profile| profile.available_in(self.profile_registry_version))
                    && c.path_hex.starts_with("2f")
                    && c.path_hex.len() <= 32768
                    && c.path_hex.len() % 2 == 0
                    && c.path_hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && !c.profile_id.is_empty()
                    && c.profile_id.len() <= 64
                    && c.profile_id.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'-')
                    })
                    && c.size_bytes <= i64::MAX as u64
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunId(String);
impl RunId {
    pub fn parse(s: &str) -> Option<Self> {
        if !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            Some(Self(s.to_owned()))
        } else {
            None
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hex_is_lossless_for_non_utf8() {
        assert_eq!(path_hex(b"/a\xff"), "2f61ff");
    }
    #[test]
    fn rejects_inconsistent_coverage() {
        let mut r = ScanReport {
            complete_within_requested_scope: false,
            ..Default::default()
        };
        assert!(!r.structurally_valid());
        r.skip(SkipReason::Cancelled);
        assert!(r.structurally_valid());
    }
    #[test]
    fn run_id_is_bounded() {
        assert!(RunId::parse("synthetic-01").is_some());
        assert!(RunId::parse("../invalid").is_none());
    }
}
