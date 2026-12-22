//! Redacted CRL evidence for one explicitly evaluated certificate path.
pub mod comparison;

use super::{
    decode_verified_usage, instant, RecordedCertificateSources, VerifiedUsage, X509Snapshot,
    MAX_ITEMS,
};
use crate::wire::records;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CrlCheck {
    pub certificate: usize,
    pub issuer: usize,
    pub list: usize,
    pub this_update: i64,
    pub next_update: i64,
    #[serde(deserialize_with = "Option::<i64>::deserialize")]
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationEvidence {
    pub path: Vec<usize>,
    #[serde(
        default,
        deserialize_with = "decode_verified_usage",
        skip_serializing_if = "Option::is_none"
    )]
    pub usage: Option<VerifiedUsage>,
    #[serde(deserialize_with = "records")]
    pub checks: Vec<CrlCheck>,
}

impl RevocationEvidence {
    pub(super) fn validate(&self, report: &X509Snapshot) -> Option<()> {
        const CRL_SIGN: u16 = 1 << 6;
        report.validate_path(&self.path, true, self.usage)?;
        if self.checks.len() != self.path.len() - 1 {
            return None;
        }
        let mut lists = BTreeMap::new();
        for (check, pair) in self.checks.iter().zip(self.path.windows(2)) {
            instant(check.this_update)?;
            instant(check.next_update)?;
            if let Some(revoked_at) = check.revoked_at {
                instant(revoked_at)?;
                if revoked_at > check.this_update {
                    return None;
                }
            }
            if [check.certificate, check.issuer] != pair
                || check.list >= MAX_ITEMS
                || !(check.this_update..check.next_update).contains(&report.observed_at)
                || report.certificates[check.issuer]
                    .key_usage_bits
                    .is_some_and(|usage| usage & CRL_SIGN == 0)
            {
                return None;
            }
            let window = (check.this_update, check.next_update);
            if lists
                .insert(check.list, window)
                .is_some_and(|previous| previous != window)
            {
                return None;
            }
        }
        let revoked = self.checks.iter().any(|check| check.revoked_at.is_some());
        match &report.verified_path {
            Some(verified)
                if !revoked
                    && verified.revocation_checked
                    && verified.path == self.path
                    && verified.usage == self.usage =>
            {
                Some(())
            }
            None if revoked => Some(()),
            _ => None,
        }
    }
}

#[derive(Serialize)]
pub struct RevokedImpact<'a> {
    pub check: &'a CrlCheck,
    pub path_positions: &'a [usize],
    pub stores: Vec<(u16, u8)>,
    pub deployments: Vec<(u16, u8)>,
}

#[derive(Serialize)]
pub struct RevocationReport<'a> {
    pub observed_at: String,
    pub verified: bool,
    pub evidence: &'a RevocationEvidence,
    pub revoked: Vec<RevokedImpact<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_sources: Option<&'a RecordedCertificateSources>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_crl_files: Option<&'a [u32]>,
}

impl RevocationReport<'_> {
    /// Resolve a global list index to its file and zero-based position in that file.
    pub fn recorded_crl_position(&self, list: usize) -> Option<(u32, usize)> {
        let files = self.recorded_crl_files?;
        let ordinal = *files.get(list)?;
        let in_file = files[..list]
            .iter()
            .rev()
            .take_while(|&&previous| previous == ordinal)
            .count();
        Some((ordinal, in_file))
    }
}

impl X509Snapshot {
    pub fn with_revocation_evidence(mut self, evidence: RevocationEvidence) -> Option<Self> {
        if self.revocation_evidence.is_some() {
            return None;
        }
        self.schema_version = 4;
        self.revocation_evidence = Some(evidence);
        self.validate()?;
        Some(self)
    }

    pub fn revocation_evidence(&self) -> Option<&RevocationEvidence> {
        self.revocation_evidence.as_ref()
    }

    pub fn revocation_report(&self) -> Option<RevocationReport<'_>> {
        self.validate()?;
        let evidence = self.revocation_evidence()?;
        let mut revoked = Vec::new();
        for (step, check) in evidence.checks.iter().enumerate() {
            if check.revoked_at.is_none() {
                continue;
            }
            let path_positions = &evidence.path[..=step];
            let affected = |positions: &[(u16, u8)]| {
                positions
                    .iter()
                    .copied()
                    .filter(|(_, position)| path_positions.contains(&usize::from(*position)))
                    .collect()
            };
            let (stores, deployments) = self
                .references
                .as_ref()
                .map_or_else(Default::default, |refs| {
                    (affected(&refs.stores), affected(&refs.deployments))
                });
            revoked.push(RevokedImpact {
                check,
                path_positions,
                stores,
                deployments,
            });
        }
        Some(RevocationReport {
            observed_at: instant(self.observed_at)?,
            verified: self.verified_path.is_some(),
            evidence,
            revoked,
            recorded_sources: self.recorded_sources(),
            recorded_crl_files: self.recorded_crl_files(),
        })
    }
}
