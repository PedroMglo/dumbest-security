//! Redacted observations of OpenSSH certificates.
use super::{Algorithm, MAX_RECORDS};
use chrono::{DateTime, SecondsFormat};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateKind {
    User,
    Host,
}

impl CertificateKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Host => "host",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(
    from = "(Algorithm, CertificateKind, u64, u64)",
    into = "(Algorithm, CertificateKind, u64, u64)"
)]
pub struct CertificateGroup {
    pub algorithm: Algorithm,
    pub kind: CertificateKind,
    pub valid_after: u64,
    pub valid_before: u64,
}

impl From<(Algorithm, CertificateKind, u64, u64)> for CertificateGroup {
    fn from(
        (algorithm, kind, valid_after, valid_before): (Algorithm, CertificateKind, u64, u64),
    ) -> Self {
        Self {
            algorithm,
            kind,
            valid_after,
            valid_before,
        }
    }
}

impl From<CertificateGroup> for (Algorithm, CertificateKind, u64, u64) {
    fn from(group: CertificateGroup) -> Self {
        (
            group.algorithm,
            group.kind,
            group.valid_after,
            group.valid_before,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct CertificateDetails {
    pub kind: CertificateKind,
    pub valid_after: u64,
    pub valid_before: Option<u64>,
}

impl From<CertificateGroup> for CertificateDetails {
    fn from(group: CertificateGroup) -> Self {
        Self {
            kind: group.kind,
            valid_after: group.valid_after,
            valid_before: (group.valid_before != u64::MAX).then_some(group.valid_before),
        }
    }
}

pub fn validity_date(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
        .map_or_else(
            || format!("Unix time {seconds}"),
            |time| time.to_rfc3339_opts(SecondsFormat::Secs, true),
        )
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CertificateInventory {
    /// The metadata of each distinct full wire certificate, in first occurrence order.
    pub groups: Vec<CertificateGroup>,
    /// One group index per record, in input order.
    pub entries: Vec<u8>,
}

impl CertificateInventory {
    pub(super) fn group_count(&self) -> Option<usize> {
        if !(1..=MAX_RECORDS).contains(&self.entries.len())
            || self.groups.len() > self.entries.len()
        {
            return None;
        }
        let mut count = 0;
        for &entry in &self.entries {
            let entry = usize::from(entry);
            if entry > count || entry >= self.groups.len() {
                return None;
            }
            if entry == count {
                count += 1;
            }
        }
        (count == self.groups.len()).then_some(count)
    }
}
