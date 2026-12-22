//! Compare attributed CRL checks against the same recorded certificate and issuer.
use super::{CrlCheck, RevocationReport};
use crate::{
    wire::{self, Object},
    x509::{
        comparison::{self, Comparison as CertificateComparison},
        CertificatePosition, VerifiedUsage, X509Snapshot, MAX_SNAPSHOT_BYTES,
    },
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = comparison::MAX_BYTES + 2 * MAX_SNAPSHOT_BYTES + 128;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    certificates: CertificateComparison,
    #[serde(deserialize_with = "wire::record")]
    earlier: X509Snapshot,
    #[serde(deserialize_with = "wire::record")]
    later: X509Snapshot,
}

#[derive(Serialize)]
pub struct Endpoint {
    pub capture: i64,
    pub complete_source_coverage: bool,
    pub observed_at: String,
    pub path_verified: bool,
    pub usage: Option<VerifiedUsage>,
}

#[derive(Clone, Copy, Serialize)]
pub struct RecordedCheck<'a> {
    pub certificate: CertificatePosition,
    pub issuer: CertificatePosition,
    pub crl_ordinal: u32,
    pub crl_in_file: usize,
    pub evidence: &'a CrlCheck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    AbsentFromBothLists,
    ListedInLater,
    AbsentFromLaterList,
    ListedInBoth,
    RevocationTimeChanged,
    EarlierOnly,
    LaterOnly,
}

impl Change {
    pub fn label(self) -> &'static str {
        match self {
            Self::AbsentFromBothLists => "Absent from both lists",
            Self::ListedInLater => "Listed in the later CRL",
            Self::AbsentFromLaterList => "Absent from the later CRL",
            Self::ListedInBoth => "Listed in both CRLs",
            Self::RevocationTimeChanged => "Recorded revocation time changed",
            Self::EarlierOnly => "No matching certificate and issuer in the later checks",
            Self::LaterOnly => "No matching certificate and issuer in the earlier checks",
        }
    }
}

#[derive(Serialize)]
pub struct Row<'a> {
    pub earlier: Option<RecordedCheck<'a>>,
    pub later: Option<RecordedCheck<'a>>,
    pub change: Change,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint,
    pub later: Endpoint,
    pub checks: Vec<Row<'a>>,
}

impl Comparison {
    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let mut lines = bytes.splitn(3, |&byte| byte == b'\n');
        let comparison = Self {
            schema_version: 1,
            certificates: CertificateComparison::decode(lines.next()?)?,
            earlier: X509Snapshot::decode(lines.next()?)?,
            later: X509Snapshot::decode(lines.next()?)?,
        };
        comparison.endpoints()?;
        Some(comparison)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.endpoints()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.endpoints()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn endpoints(&self) -> Option<[RevocationReport<'_>; 2]> {
        let proofs = [&self.earlier, &self.later];
        if self.schema_version != 1
            || !self.certificates.matches_recorded_inputs(proofs)
            || self.certificates.encode().is_none()
            || proofs
                .iter()
                .any(|proof| proof.recorded_crl_files().is_none() || proof.encode().is_none())
        {
            return None;
        }
        Some([
            self.earlier.revocation_report()?,
            self.later.revocation_report()?,
        ])
    }

    pub fn report(&self) -> Option<Report<'_>> {
        let [earlier, later] = self.endpoints()?;
        let mut remaining = later
            .evidence
            .checks
            .iter()
            .map(|check| recorded_check(&later, check).map(Some))
            .collect::<Option<Vec<_>>>()?;
        let matches = |a: RecordedCheck<'_>, b: RecordedCheck<'_>| {
            self.certificates
                .identical_certificate_pair([a.evidence.certificate, b.evidence.certificate])
                && self
                    .certificates
                    .identical_certificate_pair([a.evidence.issuer, b.evidence.issuer])
        };
        let mut checks = Vec::new();
        for check in &earlier.evidence.checks {
            let first = recorded_check(&earlier, check)?;
            let second = remaining
                .iter_mut()
                .find(|later| later.is_some_and(|later| matches(first, later)))
                .and_then(Option::take);
            checks.push(Row {
                earlier: Some(first),
                later: second,
                change: second.map_or(Change::EarlierOnly, |second| {
                    compare_revocation(first.evidence.revoked_at, second.evidence.revoked_at)
                }),
            });
        }
        checks.extend(remaining.into_iter().flatten().map(|later| Row {
            earlier: None,
            later: Some(later),
            change: Change::LaterOnly,
        }));
        Some(Report {
            earlier: endpoint(earlier)?,
            later: endpoint(later)?,
            checks,
        })
    }
}

fn endpoint(report: RevocationReport<'_>) -> Option<Endpoint> {
    let capture = &report.recorded_sources?.capture;
    Some(Endpoint {
        capture: capture.sequence,
        complete_source_coverage: capture.complete,
        observed_at: report.observed_at,
        path_verified: report.verified,
        usage: report.evidence.usage,
    })
}

fn recorded_check<'a>(
    report: &RevocationReport<'a>,
    evidence: &'a CrlCheck,
) -> Option<RecordedCheck<'a>> {
    let sources = report.recorded_sources?;
    let position = |index| {
        sources
            .positions()
            .find(|pos| usize::from(pos.certificate) == index)
    };
    let (crl_ordinal, crl_in_file) = report.recorded_crl_position(evidence.list)?;
    Some(RecordedCheck {
        certificate: position(evidence.certificate)?,
        issuer: position(evidence.issuer)?,
        crl_ordinal,
        crl_in_file,
        evidence,
    })
}

fn compare_revocation(earlier: Option<i64>, later: Option<i64>) -> Change {
    match (earlier, later) {
        (None, None) => Change::AbsentFromBothLists,
        (None, Some(_)) => Change::ListedInLater,
        (Some(_), None) => Change::AbsentFromLaterList,
        (Some(a), Some(b)) if a == b => Change::ListedInBoth,
        (Some(_), Some(_)) => Change::RevocationTimeChanged,
    }
}
