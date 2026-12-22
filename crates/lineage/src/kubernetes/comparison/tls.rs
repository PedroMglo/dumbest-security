use super::{position, Secrets};
use crate::kubernetes::{Certificate, CertificateEvidence};
use ds_domain::{
    graph::timestamp,
    kubernetes::{
        comparison::{CertificateMatches, Comparison},
        Id, Location, Snapshot, TlsEvidence,
    },
    x509::{CertificateValidity, Window},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub struct Ingress {
    pub workload: Id,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<u32>,
}

#[derive(Serialize)]
pub struct TlsEndpoint {
    pub secret: Id,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_occurrence: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_key: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CertificateEvidence>,
    pub ingresses: Vec<Ingress>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsChangeKind {
    ObservedEarlierOnly,
    ObservedLaterOnly,
    EvidenceChanged,
    CertificateContentsChanged,
    ValidityDatesChanged,
    ValidityWindowsChanged,
}

#[derive(Serialize)]
pub struct TlsChange {
    pub change: TlsChangeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earlier: Option<TlsEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub later: Option<TlsEndpoint>,
}

struct Capture<'a> {
    snapshot: &'a Snapshot,
    observed: i64,
    ingresses: BTreeMap<Id, Vec<Ingress>>,
}

impl<'a> Capture<'a> {
    fn new(snapshot: &'a Snapshot, secrets: &Secrets) -> Option<Self> {
        let mut ingresses = BTreeMap::<Id, Vec<Ingress>>::new();
        for (index, workload) in snapshot.workloads().iter().enumerate() {
            let names: BTreeSet<_> = workload
                .selectors
                .iter()
                .filter(|selector| selector.location == Location::IngressTls)
                .map(|selector| selector.secret)
                .collect();
            for name in names {
                if let Some(&(secret, _)) = secrets.get(&(workload.scope, name)) {
                    ingresses.entry(secret).or_default().push(Ingress {
                        workload: position(index)?,
                        occurrence: snapshot.workload_occurrence(index),
                    });
                }
            }
        }
        Some(Self {
            snapshot,
            observed: timestamp(snapshot.observed_at()).ok()?.timestamp(),
            ingresses,
        })
    }

    fn endpoint(&mut self, secret: Id, evidence: Option<&TlsEvidence>) -> Option<TlsEndpoint> {
        let evidence = match evidence {
            None => None,
            Some(TlsEvidence::Missing {}) => Some(CertificateEvidence::Missing),
            Some(TlsEvidence::Unavailable {}) => Some(CertificateEvidence::Unavailable),
            Some(TlsEvidence::Observed { certificates }) => Some(CertificateEvidence::Observed {
                certificates: certificates
                    .iter()
                    .enumerate()
                    .map(|(index, validity)| {
                        Certificate::new(secret, index + 1, validity, self.observed)
                    })
                    .collect::<Option<_>>()?,
            }),
        };
        Some(TlsEndpoint {
            secret,
            secret_occurrence: self
                .snapshot
                .secret_occurrence(usize::from(secret.get()) - 1),
            certificate_key: self
                .snapshot
                .tls_certificate_record(secret)
                .and_then(|record| record.certificate_key),
            evidence,
            ingresses: self.ingresses.remove(&secret).unwrap_or_default(),
        })
    }
}

fn dates(certificates: &[CertificateValidity]) -> Vec<(i64, i64)> {
    let mut dates: Vec<_> = certificates
        .iter()
        .map(|entry| (entry.not_before, entry.not_after))
        .collect();
    dates.sort_unstable();
    dates
}

fn changed(
    before: Option<&TlsEvidence>,
    after: Option<&TlsEvidence>,
    checked: Option<&CertificateMatches>,
    earlier: i64,
    later: i64,
) -> Option<TlsChangeKind> {
    use TlsChangeKind::*;
    match (before, after) {
        (
            Some(TlsEvidence::Observed {
                certificates: before,
            }),
            Some(TlsEvidence::Observed {
                certificates: after,
            }),
        ) => {
            if checked.is_some_and(|matches| {
                matches.identical.len() != before.len() || matches.identical.len() != after.len()
            }) {
                return Some(CertificateContentsChanged);
            }
            let before = dates(before);
            if before != dates(after) {
                Some(ValidityDatesChanged)
            } else {
                before
                    .iter()
                    .any(|&(start, end)| {
                        Window::at(start, end, earlier) != Window::at(start, end, later)
                    })
                    .then_some(ValidityWindowsChanged)
            }
        }
        _ => (before != after).then_some(EvidenceChanged),
    }
}

pub(super) fn compare(
    comparison: &Comparison,
    [before, after]: [&Secrets; 2],
) -> Option<Vec<TlsChange>> {
    let [earlier, later] = comparison.endpoints();
    if earlier.tls_certificates().is_empty() && later.tls_certificates().is_empty() {
        return Some(Vec::new());
    }
    let mut earlier = Capture::new(earlier, before)?;
    let mut later = Capture::new(later, after)?;
    let mut paired_before = BTreeSet::new();
    let mut paired_after = BTreeSet::new();
    let mut changes = Vec::new();
    let matches = comparison.tls_certificate_matches();
    for pair in comparison.supplied_secret_pairs()? {
        let (a, b) = (pair.earlier, pair.later);
        paired_before.insert(a);
        paired_after.insert(b);
        let before = earlier.snapshot.tls_evidence(a);
        let after = later.snapshot.tls_evidence(b);
        let checked = matches.iter().find(|entry| entry.secret == pair);
        if let Some(change) = changed(before, after, checked, earlier.observed, later.observed) {
            changes.push(TlsChange {
                change,
                earlier: Some(earlier.endpoint(a, before)?),
                later: Some(later.endpoint(b, after)?),
            });
        }
    }
    for entry in earlier.snapshot.tls_certificates() {
        if !paired_before.contains(&entry.secret) {
            changes.push(TlsChange {
                change: TlsChangeKind::ObservedEarlierOnly,
                earlier: Some(earlier.endpoint(entry.secret, Some(&entry.evidence))?),
                later: None,
            });
        }
    }
    for entry in later.snapshot.tls_certificates() {
        if !paired_after.contains(&entry.secret) {
            changes.push(TlsChange {
                change: TlsChangeKind::ObservedLaterOnly,
                earlier: None,
                later: Some(later.endpoint(entry.secret, Some(&entry.evidence))?),
            });
        }
    }
    Some(changes)
}
