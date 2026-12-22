//! Two synthetic Kubernetes captures with report-local alignment evidence.
pub mod transfer;

use super::{Id, Snapshot, TlsEvidence, PAGE_SIZE};
use crate::{graph::capture_order, wire, x509::CertificateValidity, RunId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = 192 * 1024;
type Names = BTreeMap<Id, BTreeMap<Id, u16>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    pub earlier: Id,
    pub later: Id,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretAlignment {
    #[serde(deserialize_with = "wire::record")]
    pub name: Pair,
    #[serde(deserialize_with = "wire::records")]
    pub keys: Vec<Pair>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeAlignment {
    #[serde(deserialize_with = "wire::record")]
    pub scope: Pair,
    #[serde(deserialize_with = "wire::records")]
    pub secrets: Vec<SecretAlignment>,
}

/// One checked pair of supplied Secrets, with one-to-one certificate positions.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateMatches {
    #[serde(deserialize_with = "wire::record")]
    pub secret: Pair,
    #[serde(deserialize_with = "wire::records")]
    pub identical: Vec<Pair>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    compared_at: String,
    #[serde(deserialize_with = "wire::record")]
    earlier: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    later: Snapshot,
    #[serde(deserialize_with = "wire::records")]
    scopes: Vec<ScopeAlignment>,
    #[serde(deserialize_with = "wire::records")]
    workloads: Vec<Pair>,
    #[serde(
        default,
        deserialize_with = "read_certificate_matches",
        skip_serializing_if = "Option::is_none"
    )]
    tls_certificate_matches: Option<Vec<CertificateMatches>>,
}

fn read_certificate_matches<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<CertificateMatches>>, D::Error> {
    wire::records(deserializer).map(Some)
}

fn secret_positions(snapshot: &Snapshot) -> Option<BTreeMap<(Id, Id), Id>> {
    snapshot
        .secrets()
        .iter()
        .enumerate()
        .map(|(index, secret)| {
            Some((
                (secret.scope, secret.name),
                Id::new(u16::try_from(index + 1).ok()?)?,
            ))
        })
        .collect()
}

fn validity(snapshot: &Snapshot, secret: Id) -> Option<&[CertificateValidity]> {
    let TlsEvidence::Observed { certificates } = snapshot.tls_evidence(secret)? else {
        return None;
    };
    Some(certificates)
}

fn names(snapshot: &Snapshot) -> Names {
    let mut names = Names::new();
    for secret in snapshot.secrets() {
        names
            .entry(secret.scope)
            .or_default()
            .insert(secret.name, secret.keys);
    }
    for (index, workload) in snapshot.workloads().iter().enumerate() {
        let scope = names.entry(workload.scope).or_default();
        for selector in snapshot.selectors(index) {
            let keys = scope.entry(selector.secret).or_default();
            *keys = (*keys).max(selector.key);
        }
    }
    names
}

fn ordered(pairs: impl IntoIterator<Item = Pair>) -> Option<()> {
    let mut previous = None;
    let mut later = BTreeSet::new();
    for pair in pairs {
        if Some(pair.earlier) <= previous || !later.insert(pair.later) {
            return None;
        }
        previous = Some(pair.earlier);
    }
    Some(())
}

impl Comparison {
    fn version(earlier: &Snapshot, later: &Snapshot, exact_tls: bool) -> u8 {
        let endpoint = earlier.schema_version.max(later.schema_version);
        match (endpoint, exact_tls) {
            (9, _) => 10,
            (8, _) => 9,
            (7, _) => 8,
            (6, _) => 7,
            (_, true) => 6,
            _ => endpoint,
        }
    }

    pub fn new(
        compared_at: &str,
        earlier: Snapshot,
        later: Snapshot,
        scopes: Vec<ScopeAlignment>,
        workloads: Vec<Pair>,
    ) -> Option<Self> {
        let comparison = Self {
            schema_version: Self::version(&earlier, &later, false),
            compared_at: compared_at.into(),
            earlier,
            later,
            scopes,
            workloads,
            tls_certificate_matches: None,
        };
        comparison.validate()?;
        Some(comparison)
    }

    pub fn compared_at(&self) -> &str {
        &self.compared_at
    }

    pub fn endpoints(&self) -> [&Snapshot; 2] {
        [&self.earlier, &self.later]
    }

    pub fn scopes(&self) -> &[ScopeAlignment] {
        &self.scopes
    }

    pub fn workloads(&self) -> &[Pair] {
        &self.workloads
    }

    pub fn supplied_secret_pairs(&self) -> Option<Vec<Pair>> {
        let before = secret_positions(&self.earlier)?;
        let after = secret_positions(&self.later)?;
        let mut pairs = Vec::new();
        for alignment in &self.scopes {
            for entry in &alignment.secrets {
                if let (Some(&earlier), Some(&later)) = (
                    before.get(&(alignment.scope.earlier, entry.name.earlier)),
                    after.get(&(alignment.scope.later, entry.name.later)),
                ) {
                    pairs.push(Pair { earlier, later });
                }
            }
        }
        Some(pairs)
    }

    pub fn tls_certificate_matches(&self) -> &[CertificateMatches] {
        self.tls_certificate_matches.as_deref().unwrap_or_default()
    }

    pub fn with_tls_certificate_matches(
        mut self,
        evidence: Vec<CertificateMatches>,
    ) -> Option<Self> {
        if self.tls_certificate_matches.is_some() {
            return None;
        }
        if !evidence.is_empty() {
            self.schema_version = Self::version(&self.earlier, &self.later, true);
            self.tls_certificate_matches = Some(evidence);
            self.validate()?;
        }
        Some(self)
    }

    fn validate_tls_matches(&self, matches: &[CertificateMatches]) -> Option<()> {
        if matches.is_empty() {
            return None;
        }
        let earlier = &self.earlier.recorded_sources()?.capture;
        let later = &self.later.recorded_sources()?.capture;
        if earlier.sequence >= later.sequence {
            return None;
        }
        capture_order(
            &earlier.completed_at,
            &later.completed_at,
            self.later.observed_at(),
        )?;
        let mut supplied = matches.iter();
        for pair in self.supplied_secret_pairs()? {
            let (Some(earlier), Some(later)) = (
                validity(&self.earlier, pair.earlier),
                validity(&self.later, pair.later),
            ) else {
                continue;
            };
            let evidence = supplied.next()?;
            if evidence.secret != pair || evidence.identical.len() > earlier.len().min(later.len())
            {
                return None;
            }
            ordered(evidence.identical.iter().copied())?;
            for certificate in &evidence.identical {
                let before = earlier.get(usize::from(certificate.earlier.get()) - 1)?;
                let after = later.get(usize::from(certificate.later.get()) - 1)?;
                if before != after {
                    return None;
                }
            }
        }
        supplied.next().is_none().then_some(())
    }

    pub fn validate(&self) -> Option<()> {
        let version = Self::version(
            &self.earlier,
            &self.later,
            self.tls_certificate_matches.is_some(),
        );
        if self.schema_version != version || self.compared_at.len() > 64 {
            return None;
        }
        self.earlier.validate()?;
        self.later.validate()?;
        capture_order(
            self.earlier.observed_at(),
            self.later.observed_at(),
            &self.compared_at,
        )?;
        ordered(self.scopes.iter().map(|alignment| alignment.scope))?;
        ordered(self.workloads.iter().copied())?;

        let before_names = names(&self.earlier);
        let after_names = names(&self.later);
        let mut scopes = BTreeMap::new();
        for alignment in &self.scopes {
            let earlier = before_names.get(&alignment.scope.earlier)?;
            let later = after_names.get(&alignment.scope.later)?;
            scopes.insert(alignment.scope.earlier, alignment.scope.later);
            ordered(alignment.secrets.iter().map(|secret| secret.name))?;
            for secret in &alignment.secrets {
                let earlier_keys = earlier.get(&secret.name.earlier)?;
                let later_keys = later.get(&secret.name.later)?;
                ordered(secret.keys.iter().copied())?;
                if secret.keys.iter().any(|pair| {
                    pair.earlier.get() > *earlier_keys || pair.later.get() > *later_keys
                }) {
                    return None;
                }
            }
        }
        for pair in &self.workloads {
            let earlier = self
                .earlier
                .workloads()
                .get(usize::from(pair.earlier.get()) - 1)?;
            let later = self
                .later
                .workloads()
                .get(usize::from(pair.later.get()) - 1)?;
            if earlier.kind != later.kind || scopes.get(&earlier.scope) != Some(&later.scope) {
                return None;
            }
        }
        if let Some(matches) = &self.tls_certificate_matches {
            self.validate_tls_matches(matches)?;
        }
        Some(())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let wire::Object(value): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        value.validate()?;
        Some(value)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let value = Self::decode(bytes)?;
        (value.encode()?.as_slice() == bytes).then_some(value)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        Some(Self::decode_stored(bytes)?.summary(run))
    }

    pub fn summary(self, run: &RunId) -> Summary {
        Summary {
            run: run.as_str().into(),
            earlier_at: self.earlier.observed_at().into(),
            later_at: self.later.observed_at().into(),
            compared_at: self.compared_at,
            earlier_workloads: self.earlier.workloads().len(),
            later_workloads: self.later.workloads().len(),
            matched_workloads: self.workloads.len(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub earlier_at: String,
    pub later_at: String,
    pub compared_at: String,
    pub earlier_workloads: usize,
    pub later_workloads: usize,
    pub matched_workloads: usize,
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
        if runs.len() > PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
            Some(runs.last()?.run.clone())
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

pub trait Store {
    type Error;

    fn put_kubernetes_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), Self::Error>;
    fn read_kubernetes_comparison(&self, run: &RunId) -> Result<Option<Comparison>, Self::Error>;
    fn list_kubernetes_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
