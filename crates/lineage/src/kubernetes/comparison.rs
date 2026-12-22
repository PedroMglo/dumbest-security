//! Compare declared dependencies without using cross-run positional identity.
mod registry;
mod tls;

use super::ServiceAccountOrigin;
pub use ds_domain::kubernetes::comparison::CertificateMatches;
use ds_domain::kubernetes::{
    comparison::{Comparison, ScopeAlignment},
    Id, Location, Selector, Snapshot,
};
pub use registry::{
    PullConsumer, RegistryChange, RegistryChangeKind, RegistryEndpoint, RegistryObservation,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub use tls::{Ingress, TlsChange, TlsChangeKind, TlsEndpoint};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Resolved,
    KeyNotDeclared,
    SecretNotSupplied,
    MountPathUnresolved,
}

#[derive(Serialize)]
pub struct Reference {
    pub workload: Id,
    pub slot: Id,
    pub location: Location,
    pub optional: bool,
    pub availability: Availability,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_asset: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_occurrence: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_occurrence: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_account: Option<ServiceAccountOrigin>,
}

#[derive(Serialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum Change {
    ObservedEarlierOnly {
        earlier: Reference,
    },
    ObservedLaterOnly {
        later: Reference,
    },
    Revised {
        earlier: Reference,
        later: Reference,
    },
}

#[derive(Serialize)]
pub struct UnpairedWorkload {
    pub workload: Id,
    pub references: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<u32>,
}

#[derive(Serialize)]
pub struct Changes<'a> {
    pub earlier_at: &'a str,
    pub later_at: &'a str,
    pub compared_at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earlier_capture: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub later_capture: Option<i64>,
    pub matched_workloads: usize,
    pub earlier_only_workloads: Vec<UnpairedWorkload>,
    pub later_only_workloads: Vec<UnpairedWorkload>,
    pub earlier_skipped_objects: usize,
    pub later_skipped_objects: usize,
    pub unchanged: usize,
    pub changes: Vec<Change>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tls_changes: Vec<TlsChange>,
    #[serde(skip_serializing_if = "<[CertificateMatches]>::is_empty")]
    pub tls_certificate_matches: &'a [CertificateMatches],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub registry_changes: Vec<RegistryChange>,
}

type Signature = (Id, u16, Location);

#[derive(Default)]
struct Group {
    earlier: Vec<Reference>,
    later: Vec<Reference>,
}

impl Group {
    fn compare(self, report: &mut Changes<'_>) {
        // All occurrences of a signature have the same availability within
        // a capture. Match the same optionality first, retaining multiplicity.
        let mut earlier = by_optionality(self.earlier);
        let mut later = by_optionality(self.later);
        for (before, after) in earlier.iter_mut().zip(&mut later) {
            let n = before.len().min(after.len());
            for (earlier, later) in before.drain(..n).zip(after.drain(..n)) {
                if earlier.availability == later.availability {
                    report.unchanged += 1;
                } else {
                    report.changes.push(Change::Revised { earlier, later });
                }
            }
        }
        let mut earlier = earlier.into_iter().flatten();
        let mut later = later.into_iter().flatten();
        loop {
            let change = match (earlier.next(), later.next()) {
                (Some(earlier), Some(later)) => Change::Revised { earlier, later },
                (Some(earlier), None) => Change::ObservedEarlierOnly { earlier },
                (None, Some(later)) => Change::ObservedLaterOnly { later },
                (None, None) => break,
            };
            report.changes.push(change);
        }
    }
}

fn by_optionality(references: Vec<Reference>) -> [VecDeque<Reference>; 2] {
    let mut groups: [VecDeque<_>; 2] = Default::default();
    for reference in references {
        groups[usize::from(reference.optional)].push_back(reference);
    }
    groups
}

type Secrets = BTreeMap<(Id, Id), (Id, u16)>;

fn position(index: usize) -> Option<Id> {
    Id::new(u16::try_from(index + 1).ok()?)
}

fn secrets(snapshot: &Snapshot) -> Option<Secrets> {
    snapshot
        .secrets()
        .iter()
        .enumerate()
        .map(|(index, secret)| Some(((secret.scope, secret.name), (position(index)?, secret.keys))))
        .collect()
}

fn reference(
    snapshot: &Snapshot,
    secrets: &Secrets,
    scope: Id,
    workload: Id,
    slot: Id,
    selector: &Selector,
) -> Reference {
    let supplied = secrets.get(&(scope, selector.secret));
    let (secret_asset, availability) = match supplied {
        _ if selector.location.is_sub_path_expression() => (
            supplied.map(|&(asset, _)| asset),
            Availability::MountPathUnresolved,
        ),
        Some(&(id, keys)) if selector.key <= keys => (Some(id), Availability::Resolved),
        Some(&(id, _)) => (Some(id), Availability::KeyNotDeclared),
        None => (None, Availability::SecretNotSupplied),
    };
    Reference {
        workload,
        slot,
        location: selector.location,
        optional: selector.optional,
        availability,
        secret_asset,
        workload_occurrence: snapshot.workload_occurrence(usize::from(workload.get()) - 1),
        secret_occurrence: secret_asset
            .and_then(|id| snapshot.secret_occurrence(usize::from(id.get()) - 1)),
        service_account: (selector.location == Location::ServiceAccountImagePull)
            .then(|| snapshot.service_account_origin(usize::from(workload.get()) - 1))
            .flatten(),
    }
}

fn mapped_signature(alignment: &ScopeAlignment, selector: &Selector) -> Option<Signature> {
    let name = alignment
        .secrets
        .binary_search_by_key(&selector.secret, |secret| secret.name.earlier)
        .ok()?;
    let secret = &alignment.secrets[name];
    let key = match Id::new(selector.key) {
        None => 0,
        Some(earlier) => {
            let index = secret
                .keys
                .binary_search_by_key(&earlier, |pair| pair.earlier)
                .ok()?;
            secret.keys[index].later.get()
        }
    };
    Some((secret.name.later, key, selector.location))
}

fn unpaired(
    snapshot: &Snapshot,
    matches: impl IntoIterator<Item = Id>,
) -> Option<Vec<UnpairedWorkload>> {
    let matched: BTreeSet<_> = matches.into_iter().collect();
    let mut unpaired = Vec::new();
    for (index, _) in snapshot.workloads().iter().enumerate() {
        let id = position(index)?;
        if !matched.contains(&id) {
            unpaired.push(UnpairedWorkload {
                workload: id,
                references: snapshot.selectors(index).count(),
                occurrence: snapshot.workload_occurrence(index),
            });
        }
    }
    Some(unpaired)
}

pub fn compare(comparison: &Comparison) -> Option<Changes<'_>> {
    comparison.validate()?;
    let [earlier, later] = comparison.endpoints();
    let before_secrets = secrets(earlier)?;
    let after_secrets = secrets(later)?;
    let matches = comparison.workloads();
    let mut report = Changes {
        earlier_at: earlier.observed_at(),
        later_at: later.observed_at(),
        compared_at: comparison.compared_at(),
        earlier_capture: earlier
            .recorded_sources()
            .map(|sources| sources.capture.sequence),
        later_capture: later
            .recorded_sources()
            .map(|sources| sources.capture.sequence),
        matched_workloads: matches.len(),
        earlier_only_workloads: unpaired(earlier, matches.iter().map(|pair| pair.earlier))?,
        later_only_workloads: unpaired(later, matches.iter().map(|pair| pair.later))?,
        earlier_skipped_objects: earlier.skipped_objects(),
        later_skipped_objects: later.skipped_objects(),
        unchanged: 0,
        changes: Vec::new(),
        tls_changes: tls::compare(comparison, [&before_secrets, &after_secrets])?,
        tls_certificate_matches: comparison.tls_certificate_matches(),
        registry_changes: registry::compare(comparison, [&before_secrets, &after_secrets])?,
    };
    for pair in matches {
        let before = earlier
            .workloads()
            .get(usize::from(pair.earlier.get()) - 1)?;
        let after = later.workloads().get(usize::from(pair.later.get()) - 1)?;
        let index = comparison
            .scopes()
            .binary_search_by_key(&before.scope, |entry| entry.scope.earlier)
            .ok()?;
        let alignment = &comparison.scopes()[index];
        let mut groups = BTreeMap::<Signature, Group>::new();
        for (index, selector) in earlier
            .selectors(usize::from(pair.earlier.get()) - 1)
            .enumerate()
        {
            let evidence = reference(
                earlier,
                &before_secrets,
                before.scope,
                pair.earlier,
                position(index)?,
                &selector,
            );
            if let Some(signature) = mapped_signature(alignment, &selector) {
                groups.entry(signature).or_default().earlier.push(evidence);
            } else {
                report
                    .changes
                    .push(Change::ObservedEarlierOnly { earlier: evidence });
            }
        }
        for (index, selector) in later
            .selectors(usize::from(pair.later.get()) - 1)
            .enumerate()
        {
            let evidence = reference(
                later,
                &after_secrets,
                after.scope,
                pair.later,
                position(index)?,
                &selector,
            );
            groups
                .entry((selector.secret, selector.key, selector.location))
                .or_default()
                .later
                .push(evidence);
        }
        for group in groups.into_values() {
            group.compare(&mut report);
        }
    }
    Some(report)
}
