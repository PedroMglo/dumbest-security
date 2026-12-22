use super::{position, Secrets};
use crate::kubernetes::PullCredentialEvidence;
use ds_domain::kubernetes::{
    comparison::{Comparison, Pair},
    Id, RegistryCredential, RegistrySecretKind, Snapshot,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub struct PullConsumer {
    pub workload: Id,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<u32>,
}

#[derive(Serialize)]
pub struct RegistryObservation {
    pub kind: RegistrySecretKind,
    pub evidence: PullCredentialEvidence,
}

#[derive(Serialize)]
pub struct RegistryEndpoint {
    pub secret: Id,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_occurrence: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation: Option<RegistryObservation>,
    pub image_pull_workloads: Vec<PullConsumer>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryChangeKind {
    ObservedEarlierOnly,
    ObservedLaterOnly,
    EvidenceChanged,
    ImagePullConsumersChanged,
}

#[derive(Serialize)]
pub struct RegistryChange {
    pub change: RegistryChangeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earlier: Option<RegistryEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub later: Option<RegistryEndpoint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matched_image_pull_workloads: Vec<Pair>,
}

struct Capture<'a> {
    snapshot: &'a Snapshot,
    observations: BTreeMap<Id, &'a RegistryCredential>,
    consumers: BTreeMap<Id, Vec<Id>>,
}

impl<'a> Capture<'a> {
    fn new(snapshot: &'a Snapshot, secrets: &Secrets) -> Option<Self> {
        let mut consumers = BTreeMap::<Id, Vec<Id>>::new();
        for (index, workload) in snapshot.workloads().iter().enumerate() {
            let names: BTreeSet<_> = snapshot
                .selectors(index)
                .filter(|selector| selector.location.is_image_pull())
                .map(|selector| selector.secret)
                .collect();
            for name in names {
                if let Some(&(secret, _)) = secrets.get(&(workload.scope, name)) {
                    consumers.entry(secret).or_default().push(position(index)?);
                }
            }
        }
        Some(Self {
            snapshot,
            observations: snapshot
                .registry_credentials()
                .iter()
                .map(|entry| (entry.secret, entry))
                .collect(),
            consumers,
        })
    }

    fn workloads(&self, secret: Id) -> &[Id] {
        self.consumers
            .get(&secret)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    fn endpoint(&self, secret: Id, observation: Option<&RegistryCredential>) -> RegistryEndpoint {
        RegistryEndpoint {
            secret,
            secret_occurrence: self
                .snapshot
                .secret_occurrence(usize::from(secret.get()) - 1),
            observation: observation.map(|entry| RegistryObservation {
                kind: entry.kind,
                evidence: entry.evidence.into(),
            }),
            image_pull_workloads: self
                .workloads(secret)
                .iter()
                .map(|&workload| PullConsumer {
                    workload,
                    occurrence: self
                        .snapshot
                        .workload_occurrence(usize::from(workload.get()) - 1),
                })
                .collect(),
        }
    }
}

pub(super) fn compare(
    comparison: &Comparison,
    [before, after]: [&Secrets; 2],
) -> Option<Vec<RegistryChange>> {
    use RegistryChangeKind::*;
    let [earlier, later] = comparison.endpoints();
    if earlier.registry_credentials().is_empty() && later.registry_credentials().is_empty() {
        return Some(Vec::new());
    }
    let mut earlier = Capture::new(earlier, before)?;
    let mut later = Capture::new(later, after)?;
    let workload_pairs: BTreeMap<_, _> = comparison
        .workloads()
        .iter()
        .map(|pair| (pair.earlier, pair.later))
        .collect();
    let mut changes = Vec::new();
    for pair in comparison.supplied_secret_pairs()? {
        let before = earlier.observations.remove(&pair.earlier);
        let after = later.observations.remove(&pair.later);
        if before.is_none() && after.is_none() {
            continue;
        }
        let earlier_pulls = earlier.workloads(pair.earlier);
        let later_pulls = later.workloads(pair.later);
        let matched: Vec<_> = earlier_pulls
            .iter()
            .filter_map(|&earlier| {
                let &later = workload_pairs.get(&earlier)?;
                later_pulls.binary_search(&later).ok()?;
                Some(Pair { earlier, later })
            })
            .collect();
        let change = match (before, after) {
            (None, _) => ObservedLaterOnly,
            (_, None) => ObservedEarlierOnly,
            (Some(before), Some(after))
                if before.kind != after.kind || before.evidence != after.evidence =>
            {
                EvidenceChanged
            }
            _ if matched.len() != earlier_pulls.len() || matched.len() != later_pulls.len() => {
                ImagePullConsumersChanged
            }
            _ => continue,
        };
        changes.push(RegistryChange {
            change,
            earlier: Some(earlier.endpoint(pair.earlier, before)),
            later: Some(later.endpoint(pair.later, after)),
            matched_image_pull_workloads: matched,
        });
    }
    changes.extend(
        earlier
            .observations
            .iter()
            .map(|(&secret, entry)| RegistryChange {
                change: ObservedEarlierOnly,
                earlier: Some(earlier.endpoint(secret, Some(entry))),
                later: None,
                matched_image_pull_workloads: Vec::new(),
            }),
    );
    changes.extend(
        later
            .observations
            .iter()
            .map(|(&secret, entry)| RegistryChange {
                change: ObservedLaterOnly,
                earlier: None,
                later: Some(later.endpoint(secret, Some(entry))),
                matched_image_pull_workloads: Vec::new(),
            }),
    );
    Some(changes)
}
