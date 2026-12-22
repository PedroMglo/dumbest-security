//! Compare declared Cargo workloads while keeping credential identities capture-local.
pub mod storage;

use super::{Capture, CargoRegistrySources, ReferenceSummary};
use crate::formats::lineage::{
    file_workloads::{self, comparison::ReviewEndpoint},
    FileReference,
};
use serde::Serialize;
use std::collections::BTreeMap;

pub use file_workloads::comparison::{
    Alignment, Change, DeclarationState, FileEvidence, WorkloadPair, MAX_BYTES,
};

pub type Comparison = file_workloads::comparison::Comparison<{ file_workloads::CARGO_REGISTRY }>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    Manifest,
    EarlierCredential(u16),
    LaterCredential(u16),
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub cargo_registry: &'a CargoRegistrySources,
    pub registry_links_effective: bool,
    pub declarations_outside_selection: usize,
    pub declarations_after_known_at: usize,
}

#[derive(Serialize)]
pub struct ManifestChange<'a> {
    pub earlier: Option<FileEvidence<'a>>,
    pub later: Option<FileEvidence<'a>>,
    pub change: Change,
}

#[derive(Serialize)]
pub struct CredentialChange<'a> {
    pub earlier: Vec<FileEvidence<'a>>,
    pub later: Vec<FileEvidence<'a>>,
    pub change: Change,
}

#[derive(Serialize)]
pub struct WorkloadChange<'a> {
    pub earlier_workload: Option<u16>,
    pub later_workload: Option<u16>,
    pub manifest: Option<ManifestChange<'a>>,
    pub credentials: Option<CredentialChange<'a>>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub workloads: Vec<WorkloadChange<'a>>,
    pub absence_is_not_proof: bool,
    pub runtime_use_unverified: bool,
}

impl Comparison {
    pub fn report(&self) -> Option<Report<'_>> {
        let earlier_sources = self.earlier.lineage().cargo_registry()?;
        let later_sources = self.later.lineage().cargo_registry()?;
        let projection = self.project(
            [
                roles(earlier_sources, Role::EarlierCredential),
                roles(later_sources, Role::LaterCredential),
            ],
            Role::Manifest,
        )?;
        let [earlier, later] = projection.endpoints;
        let endpoints = [
            endpoint(earlier, earlier_sources),
            endpoint(later, later_sources),
        ];
        let workloads = projection
            .workloads
            .into_iter()
            .map(|workload| workload_change(workload, &endpoints))
            .collect::<Option<_>>()?;
        let [earlier, later] = endpoints;
        Some(Report {
            earlier,
            later,
            workloads,
            absence_is_not_proof: true,
            runtime_use_unverified: true,
        })
    }
}

fn roles(
    sources: &CargoRegistrySources,
    credential_role: fn(u16) -> Role,
) -> BTreeMap<Role, FileReference> {
    let mut roles = BTreeMap::from([(Role::Manifest, FileReference::Selected { occurrence: 0 })]);
    roles.extend(sources.files.iter().map(|file| {
        (
            credential_role(file.position),
            FileReference::Selected {
                occurrence: file.position,
            },
        )
    }));
    roles
}

fn workload_change<'a>(
    workload: file_workloads::comparison::WorkloadChange<'a, Role>,
    endpoints: &[Endpoint<'_>; 2],
) -> Option<WorkloadChange<'a>> {
    let mut manifest = None;
    let mut earlier = Vec::new();
    let mut later = Vec::new();
    for file in workload.files {
        match file.role {
            Role::Manifest => {
                manifest = Some(ManifestChange {
                    earlier: file.earlier,
                    later: file.later,
                    change: file.change,
                });
            }
            Role::EarlierCredential(_) => earlier.push(file.earlier?),
            Role::LaterCredential(_) => later.push(file.later?),
        }
    }
    let paired = workload.earlier_workload.is_some() && workload.later_workload.is_some();
    let credentials = if earlier.is_empty() && later.is_empty() {
        None
    } else {
        let change = if !paired {
            Change::WorkloadUnpaired
        } else if endpoints
            .iter()
            .any(|endpoint| !endpoint.registry_links_effective)
        {
            Change::SettingObservedLater
        } else if endpoints
            .iter()
            .any(|endpoint| endpoint.cargo_registry.files.is_empty())
        {
            Change::FileNotSelected
        } else {
            Change::activity(
                earlier.iter().copied().any(FileEvidence::active),
                later.iter().copied().any(FileEvidence::active),
            )
        };
        Some(CredentialChange {
            earlier,
            later,
            change,
        })
    };
    Some(WorkloadChange {
        earlier_workload: workload.earlier_workload,
        later_workload: workload.later_workload,
        manifest,
        credentials,
    })
}

fn endpoint<'a>(
    review: ReviewEndpoint<'a>,
    cargo_registry: &'a CargoRegistrySources,
) -> Endpoint<'a> {
    let dates = review.dates;
    Endpoint {
        capture: dates.capture,
        observed_at: dates.observed_at,
        effective_at: dates.effective_at,
        known_at: dates.known_at,
        references_through: dates.references_through,
        reference_coverage: dates.reference_coverage,
        registry_links_effective: dates.links_effective,
        declarations_outside_selection: review.declarations_outside_selection,
        declarations_after_known_at: review.declarations_after_known_at,
        cargo_registry,
    }
}
