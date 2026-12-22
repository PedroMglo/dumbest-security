//! Review declared consumers of unit fragments and their exact selected files.
use super::{
    environment_files::EnvironmentFileRequirement,
    file_workloads::{self, Role, Selection},
    systemd_comparison::{positions, recorded_position},
    FormatLineage, SystemdServiceCoverage,
};
use crate::{
    file_objects::history::Capture, graph::Graph, scan_lineage::reference_page::ReferenceSummary,
};
use serde::Serialize;
use std::collections::BTreeMap;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::SYSTEMD }>;

#[derive(Serialize)]
pub struct Setting {
    pub unit_sample: u16,
    pub unit_ordinal: u32,
    pub role: &'static str,
}

impl Setting {
    pub(crate) fn loads_credential(&self) -> bool {
        matches!(self.role, "credential-file" | "credential-name-candidate")
    }
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub service_coverage: &'a [SystemdServiceCoverage],
    pub files: Vec<file_workloads::FileReview<'a, Setting>>,
    pub declaration_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let lineage = self.lineage();
        let sources = lineage.recorded_sources()?;
        let (dates, files) = self.file_report(|role| {
            Some(Setting {
                unit_sample: role.entry,
                unit_ordinal: sources.ordinal(role.entry)?,
                role: role.name,
            })
        })?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            service_coverage: lineage.systemd_coverage()?,
            files,
            declaration_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}

pub(super) fn selection(lineage: &FormatLineage) -> Option<Selection> {
    let units = u16::try_from(lineage.systemd_coverage()?.len()).ok()?;
    let mut files: Selection = (0..units)
        .map(|entry| {
            (
                entry,
                vec![Role {
                    entry,
                    name: "unit-fragment",
                }],
            )
        })
        .collect();
    for key in positions(lineage) {
        let position = recorded_position(lineage, key);
        let entry = u16::from(position.service);
        let settings = files.entry(u16::from(position.target)).or_default();
        if !position.environment_file_only {
            let name = if position.matched_by_name {
                "credential-name-candidate"
            } else {
                "credential-file"
            };
            settings.push(Role { entry, name });
        }
        if let Some(requirement) = position.environment_file {
            let name = match requirement {
                EnvironmentFileRequirement::Required => "required-environment-file",
                EnvironmentFileRequirement::Optional => "optional-environment-file",
            };
            settings.push(Role { entry, name });
        }
    }
    Some(files)
}

/// Retain the same static evidence and confidence on the route through the
/// fragment itself. Its position can carry an independent workload declaration.
pub(super) fn append_file_links(lineage: &FormatLineage, graph: &mut Graph) -> Option<()> {
    let existing: BTreeMap<_, _> = graph
        .relationships
        .iter()
        .map(|reference| (reference.id.as_str(), reference))
        .collect();
    let evidence: BTreeMap<_, _> = graph
        .observations
        .iter()
        .map(|observation| (observation.id.as_str(), observation))
        .collect();
    let mut links = Vec::new();
    let mut sources = Vec::new();
    for (unit, target) in positions(lineage) {
        let workload = u16::from(unit) + 1;
        let id = format!("reference.{workload}.{target:05}");
        let mut link = (*existing.get(id.as_str())?).clone();
        link.id = format!("systemd-file.{unit:02}.{target:02}");
        link.from_id = format!("sample.{unit:02}");
        for id in &mut link.observation_ids {
            let observation = evidence.get(id.as_str())?;
            if observation.subject_id == link.to_id {
                continue;
            }
            let mut source = (*observation).clone();
            source.id = format!("systemd-file.{id}");
            source.subject_id.clone_from(&link.from_id);
            id.clone_from(&source.id);
            sources.push(source);
        }
        links.push(link);
    }
    graph.observations.extend(sources);
    graph.relationships.extend(links);
    Some(())
}
