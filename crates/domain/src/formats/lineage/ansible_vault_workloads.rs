//! Join selected Vault files to the declared consumers of their recorded occurrences.
use super::{
    ansible_vault_files::{AnsibleVaultFiles, Origin},
    file_workloads::{self, Role, Selection},
    Format, FormatLineage,
};
use crate::{
    file_objects::history::Capture,
    graph::{Confidence, Graph, Method},
    scan_lineage::reference_page::ReferenceSummary,
};
use serde::Serialize;
use std::collections::BTreeMap;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::ANSIBLE_VAULT }>;

#[derive(Serialize)]
pub struct Setting {
    pub declaration: u16,
    pub origin: Origin,
    pub role: &'static str,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub ansible_vault_files: &'a AnsibleVaultFiles,
    pub files: Vec<file_workloads::FileReview<'a, Setting>>,
    pub declaration_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let ansible_vault_files = self.lineage().ansible_vault_files()?;
        let (dates, files) = self.file_report(|role| {
            let index = usize::from(role.entry.checked_sub(1)?);
            Some(Setting {
                declaration: role.entry,
                origin: ansible_vault_files.declarations.get(index)?.origin,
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
            ansible_vault_files,
            files,
            declaration_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}

pub(super) fn selection(lineage: &FormatLineage) -> Option<Selection> {
    let mut samples = BTreeMap::from([(0, Vec::new())]);
    for (index, declaration) in lineage
        .ansible_vault_files()?
        .declarations
        .iter()
        .enumerate()
    {
        let entry = (index + 1) as u16;
        if let Some(sample) = declaration.source.occurrence() {
            samples.entry(sample).or_default().push(Role {
                entry,
                name: "password-source",
            });
        }
        for &sample in &declaration.vaults {
            let name = match lineage.format().samples.get(usize::from(sample))?.format() {
                Format::AnsibleVaultEnvelope => "vault-envelope",
                Format::AnsibleVaultYaml => "vault-yaml",
                _ => return None,
            };
            samples
                .entry(sample)
                .or_default()
                .push(Role { entry, name });
        }
    }
    Some(samples)
}

pub(super) fn append_file_links(lineage: &FormatLineage, graph: &mut Graph) -> Option<()> {
    let mut links = BTreeMap::new();
    for (index, declaration) in lineage
        .ansible_vault_files()?
        .declarations
        .iter()
        .enumerate()
    {
        let Some(source) = declaration.source.occurrence() else {
            continue;
        };
        let entry = index + 1;
        links.entry((0, source)).or_insert(entry);
        for &vault in &declaration.vaults {
            links.entry((vault, source)).or_insert(entry);
        }
    }
    for ((from, to), entry) in links {
        let template = format!("reference.{entry}.{to:05}");
        let mut link = graph
            .relationships
            .iter()
            .find(|edge| edge.id == template)?
            .clone();
        let from_observation = format!("observation.format.{from:02}");
        let mut observation = graph
            .observations
            .iter()
            .find(|row| row.id == from_observation)?
            .clone();
        let rule = if from == 0 {
            "synthetic.ansible-vault-config-password-source.v1"
        } else {
            link.confidence = Confidence::Inferred;
            "synthetic.ansible-vault-label-password-source.v1"
        };
        observation.id = format!("observation.ansible-vault-file.{from:02}.{to:02}");
        observation.method = Method::StaticReference;
        observation.rule_id = rule.into();
        link.id = format!("ansible-vault-file.{from:02}.{to:02}");
        link.from_id.clone_from(&observation.subject_id);
        link.observation_ids = vec![
            observation.id.clone(),
            format!("observation.format.{to:02}"),
        ];
        graph.observations.push(observation);
        graph.relationships.push(link);
    }
    Some(())
}
