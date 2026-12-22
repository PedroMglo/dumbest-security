//! Recorded consumers of an OpenSSH configuration and its selected files.
use super::{
    file_workloads::{self, FileReview, Role, Selection},
    ssh_config_files::SshConfigFiles,
    FormatLineage,
};
use crate::{
    file_objects::history::Capture,
    graph::{Graph, Method},
    scan_lineage::reference_page::ReferenceSummary,
};
use serde::Serialize;
use std::collections::BTreeMap;

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::SSH_CONFIG }>;

#[derive(Serialize)]
pub struct Setting {
    pub block: u16,
    pub role: &'static str,
}

#[derive(Serialize)]
pub struct File<'a> {
    #[serde(flatten)]
    pub review: FileReview<'a, Setting>,
    pub format: &'static str,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub ssh_config_files: &'a SshConfigFiles,
    pub files: Vec<File<'a>>,
    pub declaration_links_effective: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let lineage = self.lineage();
        let (dates, files) = self.file_report(|role| {
            Some(Setting {
                block: role.entry,
                role: role.name,
            })
        })?;
        let files = files
            .into_iter()
            .map(|review| {
                let format = lineage.format().samples.get(usize::from(review.sample))?;
                Some(File {
                    review,
                    format: format.format().label(),
                })
            })
            .collect::<Option<_>>()?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            ssh_config_files: lineage.ssh_config_files()?,
            files,
            declaration_links_effective: dates.links_effective,
            runtime_use_unverified: true,
        })
    }
}

pub(super) fn selection(lineage: &FormatLineage) -> Option<Selection> {
    let mut samples = BTreeMap::from([(0, Vec::new())]);
    for (block, sample, role) in lineage.ssh_config_files()?.targets() {
        samples.entry(sample).or_default().push(Role {
            entry: block,
            name: role.label(),
        });
    }
    Some(samples)
}

pub(super) fn append_file_links(lineage: &FormatLineage, graph: &mut Graph) -> Option<()> {
    let mut targets = BTreeMap::new();
    for (block, sample, _) in lineage.ssh_config_files()?.targets() {
        targets.entry(sample).or_insert(block);
    }
    if targets.is_empty() {
        return Some(());
    }
    let mut configuration = graph
        .observations
        .iter()
        .find(|observation| observation.id == "observation.format.00")?
        .clone();
    let server = lineage.ssh_configuration_format()? == super::Format::SshServerConfig;
    let role = if server { "ssh-server" } else { "ssh-client" };
    configuration.id = format!("observation.{role}-config-file");
    configuration.method = Method::StaticReference;
    configuration.rule_id = format!("synthetic.{role}-config-file.v1");
    for (sample, block) in targets {
        let reference = format!("reference.{block}.{sample:05}");
        let mut link = graph
            .relationships
            .iter()
            .find(|edge| edge.id == reference)?
            .clone();
        link.id = format!("{role}-file.00.{sample:02}");
        link.from_id.clone_from(&configuration.subject_id);
        link.observation_ids = vec![
            configuration.id.clone(),
            format!("observation.format.{sample:02}"),
        ];
        graph.relationships.push(link);
    }
    graph.observations.push(configuration);
    Some(())
}
