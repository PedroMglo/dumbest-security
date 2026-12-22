//! Recorded workload references for NGINX proxy TLS declarations.
use super::{
    file_workloads::{self, FileReview, Selection},
    nginx_tls_files::{Declaration, Role, Scope},
    nginx_tls_workloads::append_configuration_file_links,
    FileReference, FormatLineage,
};
use crate::{
    file_objects::history::Capture, graph::Graph, scan_lineage::reference_page::ReferenceSummary,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub use super::file_workloads::{ReviewRequest, MAX_BYTES, MAX_REVIEW_REQUEST_BYTES};
pub type Review = file_workloads::Review<{ file_workloads::NGINX_PROXY_TLS }>;

#[derive(Serialize)]
pub struct Setting {
    pub declaration: u16,
    pub block: u16,
    pub scope: Scope,
    pub role: Role,
}

impl Setting {
    fn new(index: usize, declaration: &Declaration) -> Option<Self> {
        Some(Self {
            declaration: index as u16 + 1,
            block: declaration.block?,
            scope: declaration.scope,
            role: declaration.role,
        })
    }
}

#[derive(Serialize)]
pub struct Unresolved {
    #[serde(flatten)]
    pub setting: Setting,
    pub file: FileReference,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub files: Vec<FileReview<'a, Setting>>,
    pub unresolved: Vec<Unresolved>,
    pub configuration_links_effective: bool,
    pub has_includes: bool,
    pub runtime_use_unverified: bool,
}

impl Review {
    pub fn report(&self) -> Option<Report<'_>> {
        let configuration = self.lineage().nginx_tls_files()?;
        let (dates, files) = self.file_report(|role| {
            let index = usize::from(role.entry - 1);
            Setting::new(index, configuration.declarations.get(index)?)
        })?;
        let unresolved = proxy_declarations(self.lineage())?
            .filter(|(_, declaration)| declaration.file.occurrence().is_none())
            .map(|(index, declaration)| {
                Some(Unresolved {
                    setting: Setting::new(index, declaration)?,
                    file: declaration.file,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Report {
            capture: dates.capture,
            observed_at: dates.observed_at,
            effective_at: dates.effective_at,
            known_at: dates.known_at,
            references_through: dates.references_through,
            reference_coverage: dates.reference_coverage,
            files,
            unresolved,
            configuration_links_effective: dates.links_effective,
            has_includes: configuration.has_includes,
            runtime_use_unverified: true,
        })
    }
}

fn proxy_declarations(
    lineage: &FormatLineage,
) -> Option<impl Iterator<Item = (usize, &Declaration)>> {
    Some(
        lineage
            .nginx_tls_files()?
            .declarations
            .iter()
            .enumerate()
            .filter(|(_, declaration)| declaration.role.is_proxy()),
    )
}

pub(super) fn selection(lineage: &FormatLineage) -> Option<Selection> {
    let mut declarations = proxy_declarations(lineage)?.peekable();
    declarations.peek()?;
    let mut samples = BTreeMap::from([(0, Vec::new())]);
    for (index, declaration) in declarations {
        if let Some(sample) = declaration.file.occurrence() {
            samples
                .entry(sample)
                .or_default()
                .push(file_workloads::Role {
                    entry: index as u16 + 1,
                    name: declaration.role.label(),
                });
        }
    }
    Some(samples)
}

pub(super) fn append_file_links(lineage: &FormatLineage, graph: &mut Graph) -> Option<()> {
    let links: BTreeSet<_> = proxy_declarations(lineage)?
        .filter_map(|(_, declaration)| {
            let sample = declaration.file.occurrence()?;
            let block = declaration.block? + 1;
            Some(format!("reference.{block}.{sample:05}"))
        })
        .collect();
    graph.relationships.retain(|edge| links.contains(&edge.id));
    append_configuration_file_links(graph, "synthetic.nginx-proxy-tls-file.v1")
}
