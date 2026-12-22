//! Recorded Apache revocation-list declarations and their configuration consumers.
use super::{
    apache_auth_files::Scope,
    apache_tls_files,
    file_workloads::{self, append_configuration_file_links, FileReview, Selection},
    FormatLineage,
};
use crate::{
    file_objects::history::Capture, graph::Graph, scan_lineage::reference_page::ReferenceSummary,
    x509::TlsFileTarget,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type ClientCrlReview = file_workloads::Review<{ file_workloads::APACHE_CLIENT_CRL }>;
pub(crate) type UpstreamCrlReview = file_workloads::Review<{ file_workloads::APACHE_UPSTREAM_CRL }>;

#[derive(Serialize)]
pub struct Setting {
    pub declaration: u16,
    pub scope: Scope,
}

#[derive(Serialize)]
pub struct Declaration {
    #[serde(flatten)]
    pub setting: Setting,
    pub target: TlsFileTarget,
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
    pub configuration_links_effective: bool,
    pub has_includes: bool,
    pub declarations: Vec<Declaration>,
}

pub(crate) fn report<const VERSION: u8>(
    workloads: &file_workloads::Review<VERSION>,
) -> Option<Report<'_>> {
    let lineage = workloads.lineage();
    let configuration = lineage.apache_tls_files()?;
    let sources = lineage.recorded_sources()?;
    let (dates, files) = workloads.file_report(|role| {
        let declaration = configuration
            .declarations
            .get(usize::from(role.entry.checked_sub(1)?))?;
        Some(Setting {
            declaration: role.entry,
            scope: declaration.scope,
        })
    })?;
    let declarations = crl_roles(lineage, VERSION == file_workloads::APACHE_UPSTREAM_CRL)?
        .map(|(entry, declaration)| {
            Some(Declaration {
                setting: Setting {
                    declaration: entry,
                    scope: declaration.scope,
                },
                target: TlsFileTarget::from_reference(declaration.file, sources, |sample, _| {
                    format!("sample.{sample:02}")
                })?,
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
        files,
        configuration_links_effective: dates.links_effective,
        has_includes: configuration.has_includes,
        declarations,
    })
}

fn crl_roles(
    lineage: &FormatLineage,
    upstream: bool,
) -> Option<impl Iterator<Item = (u16, &apache_tls_files::Declaration)>> {
    let role = if upstream {
        apache_tls_files::Role::ProxyRevocationList
    } else {
        apache_tls_files::Role::RevocationList
    };
    Some(
        lineage
            .apache_tls_files()?
            .declarations
            .iter()
            .enumerate()
            .filter(move |(_, declaration)| declaration.role == role)
            .map(|(index, declaration)| (index as u16 + 1, declaration)),
    )
}

pub(super) fn crl_selection(lineage: &FormatLineage, upstream: bool) -> Option<Selection> {
    let mut samples = BTreeMap::from([(0, Vec::new())]);
    for (entry, declaration) in crl_roles(lineage, upstream)? {
        if let Some(sample) = declaration.file.occurrence() {
            samples
                .entry(sample)
                .or_default()
                .push(file_workloads::Role {
                    entry,
                    name: declaration.role.label(),
                });
        }
    }
    (samples.len() > 1).then_some(samples)
}

pub(super) fn append_crl_links(
    lineage: &FormatLineage,
    graph: &mut Graph,
    upstream: bool,
) -> Option<()> {
    let samples: BTreeSet<_> = crl_roles(lineage, upstream)?
        .filter_map(|(_, declaration)| declaration.file.occurrence())
        .collect();
    let references: BTreeSet<_> = samples
        .iter()
        .map(|sample| format!("reference.1.{sample:05}"))
        .collect();
    graph
        .relationships
        .retain(|edge| references.contains(&edge.id));
    append_configuration_file_links(
        graph,
        "apache-crl",
        samples.into_iter().map(|sample| (1, sample)),
    )
}
