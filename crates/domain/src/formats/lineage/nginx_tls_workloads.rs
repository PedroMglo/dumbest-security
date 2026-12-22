//! Server and proxy client certificate roles in a block-aware report.
use super::{
    file_workloads::{self, Selection},
    nginx_tls_files::{Declaration, Role, Scope},
    FormatLineage,
};
use crate::{
    file_objects::history::Capture,
    graph::{Graph, Method},
    scan_lineage::reference_page::ReferenceSummary,
    x509::{DeclaredTlsKeyFile, TlsFileTarget, TlsKeyRole},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type Review = file_workloads::Review<{ file_workloads::NGINX_TLS }>;
pub(crate) type ProxyReview = file_workloads::Review<{ file_workloads::NGINX_PROXY_CERTIFICATE }>;
pub(crate) type AuthorityReview = file_workloads::Review<{ file_workloads::NGINX_TRUST_BUNDLE }>;
pub(crate) type ClientCrlReview = file_workloads::Review<{ file_workloads::NGINX_CLIENT_CRL }>;
pub(crate) type UpstreamCrlReview = file_workloads::Review<{ file_workloads::NGINX_UPSTREAM_CRL }>;

#[derive(Serialize)]
pub struct Setting {
    pub declaration: u16,
    pub block: u16,
    pub scope: Scope,
    pub block_workload: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_role: Option<Role>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub files: Vec<file_workloads::FileReview<'a, Setting>>,
    pub configuration_links_effective: bool,
    pub has_includes: bool,
}

pub(crate) fn declared_key_files(
    configuration: &FormatLineage,
    blocks: &BTreeSet<u16>,
    proxy: bool,
) -> Option<Vec<DeclaredTlsKeyFile<Scope>>> {
    let sources = configuration.recorded_sources()?;
    configuration
        .nginx_tls_files()?
        .declarations
        .iter()
        .enumerate()
        .filter(|(_, file)| file.block.is_some_and(|block| blocks.contains(&block)))
        .filter_map(|(index, file)| {
            let role = match (proxy, file.role) {
                (false, Role::PrivateKey) => TlsKeyRole::PrivateKey,
                (false, Role::KeyPassphraseFile) => TlsKeyRole::KeyPassphraseFile,
                (false, Role::SessionTicketKey) => TlsKeyRole::SessionTicketKey,
                (true, Role::ProxyPrivateKey) => TlsKeyRole::ProxyPrivateKey,
                (true, Role::ProxyKeyPassphraseFile) => TlsKeyRole::ProxyKeyPassphraseFile,
                _ => return None,
            };
            Some(
                TlsFileTarget::from_reference(file.file, sources, |sample, _| {
                    format!("sample.{sample:02}")
                })
                .map(|target| DeclaredTlsKeyFile {
                    declaration: index as u16 + 1,
                    scope: file.scope,
                    block: file.block,
                    role,
                    target,
                }),
            )
        })
        .collect()
}

pub(crate) fn report<const VERSION: u8>(
    workloads: &file_workloads::Review<VERSION>,
) -> Option<Report<'_>> {
    let configuration = workloads.lineage().nginx_tls_files()?;
    let (dates, files) = workloads.file_report(|role| {
        let declaration = configuration
            .declarations
            .get(usize::from(role.entry - 1))?;
        let block = declaration.block?;
        Some(Setting {
            declaration: role.entry,
            block,
            scope: declaration.scope,
            block_workload: format!("workload.{}", block + 1),
            authority_role: (VERSION == file_workloads::NGINX_TRUST_BUNDLE)
                .then_some(declaration.role),
        })
    })?;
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
    })
}

fn authority_roles(
    lineage: &FormatLineage,
) -> Option<impl Iterator<Item = (u16, u16, &Declaration)>> {
    let files = lineage.nginx_tls_files()?;
    files.declarations.first()?.block?;
    Some(
        files
            .declarations
            .iter()
            .enumerate()
            .filter_map(|(index, declaration)| {
                matches!(
                    declaration.role,
                    Role::ClientCa | Role::TrustedCa | Role::ProxyTrustedCa
                )
                .then_some((
                    index as u16 + 1,
                    declaration.file.occurrence()?,
                    declaration,
                ))
            }),
    )
}

pub(super) fn authority_selection(lineage: &FormatLineage) -> Option<Selection> {
    let mut samples = BTreeMap::from([(0, Vec::new())]);
    for (entry, sample, declaration) in authority_roles(lineage)? {
        samples
            .entry(sample)
            .or_default()
            .push(file_workloads::Role {
                entry,
                name: declaration.role.label(),
            });
    }
    (samples.len() > 1).then_some(samples)
}

pub(super) fn append_authority_links(lineage: &FormatLineage, graph: &mut Graph) -> Option<()> {
    let references = authority_roles(lineage)?
        .map(|(_, sample, declaration)| {
            Some(format!("reference.{}.{sample:05}", declaration.block? + 1))
        })
        .collect::<Option<BTreeSet<_>>>()?;
    graph
        .relationships
        .retain(|edge| references.contains(&edge.id));
    append_configuration_file_links(graph, "synthetic.nginx-trust-bundle.v1")
}

fn crl_roles(
    lineage: &FormatLineage,
    upstream: bool,
) -> Option<impl Iterator<Item = (u16, u16, &Declaration)>> {
    let files = lineage.nginx_tls_files()?;
    files.declarations.first()?.block?;
    let role = if upstream {
        Role::ProxyRevocationList
    } else {
        Role::RevocationList
    };
    Some(
        files
            .declarations
            .iter()
            .enumerate()
            .filter_map(move |(index, file)| {
                (file.role == role && (upstream || file.scope != Scope::Location)).then_some((
                    index as u16 + 1,
                    file.file.occurrence()?,
                    file,
                ))
            }),
    )
}

pub(super) fn crl_selection(lineage: &FormatLineage, upstream: bool) -> Option<Selection> {
    let mut samples = BTreeMap::from([(0, Vec::new())]);
    for (entry, sample, file) in crl_roles(lineage, upstream)? {
        samples
            .entry(sample)
            .or_default()
            .push(file_workloads::Role {
                entry,
                name: file.role.label(),
            });
    }
    (samples.len() > 1).then_some(samples)
}

pub(super) fn append_crl_links(
    lineage: &FormatLineage,
    graph: &mut Graph,
    upstream: bool,
) -> Option<()> {
    let references = crl_roles(lineage, upstream)?
        .map(|(_, sample, file)| Some(format!("reference.{}.{sample:05}", file.block? + 1)))
        .collect::<Option<BTreeSet<_>>>()?;
    graph
        .relationships
        .retain(|edge| references.contains(&edge.id));
    append_configuration_file_links(graph, "synthetic.nginx-crl-declaration.v1")
}

fn certificate_roles(
    lineage: &FormatLineage,
    proxy: bool,
) -> Option<impl Iterator<Item = (u16, u16, &Declaration)>> {
    let files = lineage.nginx_tls_files()?;
    files.declarations.first()?.block?;
    let role = if proxy {
        Role::ProxyCertificate
    } else {
        Role::Certificate
    };
    Some(
        files
            .declarations
            .iter()
            .enumerate()
            .filter_map(move |(index, declaration)| {
                (declaration.role == role && (proxy || declaration.scope != Scope::Location))
                    .then_some((
                        index as u16 + 1,
                        declaration.file.occurrence()?,
                        declaration,
                    ))
            }),
    )
}

pub(super) fn selection(lineage: &FormatLineage, proxy: bool) -> Option<Selection> {
    let mut samples = BTreeMap::from([(0, Vec::new())]);
    for (entry, sample, _) in certificate_roles(lineage, proxy)? {
        samples
            .entry(sample)
            .or_default()
            .push(file_workloads::Role {
                entry,
                name: if proxy {
                    "proxy-client-certificate"
                } else {
                    "server-certificate"
                },
            });
    }
    (samples.len() > 1).then_some(samples)
}

pub(super) fn append_file_links(
    lineage: &FormatLineage,
    graph: &mut Graph,
    proxy: bool,
) -> Option<()> {
    let certificate_links = certificate_roles(lineage, proxy)?
        .map(|(_, sample, declaration)| {
            let block = declaration.block? + 1;
            Some(format!("reference.{block}.{sample:05}"))
        })
        .collect::<Option<BTreeSet<_>>>()?;
    graph
        .relationships
        .retain(|edge| certificate_links.contains(&edge.id));
    let rule = if proxy {
        "synthetic.nginx-proxy-client-certificate.v1"
    } else {
        "synthetic.nginx-tls-server-certificate.v1"
    };
    append_configuration_file_links(graph, rule)
}

pub(super) fn append_configuration_file_links(graph: &mut Graph, rule: &str) -> Option<()> {
    // Keep block links alongside the dependencies of the configuration file.
    let mut configuration_links = BTreeMap::new();
    for edge in &graph.relationships {
        configuration_links
            .entry(edge.to_id.clone())
            .or_insert_with(|| edge.clone());
    }
    let configuration = graph
        .observations
        .iter()
        .find(|row| row.id == "observation.format.00")?
        .clone();
    for (sample, mut dependency) in configuration_links {
        let mut declaration = configuration.clone();
        declaration.id = format!("observation.nginx-tls-configuration.{sample}");
        declaration.method = Method::StaticReference;
        declaration.rule_id = rule.into();
        dependency.id = format!("nginx-tls-configuration.{sample}");
        dependency.from_id.clone_from(&configuration.subject_id);
        dependency.observation_ids = vec![configuration.id.clone(), declaration.id.clone()];
        graph.observations.push(declaration);
        graph.relationships.push(dependency);
    }
    Some(())
}
