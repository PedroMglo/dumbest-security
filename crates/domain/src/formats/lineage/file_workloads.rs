//! Join recorded file roles to one capture's visible declaration receipt.
pub(super) mod comparison;
pub use comparison::WorkloadChange;

use super::{FormatLineage, RecordedFormatSources};
use crate::{
    file_objects::history::Capture,
    graph::{self, Coverage, Method, Node, Observation, ScanRun, SourceType, ValidatedGraph},
    scan_lineage::{
        reference_date,
        reference_page::{timestamp_ns, Batch, EffectiveReferences, ReferenceSummary},
        Declaration, ReferenceAnchor, ReferenceReceipt, MAX_REFERENCE_BYTES,
    },
    snapshot::DOMAIN,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::scan_lineage::reference_page::{ReviewRequest, MAX_REVIEW_REQUEST_BYTES};
pub const NPM: u8 = 1;
pub const KUBECONFIG: u8 = 2;
pub const MAVEN: u8 = 3;
pub const PIP_TLS: u8 = 4;
pub const AWS_PROFILE: u8 = 5;
pub const GRADLE: u8 = 6;
pub const CARGO_REGISTRY: u8 = 7;
pub const APACHE_AUTH: u8 = 8;
pub const SYSTEMD: u8 = 9;
pub const GOOGLE_EXTERNAL_ACCOUNT: u8 = 10;
pub const GIT_CREDENTIAL: u8 = 11;
pub const ANSIBLE_VAULT: u8 = 12;
pub(crate) const NGINX_TLS: u8 = 13;
pub const SSH_CONFIG: u8 = 14;
pub const NGINX_PROXY_TLS: u8 = 15;
pub(crate) const NGINX_PROXY_CERTIFICATE: u8 = 16;
pub const OPENVPN: u8 = 17;
pub const COMPOSE: u8 = 18;
pub const NETWORKMANAGER: u8 = 19;
pub(crate) const NGINX_TRUST_BUNDLE: u8 = 20;
pub(crate) const NGINX_CLIENT_CRL: u8 = 21;
pub(crate) const NGINX_UPSTREAM_CRL: u8 = 22;
pub(crate) const APACHE_CLIENT_CRL: u8 = 23;
pub(crate) const APACHE_UPSTREAM_CRL: u8 = 24;
pub const MAX_BYTES: usize = super::MAX_BYTES + MAX_REFERENCE_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review<const VERSION: u8> {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    lineage: FormatLineage,
    effective_ns: i64,
    known_ns: i64,
    references_through: i64,
    #[serde(deserialize_with = "wire::record")]
    references: Batch,
}

#[derive(Serialize)]
pub struct FileReview<'a, Role> {
    pub sample: u16,
    pub ordinal: u32,
    pub settings: Vec<Role>,
    pub declarations: EffectiveReferences<'a>,
    pub declared_after_known_at: usize,
}

pub(super) struct Dates<'a> {
    pub capture: &'a Capture,
    pub observed_at: &'a str,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub links_effective: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Role {
    pub entry: u16,
    pub name: &'static str,
}

pub(super) type Selection = BTreeMap<u16, Vec<Role>>;

impl<const VERSION: u8> Review<VERSION> {
    pub fn new(
        lineage: FormatLineage,
        request: &ReviewRequest,
        references_through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let observed_at = lineage.format().observed_at();
        let effective_ns = timestamp_ns(request.effective_at.as_deref().unwrap_or(observed_at))?;
        let known_ns = timestamp_ns(request.known_at.as_deref().unwrap_or(observed_at))?;
        let sources = lineage.recorded_sources()?;
        let positions = selected_ordinals(sources, &selection(&lineage, VERSION)?)?;
        let review = Self {
            schema_version: VERSION,
            lineage,
            effective_ns,
            known_ns,
            references_through,
            references: Batch::for_positions(receipt, &positions),
        };
        review.checked_selection()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.checked_selection()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_selection()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub(crate) fn lineage(&self) -> &FormatLineage {
        &self.lineage
    }

    pub(super) fn review_dates_ns(&self) -> (i64, i64) {
        (self.effective_ns, self.known_ns)
    }

    pub(super) fn pinned_request(&self) -> Option<ReviewRequest> {
        ReviewRequest::new(
            Some(reference_date(self.effective_ns)),
            Some(reference_date(self.known_ns)),
            Some(self.references_through),
        )
    }

    pub(super) fn known_declarations(&self, ordinal: u32) -> impl Iterator<Item = &Declaration> {
        self.references
            .for_ordinal(ordinal)
            .iter()
            .filter(|item| item.observed_ns() <= self.known_ns)
    }

    fn checked_selection(&self) -> Option<(&RecordedFormatSources, Selection)> {
        let sources = self.lineage.recorded_sources()?;
        let selection = selection(&self.lineage, VERSION)?;
        (self.schema_version == VERSION
            && self.effective_ns >= timestamp_ns(&sources.capture.completed_at)?
            && self.known_ns >= timestamp_ns(self.lineage.format().observed_at())?
            && self.references_through >= 0
            && self.references.valid(
                &sources.capture,
                &selected_ordinals(sources, &selection)?,
                self.references_through,
            ))
        .then_some((sources, selection))
    }

    pub(super) fn file_report<T>(
        &self,
        role: impl Fn(Role) -> Option<T>,
    ) -> Option<(Dates<'_>, Vec<FileReview<'_, T>>)> {
        let (sources, selection) = self.checked_selection()?;
        let observed_at = self.lineage.format().observed_at();
        let files = selection
            .into_iter()
            .map(|(sample, settings)| {
                let ordinal = sources.ordinal(sample)?;
                let declarations = self.references.for_ordinal(ordinal);
                Some(FileReview {
                    sample,
                    ordinal,
                    settings: settings.into_iter().map(&role).collect::<Option<_>>()?,
                    declarations: EffectiveReferences::at(
                        declarations,
                        self.effective_ns,
                        self.known_ns,
                    ),
                    declared_after_known_at: declarations
                        .iter()
                        .filter(|item| item.observed_ns() > self.known_ns)
                        .count(),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some((
            Dates {
                capture: &sources.capture,
                observed_at,
                effective_at: reference_date(self.effective_ns),
                known_at: reference_date(self.known_ns),
                references_through: self.references_through,
                reference_coverage: self.references.summary,
                links_effective: self.effective_ns >= timestamp_ns(observed_at)?,
            },
            files,
        ))
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let (dates, files) = self.file_report(Some)?;
        let mut graph = self.lineage.graph().ok()?.graph().clone();
        if !dates.links_effective {
            graph.relationships.clear();
        } else {
            match VERSION {
                SYSTEMD => super::systemd_workloads::append_file_links(&self.lineage, &mut graph)?,
                GOOGLE_EXTERNAL_ACCOUNT => {
                    super::google_external_account_workloads::append_file_link(
                        &self.lineage,
                        &mut graph,
                    )?;
                }
                GIT_CREDENTIAL => {
                    super::git_credential_workloads::append_file_links(&self.lineage, &mut graph)?;
                }
                ANSIBLE_VAULT => {
                    super::ansible_vault_workloads::append_file_links(&self.lineage, &mut graph)?;
                }
                NGINX_TLS | NGINX_PROXY_CERTIFICATE => {
                    super::nginx_tls_workloads::append_file_links(
                        &self.lineage,
                        &mut graph,
                        VERSION == NGINX_PROXY_CERTIFICATE,
                    )?;
                }
                NGINX_PROXY_TLS => {
                    super::nginx_proxy_tls_workloads::append_file_links(&self.lineage, &mut graph)?;
                }
                NGINX_TRUST_BUNDLE => {
                    super::nginx_tls_workloads::append_authority_links(&self.lineage, &mut graph)?;
                }
                NGINX_CLIENT_CRL | NGINX_UPSTREAM_CRL => {
                    super::nginx_tls_workloads::append_crl_links(
                        &self.lineage,
                        &mut graph,
                        VERSION == NGINX_UPSTREAM_CRL,
                    )?;
                }
                APACHE_CLIENT_CRL | APACHE_UPSTREAM_CRL => {
                    super::apache_tls_workloads::append_crl_links(
                        &self.lineage,
                        &mut graph,
                        VERSION == APACHE_UPSTREAM_CRL,
                    )?;
                }
                SSH_CONFIG => {
                    super::ssh_config_workloads::append_file_links(&self.lineage, &mut graph)?;
                }
                OPENVPN => {
                    append_configuration_file_links(
                        &mut graph,
                        "openvpn",
                        self.lineage.openvpn_files()?.targets(),
                    )?;
                }
                NETWORKMANAGER => {
                    append_configuration_file_links(
                        &mut graph,
                        "networkmanager",
                        self.lineage.networkmanager_files()?.targets(),
                    )?;
                }
                COMPOSE => {
                    let bindings = files.iter().flat_map(|file| {
                        file.settings.iter().map(|role| (role.entry, file.sample))
                    });
                    append_configuration_file_links(&mut graph, "compose-manifest", bindings)?;
                }
                _ => {}
            }
        }
        let label = match VERSION {
            NPM => "npm",
            KUBECONFIG => "kubeconfig",
            MAVEN => "maven",
            PIP_TLS => "pip-tls",
            AWS_PROFILE => "aws-profile",
            GRADLE => "gradle",
            CARGO_REGISTRY => "cargo-registry",
            APACHE_AUTH => "apache-auth",
            SYSTEMD => "systemd",
            GOOGLE_EXTERNAL_ACCOUNT => "google-external-account",
            GIT_CREDENTIAL => "git-credential",
            ANSIBLE_VAULT => "ansible-vault",
            NGINX_TLS => "nginx-tls",
            NGINX_PROXY_TLS => "nginx-proxy-tls",
            NGINX_PROXY_CERTIFICATE => "nginx-proxy-client-certificate",
            NGINX_TRUST_BUNDLE => "nginx-trust-bundle",
            NGINX_CLIENT_CRL => "nginx-client-crl",
            NGINX_UPSTREAM_CRL => "nginx-upstream-crl",
            APACHE_CLIENT_CRL => "apache-client-crl",
            APACHE_UPSTREAM_CRL => "apache-upstream-crl",
            SSH_CONFIG => "ssh-config",
            OPENVPN => "openvpn",
            NETWORKMANAGER => "networkmanager",
            COMPOSE => "compose",
            _ => return None,
        };
        let source = format!("source.{label}-consumers");
        let run = format!("run.{label}-consumers");
        let rule = format!("synthetic.{label}-capture-position.v1");
        graph.nodes.push(Node::Source {
            id: source.clone(),
            source_type: SourceType::Other,
            domain_id: DOMAIN.into(),
        });
        graph.scan_runs.push(ScanRun {
            id: run.clone(),
            source_id: source,
            started_at: dates.capture.completed_at.clone(),
            completed_at: Some(dates.known_at.clone()),
            coverage: Coverage::Partial,
        });
        let mut workloads = BTreeSet::new();
        for file in files {
            let occurrence = format!("sample.{:02}", file.sample);
            let capture_observation = format!("observation.{label}-capture.{:05}", file.ordinal);
            graph.observations.push(Observation {
                id: capture_observation.clone(),
                scan_run_id: run.clone(),
                observed_at: dates.capture.completed_at.clone(),
                method: Method::Metadata,
                subject_id: occurrence.clone(),
                rule_id: rule.clone(),
            });
            for declaration in file.declarations.active {
                let slot = declaration.workload();
                let workload = format!("workload.consumer.{slot}");
                if workloads.insert(slot) {
                    graph.nodes.push(Node::Workload {
                        id: workload.clone(),
                        domain_id: DOMAIN.into(),
                    });
                }
                declaration.append_claim(
                    &mut graph,
                    ReferenceAnchor {
                        suffix: &format!("{label}-consumer.{slot}.{:05}", file.ordinal),
                        workload: &workload,
                        occurrence: &occurrence,
                        scan_run: &run,
                        capture_observation: &capture_observation,
                    },
                );
            }
        }
        graph::validate(graph, DOMAIN, graph::ValidationMode::Synthetic).ok()
    }
}

fn selection(lineage: &FormatLineage, version: u8) -> Option<Selection> {
    if version == SYSTEMD {
        return super::systemd_workloads::selection(lineage);
    }
    if version == ANSIBLE_VAULT {
        return super::ansible_vault_workloads::selection(lineage);
    }
    if matches!(version, NGINX_TLS | NGINX_PROXY_CERTIFICATE) {
        return super::nginx_tls_workloads::selection(lineage, version == NGINX_PROXY_CERTIFICATE);
    }
    if version == NGINX_TRUST_BUNDLE {
        return super::nginx_tls_workloads::authority_selection(lineage);
    }
    if matches!(version, NGINX_CLIENT_CRL | NGINX_UPSTREAM_CRL) {
        return super::nginx_tls_workloads::crl_selection(lineage, version == NGINX_UPSTREAM_CRL);
    }
    if matches!(version, APACHE_CLIENT_CRL | APACHE_UPSTREAM_CRL) {
        return super::apache_tls_workloads::crl_selection(lineage, version == APACHE_UPSTREAM_CRL);
    }
    if version == NGINX_PROXY_TLS {
        return super::nginx_proxy_tls_workloads::selection(lineage);
    }
    if version == SSH_CONFIG {
        return super::ssh_config_workloads::selection(lineage);
    }
    if version == COMPOSE {
        return super::compose_workloads::selection(lineage);
    }
    let mut samples = BTreeMap::from([(0, Vec::new())]);
    match version {
        NPM => {
            for (index, settings) in lineage.npm_registry_files()?.registries.iter().enumerate() {
                let entry = index as u16 + 1;
                for (name, file) in [
                    ("certfile", settings.certfile),
                    ("keyfile", settings.keyfile),
                ] {
                    if let Some(sample) = file.and_then(|file| file.occurrence()) {
                        samples
                            .entry(sample)
                            .or_default()
                            .push(Role { entry, name });
                    }
                }
            }
        }
        KUBECONFIG => {
            for ((entry, sample), roles) in lineage.kubeconfig_files()?.bindings() {
                samples
                    .entry(sample)
                    .or_default()
                    .extend(roles.into_iter().map(|name| Role { entry, name }));
            }
        }
        MAVEN => {
            for (entry, sample, _) in lineage.maven_server_files()?.bindings() {
                samples.entry(sample).or_default().push(Role {
                    entry,
                    name: "private-key",
                });
            }
        }
        PIP_TLS => {
            for settings in &lineage.pip_tls_files()?.sections {
                let entry = settings.section.workload();
                for (name, file) in [
                    ("cert", settings.cert),
                    ("client-cert", settings.client_cert),
                ] {
                    if let Some(sample) = file.and_then(|file| file.occurrence()) {
                        samples
                            .entry(sample)
                            .or_default()
                            .push(Role { entry, name });
                    }
                }
            }
        }
        AWS_PROFILE => {
            for (index, section) in lineage.aws_profiles()?.sections.iter().enumerate() {
                samples.entry(section.file).or_default().push(Role {
                    entry: index as u16,
                    name: "profile-section",
                });
            }
        }
        GRADLE => {
            for (role, file) in lineage.gradle_files()?.declarations() {
                if let Some(sample) = file.occurrence() {
                    samples.entry(sample).or_default().push(Role {
                        entry: 0,
                        name: role.label(),
                    });
                }
            }
        }
        CARGO_REGISTRY => {
            samples.get_mut(&0)?.push(Role {
                entry: 0,
                name: "Cargo manifest",
            });
            for file in &lineage.cargo_registry()?.files {
                samples.insert(
                    file.position,
                    vec![Role {
                        entry: 0,
                        name: "Registry credential file",
                    }],
                );
            }
        }
        APACHE_AUTH => {
            for (declaration, sample) in lineage.apache_auth_files()?.targets() {
                samples.entry(sample).or_default().push(Role {
                    entry: declaration,
                    name: "AuthUserFile",
                });
            }
        }
        GIT_CREDENTIAL => {
            for (entry, sample) in lineage.git_credential_files()?.targets() {
                samples.entry(sample).or_default().push(Role {
                    entry,
                    name: "Store file",
                });
            }
        }
        OPENVPN => {
            use super::openvpn_files::Material;

            for (index, declaration) in lineage.openvpn_files()?.declarations.iter().enumerate() {
                if let Material::File { reference } = declaration.material {
                    if let Some(sample) = reference.occurrence() {
                        samples.entry(sample).or_default().push(Role {
                            entry: index as u16 + 1,
                            name: declaration.role.label(),
                        });
                    }
                }
            }
        }
        NETWORKMANAGER => {
            use super::networkmanager_files::Material;

            for (index, declaration) in lineage
                .networkmanager_files()?
                .declarations
                .iter()
                .enumerate()
            {
                let Material::File { reference } = declaration.material else {
                    continue;
                };
                if let Some(sample) = reference.occurrence() {
                    samples.entry(sample).or_default().push(Role {
                        entry: index as u16 + 1,
                        name: declaration.role.label(),
                    });
                }
            }
        }
        GOOGLE_EXTERNAL_ACCOUNT => {
            let files = lineage.google_external_account()?;
            samples.get_mut(&0)?.push(Role {
                entry: 0,
                name: "Configuration",
            });
            if let Some(sample) = files.token_file.occurrence() {
                samples.entry(sample).or_default().push(Role {
                    entry: 0,
                    name: files.token_format.file_label(),
                });
            }
        }
        _ => return None,
    }
    Some(samples)
}

fn selected_ordinals(
    sources: &RecordedFormatSources,
    selection: &Selection,
) -> Option<BTreeSet<u32>> {
    selection
        .keys()
        .map(|&sample| sources.ordinal(sample))
        .collect()
}

/// One configuration-level dependency per selected file. The original
/// dependencies from individual declaration scopes remain in the graph.
pub(super) fn append_configuration_file_links(
    graph: &mut graph::Graph,
    kind: &str,
    bindings: impl Iterator<Item = (u16, u16)>,
) -> Option<()> {
    let mut files = BTreeMap::new();
    for (scope, sample) in bindings {
        files.entry(sample).or_insert(scope);
    }
    if files.is_empty() {
        return Some(());
    }
    let mut observation = graph
        .observations
        .iter()
        .find(|observation| observation.id == "observation.format.00")?
        .clone();
    observation.id = format!("observation.{kind}-config-file");
    observation.method = Method::StaticReference;
    observation.rule_id = format!("synthetic.{kind}-config-file.v1");
    for (sample, scope) in files {
        let reference = format!("reference.{scope}.{sample:05}");
        let mut link = graph
            .relationships
            .iter()
            .find(|edge| edge.id == reference)?
            .clone();
        link.id = format!("{kind}-file.00.{sample:02}");
        link.from_id.clone_from(&observation.subject_id);
        link.observation_ids = vec![
            observation.id.clone(),
            format!("observation.format.{sample:02}"),
        ];
        graph.relationships.push(link);
    }
    graph.observations.push(observation);
    Some(())
}
