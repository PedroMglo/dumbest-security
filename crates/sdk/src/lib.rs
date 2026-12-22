#![forbid(unsafe_code)]
//! Local, borrowed, read-only view over exactly one pre-authorized snapshot.
//! No path, storage handle, plugin, external transport or command capability.
pub use ds_domain::coverage::location_comparison;
pub use ds_domain::coverage::partition_review;
pub use ds_domain::coverage::partition_summary;
pub use ds_domain::coverage::symlink_profiles;
pub use ds_domain::credential_reuse::review as reuse_review;
pub use ds_domain::credential_reuse::RecordedReport as RecordedReuseReport;
pub use ds_domain::file_objects::history as file_object_history;
pub use ds_domain::file_objects::move_review;
pub use ds_domain::file_objects::UntrackedReason;
pub use ds_domain::formats::comparison::{
    Changes as FormatChanges, ComparisonSnapshot as FormatComparisonSnapshot,
    View as FormatComparisonView,
};
pub use ds_domain::formats::credential_coverage::{self, CredentialCoverage};
pub use ds_domain::formats::lineage::environment_files::{
    EnvironmentFileCoverage, EnvironmentFileRequirement,
};
pub use ds_domain::formats::lineage::{
    ansible_vault_workloads, apache_auth_workloads, aws_profile_workloads, aws_profiles,
    cargo_registry_workloads, compose_builds, compose_comparison, compose_configs,
    compose_environment, compose_mounts, compose_secrets, compose_workloads, file_workloads,
    git_credential_files, git_credential_workloads, gnupg_files, google_external_account_workloads,
    gradle_files, gradle_workloads, java_tls_files, kubeconfig_files, kubeconfig_workloads,
    maven_files, maven_workloads, networkmanager_comparison, networkmanager_files,
    networkmanager_workloads, nginx_proxy_tls_workloads, nginx_tls_files, npm_registry,
    npm_workloads, openvpn_files, openvpn_workloads, pip_tls_files, pip_tls_workloads,
    postgres_service_files, ssh_config_workloads, systemd_comparison, systemd_workloads,
    FileReference, FormatLineage, RecordedFormatSources, SystemdNameCoverage,
};
pub use ds_domain::formats::occurrence_review;
pub use ds_domain::formats::reconciliation as format_reconciliation;
pub use ds_domain::formats::registry_auth::{RegistryAuthDetails, RegistryEntry};
pub use ds_domain::formats::terraform_resources::TerraformResources;
pub use ds_domain::formats::{FormatEvidence, SampleEvidence};
pub use ds_domain::graph::{Confidence, NodeKind, Relationship};
pub use ds_domain::identity_lineage::journal::RecordedEvent;
pub use ds_domain::identity_lineage::journal::{
    asset_history as identity_asset_history, asset_timeline as identity_asset_timeline,
    audit as identity_journal, capture_comparison,
};
pub use ds_domain::identity_lineage::journal::{
    occurrence_comparison, occurrence_snapshot, Decision,
};
pub use ds_domain::identity_lineage::snapshot::{
    Context as IdentitySnapshotContext, FormatDeclaration as IdentityFormatDeclaration,
    VerifiedOccurrences, VisibleFormatEvidence as IdentityFormatEvidence,
};
pub use ds_domain::keepass::workloads as keepass_workloads;
pub use ds_domain::kubernetes::Location as KubernetesReferenceLocation;
pub use ds_domain::openpgp::gnupg as gnupg_keyrings;
pub use ds_domain::openpgp::workloads as openpgp_workloads;
pub use ds_domain::openpgp::{
    ComparisonView as OpenPgpComparison, InventoryEntry as OpenPgpInventoryEntry, OpenPgpSnapshot,
    RecordedOpenPgpInventory, RecordedOpenPgpPair,
};
pub use ds_domain::scan_lineage::capture as capture_lineage;
pub use ds_domain::scan_lineage::Declaration as WorkloadDeclaration;
pub use ds_domain::snapshot::Profile;
pub use ds_domain::ssh::{
    certificate as ssh_certificate, Comparison as SshComparison,
    InventoryEntry as SshInventoryEntry, RecordedSshSources,
};
pub use ds_domain::ssh::{
    configuration as ssh_configuration, known_hosts as ssh_config_known_hosts,
    workloads as ssh_workloads,
};
pub use ds_domain::triage;
pub use ds_domain::x509::comparison as x509_comparison;
pub use ds_domain::x509::java_tls::workloads as java_tls_workloads;
pub use ds_domain::x509::java_tls::{JavaStore, JavaTlsStores};
pub use ds_domain::x509::request as x509_request_comparison;
pub use ds_domain::x509::revocation_comparison as x509_revocation_comparison;
pub use ds_domain::x509::systemd as systemd_certificates;
pub use ds_domain::x509::tls_key_history;
pub use ds_domain::x509::workloads as x509_workloads;
pub use ds_domain::x509::{
    apache_tls as apache_tls_certificates, nginx_tls as nginx_tls_certificates,
    postgres_tls as postgres_tls_certificates,
};
pub use ds_domain::x509::{instant as x509_instant, RevocationReport as X509RevocationReport};
pub use ds_domain::x509::{
    Algorithm as X509Algorithm, BundlePage as X509BundlePage, CertificatePosition,
    DeclaredTlsKeyFile, Pkcs12Coverage, RecordedCertificateSources, TlsFileTarget,
    TlsKeyDeclarationChange, TlsKeyDeclarationCounts, TlsKeyRole,
};
pub use ds_lineage::plan::reuse as reuse_rotation;
pub mod identity_impact;
pub mod overview;
use ds_domain::{
    formats::{FormatSnapshot, FormatTreeCoverage},
    graph::{Observation, ScanRun, ValidatedGraph, ValidationMode},
};
pub use ds_governance::Review;
use ds_isolation::OfflineGuard;
pub use ds_lineage::{
    catalog::{Filter, Page},
    format_impact, kubernetes,
    plan::{Assessment, Change},
    timeline::{ImpactChanges, ImpactDiff, Timeline, Transition},
    Direction, Limits, QueryResult,
};
use overview::Overview;
use serde::Serialize;
use std::{collections::BTreeMap, sync::OnceLock};

pub const CONTRACT_VERSION: u32 = 1;
pub struct Session<'a> {
    _guard: std::marker::PhantomData<&'a OfflineGuard>,
    graph: &'a ValidatedGraph,
    traversal: ds_lineage::Traversal<'a>,
    tree_coverage: Option<FormatTreeCoverage>,
    format_snapshot: Option<FormatSnapshot>,
    ssh_comparison: Option<SshComparison>,
    overview: OnceLock<Overview>,
}
#[derive(Serialize)]
pub struct Catalog<'a> {
    pub page: Page,
    pub observations: Vec<&'a Observation>,
    pub runs: &'a [ScanRun],
}
#[derive(Serialize)]
pub struct IdentityEvidenceMatches<'graph, 'evidence> {
    #[serde(flatten)]
    pub catalog: Catalog<'graph>,
    pub label: &'static str,
    pub formats_through: i64,
    pub declarations: BTreeMap<String, &'evidence IdentityFormatDeclaration>,
}

#[derive(Serialize)]
pub struct Response<T> {
    pub schema_version: u32,
    pub synthetic: bool,
    pub result: T,
}
impl<'a> Session<'a> {
    /// Caller supplies the authorized domain and evidence mode independently
    /// of graph data. This binding cannot authenticate a person or process.
    pub fn bind(
        _guard: &'a OfflineGuard,
        graph: &'a ValidatedGraph,
        domain: &str,
        mode: ValidationMode,
    ) -> Option<Self> {
        Self::bind_graph(graph, domain, mode)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn bind_desktop(
        _guard: &'a ds_isolation::DesktopGuard,
        graph: &'a ValidatedGraph,
        domain: &str,
        mode: ValidationMode,
    ) -> Option<Self> {
        Self::bind_graph(graph, domain, mode)
    }

    fn bind_graph(graph: &'a ValidatedGraph, domain: &str, mode: ValidationMode) -> Option<Self> {
        (domain == graph.domain() && mode == graph.mode()).then_some(Self {
            _guard: std::marker::PhantomData,
            graph,
            traversal: ds_lineage::Traversal::new(graph),
            tree_coverage: None,
            format_snapshot: None,
            ssh_comparison: None,
            overview: OnceLock::new(),
        })
    }

    /// Attach the coverage supplied by the format snapshot for this view.
    pub fn with_tree_coverage(mut self, coverage: Option<FormatTreeCoverage>) -> Self {
        self.tree_coverage = coverage;
        self.format_snapshot = None;
        self.overview = OnceLock::new();
        self
    }

    /// Attach the authorized format report used to build this synthetic view.
    pub fn with_format_snapshot(mut self, snapshot: &FormatSnapshot) -> Self {
        self.tree_coverage = None;
        self.format_snapshot = Some(snapshot.clone());
        self.overview = OnceLock::new();
        self
    }

    /// Attach the derived comparison from the same authorized SSH snapshot.
    pub fn with_ssh_comparison(mut self, comparison: Option<SshComparison>) -> Self {
        self.ssh_comparison = comparison;
        self
    }

    pub fn ssh_comparison(&self) -> Option<&SshComparison> {
        self.ssh_comparison.as_ref()
    }

    fn response<T>(&self, result: T) -> Response<T> {
        Response {
            schema_version: CONTRACT_VERSION,
            synthetic: self.graph.mode() == ValidationMode::Synthetic,
            result,
        }
    }
    pub fn catalog(&self, filter: Filter<'_>) -> Option<Response<Catalog<'a>>> {
        let page = ds_lineage::catalog::search(self.graph, filter).ok()?;
        Some(self.catalog_page(page))
    }

    pub fn catalog_by_profile(
        &self,
        filter: Filter<'_>,
        profile: Profile,
    ) -> Option<Response<Catalog<'a>>> {
        let page = ds_lineage::catalog::search_profile(self.graph, filter, profile).ok()?;
        Some(self.catalog_page(page))
    }

    pub fn catalog_by_format_evidence(
        &self,
        filter: Filter<'_>,
        evidence: FormatEvidence,
    ) -> Option<Response<Catalog<'a>>> {
        let page =
            ds_lineage::catalog::search_format_evidence(self.graph, filter, evidence).ok()?;
        Some(self.catalog_page(page))
    }

    pub fn catalog_by_format_evidence_pair(
        &self,
        filter: Filter<'_>,
        first: FormatEvidence,
        second: FormatEvidence,
    ) -> Option<Response<Catalog<'a>>> {
        let page =
            ds_lineage::catalog::search_format_evidence_pair(self.graph, filter, first, second)
                .ok()?;
        Some(self.catalog_page(page))
    }

    /// Search effective declarations projected with the authorized identity graph.
    /// A declaration selects a row and keeps its receipt separate from graph observations.
    pub fn catalog_by_declared_format_evidence<'evidence>(
        &self,
        filter: Filter<'_>,
        declarations: &'evidence IdentityFormatEvidence,
        evidence: FormatEvidence,
    ) -> Option<Response<IdentityEvidenceMatches<'a, 'evidence>>> {
        let page = ds_lineage::catalog::search_declared_format_evidence(
            self.graph,
            filter,
            declarations,
            evidence,
        )
        .ok()?;
        let matched = page
            .items
            .iter()
            .map(|item| Some((item.id.clone(), declarations.members.get(&item.id)?)))
            .collect::<Option<_>>()?;
        Some(self.response(IdentityEvidenceMatches {
            catalog: self.catalog_page(page).result,
            label: evidence.label(),
            formats_through: declarations.through,
            declarations: matched,
        }))
    }

    /// Review rule applicability for all samples in the attached report.
    pub fn credential_coverage(
        &self,
        evidence: FormatEvidence,
    ) -> Option<Response<CredentialCoverage>> {
        if self.graph.mode() != ValidationMode::Synthetic {
            return None;
        }
        Some(
            self.response(
                self.format_snapshot
                    .as_ref()?
                    .credential_coverage(evidence)?,
            ),
        )
    }

    fn catalog_page(&self, page: Page) -> Response<Catalog<'a>> {
        let ids: std::collections::BTreeSet<_> = page.items.iter().map(|n| n.id.as_str()).collect();
        let g = self.graph.graph();
        let observations = g
            .observations
            .iter()
            .filter(|o| ids.contains(o.subject_id.as_str()))
            .collect();
        self.response(Catalog {
            page,
            observations,
            runs: &g.scan_runs,
        })
    }
    pub fn lineage(
        &self,
        id: &str,
        direction: Direction,
        at: Option<&str>,
        limits: Limits,
    ) -> Option<Response<QueryResult>> {
        Some(self.response(self.traversal.lineage(id, direction, at, limits).ok()?))
    }
    pub fn timeline(
        &self,
        id: &str,
        start: &str,
        end: &str,
        known: Option<&str>,
    ) -> Option<Response<ds_lineage::timeline::Timeline<'a>>> {
        Some(self.response(ds_lineage::timeline::compare(self.graph, id, start, end, known).ok()?))
    }
    pub fn impact_at(
        &self,
        id: &str,
        at: &str,
        known: Option<&str>,
        limits: Limits,
    ) -> Option<Response<QueryResult>> {
        Some(
            self.response(ds_lineage::timeline::impact_at(self.graph, id, at, known, limits).ok()?),
        )
    }
    pub fn impact_diff(
        &self,
        id: &str,
        start: &str,
        end: &str,
        known: Option<&str>,
        limits: Limits,
    ) -> Option<Response<ImpactDiff>> {
        Some(self.response(
            ds_lineage::timeline::impact_diff(self.graph, id, start, end, known, limits).ok()?,
        ))
    }
    pub fn impact(&self, id: &str, limits: Limits) -> Option<Response<QueryResult>> {
        Some(self.response(self.traversal.impact(id, limits).ok()?))
    }
    pub fn plan(&self, id: &str, change: Change, limits: Limits) -> Option<Response<Assessment>> {
        Some(self.response(ds_lineage::plan::assess(self.graph, id, change, limits)?))
    }
    pub fn review(&self, at: &str) -> Option<Response<ds_governance::Review>> {
        Some(self.response(ds_governance::evaluate(self.graph, at, Default::default()).ok()?))
    }
    pub fn identity(&self, id: &str) -> Option<Response<ds_lineage::identity::Membership<'a>>> {
        Some(self.response(ds_lineage::identity::inspect(self.graph, id)?))
    }
    pub fn overview(&self) -> Response<&Overview> {
        self.response(self.overview.get_or_init(|| {
            let mut overview = Overview::summarize(self.graph);
            if let Some(snapshot) = &self.format_snapshot {
                overview.tree_coverage = snapshot.tree_coverage();
                overview.tree_skips = snapshot.tree_skips();
                overview.tree_window = snapshot.tree_window();
            } else {
                overview.tree_coverage = self.tree_coverage;
            }
            overview
        }))
    }
    pub fn coverage(&self) -> Response<&'a [ScanRun]> {
        self.response(&self.graph.graph().scan_runs)
    }
}
