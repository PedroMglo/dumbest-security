#![forbid(unsafe_code)]
//! Native catalog widget with bundled fonts. No windowing, clipboard,
//! navigation, persistence, file loading or external resource integration.
mod apache_tls_certificate_comparison;
mod aws_profile_comparison;
mod capture_comparison;
mod capture_coverage;
mod capture_format_impact;
mod capture_impact_comparison;
mod capture_lineage_comparison;
mod certificate_expiry;
mod compose_comparison;
mod file_object_history;
mod file_workload_comparison;
mod file_workload_review;
mod format_comparison;
mod format_impact;
mod format_reconciliation;
mod identity_comparison;
mod identity_format_impact;
mod identity_occurrence;
mod java_tls_workload_comparison;
mod keepass_workload_comparison;
mod kubernetes;
mod kubernetes_comparison;
mod networkmanager_comparison;
mod occurrence_format_review;
mod openpgp_workload_comparison;
mod openpgp_workload_review;
mod overview;
mod paired_occurrence_formats;
mod partition_credential_survey;
mod partition_location_comparison;
mod partition_read_gaps;
mod partition_review;
mod partition_summary;
mod postgres_client_certificate_comparison;
mod recorded_reuse;
mod reuse_review;
mod ssh_certificate;
mod ssh_config_known_hosts;
mod ssh_workload_review;
mod systemd_comparison;
mod temporal;
mod triage;
mod verified_format_impact;
mod x509_request_comparison;
mod x509_revocation;
mod x509_workload_comparison;
pub use apache_tls_certificate_comparison::show_apache_tls_certificate_comparison;
mod nginx_tls_certificate_comparison;
mod tls_key_file_history;
pub use capture_comparison::show_capture_comparison;
pub use capture_coverage::CaptureCoverageView;
mod symlink_profiles;
pub use capture_format_impact::{show_capture_format_impact, CaptureFormatImpactSetView};
pub use capture_impact_comparison::show_capture_impact_comparison;
pub use certificate_expiry::BundleExpiry;
pub use compose_comparison::show_compose_comparison;
use ds_sdk::{
    Direction, Filter, FormatEvidence, IdentityFormatEvidence, IdentitySnapshotContext, Limits,
    NodeKind, Profile, Session,
};
use egui::{Color32, RichText};
pub use file_object_history::{show_file_object_history, show_move_review};
pub use format_comparison::show_format_comparison;
pub use format_reconciliation::show_format_reconciliation;
pub use identity_comparison::IdentityComparison;
pub use identity_occurrence::{
    show_identity_asset_history, show_identity_asset_timeline, show_identity_journal,
    IdentityOccurrence,
};
pub use java_tls_workload_comparison::show_java_tls_workload_comparison;
pub use kubernetes_comparison::KubernetesComparison;
pub use networkmanager_comparison::show_networkmanager_comparison;
pub use nginx_tls_certificate_comparison::show_nginx_tls_certificate_comparison;
pub use occurrence_format_review::{show_occurrence_format_history, show_occurrence_format_review};
pub use paired_occurrence_formats::show_paired_occurrence_formats;
pub use partition_credential_survey::PartitionCredentialSurveyView;
pub use partition_location_comparison::show_partition_location_comparison;
pub use partition_read_gaps::PartitionReadGapsView;
pub use partition_review::{PartitionReadinessSummaryView, PartitionReviewView};
pub use partition_summary::show_partition_summary;
pub use postgres_client_certificate_comparison::show_postgres_client_certificate_comparison;
pub use recorded_reuse::show_recorded_reuse;
pub use reuse_review::ReuseReview;
use std::collections::BTreeSet;
pub use symlink_profiles::show_symlink_profiles;
pub use systemd_comparison::show_systemd_comparison;
pub use tls_key_file_history::show_tls_key_file_history;
pub use triage::CatalogTriage;
pub use x509_revocation::{show_x509_revocation, show_x509_revocation_comparison};
pub use x509_workload_comparison::show_x509_workload_comparison;

const VERIFIED_FORMAT_LABEL: &str = "Recorded file version matched";

fn show_certificate_sources(
    ui: &mut egui::Ui,
    sources: &ds_sdk::RecordedCertificateSources,
    explorer: &Explorer<'_>,
) -> Option<String> {
    use ds_sdk::postgres_tls_certificates::{ClientPath, ReviewReport};
    let java = explorer.java_tls_stores.as_ref();
    let workloads = explorer.java_tls_workloads.as_ref();
    let postgres = explorer.postgres_tls_certificate.as_ref();
    let revocation_lists = &explorer.certificate_revocation_lists;
    let inventory_effective = workloads.is_none_or(|review| review.inventory_effective);
    let coverage = explorer
        .pkcs12_coverage
        .as_ref()
        .filter(|_| inventory_effective);
    if let Some(review) = &explorer.apache_tls_certificate {
        ui.heading("Verified Apache server certificate");
        ui.small(format!(
            "Declaration {} · {}",
            review.declaration,
            review.scope.label()
        ));
        ui.small(format!("Offline verification · {}", review.verification_at));
        if review.has_includes {
            ui.small("Include directives outside this view");
        }
        for (label, id) in [
            (
                format!("Configuration · occ.{:05}", review.configuration_ordinal),
                &review.configuration,
            ),
            (
                format!(
                    "Server certificate file · occ.{:05}",
                    review.certificate_ordinal
                ),
                &review.certificate_file,
            ),
            ("Verified leaf version".into(), &review.leaf_version),
        ] {
            if ui.button(label).clicked() {
                return Some(id.clone());
            }
        }
        if let Some(key_file) =
            file_workload_review::show_tls_key_files(ui, &review.declared_key_files, |scope| {
                scope.label()
            })
        {
            return Some(key_file);
        }
        ui.separator();
    }
    if let Some(ReviewReport::Server(review)) = postgres {
        ui.heading("Verified PostgreSQL server certificate");
        ui.small(review.tls.label());
        if review.has_includes {
            ui.small("Include directives outside this view");
        }
        ui.small(format!("Offline verification · {}", review.verification_at));
        if ui
            .button(format!(
                "Configuration · occ.{:05}",
                review.configuration_ordinal
            ))
            .clicked()
        {
            return Some(review.configuration.clone());
        }
        if ui
            .button(format!(
                "Server certificate file · occ.{:05}",
                review.certificate_ordinal
            ))
            .clicked()
        {
            return Some(review.certificate_file.clone());
        }
        if ui.button("Verified leaf version").clicked() {
            return Some(review.leaf_version.clone());
        }
        ui.separator();
    }
    if let Some(ReviewReport::Client(review)) = postgres {
        ui.heading("libpq client certificate");
        let status = match review.path {
            ClientPath::Verified { .. } => "Verified client path",
            ClientPath::Revoked { .. } => "Client path refused · Revoked certificate",
        };
        ui.small(format!("{status} · {}", review.verification_at));
        if ui
            .button(format!(
                "Service configuration · occ.{:05}",
                review.configuration_ordinal
            ))
            .clicked()
        {
            return Some(review.configuration.clone());
        }
        let selected = egui::ScrollArea::vertical()
            .id_salt("postgres-client-certificate-profiles")
            .max_height(155.0)
            .show(ui, |ui| {
                for profile in &review.profiles {
                    if ui.button(format!("Service {}", profile.profile)).clicked() {
                        return Some(profile.workload.clone());
                    }
                    if ui
                        .button(format!(
                            "Client certificate file · occ.{:05}",
                            profile.certificate_ordinal
                        ))
                        .clicked()
                    {
                        return Some(profile.certificate_file.clone());
                    }
                }
                None
            })
            .inner;
        if selected.is_some() {
            return selected;
        }
        if ui.button("Client leaf version").clicked() {
            return Some(review.leaf_version.clone());
        }
        ui.separator();
    }
    if !revocation_lists.is_empty() {
        ui.heading("Revocation lists used");
        for list in revocation_lists {
            let status = if list.check.revoked_at.is_some() {
                "Revoked"
            } else {
                "Checked"
            };
            if ui
                .button(format!(
                    "CRL occ.{:05} · version.{} · {status}",
                    list.ordinal, list.check.certificate
                ))
                .clicked()
            {
                return Some(list.file.clone());
            }
        }
        ui.separator();
    }
    if let Some(review) = workloads {
        ui.heading("Declared catalog workloads");
        ui.small(format!(
            "Effective {} · Known {}",
            review.effective_at, review.known_at
        ));
        ui.small(format!("Attachments through {}", review.references_through));
        let selected = egui::ScrollArea::vertical()
            .id_salt("java-tls-workload-files")
            .max_height(155.0)
            .show(ui, |ui| {
                for file in &review.files {
                    ui.label(format!(
                        "{} · occ.{:05}",
                        file.roles.join(" / "),
                        file.ordinal
                    ));
                    for declaration in &file.declarations.active {
                        let slot = declaration.workload();
                        if ui.button(format!("Workload {slot} · direct")).clicked() {
                            return Some(format!("workload.consumer.{slot}"));
                        }
                    }
                    for slot in &file.workloads_via_configuration {
                        if ui
                            .button(format!("Workload {slot} · via configuration"))
                            .clicked()
                        {
                            return Some(format!("workload.consumer.{slot}"));
                        }
                    }
                    if file.declarations.active.is_empty()
                        && file.workloads_via_configuration.is_empty()
                    {
                        ui.small("No active declarations");
                    }
                }
                None
            })
            .inner;
        if selected.is_some() {
            return selected;
        }
        ui.separator();
    }
    if let Some(java) = java {
        use ds_sdk::JavaStore;
        ui.heading("Java TLS stores");
        let configuration = if java.configuration_source() == "properties" {
            "Properties file"
        } else {
            "Configuration"
        };
        if ui
            .button(format!(
                "{configuration} · occ.{:05}",
                java.configuration_ordinal
            ))
            .clicked()
        {
            return Some(sources.file_resource_id(java.configuration_ordinal));
        }
        for (role, store) in java.roles() {
            let status = match store {
                JavaStore::Selected {
                    ordinal,
                    pkcs12_observed,
                    ..
                } => {
                    let unread =
                        coverage.and_then(|coverage| coverage.unread_encrypted_safes_at(ordinal));
                    let count = if inventory_effective {
                        store
                            .certificate_positions_with_coverage(sources, coverage)
                            .count()
                    } else {
                        0
                    };
                    if ui.button(format!("{role} · occ.{ordinal:05}")).clicked() {
                        return Some(sources.file_resource_id(ordinal));
                    }
                    if pkcs12_observed || unread.is_some() {
                        ui.small("PKCS#12 observed");
                    }
                    if let Some(unread) = unread {
                        ui.small(format!("Unread encrypted PKCS#12 safes · {unread}"));
                    }
                    if count > 0 || unread.is_some() {
                        ui.small(format!("Certificate positions · {count}"));
                    } else if store.observed_format().is_some() {
                        ui.small("Certificate inventory unavailable");
                    } else {
                        ui.small("Store format evidence unavailable");
                    }
                    continue;
                }
                JavaStore::Unselected {} => "Outside selection",
                JavaStore::Deferred {} => "Deferred",
                JavaStore::Empty {} => "Empty",
            };
            ui.label(format!("{role} · {status}"));
        }
        ui.separator();
    }
    ui.heading("Recorded certificate files");
    ui.label(format!(
        "Capture {} · {} of {} file occurrences",
        sources.capture.sequence,
        sources.files.len(),
        sources.capture.candidates
    ));
    ui.small(format!("Captured {}", sources.capture.completed_at));
    if let Some(page) = sources.bundle_page {
        if let Some(count) = page.member_count() {
            let start = usize::from(page.start);
            ui.label(format!(
                "Bundle positions {}–{} · {} total",
                start,
                start + count - 1,
                page.total
            ));
        }
    }
    if !sources.capture.complete {
        ui.small("Partial metadata coverage");
    }
    if let Some(ds_sdk::Pkcs12Coverage::Recorded { files }) = coverage {
        for file in files.iter().filter(|file| {
            !java.is_some_and(|java| {
                java.roles()
                    .any(|(_, role)| role.ordinal() == Some(file.ordinal))
            })
        }) {
            if ui
                .button(format!(
                    "occ.{:05} · Unread encrypted PKCS#12 safes · {}",
                    file.ordinal, file.unread_encrypted_safes
                ))
                .clicked()
            {
                return Some(sources.file_resource_id(file.ordinal));
            }
        }
    }
    let mut selected = None;
    for position in sources.positions().filter(|_| inventory_effective) {
        ui.horizontal(|ui| {
            if ui
                .button(format!(
                    "occ.{:05} · Certificate {}",
                    position.ordinal, position.in_file
                ))
                .clicked()
            {
                selected = Some(position.occurrence_id());
            }
            ui.monospace(format!("version.{}", position.certificate));
        });
    }
    selected
}

fn show_openpgp_sources(
    ui: &mut egui::Ui,
    reports: &[ds_sdk::RecordedOpenPgpInventory],
) -> Option<String> {
    ui.heading("Recorded OpenPGP files");
    egui::ScrollArea::vertical()
        .show(ui, |ui| {
            let mut selected = None;
            for report in reports {
                ui.label(format!(
                    "Capture {} · {} of {} file occurrences",
                    report.capture.sequence,
                    report.files.len(),
                    report.capture.candidates
                ));
                ui.small(format!("Observed {}", report.observed_at));
                if !report.capture.complete {
                    ui.small("Partial metadata coverage");
                }
                for file in &report.files {
                    ui.strong(format!(
                        "occ.{:05} · {}",
                        file.ordinal,
                        file.inventory.encoding.label()
                    ));
                    if file.inventory.entries.is_empty() {
                        ui.small("No key records");
                    }
                    for entry in &file.inventory.entries {
                        if show_openpgp_packet(ui, entry) {
                            selected = Some(entry.occurrence.clone());
                        }
                    }
                    ui.add_space(8.);
                }
            }
            selected
        })
        .inner
}

fn show_openpgp_packet(ui: &mut egui::Ui, entry: &ds_sdk::OpenPgpInventoryEntry) -> bool {
    ui.horizontal(|ui| {
        let selected = ui.button(&entry.occurrence).clicked();
        if let Some(blob) = entry.blob {
            ui.monospace(format!("Record {blob}"));
        }
        ui.monospace(format!("Packet {}", entry.packet));
        ui.monospace(&entry.asset);
        selected
    })
    .inner
}

enum GnuPgKeyrings<'a> {
    Review(ds_sdk::gnupg_keyrings::Report<'a>),
    Comparison(ds_sdk::gnupg_keyrings::comparison::ComparisonReport<'a>),
    Ownertrust(ds_sdk::gnupg_keyrings::ownertrust::Report<'a>),
    OwnertrustComparison(ds_sdk::gnupg_keyrings::ownertrust::comparison::ComparisonReport<'a>),
}

impl GnuPgKeyrings<'_> {
    fn label(&self) -> &'static str {
        match self {
            Self::Review(_) => "GnuPG keyrings",
            Self::Comparison(_) => "GnuPG keyring comparison",
            Self::Ownertrust(_) => "GnuPG ownertrust",
            Self::OwnertrustComparison(_) => "GnuPG ownertrust comparison",
        }
    }

    fn show(&self, ui: &mut egui::Ui) -> Option<String> {
        ui.heading(self.label());
        egui::ScrollArea::vertical()
            .show(ui, |ui| match self {
                Self::Review(report) => show_gnupg_capture(ui, report, ""),
                Self::Ownertrust(report) => show_gnupg_ownertrust(ui, report),
                Self::OwnertrustComparison(report) => show_gnupg_ownertrust_comparison(ui, report),
                Self::Comparison(report) => {
                    ui.label(format!("Compared {}", report.compared_at));
                    for (label, keys) in [
                        ("Observed in both", &report.observed_in_both),
                        ("Observed earlier only", &report.observed_earlier_only),
                        ("Observed later only", &report.observed_later_only),
                    ] {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(label);
                            ui.monospace(if keys.is_empty() {
                                "None".into()
                            } else {
                                keys.join(", ")
                            });
                        });
                    }
                    ui.small("Missing links cannot establish safety.");
                    ui.separator();
                    let earlier = show_gnupg_capture(ui, &report.earlier, "earlier.");
                    ui.separator();
                    let later = show_gnupg_capture(ui, &report.later, "later.");
                    later.or(earlier)
                }
            })
            .inner
    }
}

fn show_gnupg_ownertrust_comparison(
    ui: &mut egui::Ui,
    report: &ds_sdk::gnupg_keyrings::ownertrust::comparison::ComparisonReport<'_>,
) -> Option<String> {
    ui.label(format!("Compared {}", report.compared_at));
    ui.small("Missing declarations leave the trust state unknown.");
    if report.changes.is_empty() {
        ui.label("No matched ownertrust declarations in either capture");
    }
    let mut selected = None;
    for row in &report.changes {
        ui.horizontal_wrapped(|ui| {
            if ui.button(&row.key).clicked() {
                selected = Some(row.key.clone());
            }
            ui.label(row.outcome.label());
            for (label, declaration) in [("Earlier", &row.earlier), ("Later", &row.later)] {
                if let Some(declaration) = declaration {
                    let flag = if declaration.disabled {
                        " · disabled"
                    } else {
                        ""
                    };
                    if ui
                        .button(format!("{label} · {}{flag}", declaration.level.label()))
                        .clicked()
                    {
                        selected = Some(declaration.declaration.clone());
                    }
                }
            }
        });
    }
    for (label, side) in [
        ("Earlier capture", &report.earlier),
        ("Later capture", &report.later),
    ] {
        let opened = ui.collapsing(label, |ui| show_gnupg_ownertrust(ui, side));
        selected = opened.body_returned.flatten().or(selected);
    }
    selected
}

fn show_gnupg_ownertrust(
    ui: &mut egui::Ui,
    report: &ds_sdk::gnupg_keyrings::ownertrust::Report<'_>,
) -> Option<String> {
    ui.label(format!("Observed {}", report.observed_at));
    ui.small("Ownertrust records the exporting user's confidence in a key holder's certification of other keys.");
    let mut selected = None;
    if let Some(sources) = report.sources {
        ui.label(format!(
            "Capture {} · {}",
            sources.capture.sequence, sources.capture.completed_at
        ));
        let [keyring, export] = sources.occurrences();
        for (label, file) in [("Public keyring", keyring), ("Ownertrust export", export)] {
            ui.horizontal(|ui| {
                ui.label(label);
                if ui.button(&file).clicked() {
                    selected = Some(file);
                }
            });
        }
    }
    for (count, label) in [
        (
            usize::from(report.coverage.unmatched_records),
            "Unmatched records",
        ),
        (
            usize::from(report.coverage.ambiguous_records),
            "Ambiguous records",
        ),
        (
            usize::from(report.coverage.unsupported_records),
            "Unsupported records",
        ),
        (
            report.other_primary_keys,
            "Primary keys with unsupported fingerprint versions",
        ),
    ] {
        if count > 0 {
            ui.label(format!("{label} · {count}"));
        }
    }
    if report.assignments.is_empty() {
        ui.label("No matched ownertrust declarations");
    }
    for entry in &report.assignments {
        ui.horizontal(|ui| {
            if ui.button(&entry.declaration).clicked() {
                selected = Some(entry.declaration.clone());
            }
            ui.monospace(&entry.key);
            ui.label(entry.level.label());
            if entry.disabled {
                ui.small("Disable flag recorded");
            }
        });
    }
    ui.separator();
    for entry in &report.inventory.entries {
        if show_openpgp_packet(ui, entry) {
            selected = Some(entry.occurrence.clone());
        }
    }
    selected
}

fn show_gnupg_capture(
    ui: &mut egui::Ui,
    report: &ds_sdk::gnupg_keyrings::Report<'_>,
    prefix: &str,
) -> Option<String> {
    use ds_sdk::gnupg_keyrings::Contents;

    ui.label(format!(
        "Capture {} · Configuration occ.{:05}",
        report.capture.sequence, report.configuration_ordinal
    ));
    if report.declarations.no_keyring {
        ui.label("The configuration disables keyrings");
    } else if report.keyrings.is_empty() {
        ui.label("No declared keyrings in the selection");
    }
    let mut selected = None;
    for keyring in &report.keyrings {
        ui.horizontal(|ui| {
            let sample = format!("{prefix}sample.{:02}", keyring.sample);
            if ui.button(&sample).clicked() {
                selected = Some(sample);
            }
            ui.monospace(format!("occ.{:05}", keyring.ordinal));
            for role in &keyring.roles {
                ui.label(role.label());
            }
        });
        match &keyring.contents {
            Contents::NotInventoried => {
                ui.small("No matching inventory");
            }
            Contents::Incompatible { encoding } => {
                ui.small(format!("Incompatible OpenPGP encoding · {encoding:?}"));
            }
            Contents::Inventoried { inventory } if inventory.entries.is_empty() => {
                ui.small("No public-key packets observed");
            }
            Contents::Inventoried { inventory } => {
                for entry in &inventory.entries {
                    if show_openpgp_packet(ui, entry) {
                        selected = Some(entry.occurrence.clone());
                    }
                }
            }
        }
        ui.add_space(8.);
    }
    selected
}

fn show_ssh_sources(ui: &mut egui::Ui, captures: &[ds_sdk::RecordedSshSources]) -> Option<String> {
    ui.heading("Recorded SSH files");
    egui::ScrollArea::vertical()
        .show(ui, |ui| {
            let mut selected = None;
            let mut index = 0;
            for sources in captures {
                ui.label(format!(
                    "Capture {} · {} of {} file occurrences",
                    sources.capture.sequence,
                    sources.files.len(),
                    sources.capture.candidates
                ));
                ui.small(format!("Captured {}", sources.capture.completed_at));
                if !sources.capture.complete {
                    ui.small("Partial metadata coverage");
                }
                for file in &sources.files {
                    if file.lines.is_empty() {
                        ui.monospace(format!("occ.{:05} · No key records", file.ordinal));
                    }
                    for line in &file.lines {
                        let entry = format!("entry.{index:02}");
                        index += 1;
                        ui.horizontal(|ui| {
                            if ui.button(&entry).clicked() {
                                selected = Some(entry);
                            }
                            ui.monospace(format!("occ.{:05} · Line {line}", file.ordinal));
                        });
                    }
                }
                ui.add_space(8.);
            }
            selected
        })
        .inner
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Overview,
    Lineage,
    Impact,
    Timeline,
    Review,
    References,
    EvidenceImpact,
    VerifiedFormatImpact,
    CertificateSources,
    CertificateExpiry,
    X509RequestComparison,
    SshSources,
    OpenPgpSources,
    OpenPgpWorkloadReview,
    OpenPgpWorkloadComparison,
    FileWorkloadReview,
    KeepassWorkloadComparison,
    PipTlsWorkloadComparison,
    GradleWorkloadComparison,
    CargoRegistryWorkloadComparison,
    GoogleExternalAccountWorkloadComparison,
    CaptureLineageComparison,
    AwsProfileComparison,
}

/// The session cannot be replaced. Drop the whole view on a domain change.
pub struct Explorer<'a> {
    session: Session<'a>,
    prefix: String,
    after: Option<String>,
    kind: Option<NodeKind>,
    profile: Option<Profile>,
    format_evidence: Option<FormatEvidence>,
    format_refinement: Option<FormatEvidence>,
    format_impact: Option<format_impact::View>,
    selected: Option<String>,
    view: View,
    temporal: temporal::Comparison<'a>,
    at: String,
    review: Option<ds_sdk::Review>,
    review_at: String,
    capture_lineage: Option<ds_sdk::capture_lineage::Source>,
    capture_lineage_comparison: Option<ds_sdk::capture_lineage::comparison::Report<'a>>,
    aws_profile_comparison: Option<ds_sdk::aws_profiles::comparison::Report<'a>>,
    identity_snapshot: Option<IdentitySnapshotContext>,
    identity_formats: Option<IdentityFormatEvidence>,
    identity_workload_after: Option<String>,
    verified_format_impact: Option<verified_format_impact::View>,
    kubernetes: Option<ds_sdk::kubernetes::Findings>,
    x509_comparison: Option<ds_sdk::x509_comparison::View<'a>>,
    x509_request_comparison: Option<&'a ds_sdk::x509_request_comparison::Comparison>,
    certificate_sources: Option<ds_sdk::RecordedCertificateSources>,
    certificate_expiry: Option<certificate_expiry::View<'a>>,
    pkcs12_coverage: Option<ds_sdk::Pkcs12Coverage>,
    java_tls_stores: Option<ds_sdk::JavaTlsStores>,
    postgres_tls_certificate: Option<ds_sdk::postgres_tls_certificates::ReviewReport<'a>>,
    apache_tls_certificate: Option<ds_sdk::apache_tls_certificates::Report<'a>>,
    certificate_revocation_lists: Vec<ds_sdk::x509_workloads::RecordedCrlCheck<'a>>,
    java_tls_workloads: Option<ds_sdk::java_tls_workloads::Report<'a>>,
    ssh_sources: Vec<ds_sdk::RecordedSshSources>,
    ssh_certificates: Option<Vec<ds_sdk::SshInventoryEntry>>,
    ssh_configuration: Option<ds_sdk::ssh_configuration::Report<'a>>,
    ssh_configuration_comparison:
        Option<ds_sdk::ssh_configuration::comparison::ComparisonReport<'a>>,
    ssh_workloads: Option<ds_sdk::ssh_workloads::Report<'a>>,
    file_workloads: Option<file_workload_review::Report<'a>>,
    keepass_workload_comparison: Option<ds_sdk::keepass_workloads::comparison::Report<'a>>,
    file_workload_comparison: Option<file_workload_comparison::Report<'a>>,
    openpgp_sources: Vec<ds_sdk::RecordedOpenPgpInventory>,
    gnupg_keyrings: Option<GnuPgKeyrings<'a>>,
    openpgp_comparison: Option<ds_sdk::OpenPgpComparison>,
    openpgp_workloads: Option<openpgp_workload_review::View<'a>>,
    openpgp_workload_comparison: Option<ds_sdk::openpgp_workloads::comparison::Report<'a>>,
    unresolved_only: bool,
}

impl<'a> Explorer<'a> {
    pub fn new(session: Session<'a>) -> Self {
        Self {
            session,
            prefix: String::new(),
            after: None,
            kind: None,
            profile: None,
            format_evidence: None,
            format_refinement: None,
            format_impact: None,
            selected: None,
            view: View::Overview,
            temporal: Default::default(),
            at: String::new(),
            review: None,
            review_at: String::new(),
            capture_lineage: None,
            capture_lineage_comparison: None,
            aws_profile_comparison: None,
            identity_snapshot: None,
            identity_formats: None,
            identity_workload_after: None,
            verified_format_impact: None,
            kubernetes: None,
            x509_comparison: None,
            x509_request_comparison: None,
            certificate_sources: None,
            certificate_expiry: None,
            pkcs12_coverage: None,
            java_tls_stores: None,
            postgres_tls_certificate: None,
            apache_tls_certificate: None,
            certificate_revocation_lists: Vec::new(),
            java_tls_workloads: None,
            ssh_sources: Vec::new(),
            ssh_certificates: None,
            ssh_configuration: None,
            ssh_configuration_comparison: None,
            ssh_workloads: None,
            file_workloads: None,
            keepass_workload_comparison: None,
            file_workload_comparison: None,
            openpgp_sources: Vec::new(),
            gnupg_keyrings: None,
            openpgp_comparison: None,
            openpgp_workloads: None,
            openpgp_workload_comparison: None,
            unresolved_only: false,
        }
    }

    pub fn with_identity_snapshot(mut self, context: IdentitySnapshotContext) -> Self {
        if self.select(&format!("asset.{}", context.asset)) {
            self.view = View::Impact;
        }
        self.identity_snapshot = Some(context);
        self
    }

    pub fn with_capture_lineage(mut self, source: ds_sdk::capture_lineage::Source) -> Self {
        self.capture_lineage = Some(source);
        self
    }

    pub fn with_identity_format_evidence(mut self, evidence: IdentityFormatEvidence) -> Self {
        self.identity_formats = Some(evidence);
        self
    }

    pub fn with_verified_formats(mut self, formats: ds_sdk::VerifiedOccurrences) -> Self {
        self.verified_format_impact = Some(verified_format_impact::View::new(formats));
        self
    }

    pub fn with_format_lineage(mut self, lineage: ds_sdk::FormatLineage) -> Self {
        self.session = self.session.with_format_snapshot(lineage.format());
        if lineage.java_tls_files().is_some()
            || lineage.ssh_config_files().is_some()
            || lineage.aws_profiles().is_some()
            || lineage.gnupg_files().is_some()
            || lineage.gradle_files().is_some()
            || lineage.cargo_registry().is_some()
            || lineage.git_credential_files().is_some()
            || lineage.ansible_vault_files().is_some()
            || lineage.apache_auth_files().is_some()
            || lineage.apache_tls_files().is_some()
            || lineage.nginx_tls_files().is_some()
            || lineage.openvpn_files().is_some()
            || lineage.networkmanager_files().is_some()
            || lineage.postgres_tls_files().is_some()
            || lineage.postgres_service_files().is_some()
            || lineage.google_external_account().is_some()
        {
            self.view = View::EvidenceImpact;
        }
        self.format_impact = Some(format_impact::View::new(lineage));
        self
    }

    pub fn with_kubernetes(mut self, findings: ds_sdk::kubernetes::Findings) -> Self {
        self.kubernetes = Some(findings);
        self.view = View::References;
        self
    }

    pub fn with_x509_comparison(mut self, comparison: ds_sdk::x509_comparison::View<'a>) -> Self {
        self.x509_comparison = Some(comparison);
        self
    }

    pub fn with_x509_request_comparison(
        mut self,
        comparison: &'a ds_sdk::x509_request_comparison::Comparison,
    ) -> Self {
        self.x509_request_comparison = Some(comparison);
        self.view = View::X509RequestComparison;
        self
    }

    pub fn with_certificate_sources(mut self, sources: ds_sdk::RecordedCertificateSources) -> Self {
        self.certificate_sources = Some(sources);
        self.view = View::CertificateSources;
        self
    }

    pub fn with_certificate_revocation_lists(
        mut self,
        checks: Vec<ds_sdk::x509_workloads::RecordedCrlCheck<'a>>,
    ) -> Self {
        self.certificate_revocation_lists = checks;
        self
    }

    pub fn with_certificate_expiry(
        mut self,
        review: &'a ds_sdk::x509_workloads::Review,
    ) -> Option<Self> {
        self.certificate_expiry = Some(certificate_expiry::View::new(review)?);
        Some(self)
    }

    pub fn with_pkcs12_coverage(mut self, coverage: Option<ds_sdk::Pkcs12Coverage>) -> Self {
        self.pkcs12_coverage = coverage;
        self
    }

    pub fn with_java_tls_stores(mut self, stores: ds_sdk::JavaTlsStores) -> Self {
        self.java_tls_stores = Some(stores);
        self
    }

    pub fn with_postgres_tls_certificate(
        mut self,
        report: ds_sdk::postgres_tls_certificates::ReviewReport<'a>,
    ) -> Self {
        self.postgres_tls_certificate = Some(report);
        self
    }

    pub fn with_java_tls_workload_review(
        mut self,
        report: ds_sdk::java_tls_workloads::Report<'a>,
    ) -> Self {
        self.java_tls_workloads = Some(report);
        self
    }

    pub fn with_apache_tls_certificate(
        mut self,
        report: ds_sdk::apache_tls_certificates::Report<'a>,
    ) -> Self {
        self.apache_tls_certificate = Some(report);
        self
    }

    pub fn with_ssh_sources(self, sources: ds_sdk::RecordedSshSources) -> Self {
        self.with_ssh_capture_files(vec![sources])
    }

    pub fn with_ssh_capture_files(mut self, captures: Vec<ds_sdk::RecordedSshSources>) -> Self {
        self.ssh_sources = captures;
        if !self.ssh_sources.is_empty() {
            self.view = View::SshSources;
        }
        self
    }

    pub fn with_ssh_certificates(
        mut self,
        certificates: Option<Vec<ds_sdk::SshInventoryEntry>>,
    ) -> Self {
        self.ssh_certificates = certificates;
        if self.ssh_certificates.is_some() {
            self.view = View::SshSources;
        }
        self
    }

    pub fn with_ssh_workload_review(mut self, report: ds_sdk::ssh_workloads::Report<'a>) -> Self {
        self.ssh_workloads = Some(report);
        self.view = View::SshSources;
        self
    }

    pub fn with_ssh_config_known_hosts(
        self,
        report: ds_sdk::ssh_config_known_hosts::Report<'a>,
    ) -> Self {
        self.with_ssh_configuration(report)
    }

    pub fn with_ssh_configuration(mut self, report: ds_sdk::ssh_configuration::Report<'a>) -> Self {
        self.ssh_configuration = Some(report);
        self.view = View::SshSources;
        self
    }

    pub fn with_ssh_config_known_hosts_comparison(
        self,
        report: ds_sdk::ssh_config_known_hosts::comparison::ComparisonReport<'a>,
    ) -> Self {
        self.with_ssh_configuration_comparison(report)
    }

    pub fn with_ssh_configuration_comparison(
        mut self,
        report: ds_sdk::ssh_configuration::comparison::ComparisonReport<'a>,
    ) -> Self {
        self.ssh_configuration_comparison = Some(report);
        self.view = View::SshSources;
        self
    }

    pub fn with_npm_workload_review(mut self, report: ds_sdk::npm_workloads::Report<'a>) -> Self {
        self.file_workloads = Some(file_workload_review::Report::Npm(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_kubeconfig_workload_review(
        mut self,
        report: ds_sdk::kubeconfig_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::Kubeconfig(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_maven_workload_review(
        mut self,
        report: ds_sdk::maven_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::Maven(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_pip_tls_workload_review(
        mut self,
        report: ds_sdk::pip_tls_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::PipTls(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_nginx_proxy_tls_workload_review(
        mut self,
        report: ds_sdk::nginx_proxy_tls_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::NginxProxyTls(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_aws_profile_workload_review(
        mut self,
        report: ds_sdk::aws_profile_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::AwsProfile(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_keepass_workload_review(
        mut self,
        report: ds_sdk::keepass_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::Keepass(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_gradle_workload_review(
        mut self,
        report: ds_sdk::gradle_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::Gradle(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_cargo_registry_workload_review(
        mut self,
        report: ds_sdk::cargo_registry_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::CargoRegistry(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_git_credential_workload_review(
        mut self,
        report: ds_sdk::git_credential_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::GitCredential(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_openvpn_workload_review(
        mut self,
        report: ds_sdk::openvpn_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::OpenVpn(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_networkmanager_workload_review(
        mut self,
        report: ds_sdk::networkmanager_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::NetworkManager(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_compose_workload_review(
        mut self,
        report: ds_sdk::compose_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::Compose(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_ansible_vault_workload_review(
        mut self,
        report: ds_sdk::ansible_vault_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::AnsibleVault(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_ssh_config_workload_review(
        mut self,
        report: ds_sdk::ssh_config_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::SshConfig(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_apache_auth_workload_review(
        mut self,
        report: ds_sdk::apache_auth_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::ApacheAuth(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_google_external_account_workload_review(
        mut self,
        report: ds_sdk::google_external_account_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::GoogleExternalAccount(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_systemd_workload_review(
        mut self,
        report: ds_sdk::systemd_workloads::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::Systemd(
            file_workload_review::Systemd::Workloads(report),
        ));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_systemd_certificate_review(
        mut self,
        report: ds_sdk::systemd_certificates::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::Systemd(
            file_workload_review::Systemd::Certificates(report),
        ));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_nginx_tls_certificate_review(
        mut self,
        report: ds_sdk::nginx_tls_certificates::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::NginxCertificates(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_nginx_trust_bundle_review(
        mut self,
        report: ds_sdk::nginx_tls_certificates::trust_bundle::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::NginxTrustBundle(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_nginx_crl_review(
        mut self,
        report: ds_sdk::nginx_tls_certificates::revocation::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::NginxCrls(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_apache_crl_review(
        mut self,
        report: ds_sdk::apache_tls_certificates::revocation::Report<'a>,
    ) -> Self {
        self.file_workloads = Some(file_workload_review::Report::ApacheCrls(report));
        self.view = View::FileWorkloadReview;
        self
    }

    pub fn with_keepass_workload_comparison(
        mut self,
        report: ds_sdk::keepass_workloads::comparison::Report<'a>,
    ) -> Self {
        self.keepass_workload_comparison = Some(report);
        self.view = View::KeepassWorkloadComparison;
        self
    }

    pub fn with_pip_tls_workload_comparison(
        mut self,
        report: ds_sdk::pip_tls_workloads::comparison::Report<'a>,
    ) -> Self {
        self.file_workload_comparison = Some(file_workload_comparison::Report::Pip(report));
        self.view = View::PipTlsWorkloadComparison;
        self
    }

    pub fn with_gradle_workload_comparison(
        mut self,
        report: ds_sdk::gradle_workloads::comparison::Report<'a>,
    ) -> Self {
        self.file_workload_comparison = Some(file_workload_comparison::Report::Gradle(report));
        self.view = View::GradleWorkloadComparison;
        self
    }

    pub fn with_cargo_registry_workload_comparison(
        mut self,
        report: ds_sdk::cargo_registry_workloads::comparison::Report<'a>,
    ) -> Self {
        self.file_workload_comparison =
            Some(file_workload_comparison::Report::CargoRegistry(report));
        self.view = View::CargoRegistryWorkloadComparison;
        self
    }

    pub fn with_google_external_account_workload_comparison(
        mut self,
        report: ds_sdk::google_external_account_workloads::comparison::Report<'a>,
    ) -> Self {
        self.file_workload_comparison = Some(
            file_workload_comparison::Report::GoogleExternalAccount(report),
        );
        self.view = View::GoogleExternalAccountWorkloadComparison;
        self
    }

    pub fn with_capture_lineage_comparison(
        mut self,
        report: ds_sdk::capture_lineage::comparison::Report<'a>,
    ) -> Self {
        self.capture_lineage_comparison = Some(report);
        self.view = View::CaptureLineageComparison;
        self
    }

    pub fn with_aws_profile_comparison(
        mut self,
        report: ds_sdk::aws_profiles::comparison::Report<'a>,
    ) -> Self {
        self.aws_profile_comparison = Some(report);
        self.view = View::AwsProfileComparison;
        self
    }

    pub fn with_openpgp_comparison(
        mut self,
        comparison: Option<ds_sdk::OpenPgpComparison>,
    ) -> Self {
        self.openpgp_comparison = comparison;
        self
    }

    pub fn with_openpgp_sources(self, sources: ds_sdk::RecordedOpenPgpInventory) -> Self {
        self.with_openpgp_capture_files(vec![sources])
    }

    pub fn with_openpgp_workload_review(
        mut self,
        report: ds_sdk::openpgp_workloads::Report<'a>,
    ) -> Self {
        self.openpgp_workloads = Some(openpgp_workload_review::View::new(report));
        self.view = View::OpenPgpWorkloadReview;
        self
    }

    pub fn with_openpgp_workload_comparison(
        mut self,
        report: ds_sdk::openpgp_workloads::comparison::Report<'a>,
    ) -> Self {
        self.openpgp_workload_comparison = Some(report);
        self.view = View::OpenPgpWorkloadComparison;
        self
    }

    pub fn with_openpgp_capture_files(
        mut self,
        captures: Vec<ds_sdk::RecordedOpenPgpInventory>,
    ) -> Self {
        self.openpgp_sources = captures;
        if !self.openpgp_sources.is_empty() {
            self.view = View::OpenPgpSources;
        }
        self
    }

    pub fn with_gnupg_keyrings(mut self, report: ds_sdk::gnupg_keyrings::Report<'a>) -> Self {
        self.gnupg_keyrings = Some(GnuPgKeyrings::Review(report));
        self.view = View::OpenPgpSources;
        self
    }

    pub fn with_gnupg_keyring_comparison(
        mut self,
        report: ds_sdk::gnupg_keyrings::comparison::ComparisonReport<'a>,
    ) -> Self {
        self.gnupg_keyrings = Some(GnuPgKeyrings::Comparison(report));
        self.view = View::OpenPgpSources;
        self
    }

    pub fn with_gnupg_ownertrust(
        mut self,
        report: ds_sdk::gnupg_keyrings::ownertrust::Report<'a>,
    ) -> Self {
        self.gnupg_keyrings = Some(GnuPgKeyrings::Ownertrust(report));
        self.view = View::OpenPgpSources;
        self
    }

    pub fn with_gnupg_ownertrust_comparison(
        mut self,
        report: ds_sdk::gnupg_keyrings::ownertrust::comparison::ComparisonReport<'a>,
    ) -> Self {
        self.gnupg_keyrings = Some(GnuPgKeyrings::OwnertrustComparison(report));
        self.view = View::OpenPgpSources;
        self
    }

    pub fn compare(&mut self, start: &str, end: &str, known: Option<&str>) -> bool {
        if !self.temporal.set([start, end, known.unwrap_or("")]) {
            return false;
        }
        let Some(id) = self.selected.as_deref() else {
            return false;
        };
        self.temporal.run(&self.session, id)
    }

    pub fn comparison(&self) -> Option<&ds_sdk::ImpactDiff> {
        self.temporal.result()
    }

    pub fn select(&mut self, id: &str) -> bool {
        self.temporal.clear();
        if self
            .session
            .lineage(
                id,
                Direction::Both,
                None,
                Limits {
                    depth: 0,
                    nodes: 1,
                    steps: 1,
                },
            )
            .is_none()
        {
            return false;
        }
        self.selected = Some(id.to_owned());
        if self.view == View::Overview {
            self.view = View::Lineage;
        }
        true
    }

    pub fn set_view(&mut self, view: View) {
        self.view = view;
    }

    /// The caller supplies the evaluation time. Do not retain stale results.
    pub fn evaluate(&mut self, at: &str) -> bool {
        self.review = None;
        self.review_at.clear();
        let Some(response) = self.session.review(at) else {
            return false;
        };
        self.review_at.push_str(at);
        self.review = Some(response.result);
        true
    }

    fn show_review(&mut self, ui: &mut egui::Ui) {
        ui.heading("Review recorded evidence");
        ui.small("All catalog items. Occurrences reflect snapshot membership. Missing links cannot establish safety.");
        ui.horizontal(|ui| {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.review_at)
                        .hint_text("Evaluation time (RFC3339)")
                        .char_limit(64),
                )
                .changed()
            {
                self.review = None;
            }
            if ui.button("Evaluate").clicked() {
                self.review = self.session.review(&self.review_at).map(|r| r.result);
            }
        });
        let Some(review) = &self.review else {
            ui.label("Enter a valid timestamp and select Evaluate.");
            return;
        };
        ui.label(format!(
            "{}   •   {} of {} findings",
            review.policy_version,
            review.findings.len(),
            review.total_findings
        ));
        if review.incomplete_source_coverage {
            ui.colored_label(Color32::GOLD, "Partial coverage");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for f in &review.findings {
                ui.separator();
                ui.label(format!("{:?}", f.rule));
                ui.horizontal_wrapped(|ui| {
                    for id in [&f.subject_id, &f.related_id].into_iter().flatten() {
                        if ui.button(id).clicked() {
                            self.temporal.clear();
                            self.selected = Some(id.clone());
                            self.view = View::Lineage;
                            self.at.clear();
                        }
                    }
                });
                for (id, confidence) in [
                    (&f.relationship_id, f.confidence),
                    (&f.consumer_relationship_id, f.consumer_confidence),
                ] {
                    if let (Some(id), Some(confidence)) = (id, confidence) {
                        ui.small(format!("{id}  {confidence:?}"));
                    }
                }
            }
        });
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        self.show_catalog(ctx, false);
    }

    /// Full-window presentation with controls for the native window host.
    pub fn show_window(&mut self, ctx: &egui::Context) {
        self.show_catalog(ctx, true);
    }

    fn show_catalog(&mut self, ctx: &egui::Context, window_controls: bool) {
        let coverage = self.session.coverage();
        egui::TopBottomPanel::top("heading").show(ctx, |ui| {
            ui.add_space(8.);
            ui.horizontal(|ui| {
                ui.heading("Asset lineage");
                ui.separator();
                ui.label(if self.identity_snapshot.is_some() {
                    if coverage.synthetic {
                        "Synthetic identity snapshot"
                    } else {
                        "Local catalog identity snapshot"
                    }
                } else if self.capture_lineage.is_some() {
                    "Capture lineage"
                } else if self.capture_lineage_comparison.is_some() {
                    "Capture lineage comparison"
                } else if self.aws_profile_comparison.is_some() {
                    "AWS profile comparison"
                } else if let Some(report) = &self.file_workloads {
                    report.banner()
                } else if let Some(report) = &self.file_workload_comparison {
                    report.banner()
                } else if self.kubernetes.is_some() {
                    "Synthetic Kubernetes snapshot"
                } else if self.x509_request_comparison.is_some() {
                    "Synthetic comparison"
                } else if coverage.synthetic {
                    "Synthetic demo"
                } else {
                    "Local catalog"
                });
                if self.identity_snapshot.is_none()
                    && self.capture_lineage.is_none()
                    && self.capture_lineage_comparison.is_none()
                    && self.aws_profile_comparison.is_none()
                    && self.file_workloads.is_none()
                    && self.keepass_workload_comparison.is_none()
                    && self.file_workload_comparison.is_none()
                    && self.x509_request_comparison.is_none()
                {
                    ui.label(format!("{} scans", coverage.result.len()));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if window_controls && ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    ui.colored_label(Color32::from_rgb(99, 201, 178), "Offline  /  Read only");
                });
            });
            if let Some(ds_sdk::Pkcs12Coverage::Standalone {
                unread_encrypted_safes,
            }) = &self.pkcs12_coverage
            {
                ui.label(format!(
                    "Unread encrypted PKCS#12 safes: {unread_encrypted_safes}"
                ));
            }
            if let Some(source) = &self.capture_lineage {
                ui.horizontal_wrapped(|ui| {
                    let coverage = if source.coverage.complete_within_requested_scope {
                        "Complete metadata coverage"
                    } else {
                        "Partial metadata coverage"
                    };
                    ui.label(coverage);
                    ui.label(format!("Reference cutoff {}", source.references_through));
                    if let Some(receipt) = source.reference_coverage.receipt {
                        ui.label(format!("Reference receipt {receipt}"));
                    } else {
                        ui.label("No declaration batch at this cutoff");
                    }
                });
            }
            if let Some(page) = self.identity_snapshot {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("Effective {}", page.effective_at()));
                    ui.label(format!("Identity sequence {}", page.through));
                    if let Some(through) = page.references_through {
                        ui.label(format!("Reference sequence {through}"));
                    }
                    if let Some(formats) = &self.identity_formats {
                        ui.label(format!("Format sequence {}", formats.through));
                    }
                    if page.after > 0 {
                        ui.label(format!("After {}", page.after));
                    }
                    if let Some(after) = page.next_after {
                        ui.colored_label(Color32::GOLD, format!("More memberships after {after}"));
                    }
                });
            }
            ui.add_space(8.);
        });
        let previous_evidence = self.format_evidence;
        egui::SidePanel::left("catalog")
            .default_width(260.)
            .show(ctx, |ui| {
                ui.heading("Catalog");
                let changed = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.prefix)
                            .hint_text("ID prefix")
                            .char_limit(128),
                    )
                    .changed();
                let old = self.kind;
                egui::ComboBox::from_label("Kind")
                    .selected_text(self.kind.map_or("All".into(), |k| format!("{k:?}")))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.kind, None, "All");
                        use NodeKind::*;
                        for k in [
                            Asset, Version, Occurrence, Source, Identity, Resource, Workload,
                            Activity,
                        ] {
                            ui.selectable_value(&mut self.kind, Some(k), format!("{k:?}"));
                        }
                    });
                if changed || old != self.kind {
                    self.after = None;
                }
                if old != self.kind {
                    self.profile = None;
                    self.format_evidence = None;
                }
                if let Some(formats) = &self.identity_formats {
                    let labels: BTreeSet<_> = formats
                        .members
                        .values()
                        .filter_map(|declaration| declaration.sample.as_ref())
                        .flat_map(|sample| sample.observations.iter().copied())
                        .collect();
                    if !labels.is_empty() {
                        let before = self.format_evidence;
                        egui::ComboBox::from_id_salt("declared_format_evidence")
                            .selected_text(
                                before.map_or("Filter declared evidence", FormatEvidence::label),
                            )
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.format_evidence,
                                    None,
                                    "All catalog items",
                                );
                                for label in labels {
                                    ui.selectable_value(
                                        &mut self.format_evidence,
                                        FormatEvidence::from_label(label),
                                        label,
                                    );
                                }
                            });
                        if before != self.format_evidence {
                            self.kind = None;
                            self.profile = None;
                            self.after = None;
                        }
                    }
                } else if let Some(evidence) = self.format_evidence {
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(evidence.label());
                        if ui.small_button("Clear filter").clicked() {
                            self.format_evidence = None;
                            self.after = None;
                        }
                    });
                }
                if previous_evidence != self.format_evidence {
                    self.format_refinement = None;
                }
                if self.identity_formats.is_none()
                    && matches!(self.format_evidence, Some(FormatEvidence::Detected(_)))
                {
                    let before = self.format_refinement;
                    egui::ComboBox::from_id_salt("sample_credential_evidence")
                        .selected_text(
                            before.map_or("Filter by credential evidence", FormatEvidence::label),
                        )
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.format_refinement, None, "Any sample");
                            for evidence in FormatEvidence::credential_observations() {
                                ui.selectable_value(
                                    &mut self.format_refinement,
                                    Some(evidence),
                                    evidence.label(),
                                );
                            }
                        });
                    if before != self.format_refinement {
                        self.after = None;
                    }
                }
                if let Some(profile) = self.profile {
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(profile.label());
                        if ui.small_button("Clear profile").clicked() {
                            self.profile = None;
                            self.after = None;
                        }
                    });
                }
                if let Some(coverage) = self
                    .format_evidence
                    .and_then(|evidence| self.session.credential_coverage(evidence))
                {
                    let counts = coverage.result.counts;
                    ui.label(format!(
                        "Report samples · {} observed · {} no match · {} unassessed",
                        counts.observed, counts.no_match, counts.unassessed
                    ));
                }
                let filter = Filter {
                    kind: self.kind,
                    asset_type: None,
                    id_prefix: (!self.prefix.is_empty()).then_some(self.prefix.as_str()),
                    after_id: self.after.as_deref(),
                    limit: 24,
                };
                let result = match (self.format_evidence, &self.identity_formats, self.profile) {
                    (Some(evidence), Some(formats), _) => self
                        .session
                        .catalog_by_declared_format_evidence(filter, formats, evidence)
                        .map(|response| response.result.catalog),
                    (Some(evidence), None, _) => match self.format_refinement {
                        Some(refinement) => self
                            .session
                            .catalog_by_format_evidence_pair(filter, evidence, refinement),
                        None => self.session.catalog_by_format_evidence(filter, evidence),
                    }
                    .map(|response| response.result),
                    (None, _, Some(profile)) => self
                        .session
                        .catalog_by_profile(filter, profile)
                        .map(|response| response.result),
                    (None, _, None) => self.session.catalog(filter).map(|response| response.result),
                };
                let Some(result) = result else {
                    ui.label("Invalid prefix");
                    return;
                };
                if result.page.incomplete_source_coverage {
                    ui.colored_label(
                        Color32::GOLD,
                        if self.identity_snapshot.is_some() {
                            "Partial evidence coverage"
                        } else {
                            "Partial coverage"
                        },
                    );
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.after.is_some(), egui::Button::new("First"))
                        .clicked()
                    {
                        self.after = None;
                    }
                    if ui
                        .add_enabled(
                            result.page.next_after_id.is_some(),
                            egui::Button::new("Next"),
                        )
                        .clicked()
                    {
                        self.after = result.page.next_after_id;
                    }
                });
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if result.page.items.is_empty() {
                        ui.label("No matches on this page");
                    }
                    for n in result.page.items {
                        let is_selected = self.selected.as_ref() == Some(&n.id);
                        if ui
                            .selectable_label(is_selected, RichText::new(&n.id).monospace())
                            .clicked()
                        {
                            self.temporal.clear();
                            self.selected = Some(n.id.clone());
                            if matches!(
                                self.view,
                                View::Overview
                                    | View::Review
                                    | View::References
                                    | View::EvidenceImpact
                                    | View::VerifiedFormatImpact
                                    | View::CertificateSources
                                    | View::CertificateExpiry
                                    | View::X509RequestComparison
                                    | View::SshSources
                                    | View::OpenPgpSources
                                    | View::OpenPgpWorkloadReview
                                    | View::OpenPgpWorkloadComparison
                            ) {
                                self.view = View::Lineage;
                            }
                        }
                        ui.small(format!(
                            "{:?}  {}",
                            n.kind,
                            n.asset_type.as_deref().unwrap_or("")
                        ));
                        if let Some(declaration) = self
                            .identity_formats
                            .as_ref()
                            .and_then(|formats| formats.members.get(&n.id))
                        {
                            ui.small(if declaration.source_verification.is_some() {
                                VERIFIED_FORMAT_LABEL
                            } else if declaration.sample.is_some() {
                                "Declared format evidence"
                            } else {
                                "Format evidence withdrawn"
                            });
                        }
                        for obs in result
                            .observations
                            .iter()
                            .filter(|o| {
                                o.subject_id == n.id
                                    && self.format_evidence.is_none_or(|evidence| {
                                        FormatEvidence::from_observation(o) == Some(evidence)
                                    })
                            })
                            .take(2)
                        {
                            ui.small(format!("{:?}  {}", obs.method, obs.rule_id));
                        }
                        ui.separator();
                    }
                });
            });
        if previous_evidence != self.format_evidence {
            self.identity_workload_after = None;
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            let identity_reference_page = self
                .identity_snapshot
                .filter(|context| context.references_through.is_some())
                .zip(self.identity_formats.as_ref());
            let verified_context = self
                .identity_snapshot
                .filter(|context| context.references_through.is_some());
            ui.horizontal_wrapped(|ui| {
                if self.x509_request_comparison.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::X509RequestComparison,
                        "Compare request",
                    );
                }
                if self.kubernetes.is_some() {
                    ui.selectable_value(&mut self.view, View::References, "References");
                }
                ui.selectable_value(&mut self.view, View::Overview, "Overview");
                if self.format_impact.is_some() || identity_reference_page.is_some() {
                    ui.selectable_value(&mut self.view, View::EvidenceImpact, "Evidence impact");
                }
                if self.verified_format_impact.is_some() && verified_context.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::VerifiedFormatImpact,
                        "Verified format impact",
                    );
                }
                ui.selectable_value(&mut self.view, View::Lineage, "Lineage");
                if self.certificate_sources.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::CertificateSources,
                        "Certificate sources",
                    );
                }
                if self.certificate_expiry.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::CertificateExpiry,
                        "Certificate expiry",
                    );
                }
                if let Some(report) = &self.ssh_configuration_comparison {
                    ui.selectable_value(
                        &mut self.view,
                        View::SshSources,
                        ssh_config_known_hosts::comparison_title(report),
                    );
                } else if let Some(report) = &self.ssh_configuration {
                    ui.selectable_value(
                        &mut self.view,
                        View::SshSources,
                        ssh_config_known_hosts::title(report.kind()),
                    );
                } else if self.ssh_certificates.is_some() {
                    ui.selectable_value(&mut self.view, View::SshSources, "SSH certificates");
                } else if self.ssh_workloads.is_some() {
                    ui.selectable_value(&mut self.view, View::SshSources, "SSH workloads");
                } else if !self.ssh_sources.is_empty() {
                    ui.selectable_value(&mut self.view, View::SshSources, "SSH sources");
                }
                if let Some(report) = &self.file_workloads {
                    ui.selectable_value(
                        &mut self.view,
                        View::FileWorkloadReview,
                        report.tab_label(),
                    );
                }
                if let Some(keyrings) = &self.gnupg_keyrings {
                    ui.selectable_value(&mut self.view, View::OpenPgpSources, keyrings.label());
                } else if !self.openpgp_sources.is_empty() {
                    ui.selectable_value(&mut self.view, View::OpenPgpSources, "OpenPGP sources");
                }
                if self.openpgp_workloads.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::OpenPgpWorkloadReview,
                        "OpenPGP workloads",
                    );
                }
                if self.openpgp_workload_comparison.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::OpenPgpWorkloadComparison,
                        "OpenPGP workload comparison",
                    );
                }
                if self.keepass_workload_comparison.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::KeepassWorkloadComparison,
                        "KeePass workload comparison",
                    );
                }
                if let Some(report) = &self.file_workload_comparison {
                    let (view, label) = report.tab();
                    ui.selectable_value(&mut self.view, view, label);
                }
                if self.capture_lineage_comparison.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::CaptureLineageComparison,
                        "Compare captures",
                    );
                }
                if self.aws_profile_comparison.is_some() {
                    ui.selectable_value(
                        &mut self.view,
                        View::AwsProfileComparison,
                        "Compare AWS profiles",
                    );
                }
                ui.selectable_value(&mut self.view, View::Impact, "Impact");
                if self.identity_snapshot.is_none() && self.file_workloads.is_none() {
                    ui.selectable_value(&mut self.view, View::Timeline, "Timeline");
                    ui.selectable_value(&mut self.view, View::Review, "Review");
                }
            });
            ui.separator();
            if self.view == View::X509RequestComparison {
                let selected = self
                    .x509_request_comparison
                    .and_then(|report| x509_request_comparison::show(ui, report));
                if let Some((id, view)) = selected {
                    if self.select(id) {
                        self.view = view;
                    }
                }
                return;
            }
            if self.view == View::FileWorkloadReview {
                let selected = self
                    .file_workloads
                    .as_ref()
                    .and_then(|report| file_workload_review::show(ui, report));
                if let Some(id) = selected {
                    if self.select(&id) {
                        self.view = View::Lineage;
                    }
                }
                return;
            }
            if matches!(
                self.view,
                View::OpenPgpWorkloadReview
                    | View::OpenPgpWorkloadComparison
                    | View::KeepassWorkloadComparison
                    | View::PipTlsWorkloadComparison
                    | View::GradleWorkloadComparison
                    | View::CargoRegistryWorkloadComparison
                    | View::GoogleExternalAccountWorkloadComparison
                    | View::CaptureLineageComparison
                    | View::AwsProfileComparison
            ) {
                let selected = match self.view {
                    View::OpenPgpWorkloadComparison => self
                        .openpgp_workload_comparison
                        .as_ref()
                        .and_then(|report| openpgp_workload_comparison::show(ui, report)),
                    View::KeepassWorkloadComparison => self
                        .keepass_workload_comparison
                        .as_ref()
                        .and_then(|report| keepass_workload_comparison::show(ui, report)),
                    View::PipTlsWorkloadComparison
                    | View::GradleWorkloadComparison
                    | View::CargoRegistryWorkloadComparison
                    | View::GoogleExternalAccountWorkloadComparison => self
                        .file_workload_comparison
                        .as_ref()
                        .and_then(|report| file_workload_comparison::show(ui, report)),
                    View::CaptureLineageComparison => self
                        .capture_lineage_comparison
                        .as_ref()
                        .and_then(|report| capture_lineage_comparison::show(ui, report)),
                    View::AwsProfileComparison => self
                        .aws_profile_comparison
                        .as_ref()
                        .and_then(|report| aws_profile_comparison::show(ui, report)),
                    _ => self
                        .openpgp_workloads
                        .as_mut()
                        .and_then(|view| view.show(ui)),
                };
                if let Some(id) = selected {
                    if self.select(&id) {
                        self.view = View::Lineage;
                    }
                }
                return;
            }
            if self.view == View::CertificateExpiry {
                let selected = self
                    .certificate_expiry
                    .as_mut()
                    .and_then(|view| view.show(ui));
                if let Some(id) = selected {
                    if self.select(&id) {
                        self.view = View::Impact;
                    }
                }
                return;
            }
            if matches!(
                self.view,
                View::CertificateSources | View::SshSources | View::OpenPgpSources
            ) {
                let selected = match self.view {
                    View::CertificateSources => self
                        .certificate_sources
                        .as_ref()
                        .and_then(|sources| show_certificate_sources(ui, sources, self)),
                    View::OpenPgpSources => match self.gnupg_keyrings.as_ref() {
                        Some(report) => report.show(ui),
                        None => show_openpgp_sources(ui, &self.openpgp_sources),
                    },
                    View::SshSources if self.ssh_configuration_comparison.is_some() => self
                        .ssh_configuration_comparison
                        .as_ref()
                        .and_then(|report| ssh_config_known_hosts::show_comparison(ui, report)),
                    View::SshSources if self.ssh_configuration.is_some() => self
                        .ssh_configuration
                        .as_ref()
                        .and_then(|report| ssh_config_known_hosts::show(ui, report)),
                    View::SshSources if self.ssh_certificates.is_some() => {
                        self.ssh_certificates.as_deref().and_then(|entries| {
                            ssh_certificate::show(ui, entries, self.ssh_sources.first())
                        })
                    }
                    View::SshSources if self.ssh_workloads.is_some() => self
                        .ssh_workloads
                        .as_ref()
                        .and_then(|report| ssh_workload_review::show(ui, report)),
                    _ => show_ssh_sources(ui, &self.ssh_sources),
                };
                if let Some(id) = selected {
                    if self.select(&id) {
                        self.view = View::Lineage;
                    }
                }
                return;
            }
            if self.view == View::VerifiedFormatImpact {
                let selected = verified_context
                    .zip(self.verified_format_impact.as_mut())
                    .and_then(|(context, view)| view.show(ui, &self.session, context));
                if let Some(id) = selected {
                    if self.select(&id) {
                        self.view = View::Lineage;
                    }
                }
                return;
            }
            if self.view == View::EvidenceImpact {
                let selected = if let Some((context, declarations)) = identity_reference_page {
                    identity_format_impact::show(
                        ui,
                        &self.session,
                        context,
                        declarations,
                        self.format_evidence,
                        &mut self.identity_workload_after,
                    )
                } else {
                    self.format_impact
                        .as_mut()
                        .and_then(|view| view.show(ui, self.format_evidence))
                };
                if let Some(id) = selected {
                    if self.select(&id) {
                        self.view = View::Lineage;
                    }
                }
                return;
            }
            if self.view == View::References {
                let selected = self
                    .kubernetes
                    .as_ref()
                    .and_then(|findings| kubernetes::show(ui, findings, &mut self.unresolved_only))
                    .map(|(id, view)| (id.to_owned(), view));
                if let Some((id, view)) = selected {
                    if self.select(&id) {
                        self.view = view;
                    }
                }
                return;
            }
            if self.view == View::Overview {
                use overview::Selection;
                let active = self
                    .format_evidence
                    .map(Selection::Evidence)
                    .or(self.profile.map(Selection::Profile))
                    .or(self.kind.map(Selection::Kind));
                if let Some(selected) = overview::show(
                    ui,
                    self.session.overview().result,
                    active,
                    self.session.ssh_comparison(),
                    self.openpgp_comparison.as_ref(),
                    self.x509_comparison.as_ref(),
                ) {
                    self.kind = None;
                    self.profile = None;
                    self.format_evidence = None;
                    self.format_refinement = None;
                    self.identity_workload_after = None;
                    if active != Some(selected) {
                        match selected {
                            Selection::Kind(kind) => self.kind = Some(kind),
                            Selection::Profile(profile) => self.profile = Some(profile),
                            Selection::Evidence(evidence) => self.format_evidence = Some(evidence),
                            Selection::PublicKey(index) => {
                                self.select(&format!("key-version.{index}"));
                            }
                            Selection::CertificateLocation(position) => {
                                self.select(&position.locator_id());
                            }
                        }
                    }
                    self.after = None;
                    self.prefix.clear();
                }
                return;
            }
            if self.view == View::Review {
                self.show_review(ui);
                return;
            }
            let Some(id) = self.selected.as_deref() else {
                ui.heading("Select a catalog item");
                return;
            };
            ui.heading(id);
            if let Some(declaration) = self
                .identity_formats
                .as_ref()
                .and_then(|formats| formats.members.get(id))
            {
                if let Some(sample) = &declaration.sample {
                    ui.label("Declared format evidence");
                    if declaration.source_verification.is_some() {
                        ui.small(VERIFIED_FORMAT_LABEL);
                    }
                    ui.small(format!(
                        "Sample {} · {} · Rules v{}",
                        sample.position, sample.observed_at, sample.rule_version
                    ));
                    if sample.prefix_only {
                        ui.small("Prefix only");
                    }
                    ui.horizontal_wrapped(|ui| {
                        for label in &sample.observations {
                            ui.monospace(*label);
                        }
                    });
                } else {
                    ui.label("Format evidence withdrawn");
                }
                ui.small(format!("Effective {}", declaration.effective_at()));
                ui.separator();
            }
            let limits = Limits {
                nodes: 65,
                depth: 5,
                steps: 512,
            };
            let response = match self.view {
                View::Review
                | View::Overview
                | View::References
                | View::EvidenceImpact
                | View::VerifiedFormatImpact
                | View::CertificateSources
                | View::CertificateExpiry
                | View::X509RequestComparison
                | View::SshSources
                | View::OpenPgpSources
                | View::OpenPgpWorkloadReview
                | View::FileWorkloadReview
                | View::KeepassWorkloadComparison
                | View::PipTlsWorkloadComparison
                | View::GradleWorkloadComparison
                | View::CargoRegistryWorkloadComparison
                | View::GoogleExternalAccountWorkloadComparison
                | View::CaptureLineageComparison
                | View::AwsProfileComparison
                | View::OpenPgpWorkloadComparison => return,
                View::Timeline => {
                    if let Some(next) = self.temporal.show(ui, &self.session, id) {
                        self.select(&next);
                    }
                    return;
                }
                View::Impact => {
                    ui.label(
                        if self.keepass_workload_comparison.is_some()
                            || self.file_workload_comparison.is_some()
                            || self.capture_lineage_comparison.is_some()
                            || self.aws_profile_comparison.is_some()
                        {
                            "Potential impact at each capture's effective time"
                        } else if self.identity_snapshot.is_some() || self.file_workloads.is_some()
                        {
                            "Potential impact at the effective time"
                        } else {
                            "Potential impact across all recorded evidence"
                        },
                    );
                    self.session.impact(id, limits)
                }
                View::Lineage => {
                    if self.identity_snapshot.is_none()
                        && self.file_workloads.is_none()
                        && self.keepass_workload_comparison.is_none()
                        && self.file_workload_comparison.is_none()
                    {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.at)
                                .hint_text("As of (optional RFC3339)")
                                .char_limit(64),
                        );
                    }
                    if !self.at.is_empty() {
                        ui.small("Timed assertions only. Structure omitted.");
                    }
                    self.session.lineage(
                        id,
                        Direction::Both,
                        (!self.at.is_empty()).then_some(self.at.as_str()),
                        limits,
                    )
                }
            };
            let Some(r) = response else {
                ui.label("Query unavailable. Check the timestamp.");
                return;
            };
            let graph = r.result;
            if graph.truncated {
                ui.colored_label(
                    Color32::GOLD,
                    "Result limited. Select a related item to explore further.",
                );
            }
            ui.label("Missing links cannot establish safety.");
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                if graph.reached.is_empty() {
                    ui.label("No recorded links in this view");
                }
                for n in graph.reached {
                    ui.horizontal(|ui| {
                        ui.monospace(format!("{:02} hops", n.min_hops));
                        if ui.button(&n.id).clicked() {
                            self.temporal.clear();
                            self.selected = Some(n.id);
                        }
                        if n.confirmed_path_found {
                            ui.label("Confirmed or structural path");
                        } else {
                            ui.colored_label(Color32::GOLD, "Possible path");
                        }
                    });
                }
            });
        });
    }
}
