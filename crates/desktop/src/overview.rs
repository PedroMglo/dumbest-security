//! Overview counts and links to recorded evidence.
use ds_sdk::{
    overview::{CredentialPattern, CredentialValueKind, Overview},
    x509_comparison, CertificatePosition, FormatEvidence, NodeKind, OpenPgpComparison, Profile,
    SshComparison,
};
use egui::{Color32, RichText};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Selection {
    Kind(NodeKind),
    Profile(Profile),
    Evidence(FormatEvidence),
    PublicKey(usize),
    CertificateLocation(CertificatePosition),
}

pub(super) fn show(
    ui: &mut egui::Ui,
    data: &Overview,
    active: Option<Selection>,
    ssh_comparison: Option<&SshComparison>,
    openpgp_comparison: Option<&OpenPgpComparison>,
    certificates: Option<&x509_comparison::View<'_>>,
) -> Option<Selection> {
    let mut selected = None;
    let select_evidence = |ui: &mut egui::Ui, evidence, label: RichText| {
        let selection = Selection::Evidence(evidence);
        if ui
            .selectable_label(active == Some(selection), label)
            .on_hover_text("Filter the catalog by this observation")
            .clicked()
        {
            Some(selection)
        } else {
            None
        }
    };
    let select_profile = |ui: &mut egui::Ui, profile, label: RichText| {
        let selection = Selection::Profile(profile);
        ui.selectable_label(active == Some(selection), label)
            .on_hover_text("Filter the catalog by this inventory profile")
            .clicked()
            .then_some(selection)
    };
    egui::ScrollArea::vertical()
        .id_salt("overview")
        .show(ui, |ui| {
            ui.add_space(10.);
            ui.heading("Snapshot overview");
            let runs = &data.runs;
            ui.label(format!(
                "{} complete runs    {} partial    {} unknown    •    {} observations",
                runs.complete, runs.partial, runs.unknown, data.observations
            ));
            if data.incomplete_source_coverage {
                ui.colored_label(
                    Color32::GOLD,
                    "Coverage is incomplete. Missing links may affect impact estimates.",
                );
            }
            if let Some(ssh) = ssh_comparison {
                key_capture_summary(
                    ui,
                    "SSH capture comparison",
                    [&ssh.earlier_observed_at, &ssh.later_observed_at],
                    [ssh.earlier_only.len(), ssh.both.len(), ssh.later_only.len()],
                );
            }
            if let Some(openpgp) = openpgp_comparison {
                key_capture_summary(
                    ui,
                    "OpenPGP capture comparison",
                    [&openpgp.earlier_observed_at, &openpgp.later_observed_at],
                    [
                        openpgp.earlier_only.len(),
                        openpgp.both.len(),
                        openpgp.later_only.len(),
                    ],
                );
                ui.label(format!(
                    "Verified bindings · {} earlier · {} later",
                    openpgp.earlier_verified_bindings, openpgp.later_verified_bindings
                ));
            }
            if let Some(captures) = certificates {
                ui.add_space(12.);
                ui.strong("Certificate capture comparison");
                if let Some([earlier, later]) = captures.observed_at() {
                    ui.label(format!("{earlier} to {later}"));
                }
                if captures
                    .earlier
                    .recorded_sources()
                    .is_some_and(|sources| sources.bundle_page.is_some())
                {
                    ui.label("Matches and counts cover the two selected PEM pages.");
                }
                for (index, group) in captures.key_groups.iter().enumerate() {
                    ui.horizontal_wrapped(|ui| {
                        if ui.link(format!("public-key.{index}")).clicked() {
                            selected = Some(Selection::PublicKey(index));
                        }
                        ui.label(format!("{:?}", group.algorithm));
                        ui.label(format!(
                            "Identical certificates · {}",
                            group.identical_certificates.len()
                        ));
                        ui.label(format!("Earlier only · {}", group.earlier_only.len()));
                        ui.label(format!("Later only · {}", group.later_only.len()));
                    });
                }
                for capture in [captures.earlier, captures.later] {
                    if let Some(sources) = capture.recorded_sources() {
                        ui.label(format!(
                            "Capture {} · {} of {} file occurrences",
                            sources.capture.sequence,
                            sources.files.len(),
                            sources.capture.candidates
                        ));
                        if let Some(page) = sources.bundle_page {
                            if let Some(count) = page.member_count() {
                                ui.label(format!(
                                    "Bundle blocks {}–{} of {}",
                                    usize::from(page.start) + 1,
                                    usize::from(page.start) + count,
                                    page.total,
                                ));
                            }
                        }
                        ui.horizontal_wrapped(|ui| {
                            for position in sources.positions() {
                                if ui.link(position.locator_id()).clicked() {
                                    selected = Some(Selection::CertificateLocation(position));
                                }
                            }
                        });
                    }
                }
            }
            if let Some(coverage) = data.tree_coverage {
                ui.strong("Synthetic directory coverage");
                ui.label(format!(
                    "{} entries visited · {} files sampled",
                    coverage.entries_visited, coverage.files_classified
                ));
                if let Some(prefixes) = data
                    .synthetic_format_observations
                    .as_ref()
                    .and_then(|counts| counts.prefix_samples)
                {
                    selected = select_evidence(
                        ui,
                        FormatEvidence::PrefixSample,
                        RichText::new(format!("Header samples · {prefixes}")),
                    )
                    .or(selected);
                }
                if coverage.skipped_oversized > 0 {
                    ui.label(format!(
                        "Skipped due to file size · {}",
                        coverage.skipped_oversized
                    ));
                }
                if let Some(skips) = data.tree_skips {
                    for (label, count) in [
                        ("Symbolic links skipped", skips.symlinks),
                        ("Special entries skipped", skips.special),
                        ("Files with multiple hard links skipped", skips.hard_links),
                    ] {
                        if count > 0 {
                            ui.label(format!("{label} · {count}"));
                        }
                    }
                }
                if let Some(window) = data.tree_window {
                    ui.label(format!(
                        "Eligible files before this page · {}",
                        window.after_sample
                    ));
                    if let Some(next) = window.next_after {
                        ui.label(format!(
                            "Eligible files after this page · {}",
                            coverage.skipped_sample_limit
                        ));
                        if coverage.exceeds_default_entry_budget() {
                            ui.label("Reuse the original --max-entries value.");
                        }
                        ui.monospace(format!("--after-sample {next}"));
                    }
                } else if coverage.skipped_sample_limit > 0 {
                    ui.label(format!(
                        "Skipped at the sample limit · {}",
                        coverage.skipped_sample_limit
                    ));
                }
            }
            let counts = &data.inventory;
            ui.add_space(12.);
            ui.strong("Filter the catalog by item type");
            ui.horizontal_wrapped(|ui| {
                use NodeKind::*;
                for (kind, label, count) in [
                    (Asset, "Assets", counts.assets),
                    (Version, "Versions", counts.versions),
                    (Occurrence, "Occurrences", counts.occurrences),
                    (Source, "Sources", counts.sources),
                    (Identity, "Identities", counts.identities),
                    (Resource, "Resources", counts.resources),
                    (Workload, "Workloads", counts.workloads),
                    (Activity, "Activities", counts.activities),
                ] {
                    let selection = Selection::Kind(kind);
                    if ui
                        .selectable_label(
                            active == Some(selection),
                            RichText::new(format!("{label}   {count}")).strong(),
                        )
                        .clicked()
                    {
                        selected = Some(selection);
                    }
                }
            });
            if counts.occurrences_without_version > 0 {
                ui.label(format!(
                    "{} occurrences have no recorded version.",
                    counts.occurrences_without_version
                ));
            }
            ui.add_space(12.);
            let claims = &data.relationships;
            let total = claims.confirmed + claims.declared + claims.inferred + claims.unknown;
            ui.strong(format!("Relationship confidence   ·   {total} recorded"));
            if total == 0 {
                ui.label("No relationship assertions in this snapshot.");
            } else {
                for (label, n, color) in [
                    (
                        "Confirmed",
                        claims.confirmed,
                        Color32::from_rgb(50, 149, 130),
                    ),
                    ("Declared", claims.declared, Color32::from_rgb(90, 140, 200)),
                    ("Inferred", claims.inferred, Color32::from_rgb(197, 142, 58)),
                    ("Unknown", claims.unknown, Color32::GRAY),
                ] {
                    ui.horizontal(|ui| {
                        ui.add_sized([100., 20.], egui::Label::new(label));
                        ui.add(
                            egui::ProgressBar::new(n as f32 / total as f32)
                                .fill(color)
                                .text(n.to_string()),
                        );
                    });
                }
            }
            ui.small("All recorded assertions are counted, including historical ones.");
            if !data.filename_profiles.is_empty() || data.other_filename_observations > 0 {
                ui.add_space(12.);
                ui.strong("Filename observations");
                ui.small("These routing hints come from filenames.");
                egui::Grid::new("profiles").striped(true).show(ui, |ui| {
                    for (label, n) in &data.filename_profiles {
                        if let Some(profile) = Profile::parse(label) {
                            selected =
                                select_profile(ui, profile, RichText::new(*label).monospace())
                                    .or(selected);
                        }
                        ui.label(n.to_string());
                        ui.end_row();
                    }
                    if data.other_filename_observations > 0 {
                        ui.label("Other rules");
                        ui.label(data.other_filename_observations.to_string());
                        ui.end_row();
                    }
                });
            }
            if let Some(count) = data.unprofiled_occurrences {
                selected = select_profile(
                    ui,
                    Profile::UnprofiledFile,
                    RichText::new(format!("Unprofiled files · {count}")),
                )
                .or(selected);
            }
            if let Some(formats) = &data.synthetic_format_observations {
                ui.add_space(12.);
                ui.strong("Synthetic format observations");
                selected = select_evidence(
                    ui,
                    FormatEvidence::PotentialCredentialField,
                    RichText::new(format!(
                        "{} credential field hints",
                        formats.field_hint_observations
                    )),
                )
                .or(selected);
                if !formats.by_credential_value_kind.is_empty() {
                    egui::Grid::new("credential_value_kinds")
                        .striped(true)
                        .show(ui, |ui| {
                            for (kind, count) in &formats.by_credential_value_kind {
                                let label = match kind {
                                    CredentialValueKind::Empty => "Samples with empty fields",
                                    CredentialValueKind::Reference => {
                                        "Samples with reference-shaped values"
                                    }
                                    CredentialValueKind::Literal => {
                                        "Samples with literal-shaped values"
                                    }
                                    CredentialValueKind::Unclassified => {
                                        "Samples with unclassified values"
                                    }
                                };
                                selected = select_evidence(
                                    ui,
                                    FormatEvidence::CredentialValue(*kind),
                                    RichText::new(label),
                                )
                                .or(selected);
                                ui.label(count.to_string());
                                ui.end_row();
                            }
                        });
                }
                if !formats.by_credential_pattern.is_empty() {
                    egui::Grid::new("credential_patterns")
                        .striped(true)
                        .show(ui, |ui| {
                            for (pattern, count) in &formats.by_credential_pattern {
                                let label = match pattern {
                                    CredentialPattern::HttpBasic => {
                                        "Samples with HTTP Basic authorization"
                                    }
                                    CredentialPattern::HttpBearer => {
                                        "Samples with HTTP Bearer authorization"
                                    }
                                    CredentialPattern::CompactJwt => {
                                        "Samples with compact JWT-shaped tokens"
                                    }
                                    CredentialPattern::UriUserPassword => {
                                        "Samples with a user and password in a URI"
                                    }
                                    CredentialPattern::WireguardPrivateKey => {
                                        "Samples with WireGuard private key evidence"
                                    }
                                    CredentialPattern::WireguardPresharedKey => {
                                        "Samples with WireGuard pre-shared key evidence"
                                    }
                                };
                                selected = select_evidence(
                                    ui,
                                    FormatEvidence::CredentialPattern(*pattern),
                                    RichText::new(label),
                                )
                                .or(selected);
                                ui.label(count.to_string());
                                ui.end_row();
                            }
                        });
                }
                if !formats.by_sops_provider.is_empty() {
                    ui.strong("SOPS recipient declarations");
                    egui::Grid::new("sops_providers")
                        .striped(true)
                        .show(ui, |ui| {
                            for (label, count) in &formats.by_sops_provider {
                                if let Some(evidence) = FormatEvidence::from_label(label) {
                                    selected = select_evidence(
                                        ui,
                                        evidence,
                                        RichText::new(*label).monospace(),
                                    )
                                    .or(selected);
                                }
                                ui.label(count.to_string());
                                ui.end_row();
                            }
                        });
                }
                egui::Grid::new("formats").striped(true).show(ui, |ui| {
                    for (label, count) in &formats.by_format {
                        if let Some(evidence) = FormatEvidence::from_label(label) {
                            selected =
                                select_evidence(ui, evidence, RichText::new(*label).monospace())
                                    .or(selected);
                        }
                        ui.label(count.to_string());
                        ui.end_row();
                    }
                });
            }
        });
    selected
}

fn key_capture_summary(
    ui: &mut egui::Ui,
    title: &str,
    [earlier, later]: [&str; 2],
    [earlier_only, both, later_only]: [usize; 3],
) {
    ui.add_space(12.);
    ui.strong(title);
    ui.label(format!("{earlier} to {later}"));
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("Earlier only · {earlier_only}"));
        ui.label(format!("In both · {both}"));
        ui.label(format!("Later only · {later_only}"));
    });
}
