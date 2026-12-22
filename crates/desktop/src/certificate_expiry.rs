use ds_sdk::x509_workloads::{
    expiry::{bundle, Counts, Report, Status, DEFAULT_WARNING_DAYS},
    Review,
};

pub(super) struct View<'a> {
    review: &'a Review,
    report: Report<'a>,
    evaluated_at: String,
    warning_days: u16,
    findings_only: bool,
    invalid_date: bool,
}

impl<'a> View<'a> {
    pub(super) fn new(review: &'a Review) -> Option<Self> {
        let evaluated_at = review.report()?.effective_at;
        Some(Self {
            review,
            report: review.expiry(&evaluated_at, DEFAULT_WARNING_DAYS)?,
            evaluated_at,
            warning_days: DEFAULT_WARNING_DAYS,
            findings_only: false,
            invalid_date: false,
        })
    }

    pub(super) fn show(&mut self, ui: &mut egui::Ui) -> Option<String> {
        ui.heading("Certificate expiry");
        if evaluation_controls(ui, &mut self.evaluated_at, &mut self.warning_days) {
            if let Some(report) = self.review.expiry(&self.evaluated_at, self.warning_days) {
                self.report = report;
                self.invalid_date = false;
            } else {
                self.invalid_date = true;
            }
        }
        if self.invalid_date {
            invalid_date(ui);
        }
        let report = &self.report;
        ui.label(format!(
            "Evaluated {} · Warning through {}",
            report.evaluated_at, report.expires_by
        ));
        ui.small(format!(
            "Workload associations at {} · Known at {} · Reference cutoff {}",
            report.declarations_as_of, report.known_at, report.references_through
        ));
        show_counts(ui, &report.counts);
        ui.checkbox(&mut self.findings_only, "Show validity findings only");
        if !report.capture.complete {
            ui.small("Partial metadata coverage");
        }
        if let Some(page) = report.bundle_page {
            ui.small(format!(
                "Bundle page starting at {} of {} certificate positions",
                page.start, page.total
            ));
        }
        egui::ScrollArea::vertical()
            .id_salt("certificate-expiry")
            .show(ui, |ui| {
                let mut selected = None;
                if report.certificates.is_empty() {
                    ui.label("No recorded certificate positions in this review");
                }
                for file in &report.files_with_unread_safes {
                    ui.small(format!(
                        "{} · {} unread encrypted safes",
                        file.file, file.encrypted_safes
                    ));
                }
                for row in &report.certificates {
                    if self.findings_only && row.status == Status::Valid {
                        continue;
                    }
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(format!("Impact · {}", row.version)).clicked() {
                            selected = Some(row.version.clone());
                        }
                        ui.strong(row.status.label());
                        if row.ca {
                            ui.small("CA certificate");
                        }
                    });
                    ui.small(format!(
                        "Valid from {} through {}",
                        row.not_before, row.valid_through
                    ));
                    for location in &row.locations {
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(&location.file);
                            ui.small(&location.occurrence);
                            if location.workloads.is_empty() {
                                ui.small("No active workload declaration");
                            } else {
                                let workloads = location
                                    .workloads
                                    .iter()
                                    .map(u16::to_string)
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                ui.label(format!("Workloads {workloads}"));
                            }
                        });
                    }
                }
                selected
            })
            .inner
    }
}

pub struct BundleExpiry<'a> {
    bundle: &'a bundle::Bundle,
    report: bundle::Report<'a>,
    evaluated_at: String,
    warning_days: u16,
    findings_only: bool,
    invalid_date: bool,
}

impl<'a> BundleExpiry<'a> {
    pub fn new(bundle: &'a bundle::Bundle) -> Option<Self> {
        let evaluated_at = bundle.declarations_as_of()?;
        Some(Self {
            bundle,
            report: bundle.report(&evaluated_at, DEFAULT_WARNING_DAYS)?,
            evaluated_at,
            warning_days: DEFAULT_WARNING_DAYS,
            findings_only: false,
            invalid_date: false,
        })
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("bundle-expiry").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Certificate bundle expiry");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            if evaluation_controls(ui, &mut self.evaluated_at, &mut self.warning_days) {
                if let Some(report) = self.bundle.report(&self.evaluated_at, self.warning_days) {
                    self.report = report;
                    self.invalid_date = false;
                } else {
                    self.invalid_date = true;
                }
            }
            if self.invalid_date {
                invalid_date(ui);
            }
            let report = &self.report;
            ui.monospace(&report.file);
            ui.label(format!(
                "{} of {} positions reviewed",
                report.positions.len(),
                report.total_positions,
            ));
            if report.missing_positions > 0 {
                let starts: Vec<_> = report
                    .missing_page_starts
                    .iter()
                    .map(u16::to_string)
                    .collect();
                ui.small(format!("Missing page starts {}", starts.join(", ")));
            }
            if !report.capture.complete {
                ui.small("Partial metadata coverage");
            }
            ui.small(format!(
                "Evaluated {} · Warning through {}",
                report.evaluated_at, report.expires_by,
            ));
            ui.small(format!(
                "Workload associations at {} · Known at {} · Reference cutoff {}",
                report.declarations_as_of, report.known_at, report.references_through
            ));
            if report.workloads.is_empty() {
                ui.small("No active workload declaration");
            } else {
                let workloads: Vec<_> = report.workloads.iter().map(u16::to_string).collect();
                ui.label(format!("Declared workloads {}", workloads.join(", ")));
            }
            show_counts(ui, &report.counts);
            ui.checkbox(&mut self.findings_only, "Show validity findings only");
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for position in &self.report.positions {
                    if self.findings_only && position.status == Status::Valid {
                        continue;
                    }
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(format!(
                            "Position {} · Page {} · {}",
                            position.in_file, position.page_start, position.version
                        ));
                        ui.strong(position.status.label());
                        if position.ca {
                            ui.small("CA certificate");
                        }
                    });
                    ui.small(format!(
                        "Valid from {} through {}",
                        position.not_before, position.valid_through
                    ));
                }
            });
        });
    }
}

fn evaluation_controls(
    ui: &mut egui::Ui,
    evaluated_at: &mut String,
    warning_days: &mut u16,
) -> bool {
    ui.horizontal_wrapped(|ui| {
        ui.label("Evaluate at");
        ui.add(
            egui::TextEdit::singleline(evaluated_at)
                .desired_width(190.)
                .char_limit(64),
        );
        ui.label("Warning days");
        ui.add(egui::DragValue::new(warning_days));
        ui.button("Evaluate").clicked()
    })
    .inner
}

fn invalid_date(ui: &mut egui::Ui) {
    ui.colored_label(
        ui.visuals().error_fg_color,
        "Enter an RFC 3339 date at whole seconds",
    );
}

fn show_counts(ui: &mut egui::Ui, counts: &Counts) {
    ui.label(format!(
        "{} expired · {} expiring · {} valid · {} not yet valid",
        counts.expired, counts.expiring, counts.valid, counts.not_yet_valid
    ));
}
