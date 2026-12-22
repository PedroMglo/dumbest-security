use ds_sdk::tls_key_history::{Comparison, ObjectEvidence, Snapshot};

pub fn show_tls_key_file_history(ctx: &egui::Context, snapshot: &Snapshot) {
    let history = snapshot.history();
    egui::TopBottomPanel::top("tls-key-file-history").show(ctx, |ui| {
        egui::CollapsingHeader::new("Declared key file history")
            .default_open(true)
            .show(ui, |ui| {
                ui.strong(history.role.label());
                ui.horizontal_wrapped(|ui| {
                    for (label, selection) in
                        [("Earlier", &history.earlier), ("Later", &history.later)]
                    {
                        ui.label(format!(
                            "{label} capture {} · Declaration {} · occ.{:05}",
                            selection.capture.sequence, selection.declaration, selection.ordinal
                        ));
                    }
                });
                if let Some(same) = history.same_recorded_location {
                    ui.label(if same {
                        "Same recorded location"
                    } else {
                        "Different recorded locations"
                    });
                }
                ui.label(match history.object {
                    ObjectEvidence::MatchingTag { .. } => "Same recorded file object",
                    ObjectEvidence::DifferentTagAtSamePath => {
                        "Different objects at the same recorded location"
                    }
                    ObjectEvidence::NoSelectedMatch => "No object match between the selected files",
                    ObjectEvidence::Ambiguous => "Ambiguous recorded object match",
                    ObjectEvidence::Unavailable { reason } => {
                        super::file_object_history::unavailable_reason(reason)
                    }
                    ObjectEvidence::DifferentScanScope => "Different capture scopes",
                });
                if let ObjectEvidence::MatchingTag {
                    metadata_changed,
                    modified_time_changed,
                } = history.object
                {
                    ui.label(if metadata_changed {
                        "Recorded size or profile changed"
                    } else {
                        "Recorded size and profile agreed"
                    });
                    if let Some(changed) = modified_time_changed {
                        ui.label(if changed {
                            "Recorded modification time changed"
                        } else {
                            "Recorded modification time agreed"
                        });
                    }
                }
            });
    });
    match snapshot.comparison() {
        Comparison::Apache {
            certificate_comparison,
        } => {
            if let Some(report) = certificate_comparison.report() {
                crate::show_apache_tls_certificate_comparison(ctx, &report);
            }
        }
        Comparison::Nginx {
            certificate_comparison,
        } => {
            if let Some(report) = certificate_comparison.report() {
                crate::show_nginx_tls_certificate_comparison(ctx, &report);
            }
        }
    }
}
