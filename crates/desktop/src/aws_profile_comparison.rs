use ds_sdk::aws_profiles::{
    comparison::{ProfileEvidence, Report},
    profile_id, SourceProfile,
};

pub(super) fn show(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    let mut selected = None;
    ui.columns(2, |panels| {
        panels[0].label(format!("Earlier · {}", report.earlier.observed_at));
        panels[1].label(format!("Later · {}", report.later.observed_at));
    });
    egui::ScrollArea::vertical()
        .id_salt("aws-profile-comparison")
        .show(ui, |ui| {
            for pair in &report.paired_profiles {
                ui.separator();
                ui.strong(pair.change.label());
                ui.columns(2, |panels| {
                    for (panel, (side, profile)) in panels
                        .iter_mut()
                        .zip([("earlier", &pair.earlier), ("later", &pair.later)])
                    {
                        if let Some(id) = show_profile(panel, side, profile) {
                            selected = Some(id);
                        }
                    }
                });
            }
            ui.columns(2, |panels| {
                for (panel, (side, profiles)) in panels.iter_mut().zip([
                    ("earlier", &report.unpaired_earlier),
                    ("later", &report.unpaired_later),
                ]) {
                    if !profiles.is_empty() {
                        panel.separator();
                        panel.strong("Unpaired profiles");
                    }
                    for profile in profiles {
                        if let Some(id) = show_profile(panel, side, profile) {
                            selected = Some(id);
                        }
                    }
                }
            });
        });
    selected
}

fn show_profile(ui: &mut egui::Ui, side: &str, profile: &ProfileEvidence) -> Option<String> {
    let label = profile_id(usize::from(profile.profile));
    ui.horizontal_wrapped(|ui| {
        let clicked = ui.link(&label).clicked();
        ui.small(format!("File {:02}", profile.file));
        if profile.cycle_member {
            ui.small("Cycle member");
        }
        match profile.source {
            Some(SourceProfile::Selected { profile }) => {
                ui.small(format!("Source {}", profile_id(usize::from(profile))));
            }
            Some(SourceProfile::Unselected {}) => {
                ui.small("Unselected source profile");
            }
            Some(SourceProfile::Ambiguous {}) => {
                ui.small("Ambiguous source profile");
            }
            Some(SourceProfile::Deferred {}) => {
                ui.small("Deferred source profile");
            }
            Some(SourceProfile::Empty {}) => {
                ui.small("Empty source profile");
            }
            None => {}
        }
        clicked.then(|| format!("{side}.{label}"))
    })
    .inner
}
