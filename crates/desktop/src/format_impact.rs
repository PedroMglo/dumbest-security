use ds_sdk::{
    aws_profiles::{profile_id, SourceProfile},
    format_impact::{self, Comparison, Report},
    git_credential_files::Helper,
    kubeconfig_files::{EntryReference, FileSetting, KubeconfigFiles},
    maven_files::MavenServerFiles,
    npm_registry::NpmRegistryFiles,
    pip_tls_files::PipTlsFiles,
    postgres_service_files::{password_record_id, InlinePassword, PasswordKind, PasswordSelection},
    Confidence, FileReference, FormatEvidence, FormatLineage, RecordedFormatSources, Relationship,
    Transition,
};

pub(super) struct View {
    lineage: FormatLineage,
    effective_at: String,
    end_at: String,
    known_at: String,
    evaluation: Option<(FormatEvidence, Evaluation)>,
}

enum Evaluation {
    At(Report),
    Between(Comparison),
    InvalidDates,
}

impl View {
    pub(super) fn new(lineage: FormatLineage) -> Self {
        Self {
            effective_at: lineage.format().observed_at().into(),
            lineage,
            end_at: String::new(),
            known_at: String::new(),
            evaluation: None,
        }
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        evidence: Option<FormatEvidence>,
    ) -> Option<String> {
        if let Some(profiles) = self.lineage.aws_profiles() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("AWS source profiles");
            let cycles = profiles.cycle_members();
            return egui::ScrollArea::vertical()
                .id_salt("aws-source-profiles")
                .max_height(240.0)
                .show(ui, |ui| {
                    for (index, section) in profiles.sections.iter().enumerate() {
                        let node = profile_id(index);
                        let picked = ui
                            .horizontal(|ui| {
                                if ui.link(&node).clicked() {
                                    return Some(node);
                                }
                                ui.small(format!("File {:02}", section.file));
                                match section.source {
                                    Some(SourceProfile::Selected { profile }) => {
                                        let target = profile_id(usize::from(profile));
                                        ui.label("Source profile");
                                        if ui.link(&target).clicked() {
                                            return Some(target);
                                        }
                                        if cycles.contains(&index) {
                                            ui.small("Cycle");
                                        }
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
                                    Some(SourceProfile::Unselected {}) => {
                                        ui.small("Unselected source profile");
                                    }
                                    None => {}
                                }
                                None
                            })
                            .inner;
                        if picked.is_some() {
                            return picked;
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(services) = self.lineage.systemd_coverage() {
            show_source_capture(ui, self.lineage.recorded_sources());
            let unmatched: u32 = services
                .iter()
                .map(|service| u32::from(service.unmatched_absolute))
                .sum();
            let deferred: u32 = services
                .iter()
                .map(|service| u32::from(service.deferred))
                .sum();
            ui.label(format!(
                "Service fragments {} · Matched references {} · Unselected paths {unmatched} · Deferred declarations {deferred}",
                services.len(), self.lineage.reference_count()
            ));
        }
        if let Some(names) = self.lineage.systemd_names() {
            super::systemd_comparison::show_name_coverage(ui, &names.services);
        }
        if let Some(files) = self.lineage.environment_files() {
            super::systemd_comparison::show_environment_coverage(ui, &files.services);
        }
        if let Some(compose) = self.lineage.compose_secrets() {
            show_source_capture(ui, self.lineage.recorded_sources());
            super::compose_comparison::show_coverage(
                ui,
                &compose.services,
                self.lineage.reference_count(),
            );
        }
        if let Some(builds) = self.lineage.compose_builds() {
            super::compose_comparison::show_build_coverage(ui, builds);
        }
        if let Some(mounts) = self.lineage.compose_mounts() {
            super::compose_comparison::show_mount_coverage(ui, mounts);
        }
        if let Some(files) = self.lineage.compose_environment() {
            super::systemd_comparison::show_environment_coverage(ui, &files.services);
        }
        if let Some(files) = self.lineage.compose_configs() {
            super::compose_comparison::show_config_coverage(ui, files);
        }
        if let Some(files) = self.lineage.npm_registry_files() {
            ui.label(format!(
                "npm registry file references · Selected links {}",
                self.lineage.reference_count()
            ));
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            if let Some(sample) = show_npm_files(ui, files, sources) {
                return Some(sample);
            }
        }
        if let Some(files) = self.lineage.kubeconfig_files() {
            ui.label(format!(
                "Kubeconfig contexts {} · Selected links {}",
                files.contexts.len(),
                self.lineage.reference_count()
            ));
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            if let Some(sample) = show_kubeconfig_files(ui, files, sources) {
                return Some(sample);
            }
        }
        if let Some(files) = self.lineage.maven_server_files() {
            ui.label(format!(
                "Maven servers {} · Selected links {}",
                files.servers,
                self.lineage.reference_count()
            ));
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            if let Some(sample) = show_maven_files(ui, files, sources) {
                return Some(sample);
            }
        }
        if let Some(files) = self.lineage.pip_tls_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            if let Some(sample) = show_pip_tls_files(ui, files, sources) {
                return Some(sample);
            }
        }
        if let Some(files) = self.lineage.java_tls_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("Java TLS files");
            for (label, file) in [
                ("Key store", files.key_store),
                ("Trust store", files.trust_store),
            ] {
                if let Some(sample) =
                    file.and_then(|file| show_file_reference(ui, label, file, sources))
                {
                    return Some(sample);
                }
            }
        }
        if let Some(files) = self.lineage.gradle_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("Gradle files");
            for (label, file) in [
                ("System property key store", files.system_key_store),
                ("System property trust store", files.system_trust_store),
                ("JVM argument key store", files.jvm_key_store),
                ("JVM argument trust store", files.jvm_trust_store),
                ("Signing keyring", files.signing_keyring),
            ] {
                if let Some(sample) =
                    file.and_then(|file| show_file_reference(ui, label, file, sources))
                {
                    return Some(sample);
                }
            }
        }
        if let Some(registries) = self.lineage.cargo_registry() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("Cargo registry declarations");
            ui.label(format!(
                "{} unmatched · {} ambiguous",
                registries.unmatched, registries.ambiguous
            ));
            for file in &registries.files {
                let label = format!(
                    "{} empty · {} literal",
                    file.empty_tokens, file.literal_tokens
                );
                let reference = FileReference::Selected {
                    occurrence: file.position,
                };
                if let Some(sample) = show_file_reference(ui, &label, reference, sources) {
                    return Some(sample);
                }
            }
        }
        if let Some(files) = self.lineage.google_external_account() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("Google external account");
            let label = files.token_format.file_label();
            if let Some(sample) = show_file_reference(ui, label, files.token_file, sources) {
                return Some(sample);
            }
        }
        if let Some(files) = self.lineage.postgres_service_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("PostgreSQL connection services");
            return egui::ScrollArea::vertical()
                .id_salt("postgres-service-files")
                .max_height(280.0)
                .show(ui, |ui| {
                    for (index, service) in files.services.iter().enumerate() {
                        ui.label(format!("Service {}", index + 1));
                        match service.inline_password {
                            InlinePassword::Absent => {}
                            InlinePassword::Empty => {
                                ui.small("Empty inline password");
                            }
                            InlinePassword::Present => {
                                ui.small("Inline password present");
                            }
                        }
                        if service.has_ldap {
                            ui.small("LDAP lookup deferred");
                        }
                        for setting in &service.settings {
                            if let Some(sample) =
                                show_file_reference(ui, setting.role.label(), setting.file, sources)
                            {
                                return Some(sample);
                            }
                        }
                        match service.password_selection {
                            PasswordSelection::Unchecked {} => {}
                            PasswordSelection::NoMatch { records } => {
                                ui.small(format!("Password row unmatched · {records} rows"));
                            }
                            PasswordSelection::FirstMatch { record, kind, .. } => {
                                let kind = match kind {
                                    PasswordKind::Empty => "Empty",
                                    PasswordKind::Literal => "Literal",
                                };
                                if ui
                                    .button(format!("First password row {record} · {kind}"))
                                    .clicked()
                                {
                                    return service
                                        .password_file()
                                        .map(|position| password_record_id(position, record));
                                }
                            }
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.postgres_tls_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("PostgreSQL TLS files");
            ui.small(files.tls.label());
            if files.has_includes {
                ui.small("Include directives outside this view");
            }
            for setting in &files.settings {
                if let Some(sample) =
                    show_file_reference(ui, setting.role.label(), setting.file, sources)
                {
                    return Some(sample);
                }
            }
        }
        if let Some(files) = self.lineage.apache_tls_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("Apache TLS files");
            if files.has_includes {
                ui.small("Include directives outside this view");
            }
            return egui::ScrollArea::vertical()
                .id_salt("apache-tls-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for declaration in &files.declarations {
                        let label = format!(
                            "{} · {}",
                            declaration.role.label(),
                            declaration.scope.label()
                        );
                        if let Some(sample) =
                            show_file_reference(ui, &label, declaration.file, sources)
                        {
                            return Some(sample);
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.nginx_tls_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("NGINX TLS files");
            if files.has_includes {
                ui.small("Include directives outside this view");
            }
            return egui::ScrollArea::vertical()
                .id_salt("nginx-tls-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for declaration in &files.declarations {
                        let role = declaration.role.label();
                        let scope = declaration.scope.label();
                        let label = match declaration.block {
                            Some(block @ 1..) => format!("{role} · {scope} {block}"),
                            _ => format!("{role} · {scope}"),
                        };
                        if let Some(sample) =
                            show_file_reference(ui, &label, declaration.file, sources)
                        {
                            return Some(sample);
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.networkmanager_files() {
            use ds_sdk::networkmanager_files::Material;

            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("NetworkManager declarations");
            if files.system_ca_certificates {
                ui.small("System CA certificates enabled in the profile");
            }
            if files.has_inline_credentials {
                ui.small("Inline credentials present");
            }
            if files.has_empty_credentials {
                ui.small("Empty credential fields present");
            }
            return egui::ScrollArea::vertical()
                .id_salt("networkmanager-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for declaration in &files.declarations {
                        let label = declaration.role.label();
                        match declaration.material {
                            Material::File { reference } => {
                                if let Some(sample) =
                                    show_file_reference(ui, label, reference, sources)
                                {
                                    return Some(sample);
                                }
                            }
                            Material::Provider {} => {
                                ui.label(format!("{label} · Provider reference"));
                            }
                            Material::Embedded {} => {
                                ui.label(format!("{label} · Embedded"));
                            }
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.openvpn_files() {
            use ds_sdk::openvpn_files::Material;

            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("OpenVPN declarations");
            if files.has_includes {
                ui.small("Include directives outside this view");
            }
            if files.has_working_directory {
                ui.small("Working directory declared");
            }
            return egui::ScrollArea::vertical()
                .id_salt("openvpn-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for declaration in &files.declarations {
                        let role = declaration.role.label();
                        let label = declaration.connection.map_or_else(
                            || role.to_owned(),
                            |connection| format!("{role} · Connection {connection}"),
                        );
                        match declaration.material {
                            Material::File { reference } => {
                                if let Some(sample) =
                                    show_file_reference(ui, &label, reference, sources)
                                {
                                    return Some(sample);
                                }
                            }
                            Material::Inline { present: true } => {
                                ui.label(format!("{label} · Embedded"));
                            }
                            Material::Inline { present: false } => {
                                ui.label(format!("{label} · Empty block"));
                            }
                            Material::Prompt {} => {
                                ui.label(format!("{label} · Prompt"));
                            }
                            Material::Disabled {} => {
                                ui.label(format!("{label} · Disabled"));
                            }
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.git_credential_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("Git credential helpers");
            if files.includes_declared {
                ui.small("Include paths declared · Outside coverage");
            }
            return egui::ScrollArea::vertical()
                .id_salt("git-credential-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for (index, declaration) in files.declarations.iter().enumerate() {
                        let scope = declaration.scope.label();
                        let helper = index + 1;
                        match declaration.helper {
                            Helper::Reset {} => {
                                ui.label(format!("Helper {helper} · {scope} · Reset"));
                            }
                            Helper::Other {} => {
                                ui.label(format!("Helper {helper} · {scope} · Other helper"));
                            }
                            Helper::Store { file } => {
                                let label = format!("Helper {helper} · {scope} · Store file");
                                if let Some(sample) = show_file_reference(ui, &label, file, sources)
                                {
                                    return Some(sample);
                                }
                            }
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.ansible_vault_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("Ansible Vault declarations");
            return egui::ScrollArea::vertical()
                .id_salt("ansible-vault-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for declaration in &files.declarations {
                        if let Some(sample) = show_file_reference(
                            ui,
                            declaration.origin.label(),
                            declaration.source,
                            sources,
                        ) {
                            return Some(sample);
                        }
                        for &occurrence in &declaration.vaults {
                            if let Some(sample) = show_file_reference(
                                ui,
                                "Matching vault label",
                                FileReference::Selected { occurrence },
                                sources,
                            ) {
                                return Some(sample);
                            }
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.apache_auth_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("Apache AuthUserFile declarations");
            return egui::ScrollArea::vertical()
                .id_salt("apache-auth-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for declaration in &files.declarations {
                        if let Some(sample) = show_file_reference(
                            ui,
                            declaration.scope.label(),
                            declaration.file,
                            sources,
                        ) {
                            return Some(sample);
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.gnupg_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("GnuPG files");
            if files.no_keyring {
                ui.small("Keyring links withheld by no-keyring");
            }
            if files.no_default_keyring {
                ui.small("Default keyring excluded");
            }
            return egui::ScrollArea::vertical()
                .id_salt("gnupg-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for declaration in &files.declarations {
                        if let Some(sample) = show_file_reference(
                            ui,
                            declaration.role.label(),
                            declaration.file,
                            sources,
                        ) {
                            return Some(sample);
                        }
                    }
                    None
                })
                .inner;
        }
        if let Some(files) = self.lineage.ssh_config_files() {
            let sources = self.lineage.recorded_sources();
            show_source_capture(ui, sources);
            ui.strong("OpenSSH configuration files");
            let picked = egui::ScrollArea::vertical()
                .id_salt("ssh-client-files")
                .max_height(240.0)
                .show(ui, |ui| {
                    for (index, scope) in files.scopes.iter().enumerate() {
                        if scope.files.is_empty() && scope.deferred_includes == 0 {
                            continue;
                        }
                        ui.label(format!("{} block {}", scope.kind.label(), index + 1));
                        for item in &scope.files {
                            let label = item.role.label();
                            if item.file == (FileReference::Empty {}) {
                                ui.small(format!("{label} · Disabled"));
                            } else if let Some(sample) =
                                show_file_reference(ui, label, item.file, sources)
                            {
                                return Some(sample);
                            }
                        }
                        if scope.deferred_includes != 0 {
                            ui.small(format!(
                                "Deferred Include declarations · {}",
                                scope.deferred_includes
                            ));
                        }
                    }
                    None
                })
                .inner;
            if picked.is_some() {
                return picked;
            }
        }
        let Some(evidence) = evidence else {
            ui.label("Select an observation in Overview to trace workload references.");
            return None;
        };
        ui.monospace(evidence.label());
        let changed = egui::Grid::new("evidence-impact-dates")
            .show(ui, |ui| {
                ui.label("Effective at");
                let effective =
                    ui.add(egui::TextEdit::singleline(&mut self.effective_at).char_limit(64));
                ui.end_row();
                ui.label("Compare to");
                let end = ui.add(
                    egui::TextEdit::singleline(&mut self.end_at)
                        .id(egui::Id::new("evidence-impact-end"))
                        .hint_text("Optional end date")
                        .char_limit(64),
                );
                ui.end_row();
                ui.label("Known at");
                let hint = if self.end_at.is_empty() {
                    "Defaults to effective date"
                } else {
                    "Defaults to end date"
                };
                let known = ui.add(
                    egui::TextEdit::singleline(&mut self.known_at)
                        .hint_text(hint)
                        .char_limit(64),
                );
                ui.end_row();
                effective.changed() || end.changed() || known.changed()
            })
            .inner;
        if changed {
            self.evaluation = None;
        }
        if ui.button("Evaluate").clicked() {
            let known = (!self.known_at.is_empty()).then_some(self.known_at.as_str());
            let result = if self.end_at.is_empty() {
                format_impact::at(&self.lineage, evidence, &self.effective_at, known)
                    .map(Evaluation::At)
            } else {
                format_impact::between(
                    &self.lineage,
                    evidence,
                    &self.effective_at,
                    &self.end_at,
                    known,
                )
                .map(Evaluation::Between)
            };
            self.evaluation = Some((evidence, result.unwrap_or(Evaluation::InvalidDates)));
        }
        let Some((_, evaluation)) = self
            .evaluation
            .as_ref()
            .filter(|(label, _)| *label == evidence)
        else {
            ui.label("Enter RFC3339 dates and select Evaluate.");
            return None;
        };
        match evaluation {
            Evaluation::At(report) => show_at(ui, report),
            Evaluation::Between(comparison) => show_between(ui, comparison),
            Evaluation::InvalidDates => {
                ui.label("Use RFC3339 dates and an end date later than the effective date.");
                None
            }
        }
    }
}

fn show_npm_files(
    ui: &mut egui::Ui,
    files: &NpmRegistryFiles,
    sources: Option<&RecordedFormatSources>,
) -> Option<String> {
    egui::CollapsingHeader::new("Registry settings")
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("npm-registry-settings")
                .max_height(160.)
                .show(ui, |ui| {
                    for (index, registry) in files.registries.iter().enumerate() {
                        ui.strong(format!("Registry {}", index + 1));
                        for (label, file) in [
                            ("certfile", registry.certfile),
                            ("keyfile", registry.keyfile),
                        ] {
                            let Some(file) = file else {
                                continue;
                            };
                            if let Some(sample) = show_file_reference(ui, label, file, sources) {
                                return Some(sample);
                            }
                        }
                    }
                    None
                })
                .inner
        })
        .body_returned
        .flatten()
}

fn show_source_capture(ui: &mut egui::Ui, sources: Option<&RecordedFormatSources>) {
    if let Some((sources, config)) =
        sources.and_then(|sources| Some((sources, sources.ordinal(0)?)))
    {
        ui.label(format!(
            "Source capture {} · Configuration occ.{config:05}",
            sources.capture.sequence
        ));
    }
}

fn show_file_reference(
    ui: &mut egui::Ui,
    label: &str,
    file: FileReference,
    sources: Option<&RecordedFormatSources>,
) -> Option<String> {
    let status = match file {
        FileReference::Selected { occurrence } => {
            let sample = format!("sample.{occurrence:02}");
            let mut label = format!("{label} · {sample}");
            if let Some(ordinal) = sources.and_then(|sources| sources.ordinal(occurrence)) {
                label.push_str(&format!(" · occ.{ordinal:05}"));
            }
            return ui.button(label).clicked().then_some(sample);
        }
        FileReference::Unselected {} => "Outside selection",
        FileReference::Deferred {} => "Deferred",
        FileReference::Empty {} => "Empty",
    };
    ui.label(format!("{label} · {status}"));
    None
}

fn show_maven_files(
    ui: &mut egui::Ui,
    files: &MavenServerFiles,
    sources: Option<&RecordedFormatSources>,
) -> Option<String> {
    if files.keys.is_empty() {
        return None;
    }
    egui::CollapsingHeader::new("Server key files")
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("maven-server-keys")
                .max_height(160.)
                .show(ui, |ui| {
                    for key in &files.keys {
                        let label = format!("Server {} · private-key", key.server);
                        if let Some(sample) =
                            show_file_reference(ui, &label, key.private_key, sources)
                        {
                            return Some(sample);
                        }
                    }
                    None
                })
                .inner
        })
        .body_returned
        .flatten()
}

fn show_pip_tls_files(
    ui: &mut egui::Ui,
    files: &PipTlsFiles,
    sources: Option<&RecordedFormatSources>,
) -> Option<String> {
    egui::CollapsingHeader::new("pip TLS files")
        .show(ui, |ui| {
            for settings in &files.sections {
                ui.strong(settings.section.name());
                for (label, file) in [
                    ("cert", settings.cert),
                    ("client-cert", settings.client_cert),
                ] {
                    if let Some(sample) =
                        file.and_then(|file| show_file_reference(ui, label, file, sources))
                    {
                        return Some(sample);
                    }
                }
            }
            None
        })
        .body_returned
        .flatten()
}

fn show_kubeconfig_files(
    ui: &mut egui::Ui,
    files: &KubeconfigFiles,
    sources: Option<&RecordedFormatSources>,
) -> Option<String> {
    if files.contexts.is_empty() {
        return None;
    }
    egui::CollapsingHeader::new("Context file references")
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("kubeconfig-context-files")
                .max_height(160.)
                .show(ui, |ui| {
                    for (index, context) in files.contexts.iter().enumerate() {
                        ui.strong(format!("Context {}", index + 1));
                        for (label, entry) in [("Cluster", context.cluster), ("User", context.user)]
                        {
                            let status = match entry {
                                EntryReference::Linked { entry } => format!("Entry {}", entry + 1),
                                EntryReference::Missing {} => "Missing definition".into(),
                                EntryReference::Unset {} => "Unset".into(),
                            };
                            ui.label(format!("{label} · {status}"));
                        }
                        for (label, setting) in files.settings(context) {
                            match setting {
                                Some(FileSetting::Inline {}) => {
                                    ui.label(format!("{label} · Inline data"));
                                }
                                Some(FileSetting::File { binding }) => {
                                    if let Some(sample) =
                                        show_file_reference(ui, label, binding, sources)
                                    {
                                        return Some(sample);
                                    }
                                }
                                None => {}
                            }
                        }
                    }
                    None
                })
                .inner
        })
        .body_returned
        .flatten()
}

fn show_at(ui: &mut egui::Ui, report: &Report) -> Option<String> {
    let has_inferred = report
        .workloads
        .iter()
        .flat_map(|workload| &workload.references)
        .any(|reference| reference.confidence == Confidence::Inferred);
    let workload_label = if has_inferred {
        "Referenced workloads"
    } else {
        "Declared workloads"
    };
    ui.label(format!(
        "Matching samples · {}   {workload_label} · {}",
        report.matched_samples.len(),
        report.workloads.len()
    ));
    if report.capture_known && report.workloads.is_empty() {
        ui.label("No active references for this observation.");
    }
    show_coverage(ui, report.capture_known, &report.capture_observed_at);
    egui::ScrollArea::vertical()
        .show(ui, |ui| {
            for workload in &report.workloads {
                ui.separator();
                if ui.button(&workload.id).clicked() {
                    return Some(workload.id.clone());
                }
                for reference in &workload.references {
                    if show_reference(ui, reference, None) {
                        return Some(reference.to_id.clone());
                    }
                }
            }
            None
        })
        .inner
}

fn show_between(ui: &mut egui::Ui, comparison: &Comparison) -> Option<String> {
    ui.label(format!(
        "Matching samples · {}   Workloads in period · {}",
        comparison.matched_samples.len(),
        comparison.workloads.len()
    ));
    if comparison.capture_known && comparison.workloads.is_empty() {
        ui.label("No active references for this observation in the selected period.");
    }
    show_coverage(
        ui,
        comparison.capture_known,
        &comparison.capture_observed_at,
    );
    egui::ScrollArea::vertical()
        .show(ui, |ui| {
            for workload in &comparison.workloads {
                ui.separator();
                if ui.button(&workload.id).clicked() {
                    return Some(workload.id.clone());
                }
                ui.label(format!(
                    "Active references · {} → {}",
                    workload.active_at_start, workload.active_at_end
                ));
                for change in &workload.references {
                    let transition = match change.transition {
                        Transition::PresentAtBoth => "Active at both dates",
                        Transition::Began => "Began in period",
                        Transition::Ended => "Ended in period",
                        Transition::Transient => "Began and ended in period",
                    };
                    if show_reference(ui, &change.reference, Some(transition)) {
                        return Some(change.reference.to_id.clone());
                    }
                    if change.learned_after_start {
                        ui.small("Reference observed after start");
                    }
                }
            }
            None
        })
        .inner
}

fn show_coverage(ui: &mut egui::Ui, capture_known: bool, observed: &str) {
    if !capture_known {
        ui.label(format!("Capture first observed at {observed}"));
    }
    ui.colored_label(egui::Color32::GOLD, "Partial source coverage");
}

pub(super) fn show_reference(
    ui: &mut egui::Ui,
    reference: &Relationship,
    transition: Option<&str>,
) -> bool {
    ui.horizontal_wrapped(|ui| {
        let selected = ui.small_button(&reference.to_id).clicked();
        ui.monospace(&reference.id);
        if let Some(transition) = transition {
            ui.label(transition);
        }
        if reference.confidence == Confidence::Inferred {
            ui.small("Name candidate");
        }
        ui.label(format!(
            "{} to {}",
            reference
                .valid_from
                .as_deref()
                .unwrap_or(&reference.observed_at),
            reference.valid_to.as_deref().unwrap_or("open end")
        ));
        selected
    })
    .inner
}
