//! Public keyring and trust database declarations in a GnuPG option file.
use super::{FileReference, Format, FormatLineage, FormatSnapshot};
use crate::{
    formats::{sample_id, CredentialValueKind, FormatEvidence, RUN},
    graph::{Confidence, Graph, Method, Observation, Relation, Relationship},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_DECLARATIONS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    Keyring,
    PrimaryKeyring,
    TrustDatabase,
}

impl FileRole {
    fn identifier(self) -> &'static str {
        match self {
            Self::Keyring => "keyring",
            Self::PrimaryKeyring => "primary-keyring",
            Self::TrustDatabase => "trust-database",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Keyring => "Public keyring",
            Self::PrimaryKeyring => "Primary public keyring",
            Self::TrustDatabase => "Trust database",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub role: FileRole,
    #[serde(deserialize_with = "wire::record")]
    pub file: FileReference,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GnuPgFiles {
    pub no_keyring: bool,
    pub no_default_keyring: bool,
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<Declaration>,
}

impl GnuPgFiles {
    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        let count = format.samples.len();
        let reference_label =
            FormatEvidence::CredentialValue(CredentialValueKind::Reference).label();
        (format.samples.first()?.format() == Format::GnuPgConfig
            && format.tree_coverage().is_none()
            && (0..count).all(|position| !format.is_prefix(position))
            && self.declarations.len() <= MAX_DECLARATIONS
            && (self.declarations.is_empty()
                || format
                    .sample_evidence(0)?
                    .observations
                    .contains(&reference_label))
            && self
                .declarations
                .iter()
                .all(|declaration| match declaration.file {
                    FileReference::Selected { occurrence } => {
                        (1..count).contains(&usize::from(occurrence))
                    }
                    FileReference::Unselected {} | FileReference::Deferred {} => true,
                    FileReference::Empty {} => false,
                }))
        .then_some(())
    }

    fn edges(&self) -> BTreeSet<(FileRole, u16)> {
        self.declarations
            .iter()
            .filter(|declaration| !self.no_keyring || declaration.role == FileRole::TrustDatabase)
            .filter_map(|declaration| Some((declaration.role, declaration.file.occurrence()?)))
            .collect()
    }

    pub fn selected_links(&self) -> usize {
        self.edges().len()
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph, at: &str) {
        for (role, position) in self.edges() {
            let role = role.identifier();
            let config = sample_id(0);
            let target = sample_id(usize::from(position));
            let evidence = format!("observation.gnupg.{role}.{position:02}");
            graph.observations.push(Observation {
                id: evidence.clone(),
                scan_run_id: RUN.into(),
                observed_at: at.into(),
                method: Method::StaticReference,
                subject_id: config.clone(),
                rule_id: format!("synthetic.gnupg-{role}-file.v1"),
            });
            graph.relationships.push(Relationship {
                id: format!("reference.gnupg.{role}.{position:02}"),
                from_id: config,
                to_id: target,
                relation: Relation::References,
                confidence: Confidence::Declared,
                observation_ids: vec![
                    evidence,
                    "observation.format.00".into(),
                    format!("observation.format.{position:02}"),
                ],
                observed_at: at.into(),
                valid_from: Some(at.into()),
                valid_to: None,
            });
        }
    }
}

impl FormatLineage {
    pub fn from_gnupg_files(format: FormatSnapshot, files: GnuPgFiles) -> Option<Self> {
        Self {
            schema_version: 23,
            format,
            references: Vec::new(),
            systemd: None,
            systemd_names: None,
            environment_files: None,
            compose_secrets: None,
            compose_builds: None,
            compose_mounts: None,
            compose_environment: None,
            compose_configs: None,
            npm_registry_files: None,
            kubeconfig_files: None,
            maven_server_files: None,
            pip_tls_files: None,
            java_tls_files: None,
            ssh_config_files: None,
            aws_profiles: None,
            gnupg_files: Some(files),
            gradle_files: None,
            cargo_registry: None,
            apache_auth_files: None,
            apache_tls_files: None,
            nginx_tls_files: None,
            postgres_tls_files: None,
            postgres_service_files: None,
            google_external_account: None,
            git_credential_files: None,
            ansible_vault_files: None,
            openvpn_files: None,
            networkmanager_files: None,
            recorded_sources: None,
        }
        .canonicalized()
    }

    pub fn gnupg_files(&self) -> Option<&GnuPgFiles> {
        self.gnupg_files.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        file_objects::history::Capture,
        formats::lineage::{transfer::Source, RecordedFormatSources},
        scan_lineage::ScanLineage,
    };
    use serde_json::json;

    #[test]
    fn verifies_the_typed_file_positions_and_replays_the_recorded_selection() {
        let format = FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (Format::GnuPgConfig, CredentialValueKind::Reference.into()),
                (Format::GnuPgKeyboxHeader, Default::default()),
            ],
            None,
        )
        .unwrap();
        let lineage = FormatLineage::from_gnupg_files(
            format,
            GnuPgFiles {
                no_keyring: false,
                no_default_keyring: true,
                declarations: vec![Declaration {
                    role: FileRole::Keyring,
                    file: FileReference::Selected { occurrence: 1 },
                }],
            },
        )
        .unwrap();
        let bytes = lineage.encode().unwrap();
        let canonical: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(canonical["schema_version"], 23);
        assert_eq!(FormatLineage::decode_stored(&bytes).unwrap(), lineage);
        for invalid in [0, 2] {
            let mut forged = canonical.clone();
            forged["gnupg_files"]["declarations"][0]["file"]["occurrence"] = json!(invalid);
            assert!(FormatLineage::decode(&serde_json::to_vec(&forged).unwrap()).is_none());
        }
        let mut forged = canonical;
        forged["gnupg_files"]["declarations"][0]["file"]["path"] = json!("CANARY");
        assert!(FormatLineage::decode(&serde_json::to_vec(&forged).unwrap()).is_none());
        let recorded = lineage
            .with_recorded_sources(RecordedFormatSources {
                capture: Capture {
                    sequence: 17,
                    completed_at: "2023-11-14T22:13:21Z".into(),
                    complete: true,
                    profile_registry_version: 2,
                    candidates: 2,
                },
                ordinals: vec![1, 0],
            })
            .unwrap();
        let scan = ScanLineage::decode(include_bytes!(
            "../../../../../fixtures/scan-lineage-v1.json"
        ))
        .unwrap()
        .scan()
        .clone();
        let exported = Source::new(71, scan, recorded).unwrap();
        let reopened = Source::decode(&exported.encode().unwrap()).unwrap();
        assert_eq!(reopened, exported);
        let report = reopened.lineage();
        assert_eq!(report.recorded_sources().unwrap().ordinal(1), Some(0));
        assert_eq!(
            report.graph().unwrap().graph().relationships[0].to_id,
            "sample.01"
        );
    }
}
