//! Redacted AWS profile sections and their declared source-profile references.
pub mod comparison;
use super::{Format, FormatLineage, FormatSnapshot};
use crate::{
    formats::{sample_id, CredentialValueKind, FormatEvidence, RUN},
    graph::{Confidence, Graph, Method, Node, Observation, Relation, Relationship},
    snapshot::DOMAIN,
    wire,
};
use serde::{Deserialize, Serialize};

pub const MAX_AWS_PROFILES: usize = 128;
const MAX_PROFILES_PER_FILE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "snake_case")]
pub enum SourceProfile {
    Selected { profile: u16 },
    Unselected {},
    Ambiguous {},
    Deferred {},
    Empty {},
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSection {
    pub file: u16,
    #[serde(
        default,
        deserialize_with = "source_profile",
        skip_serializing_if = "Option::is_none"
    )]
    pub source: Option<SourceProfile>,
}

fn source_profile<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<SourceProfile>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AwsProfiles {
    #[serde(deserialize_with = "wire::records")]
    pub sections: Vec<ProfileSection>,
}

impl AwsProfiles {
    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if !(1..=MAX_AWS_PROFILES).contains(&self.sections.len())
            || format.tree_coverage().is_some()
            || !format
                .samples
                .iter()
                .any(|sample| sample.format() == Format::AwsSharedProfile)
            || self
                .sections
                .windows(2)
                .any(|pair| pair[0].file > pair[1].file)
        {
            return None;
        }
        let samples = format
            .samples
            .iter()
            .enumerate()
            .map(|(index, sample)| {
                if !matches!(
                    sample.format(),
                    Format::AwsSharedProfile | Format::Ini | Format::Toml
                ) || format.is_prefix(index)
                {
                    return None;
                }
                format.sample_evidence(index as u8)
            })
            .collect::<Option<Vec<_>>>()?;
        let mut counts = vec![0; samples.len()];
        for section in &self.sections {
            let file = usize::from(section.file);
            *counts.get_mut(file)? += 1;
            let kind = match section.source {
                None => continue,
                Some(SourceProfile::Empty {}) => CredentialValueKind::Empty,
                Some(SourceProfile::Deferred {}) => CredentialValueKind::Unclassified,
                Some(SourceProfile::Selected { profile })
                    if usize::from(profile) >= self.sections.len() =>
                {
                    return None
                }
                Some(_) => CredentialValueKind::Reference,
            };
            if format.samples[file].format() != Format::AwsSharedProfile
                || !samples[file]
                    .observations
                    .contains(&FormatEvidence::CredentialValue(kind).label())
            {
                return None;
            }
        }
        counts
            .iter()
            .all(|count| (1..=MAX_PROFILES_PER_FILE).contains(count))
            .then_some(())
    }

    fn target(&self, index: usize) -> Option<usize> {
        match self.sections.get(index)?.source? {
            SourceProfile::Selected { profile } => Some(usize::from(profile)),
            _ => None,
        }
    }

    pub fn matched_references(&self) -> usize {
        (0..self.sections.len())
            .filter(|&index| self.target(index).is_some())
            .count()
    }

    /// Positions that are themselves part of a declared cycle, including self references.
    pub fn cycle_members(&self) -> Vec<usize> {
        (0..self.sections.len())
            .filter(|&start| {
                let mut cursor = start;
                for _ in 0..self.sections.len() {
                    let Some(next) = self.target(cursor) else {
                        return false;
                    };
                    if next == start {
                        return true;
                    }
                    cursor = next;
                }
                false
            })
            .collect()
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph, at: &str) {
        for (index, section) in self.sections.iter().enumerate() {
            let id = profile_id(index);
            graph.nodes.push(Node::Resource {
                id: id.clone(),
                domain_id: DOMAIN.into(),
            });
            let anchor = format!("observation.{id}.section");
            graph.observations.push(Observation {
                id: anchor.clone(),
                scan_run_id: RUN.into(),
                observed_at: at.into(),
                method: Method::SyntheticTest,
                subject_id: id.clone(),
                rule_id: "synthetic.aws-profile-section.v1".into(),
            });
            append_reference(
                graph,
                &id,
                sample_id(usize::from(section.file)),
                at,
                "definition",
                &anchor,
            );
            if let Some(target) = self.target(index).filter(|target| *target != index) {
                append_reference(
                    graph,
                    &id,
                    profile_id(target),
                    at,
                    "source-profile",
                    &anchor,
                );
            }
        }
    }
}

pub fn profile_id(index: usize) -> String {
    format!("aws.profile.{index:03}")
}

fn append_reference(
    graph: &mut Graph,
    source: &str,
    target: String,
    at: &str,
    kind: &str,
    anchor: &str,
) {
    let observation = format!("observation.{source}.{kind}");
    graph.observations.push(Observation {
        id: observation.clone(),
        scan_run_id: RUN.into(),
        observed_at: at.into(),
        method: Method::StaticReference,
        subject_id: source.into(),
        rule_id: format!("synthetic.aws-profile-{kind}.v1"),
    });
    graph.relationships.push(Relationship {
        id: format!("reference.{source}.{kind}"),
        from_id: source.into(),
        to_id: target,
        relation: Relation::References,
        confidence: Confidence::Declared,
        observation_ids: vec![observation, anchor.into()],
        observed_at: at.into(),
        valid_from: Some(at.into()),
        valid_to: None,
    });
}

impl FormatLineage {
    pub fn from_aws_profiles(format: FormatSnapshot, profiles: AwsProfiles) -> Option<Self> {
        Self {
            schema_version: 21,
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
            aws_profiles: Some(profiles),
            gnupg_files: None,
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

    pub fn aws_profiles(&self) -> Option<&AwsProfiles> {
        self.aws_profiles.as_ref()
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
    fn binds_a_redacted_profile_graph_to_a_portable_capture() {
        let at = "2026-03-01T00:00:00Z";
        let format = FormatSnapshot::with_credential_values(
            at,
            vec![
                (
                    Format::AwsSharedProfile,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::AwsSharedProfile, Default::default()),
            ],
            None,
        )
        .unwrap();
        let lineage = FormatLineage::from_aws_profiles(
            format,
            AwsProfiles {
                sections: vec![
                    ProfileSection {
                        file: 0,
                        source: Some(SourceProfile::Selected { profile: 1 }),
                    },
                    ProfileSection {
                        file: 1,
                        source: None,
                    },
                ],
            },
        )
        .unwrap();
        let encoded = lineage.encode().unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let mut bad = wire.clone();
        bad["aws_profiles"]["sections"][0]["source"]["profile"] = json!(2);
        assert!(FormatLineage::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
        let mut bad = wire.clone();
        bad["aws_profiles"]["sections"][1]["file"] = json!(0);
        assert!(FormatLineage::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
        let mut bad = wire.clone();
        bad["references"] = json!([{"workload":1,"occurrence":0,"observed_ns":1700000001000000000_i64,"valid_from_ns":1700000001000000000_i64}]);
        assert!(FormatLineage::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
        let mut bad = wire;
        bad["aws_profiles"]["sections"][0]["profile_name"] = json!("SYNTHETIC-CANARY");
        assert!(FormatLineage::decode(&serde_json::to_vec(&bad).unwrap()).is_none());

        let scan = ScanLineage::decode(include_bytes!(
            "../../../../../fixtures/scan-lineage-v1.json"
        ))
        .unwrap();
        let bound = lineage
            .with_recorded_sources(RecordedFormatSources {
                capture: Capture {
                    sequence: 1,
                    completed_at: "2023-11-14T22:13:21Z".into(),
                    complete: true,
                    profile_registry_version: 2,
                    candidates: 2,
                },
                ordinals: vec![0, 1],
            })
            .unwrap();
        let source = Source::new(47, scan.scan().clone(), bound).unwrap();
        let replayed = Source::decode(&source.encode().unwrap()).unwrap();
        assert_eq!(replayed, source);
        assert_eq!(
            replayed
                .lineage()
                .graph()
                .unwrap()
                .graph()
                .relationships
                .len(),
            3
        );
    }
}
