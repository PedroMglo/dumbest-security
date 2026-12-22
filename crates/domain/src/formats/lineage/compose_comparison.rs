//! Compare two Compose file reference captures using caller-aligned positions.
pub use super::paired_references::{
    Alignment, Page, PositionPair, ReferenceStatus, Summary, MAX_BYTES, PAGE_SIZE,
};
use super::{
    compose_builds::{self, ComposeBuild},
    compose_configs::ComposeConfigs,
    compose_environment::ComposeEnvironment,
    compose_mounts::ComposeMounts,
    compose_secrets::{ComposeSecretUse, ComposeServiceCoverage},
    environment_files::EnvironmentFileRequirement,
    paired_references::{read_records, schema_version, target_evidence_views, Key},
    FormatLineage, RecordedFormatSources,
};
use crate::{
    formats::comparison::ComparisonSnapshot,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Wire")]
pub struct Comparison {
    schema_version: u8,
    earlier: FormatLineage,
    later: FormatLineage,
    alignment: Alignment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    earlier: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    later: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReferencePosition {
    pub service: u8,
    pub target: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<ComposeSecretUse>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dockerfile: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_mounts: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment_file: Option<EnvironmentFileRequirement>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub config_file: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ReferenceChange {
    pub status: ReferenceStatus,
    pub earlier: Option<ReferencePosition>,
    pub later: Option<ReferencePosition>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub usage_changed: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mount_count_changed: bool,
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub observed_at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_sources: Option<&'a RecordedFormatSources>,
    pub services: &'a [ComposeServiceCoverage],
    pub matched_references: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub builds: Option<&'a [ComposeBuild]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mounts: Option<&'a ComposeMounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<&'a ComposeEnvironment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configs: Option<&'a ComposeConfigs>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub alignment: &'a Alignment,
    pub references: Vec<ReferenceChange>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "target_evidence_views"
    )]
    pub target_evidence: Vec<ComparisonSnapshot>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

impl TryFrom<Wire> for Comparison {
    type Error = &'static str;

    fn try_from(wire: Wire) -> Result<Self, Self::Error> {
        let pair = Self::new(wire.earlier, wire.later, wire.alignment)
            .ok_or("invalid Compose comparison")?;
        (pair.schema_version == wire.schema_version)
            .then_some(pair)
            .ok_or("invalid Compose comparison version")
    }
}

impl Comparison {
    pub fn new(
        earlier: FormatLineage,
        later: FormatLineage,
        mut alignment: Alignment,
    ) -> Option<Self> {
        let earlier_services = earlier.compose_secrets()?.services.len();
        let later_services = later.compose_secrets()?.services.len();
        if earlier.compose_builds().is_some() != later.compose_builds().is_some()
            || earlier.compose_mounts().is_some() != later.compose_mounts().is_some()
            || earlier.compose_environment().is_some() != later.compose_environment().is_some()
            || earlier.compose_configs().is_some() != later.compose_configs().is_some()
        {
            return None;
        }
        let schema_version = schema_version(&earlier, &later)?;
        alignment.validate(
            [&earlier, &later],
            [1..earlier_services + 1, 1..later_services + 1],
            [
                1..earlier.format.samples.len(),
                1..later.format.samples.len(),
            ],
        )?;
        Some(Self {
            schema_version,
            earlier,
            later,
            alignment,
        })
    }

    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        let (earlier, later, alignment) = read_records(bytes)?;
        Self::new(earlier, later, alignment)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(pair): Object<Self> = serde_json::from_slice(bytes).ok()?;
        Some(pair)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let pair = Self::decode(bytes)?;
        (pair.encode()? == bytes).then_some(pair)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let pair = Self::decode_stored(bytes)?;
        Some(Summary::comparison(
            run,
            &pair.earlier,
            &pair.later,
            &pair.alignment,
        ))
    }

    pub fn endpoints(&self) -> [&FormatLineage; 2] {
        [&self.earlier, &self.later]
    }

    pub fn report(&self) -> Option<Report<'_>> {
        fn endpoint(capture: &FormatLineage) -> Option<Endpoint<'_>> {
            Some(Endpoint {
                observed_at: capture.format().observed_at(),
                recorded_sources: capture.recorded_sources(),
                services: &capture.compose_secrets()?.services,
                matched_references: capture.reference_count(),
                builds: capture.compose_builds(),
                mounts: capture.compose_mounts(),
                environment: capture.compose_environment(),
                configs: capture.compose_configs(),
            })
        }
        let before = uses(&self.earlier)?;
        let after = uses(&self.later)?;
        let references = self
            .alignment
            .changes(before.keys().copied(), after.keys().copied())
            .into_iter()
            .map(|pair| {
                let earlier = pair
                    .earlier
                    .map(|key| position(&self.earlier, &before, key));
                let later = pair.later.map(|key| position(&self.later, &after, key));
                let usage_changed = pair.status == ReferenceStatus::RecordedAtBoth
                    && earlier.zip(later).is_some_and(|(earlier, later)| {
                        (
                            earlier.usage,
                            earlier.dockerfile,
                            earlier.environment_file,
                            earlier.config_file,
                        ) != (
                            later.usage,
                            later.dockerfile,
                            later.environment_file,
                            later.config_file,
                        )
                    });
                let mount_count_changed = pair.status == ReferenceStatus::RecordedAtBoth
                    && earlier
                        .and_then(|earlier| earlier.secret_mounts)
                        .zip(later.and_then(|later| later.secret_mounts))
                        .is_some_and(|(earlier, later)| earlier != later);
                ReferenceChange {
                    status: pair.status,
                    earlier,
                    later,
                    usage_changed,
                    mount_count_changed,
                }
            })
            .collect();
        Some(Report {
            earlier: endpoint(&self.earlier)?,
            later: endpoint(&self.later)?,
            alignment: &self.alignment,
            references,
            target_evidence: self.alignment.target_evidence(&self.earlier, &self.later)?,
            incomplete_source_coverage: true,
            absence_is_not_proof: true,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct DeclaredUse {
    secret: Option<ComposeSecretUse>,
    dockerfile: bool,
    mounts: u16,
    environment_file: Option<EnvironmentFileRequirement>,
    config_file: bool,
}

fn uses(capture: &FormatLineage) -> Option<BTreeMap<Key, DeclaredUse>> {
    let mut uses: BTreeMap<_, _> = capture
        .compose_secrets()?
        .bindings
        .iter()
        .map(|binding| {
            (
                (binding.workload as u8, binding.occurrence as u8),
                DeclaredUse {
                    secret: Some(binding.usage),
                    ..Default::default()
                },
            )
        })
        .collect();
    for (workload, occurrence) in
        compose_builds::targets(capture.compose_builds().unwrap_or_default())
    {
        uses.entry((workload as u8, occurrence as u8))
            .or_default()
            .dockerfile = true;
    }
    if let Some(mounts) = capture.compose_mounts() {
        for binding in &mounts.bindings {
            uses.get_mut(&(binding.workload as u8, binding.occurrence as u8))?
                .mounts = binding.mounts;
        }
    }
    if let Some(files) = capture.compose_environment() {
        for binding in &files.bindings {
            uses.entry((binding.workload as u8, binding.occurrence as u8))
                .or_default()
                .environment_file = Some(binding.requirement);
        }
    }
    if let Some(files) = capture.compose_configs() {
        for (workload, occurrence) in files.targets() {
            uses.entry((workload as u8, occurrence as u8))
                .or_default()
                .config_file = true;
        }
    }
    Some(uses)
}

fn position(
    capture: &FormatLineage,
    uses: &BTreeMap<Key, DeclaredUse>,
    (service, target): Key,
) -> ReferencePosition {
    let usage = uses.get(&(service, target)).copied().unwrap_or_default();
    ReferencePosition {
        service,
        target,
        ordinal: capture
            .recorded_sources()
            .and_then(|sources| sources.ordinal(u16::from(target))),
        usage: usage.secret,
        dockerfile: usage.dockerfile,
        environment_file: usage.environment_file,
        config_file: usage.config_file,
        secret_mounts: capture
            .compose_mounts()
            .filter(|mounts| mounts.services[usize::from(service) - 1].assessed)
            .and_then(|_| usage.secret.filter(|secret| secret.includes_build()))
            .map(|_| usage.mounts),
    }
}

pub trait Store {
    type Error;

    fn put_compose_comparison(&mut self, run: &RunId, pair: &Comparison)
        -> Result<(), Self::Error>;
    fn read_compose_comparison(&self, run: &RunId) -> Result<Option<Comparison>, Self::Error>;
    fn list_compose_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const FIXTURE: &[u8] =
        include_bytes!("../../../../../fixtures/compose-lineage-comparison-v1.json");

    #[test]
    fn aligns_service_and_file_roles_and_replays_credential_observations() {
        let pair = Comparison::decode(FIXTURE).unwrap();
        let report = pair.report().unwrap();
        assert_eq!(
            report
                .references
                .iter()
                .map(|reference| reference.status)
                .collect::<Vec<_>>(),
            [
                ReferenceStatus::RecordedAtBoth,
                ReferenceStatus::RecordedEarlierOnly,
                ReferenceStatus::UnpairedEarlier,
                ReferenceStatus::UnpairedLater,
                ReferenceStatus::RecordedLaterOnly,
            ]
        );
        let retained = &report.references[0];
        assert!(retained.usage_changed);
        assert_eq!(
            retained.earlier,
            Some(ReferencePosition {
                service: 1,
                target: 1,
                ordinal: None,
                usage: Some(ComposeSecretUse::Service),
                dockerfile: false,
                secret_mounts: None,
                environment_file: None,
                config_file: false,
            })
        );
        assert_eq!(
            retained.later,
            Some(ReferencePosition {
                service: 2,
                target: 3,
                ordinal: None,
                usage: Some(ComposeSecretUse::ServiceAndBuild),
                dockerfile: false,
                secret_mounts: None,
                environment_file: None,
                config_file: false,
            })
        );
        let removed = &report.references[1];
        assert!(!removed.usage_changed);
        assert_eq!(
            removed.later,
            Some(ReferencePosition {
                service: 2,
                target: 1,
                ordinal: None,
                usage: None,
                dockerfile: false,
                secret_mounts: None,
                environment_file: None,
                config_file: false,
            })
        );
        assert_eq!(report.references[2].later, None);
        let value = json!(report);
        let evidence = value["target_evidence"].as_array().unwrap();
        assert_eq!(evidence.len(), 3);
        assert_eq!(
            evidence[0]["credential_evidence_changes"],
            json!([
                {"label":"credential-value-literal","earlier":{"status":"observed"},"later":{"status":"no_match"}},
                {"label":"credential-value-empty","earlier":{"status":"no_match"},"later":{"status":"observed"}}
            ])
        );
        let canonical = pair.encode().unwrap();
        assert_eq!(Comparison::decode_stored(&canonical), Some(pair));
    }

    #[test]
    fn rejects_invalid_alignment_roles_versions_and_order() {
        let value: Value = serde_json::from_slice(FIXTURE).unwrap();
        for (path, replacement) in [
            ("/alignment/services/0/earlier", json!(0)),
            ("/alignment/services/0/later", json!(3)),
            ("/alignment/targets/0/earlier", json!(0)),
            ("/alignment/targets/0/later", json!(1)),
            ("/alignment/targets/0", json!([1, 3])),
            ("/schema_version", json!(2)),
            (
                "/later/format/observed_at",
                value["earlier"]["format"]["observed_at"].clone(),
            ),
        ] {
            let mut invalid = value.clone();
            *invalid.pointer_mut(path).unwrap() = replacement;
            assert!(
                Comparison::decode(&serde_json::to_vec(&invalid).unwrap()).is_none(),
                "{path}"
            );
        }
        let systemd: Value = serde_json::from_slice(include_bytes!(
            "../../../../../fixtures/systemd-lineage-comparison-v1.json"
        ))
        .unwrap();
        let mut mixed = value;
        mixed["earlier"] = systemd["earlier"].clone();
        assert!(Comparison::decode(&serde_json::to_vec(&mixed).unwrap()).is_none());
    }
}
