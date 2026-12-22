//! Closed aggregate view over one authorized graph. No IDs, timestamps,
//! free-text labels, paths or source handles in the response.
pub use ds_domain::formats::{CredentialPattern, CredentialValueKind};
use ds_domain::{
    formats::{FormatEvidence, FormatTreeCoverage, FormatTreeSkips, FormatTreeWindow},
    graph::{Confidence, Coverage, Method, Node, ValidatedGraph},
    snapshot::Profile,
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Default, Serialize)]
pub struct Inventory {
    pub assets: usize,
    pub versions: usize,
    pub occurrences: usize,
    pub sources: usize,
    pub activities: usize,
    pub identities: usize,
    pub workloads: usize,
    pub resources: usize,
    pub occurrences_without_version: usize,
}

#[derive(Default, Serialize)]
pub struct Claims {
    pub confirmed: usize,
    pub declared: usize,
    pub inferred: usize,
    pub unknown: usize,
}

#[derive(Default, Serialize)]
pub struct Runs {
    pub complete: usize,
    pub partial: usize,
    pub unknown: usize,
}

#[derive(Default, Serialize)]
pub struct FormatObservations {
    pub by_format: BTreeMap<&'static str, usize>,
    pub field_hint_observations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix_samples: Option<usize>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub by_credential_value_kind: BTreeMap<CredentialValueKind, usize>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub by_credential_pattern: BTreeMap<CredentialPattern, usize>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub by_sops_provider: BTreeMap<&'static str, usize>,
}

#[derive(Serialize)]
pub struct Overview {
    pub inventory: Inventory,
    pub relationships: Claims,
    pub runs: Runs,
    pub observations: usize,
    pub filename_profiles: BTreeMap<&'static str, usize>,
    pub other_filename_observations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unprofiled_occurrences: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synthetic_format_observations: Option<FormatObservations>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_coverage: Option<FormatTreeCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_skips: Option<FormatTreeSkips>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_window: Option<FormatTreeWindow>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

impl Overview {
    pub(super) fn summarize(graph: &ValidatedGraph) -> Self {
        let g = graph.graph();
        let mut inventory = Inventory::default();
        for n in &g.nodes {
            match n {
                Node::Asset { .. } => inventory.assets += 1,
                Node::Version { .. } => inventory.versions += 1,
                Node::Occurrence { version_id, .. } => {
                    inventory.occurrences += 1;
                    inventory.occurrences_without_version += usize::from(version_id.is_none());
                }
                Node::Source { .. } => inventory.sources += 1,
                Node::Activity { .. } => inventory.activities += 1,
                Node::Resource { .. } => inventory.resources += 1,
                Node::Workload { .. } => inventory.workloads += 1,
                Node::Identity { .. } => inventory.identities += 1,
            }
        }
        let mut relationships = Claims::default();
        for r in &g.relationships {
            match r.confidence {
                Confidence::Confirmed => relationships.confirmed += 1,
                Confidence::Declared => relationships.declared += 1,
                Confidence::Inferred => relationships.inferred += 1,
                Confidence::Unknown => relationships.unknown += 1,
            }
        }
        let mut runs = Runs::default();
        for run in &g.scan_runs {
            match run.coverage {
                Coverage::Complete => runs.complete += 1,
                Coverage::Partial => runs.partial += 1,
                Coverage::Unknown => runs.unknown += 1,
            }
        }
        let mut filename_profiles = BTreeMap::new();
        let mut other_filename_observations = 0;
        let mut unprofiled_occurrences = None;
        for obs in &g.observations {
            match Profile::from_observation(obs) {
                Some(Profile::UnprofiledFile) => {
                    *unprofiled_occurrences.get_or_insert(0) += 1;
                }
                Some(profile) => *filename_profiles.entry(profile.label()).or_default() += 1,
                None if obs.method == Method::Filename => other_filename_observations += 1,
                _ => {}
            }
        }
        let mut synthetic_format_observations: Option<FormatObservations> = None;
        for evidence in g
            .observations
            .iter()
            .filter_map(FormatEvidence::from_observation)
        {
            let counts = synthetic_format_observations.get_or_insert_default();
            match evidence {
                FormatEvidence::Detected(format) => {
                    *counts.by_format.entry(format.label()).or_default() += 1;
                }
                FormatEvidence::PotentialCredentialField => counts.field_hint_observations += 1,
                FormatEvidence::PrefixSample => *counts.prefix_samples.get_or_insert(0) += 1,
                FormatEvidence::CredentialValue(kind) => {
                    *counts.by_credential_value_kind.entry(kind).or_default() += 1;
                }
                FormatEvidence::CredentialPattern(pattern) => {
                    *counts.by_credential_pattern.entry(pattern).or_default() += 1;
                }
                FormatEvidence::SopsProvider(provider) => {
                    *counts.by_sops_provider.entry(provider.label()).or_default() += 1;
                }
            }
        }
        Self {
            inventory,
            relationships,
            runs,
            observations: g.observations.len(),
            filename_profiles,
            other_filename_observations,
            unprofiled_occurrences,
            synthetic_format_observations,
            tree_coverage: None,
            tree_skips: None,
            tree_window: None,
            incomplete_source_coverage: graph.has_incomplete_coverage(),
            absence_is_not_proof: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::graph::{decode, validate, ValidationMode};
    #[test]
    fn unknown_rule_identifiers_never_become_output_labels() {
        let g = decode(
            include_bytes!("../../../fixtures/graph-v1.json"),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
        .unwrap();
        let mut raw = g.graph().clone();
        raw.relationships.clear();
        raw.observations.truncate(4);
        for (obs, rule) in raw.observations.iter_mut().zip([
            "profile.v3.credential-config",
            "profile.v2.dotenv",
            "profile.v2.private-canary",
            "profile.v99.dotenv",
        ]) {
            obs.method = Method::Filename;
            obs.rule_id = rule.into();
        }
        let g = validate(raw, g.domain(), g.mode()).unwrap();
        let result = Overview::summarize(&g);
        assert_eq!(result.other_filename_observations, 2);
        assert_eq!(
            result.filename_profiles,
            BTreeMap::from([("credential-config", 1), ("dotenv", 1)])
        );
    }

    #[test]
    fn synthetic_format_counts_require_known_rules_and_method() {
        let graph = decode(
            include_bytes!("../../../fixtures/graph-v1.json"),
            "domain.synthetic",
            ValidationMode::Synthetic,
        )
        .unwrap();
        let mut raw = graph.graph().clone();
        raw.relationships.clear();
        raw.observations.truncate(4);
        assert_eq!(raw.observations.len(), 4);
        for (observation, (rule, method)) in raw.observations.iter_mut().zip([
            ("format.v5.json-object", Method::SyntheticTest),
            (
                "format.v5.potential-credential-field",
                Method::SyntheticTest,
            ),
            ("format.v5.private-canary", Method::SyntheticTest),
            ("format.v5.yaml", Method::Filename),
        ]) {
            observation.method = method;
            observation.rule_id = rule.into();
        }
        let normalized = validate(raw, graph.domain(), graph.mode()).unwrap();
        let counts = Overview::summarize(&normalized)
            .synthetic_format_observations
            .unwrap();
        assert_eq!(counts.by_format, BTreeMap::from([("json-object", 1)]));
        assert_eq!(counts.field_hint_observations, 1);
        assert!(counts.by_credential_value_kind.is_empty());
        assert!(FormatEvidence::from_rule_id("format.v6.credential-value-reference").is_none());
    }
}
