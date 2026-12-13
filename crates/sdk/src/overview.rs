//! Closed aggregate view over one authorized graph. No IDs, timestamps,
//! free-text labels, paths or source handles in the response.
use ds_domain::{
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

#[derive(Serialize)]
pub struct Overview {
    pub inventory: Inventory,
    pub relationships: Claims,
    pub runs: Runs,
    pub observations: usize,
    pub filename_profiles: BTreeMap<&'static str, usize>,
    pub other_filename_observations: usize,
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
        for obs in g
            .observations
            .iter()
            .filter(|o| o.method == Method::Filename)
        {
            let label = obs
                .rule_id
                .strip_prefix("profile.v1.")
                .or_else(|| obs.rule_id.strip_prefix("profile.v2."))
                .and_then(Profile::parse);
            if let Some(profile) = label {
                *filename_profiles.entry(profile.label()).or_default() += 1;
            } else {
                other_filename_observations += 1;
            }
        }
        Self {
            inventory,
            relationships,
            runs,
            observations: g.observations.len(),
            filename_profiles,
            other_filename_observations,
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
        raw.observations.truncate(3);
        for (obs, rule) in raw.observations.iter_mut().zip([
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
        assert_eq!(result.filename_profiles, BTreeMap::from([("dotenv", 1)]));
    }
}
