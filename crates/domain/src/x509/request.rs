//! Redacted evidence relating a selected certificate request and certificate.
pub mod transfer;

use super::{instant, projection::public_key_nodes, Algorithm};
use crate::{
    file_objects::history::Capture,
    graph::{
        timestamp, validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation,
        Relationship, ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
    wire,
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = 512;
pub const MAX_FILE_BYTES: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSources {
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    pub request_ordinal: u32,
    pub certificate_ordinal: u32,
}

impl RecordedSources {
    fn valid(&self, at: i64) -> bool {
        self.capture.valid()
            && self.request_ordinal != self.certificate_ordinal
            && self.request_ordinal < self.capture.candidates
            && self.certificate_ordinal < self.capture.candidates
            && timestamp(&self.capture.completed_at)
                .ok()
                .is_some_and(|capture| {
                    chrono::DateTime::from_timestamp(at, 0)
                        .is_some_and(|observed| capture <= observed)
                })
    }
}

fn recorded_sources<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<RecordedSources>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    observed_at: i64,
    request_key_algorithm: Algorithm,
    certificate_key_algorithm: Algorithm,
    same_encoded_public_key: bool,
    #[serde(
        default,
        deserialize_with = "recorded_sources",
        skip_serializing_if = "Option::is_none"
    )]
    recorded_sources: Option<RecordedSources>,
}

impl Comparison {
    pub fn new(
        observed_at: i64,
        request_key_algorithm: Algorithm,
        certificate_key_algorithm: Algorithm,
        same_encoded_public_key: bool,
    ) -> Option<Self> {
        let report = Self {
            schema_version: 1,
            observed_at,
            request_key_algorithm,
            certificate_key_algorithm,
            same_encoded_public_key,
            recorded_sources: None,
        };
        report.valid().then_some(report)
    }

    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    pub fn key_algorithms(&self) -> [Algorithm; 2] {
        [self.request_key_algorithm, self.certificate_key_algorithm]
    }

    pub fn same_encoded_public_key(&self) -> bool {
        self.same_encoded_public_key
    }

    pub fn recorded_sources(&self) -> Option<&RecordedSources> {
        self.recorded_sources.as_ref()
    }

    pub fn locator_ids(&self) -> [String; 2] {
        if let Some(sources) = self.recorded_sources() {
            [
                format!(
                    "capture.{}.occ.{:05}",
                    sources.capture.sequence, sources.request_ordinal
                ),
                format!(
                    "capture.{}.occ.{:05}.certificate.0",
                    sources.capture.sequence, sources.certificate_ordinal
                ),
            ]
        } else {
            ["position.0".into(), "position.1".into()]
        }
    }

    pub fn with_recorded_sources(mut self, sources: RecordedSources) -> Option<Self> {
        if self.schema_version != 1 || self.recorded_sources.is_some() {
            return None;
        }
        self.schema_version = 2;
        self.recorded_sources = Some(sources);
        self.valid().then_some(self)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let wire::Object(report): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        report.valid().then_some(report)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    fn valid(&self) -> bool {
        matches!(
            (self.schema_version, &self.recorded_sources),
            (1, None) | (2, Some(_))
        ) && instant(self.observed_at).is_some()
            && (!self.same_encoded_public_key
                || self.request_key_algorithm == self.certificate_key_algorithm)
            && self
                .recorded_sources
                .as_ref()
                .is_none_or(|sources| sources.valid(self.observed_at))
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        if !self.valid() {
            return None;
        }
        let at = instant(self.observed_at)?;
        let mut graph = Graph {
            schema_version: 1,
            nodes: Vec::new(),
            scan_runs: Vec::new(),
            observations: Vec::new(),
            relationships: Vec::new(),
        };
        graph.nodes.extend(public_key_nodes(0));
        let certificate_key = usize::from(!self.same_encoded_public_key);
        if certificate_key == 1 {
            graph.nodes.extend(public_key_nodes(1));
        }
        for ((asset, asset_type, key, rule), locator_id) in [
            ("request", "certificate-request", 0, "x509.request.proof.v1"),
            (
                "certificate",
                "certificate",
                certificate_key,
                "x509.request.certificate.v1",
            ),
        ]
        .into_iter()
        .zip(self.locator_ids())
        {
            let source = format!("source.{asset}");
            let run = format!("run.{asset}");
            let version = format!("version.{asset}");
            let observation = format!("observation.{asset}");
            graph.nodes.extend([
                Node::Source {
                    id: source.clone(),
                    domain_id: DOMAIN.into(),
                    source_type: SourceType::Filesystem,
                },
                Node::Asset {
                    id: asset.into(),
                    asset_type: asset_type.into(),
                    domain_id: DOMAIN.into(),
                },
                Node::Version {
                    id: version.clone(),
                    asset_id: asset.into(),
                    ordinal: 1,
                    valid_from: None,
                    valid_to: None,
                },
                Node::Occurrence {
                    id: format!("occurrence.{asset}"),
                    source_id: source.clone(),
                    locator_id,
                    version_id: Some(version.clone()),
                },
            ]);
            graph.scan_runs.push(ScanRun {
                id: run.clone(),
                source_id: source,
                started_at: at.clone(),
                completed_at: Some(at.clone()),
                coverage: Coverage::Partial,
            });
            graph.observations.push(Observation {
                id: observation.clone(),
                scan_run_id: run,
                observed_at: at.clone(),
                method: Method::SyntheticTest,
                subject_id: version.clone(),
                rule_id: rule.into(),
            });
            graph.relationships.push(Relationship {
                id: format!("public-key-use.{asset}"),
                from_id: version,
                to_id: format!("key-version.{key}"),
                relation: Relation::DependsOn,
                confidence: Confidence::Confirmed,
                observation_ids: vec![observation],
                observed_at: at.clone(),
                valid_from: None,
                valid_to: None,
            });
        }
        validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn replay_binds_both_positional_sources_without_relabeling_an_unbound_report() {
        let at = 1_772_323_200;
        let unbound = || Comparison::new(at, Algorithm::Ec, Algorithm::Ec, true).unwrap();
        let sources = || RecordedSources {
            capture: Capture {
                sequence: 17,
                completed_at: "2026-02-28T23:59:59Z".into(),
                complete: false,
                profile_registry_version: crate::PROFILE_REGISTRY_VERSION,
                candidates: 8,
            },
            request_ordinal: 6,
            certificate_ordinal: 2,
        };
        let version_one = serde_json::to_value(unbound()).unwrap();
        assert!(version_one.get("recorded_sources").is_none());
        assert!(Comparison::decode(&serde_json::to_vec(&version_one).unwrap()).is_some());
        assert!(Comparison::decode(br#"[1,1772323200,"ec","ec",true]"#).is_none());
        let recorded = unbound().with_recorded_sources(sources()).unwrap();
        let bytes = serde_json::to_vec(&recorded).unwrap();
        let replay = Comparison::decode(&bytes).unwrap();
        assert_eq!(replay, recorded);
        let graph = replay.graph().unwrap();
        let locators: Vec<_> = graph
            .graph()
            .nodes
            .iter()
            .filter_map(|node| match node {
                Node::Occurrence { id, locator_id, .. } => Some((id.as_str(), locator_id.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(
            locators,
            [
                (
                    "occurrence.certificate",
                    "capture.17.occ.00002.certificate.0"
                ),
                ("occurrence.request", "capture.17.occ.00006"),
            ]
        );
        assert!(recorded.with_recorded_sources(sources()).is_none());

        let valid: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for (field, invalid) in [
            ("request_ordinal", json!(2)),
            ("certificate_ordinal", json!(8)),
        ] {
            let mut tampered = valid.clone();
            tampered["recorded_sources"][field] = invalid;
            assert!(Comparison::decode(&serde_json::to_vec(&tampered).unwrap()).is_none());
        }
        let mut future = valid.clone();
        future["recorded_sources"]["capture"]["completed_at"] = json!("2026-03-01T00:00:00.001Z");
        assert!(Comparison::decode(&serde_json::to_vec(&future).unwrap()).is_none());
        let mut original_label = valid;
        original_label["schema_version"] = json!(1);
        assert!(Comparison::decode(&serde_json::to_vec(&original_label).unwrap()).is_none());
    }
}
