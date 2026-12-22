use super::Comparison;
use crate::{
    graph::{
        validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation, Relationship,
        ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
    x509::{
        instant,
        projection::{certificate_nodes, public_key_nodes},
    },
};

impl Comparison {
    pub fn graph(&self) -> Option<ValidatedGraph> {
        let mut graph = Graph {
            schema_version: 1,
            nodes: Vec::new(),
            scan_runs: Vec::new(),
            observations: Vec::new(),
            relationships: Vec::new(),
        };
        let mut keys = self
            .captures()
            .map(|capture| vec![0; capture.certificates.len()]);
        for (index, group) in self.key_groups().into_iter().enumerate() {
            graph.nodes.extend(public_key_nodes(index));
            for (mapping, members) in keys.iter_mut().zip([group.earlier, group.later]) {
                for position in members {
                    mapping[position] = index;
                }
            }
        }
        for (side, capture) in self.captures().into_iter().enumerate() {
            let label = ["earlier", "later"][side];
            let source = format!("source.{label}");
            let run = format!("run.{label}");
            let at = instant(capture.observed_at)?;
            graph.nodes.push(Node::Source {
                id: source.clone(),
                domain_id: DOMAIN.into(),
                source_type: SourceType::Other,
            });
            graph.scan_runs.push(ScanRun {
                id: run.clone(),
                source_id: source.clone(),
                started_at: at.clone(),
                completed_at: Some(at.clone()),
                coverage: Coverage::Partial,
            });
            let suffix = |position| {
                if side == 1 {
                    if let Some(&[earlier, _]) = self
                        .0
                        .identical_certificates
                        .iter()
                        .find(|pair| pair[1] == position)
                    {
                        return format!("earlier.{earlier}");
                    }
                }
                format!("{label}.{position}")
            };
            for (position, certificate) in capture.certificates.iter().enumerate() {
                let occurrence = format!("{label}.{position}");
                let subject = suffix(position);
                let version = format!("version.{subject}");
                let evidence = format!("observation.{occurrence}");
                if subject == occurrence {
                    graph
                        .nodes
                        .extend(certificate_nodes(certificate, &subject)?);
                }
                if capture.recorded_sources().is_none() {
                    graph.nodes.push(Node::Occurrence {
                        id: format!("occurrence.{occurrence}"),
                        source_id: source.clone(),
                        locator_id: format!("position.{position}"),
                        version_id: Some(version.clone()),
                    });
                }
                graph.observations.push(Observation {
                    id: evidence.clone(),
                    scan_run_id: run.clone(),
                    subject_id: version.clone(),
                    method: Method::SyntheticTest,
                    observed_at: at.clone(),
                    rule_id: "x509.comparison.spki.v1".into(),
                });
                graph.relationships.push(Relationship {
                    id: format!("public-key-use.{occurrence}"),
                    from_id: version.clone(),
                    to_id: format!("key-version.{}", keys[side][position]),
                    relation: Relation::DependsOn,
                    confidence: Confidence::Confirmed,
                    observation_ids: vec![evidence.clone()],
                    observed_at: at.clone(),
                    valid_from: None,
                    valid_to: None,
                });
                for &signer in &certificate.matching_signers {
                    graph.relationships.push(Relationship {
                        id: format!("candidate.{occurrence}.{signer}"),
                        from_id: version.clone(),
                        to_id: format!("version.{}", suffix(signer)),
                        relation: Relation::SignedBy,
                        confidence: Confidence::Inferred,
                        observation_ids: vec![
                            evidence.clone(),
                            format!("observation.{label}.{signer}"),
                        ],
                        observed_at: at.clone(),
                        valid_from: None,
                        valid_to: None,
                    });
                }
            }
            if let Some(recorded) = capture.recorded_sources() {
                graph
                    .nodes
                    .extend(recorded.positions().map(|position| Node::Occurrence {
                        id: position.locator_id(),
                        source_id: source.clone(),
                        locator_id: position.locator_id(),
                        version_id: Some(format!(
                            "version.{}",
                            suffix(usize::from(position.certificate))
                        )),
                    }));
            }
        }
        validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}
