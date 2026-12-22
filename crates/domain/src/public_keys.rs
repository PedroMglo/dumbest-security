//! Construct a synthetic graph from a sequence of public-key observations.
use crate::{
    graph::{
        timestamp, validate, Confidence, Coverage, Graph, Method, Node, Observation, Relation,
        Relationship, ScanRun, SourceType, ValidatedGraph, ValidationMode,
    },
    snapshot::DOMAIN,
};

pub struct PublicKeyGraph<'a> {
    at: &'a str,
    source: &'static str,
    run: &'static str,
    asset_type: &'static str,
    asset_prefix: &'static str,
    keys: usize,
    entries: usize,
    graph: Graph,
}

impl<'a> PublicKeyGraph<'a> {
    pub fn new(
        at: &'a str,
        source: &'static str,
        run: &'static str,
        asset_type: &'static str,
    ) -> Option<Self> {
        let mut builder = Self {
            at,
            source,
            run,
            asset_type,
            asset_prefix: "key",
            keys: 0,
            entries: 0,
            graph: Graph {
                schema_version: 1,
                nodes: Vec::new(),
                scan_runs: Vec::new(),
                observations: Vec::new(),
                relationships: Vec::new(),
            },
        };
        builder.start_capture(at, source, run)?;
        Some(builder)
    }

    pub(crate) fn with_asset_prefix(mut self, prefix: &'static str) -> Self {
        self.asset_prefix = prefix;
        self
    }

    pub(crate) fn start_capture(
        &mut self,
        at: &'a str,
        source: &'static str,
        run: &'static str,
    ) -> Option<()> {
        timestamp(at).ok()?;
        self.at = at;
        self.source = source;
        self.run = run;
        self.graph.nodes.push(Node::Source {
            id: source.into(),
            source_type: SourceType::Other,
            domain_id: DOMAIN.into(),
        });
        self.graph.scan_runs.push(ScanRun {
            id: run.into(),
            source_id: source.into(),
            started_at: at.into(),
            completed_at: Some(at.into()),
            coverage: Coverage::Partial,
        });
        Some(())
    }

    pub fn observe(
        &mut self,
        key: u8,
        rule: &str,
        locator: Option<String>,
    ) -> Option<(String, String)> {
        let number = usize::from(key);
        if number > self.keys {
            return None;
        }
        let asset = format!("{}.{number:02}", self.asset_prefix);
        let version = format!("version.{number:02}");
        if number == self.keys {
            self.keys += 1;
            self.graph.nodes.extend([
                Node::Asset {
                    id: asset.clone(),
                    asset_type: self.asset_type.into(),
                    domain_id: DOMAIN.into(),
                },
                Node::Version {
                    id: version.clone(),
                    asset_id: asset.clone(),
                    ordinal: 1,
                    valid_from: None,
                    valid_to: None,
                },
            ]);
        }
        let position = self.entries;
        self.entries += 1;
        let occurrence = format!("entry.{position:02}");
        self.graph.nodes.push(Node::Occurrence {
            id: occurrence.clone(),
            source_id: self.source.into(),
            locator_id: locator.unwrap_or_else(|| format!("position.{position:02}")),
            version_id: Some(version),
        });
        self.graph.observations.push(Observation {
            id: format!("observation.{position:02}"),
            scan_run_id: self.run.into(),
            observed_at: self.at.into(),
            subject_id: occurrence.clone(),
            method: Method::SyntheticTest,
            rule_id: rule.into(),
        });
        Some((occurrence, asset))
    }

    pub fn finish(self) -> Option<ValidatedGraph> {
        validate(self.graph, DOMAIN, ValidationMode::Synthetic).ok()
    }

    pub(crate) fn signed_by(&mut self, subkey: u8, primary: u8, position: u8, rule: &'static str) {
        let subject = format!("version.{subkey:02}");
        let evidence = format!("binding-observation.{position:02}");
        self.graph.observations.push(Observation {
            id: evidence.clone(),
            scan_run_id: self.run.into(),
            observed_at: self.at.into(),
            subject_id: subject.clone(),
            method: Method::SyntheticTest,
            rule_id: rule.into(),
        });
        self.graph.relationships.push(Relationship {
            id: format!("binding.{position:02}"),
            from_id: subject,
            to_id: format!("version.{primary:02}"),
            relation: Relation::SignedBy,
            confidence: Confidence::Confirmed,
            observation_ids: vec![evidence],
            observed_at: self.at.into(),
            valid_from: None,
            valid_to: None,
        });
    }
}
