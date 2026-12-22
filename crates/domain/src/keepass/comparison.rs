//! Report-local correspondences between two synthetic KeePass captures.
use super::{utc_instant, KeepassSnapshot, RecordedKeepassSource, DOMAIN, KEEPASS_PAGE_SIZE};
use crate::{
    graph::{
        capture_order, validate, Confidence, Coverage, Graph, Method, Observation, Relation,
        Relationship, ScanRun, ValidatedGraph, ValidationMode,
    },
    wire::{record, records, Object},
    RunId,
};
use serde::{Deserialize, Serialize};

pub const MAX_COMPARISON_BYTES: usize = 2 * super::MAX_SNAPSHOT_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EntryMatch {
    pub earlier: usize,
    pub later: usize,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeepassComparison {
    schema_version: u8,
    compared_at: String,
    #[serde(deserialize_with = "record")]
    earlier: KeepassSnapshot,
    #[serde(deserialize_with = "record")]
    later: KeepassSnapshot,
    #[serde(deserialize_with = "records")]
    matches: Vec<EntryMatch>,
}

#[derive(Serialize)]
pub struct Membership<'a> {
    pub earlier_observed_at: &'a str,
    pub later_observed_at: &'a str,
    pub compared_at: &'a str,
    pub both: &'a [EntryMatch],
    pub earlier_only: Vec<usize>,
    pub later_only: Vec<usize>,
}

impl KeepassComparison {
    pub fn new(
        compared_at: &str,
        earlier: KeepassSnapshot,
        later: KeepassSnapshot,
        matches: Vec<EntryMatch>,
    ) -> Option<Self> {
        let comparison = Self {
            schema_version: 1,
            compared_at: utc_instant(compared_at)?,
            earlier,
            later,
            matches,
        };
        comparison.validate()?;
        Some(comparison)
    }

    pub fn with_recorded_sources(
        mut self,
        [earlier, later]: [RecordedKeepassSource; 2],
    ) -> Option<Self> {
        self.earlier = self.earlier.with_recorded_source(earlier)?;
        self.later = self.later.with_recorded_source(later)?;
        self.schema_version = 2;
        self.validate()?;
        Some(self)
    }

    pub fn recorded_sources(&self) -> Option<[&RecordedKeepassSource; 2]> {
        Some([
            self.earlier.recorded_source()?,
            self.later.recorded_source()?,
        ])
    }

    pub fn inventories(&self) -> [&KeepassSnapshot; 2] {
        [&self.earlier, &self.later]
    }

    fn validate(&self) -> Option<()> {
        self.earlier.validate()?;
        self.later.validate()?;
        if utc_instant(&self.compared_at)? != self.compared_at
            || self.earlier.integrity.is_some()
            || self.later.integrity.is_some()
        {
            return None;
        }
        capture_order(
            &self.earlier.observed_at,
            &self.later.observed_at,
            &self.compared_at,
        )?;
        match (
            self.schema_version,
            self.earlier.recorded_source(),
            self.later.recorded_source(),
        ) {
            (1, None, None) => {}
            (2, Some(earlier), Some(later))
                if earlier.capture.sequence < later.capture.sequence =>
            {
                capture_order(
                    &earlier.capture.completed_at,
                    &later.capture.completed_at,
                    &self.compared_at,
                )?;
            }
            _ => return None,
        }
        let mut later_seen = [false; super::MAX_ENTRIES];
        let mut prior = None;
        for pair in &self.matches {
            if pair.earlier >= self.earlier.inventory.entries.len()
                || pair.later >= self.later.inventory.entries.len()
                || prior.is_some_and(|earlier| pair.earlier <= earlier)
                || later_seen[pair.later]
            {
                return None;
            }
            prior = Some(pair.earlier);
            later_seen[pair.later] = true;
        }
        Some(())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_COMPARISON_BYTES {
            return None;
        }
        let Object(comparison) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        comparison.validate()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_COMPARISON_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let comparison = Self::decode(bytes)?;
        (comparison.encode()? == bytes).then_some(comparison)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<KeepassComparisonSummary> {
        let comparison = Self::decode_stored(bytes)?;
        Some(KeepassComparisonSummary {
            run: run.as_str().into(),
            earlier_observed_at: comparison.earlier.observed_at,
            later_observed_at: comparison.later.observed_at,
            compared_at: comparison.compared_at,
            earlier_entries: comparison.earlier.inventory.entries.len(),
            later_entries: comparison.later.inventory.entries.len(),
            matched_entries: comparison.matches.len(),
        })
    }

    pub fn membership(&self) -> Option<Membership<'_>> {
        self.validate()?;
        Some(Membership {
            earlier_observed_at: &self.earlier.observed_at,
            later_observed_at: &self.later.observed_at,
            compared_at: &self.compared_at,
            both: &self.matches,
            earlier_only: (0..self.earlier.inventory.entries.len())
                .filter(|&index| !self.matches.iter().any(|pair| pair.earlier == index))
                .collect(),
            later_only: (0..self.later.inventory.entries.len())
                .filter(|&index| !self.matches.iter().any(|pair| pair.later == index))
                .collect(),
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        self.validate()?;
        validate(self.project_graph(), DOMAIN, ValidationMode::Synthetic).ok()
    }

    pub(super) fn matches_recorded_inventories(&self, inventories: [&KeepassSnapshot; 2]) -> bool {
        self.recorded_sources().is_some()
            && self.inventories() == inventories
            && self.validate().is_some()
    }

    pub(super) fn project_graph(&self) -> Graph {
        let mut graph = self.earlier.capture_graph("earlier.");
        let later = self.later.capture_graph("later.");
        graph.nodes.extend(later.nodes);
        graph.scan_runs.extend(later.scan_runs);
        graph.observations.extend(later.observations);
        graph.relationships.extend(later.relationships);
        if !self.matches.is_empty() {
            graph.scan_runs.push(ScanRun {
                id: "run.keepass-comparison".into(),
                source_id: "later.source.keepass".into(),
                started_at: self.compared_at.clone(),
                completed_at: Some(self.compared_at.clone()),
                coverage: Coverage::Partial,
            });
        }
        for pair in &self.matches {
            let from = format!("later.entry.{:02}", pair.later);
            let to = format!("earlier.entry.{:02}", pair.earlier);
            let observation = format!("observation.keepass-comparison.{:02}", pair.later);
            graph.observations.push(Observation {
                id: observation.clone(),
                scan_run_id: "run.keepass-comparison".into(),
                observed_at: self.compared_at.clone(),
                subject_id: from.clone(),
                method: Method::SyntheticTest,
                rule_id: "kdbx.entry-uuid-match.v1".into(),
            });
            graph.relationships.push(Relationship {
                id: format!("keepass-match.{:02}", pair.later),
                from_id: from,
                to_id: to,
                relation: Relation::SameEntryAs,
                confidence: Confidence::Declared,
                observation_ids: vec![observation],
                observed_at: self.compared_at.clone(),
                valid_from: None,
                valid_to: None,
            });
        }
        graph
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepassComparisonSummary {
    pub run: String,
    pub earlier_observed_at: String,
    pub later_observed_at: String,
    pub compared_at: String,
    pub earlier_entries: usize,
    pub later_entries: usize,
    pub matched_entries: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepassComparisonPage {
    pub schema_version: u8,
    pub runs: Vec<KeepassComparisonSummary>,
    pub next_after: Option<String>,
}

impl KeepassComparisonPage {
    pub fn from_window(mut runs: Vec<KeepassComparisonSummary>) -> Option<Self> {
        if runs.len() > KEEPASS_PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > KEEPASS_PAGE_SIZE {
            runs.truncate(KEEPASS_PAGE_SIZE);
            runs.last().map(|run| run.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

pub trait KeepassComparisonStore {
    type Error;

    fn put_keepass_comparison(
        &mut self,
        run: &RunId,
        comparison: &KeepassComparison,
    ) -> Result<(), Self::Error>;
    fn read_keepass_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<KeepassComparison>, Self::Error>;
    fn list_keepass_comparisons(
        &mut self,
        after: Option<&RunId>,
    ) -> Result<KeepassComparisonPage, Self::Error>;
}
