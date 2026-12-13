#![forbid(unsafe_code)]
//! Local, borrowed, read-only view over exactly one pre-authorized snapshot.
//! No path, storage handle, plugin, external transport or command capability.
pub use ds_domain::graph::NodeKind;
pub mod overview;
use ds_domain::graph::{Observation, ScanRun, ValidatedGraph, ValidationMode};
pub use ds_governance::Review;
use ds_isolation::OfflineGuard;
pub use ds_lineage::{
    catalog::{Filter, Page},
    plan::{Assessment, Change},
    timeline::{ImpactDiff, Timeline},
    Direction, Limits, QueryResult,
};
use overview::Overview;
use serde::Serialize;
use std::sync::OnceLock;

pub const CONTRACT_VERSION: u32 = 1;
pub struct Session<'a> {
    _guard: &'a OfflineGuard,
    graph: &'a ValidatedGraph,
    traversal: ds_lineage::Traversal<'a>,
    overview: OnceLock<Overview>,
}
#[derive(Serialize)]
pub struct Catalog<'a> {
    pub page: Page,
    pub observations: Vec<&'a Observation>,
    pub runs: &'a [ScanRun],
}
#[derive(Serialize)]
pub struct Response<T> {
    pub schema_version: u32,
    pub synthetic: bool,
    pub result: T,
}
impl<'a> Session<'a> {
    /// Caller supplies the authorized domain and evidence mode independently
    /// of graph data. This binding cannot authenticate a person or process.
    pub fn bind(
        guard: &'a OfflineGuard,
        graph: &'a ValidatedGraph,
        domain: &str,
        mode: ValidationMode,
    ) -> Option<Self> {
        (domain == graph.domain() && mode == graph.mode()).then_some(Self {
            _guard: guard,
            graph,
            traversal: ds_lineage::Traversal::new(graph),
            overview: OnceLock::new(),
        })
    }
    fn response<T>(&self, result: T) -> Response<T> {
        Response {
            schema_version: CONTRACT_VERSION,
            synthetic: self.graph.mode() == ValidationMode::Synthetic,
            result,
        }
    }
    pub fn catalog(&self, filter: Filter<'_>) -> Option<Response<Catalog<'a>>> {
        let page = ds_lineage::catalog::search(self.graph, filter).ok()?;
        let ids: std::collections::BTreeSet<_> = page.items.iter().map(|n| n.id.as_str()).collect();
        let g = self.graph.graph();
        let observations = g
            .observations
            .iter()
            .filter(|o| ids.contains(o.subject_id.as_str()))
            .collect();
        Some(self.response(Catalog {
            page,
            observations,
            runs: &g.scan_runs,
        }))
    }
    pub fn lineage(
        &self,
        id: &str,
        direction: Direction,
        at: Option<&str>,
        limits: Limits,
    ) -> Option<Response<QueryResult>> {
        Some(self.response(self.traversal.lineage(id, direction, at, limits).ok()?))
    }
    pub fn timeline(
        &self,
        id: &str,
        start: &str,
        end: &str,
        known: Option<&str>,
    ) -> Option<Response<ds_lineage::timeline::Timeline<'a>>> {
        Some(self.response(ds_lineage::timeline::compare(self.graph, id, start, end, known).ok()?))
    }
    pub fn impact_at(
        &self,
        id: &str,
        at: &str,
        known: Option<&str>,
        limits: Limits,
    ) -> Option<Response<QueryResult>> {
        Some(
            self.response(ds_lineage::timeline::impact_at(self.graph, id, at, known, limits).ok()?),
        )
    }
    pub fn impact_diff(
        &self,
        id: &str,
        start: &str,
        end: &str,
        known: Option<&str>,
        limits: Limits,
    ) -> Option<Response<ImpactDiff>> {
        Some(self.response(
            ds_lineage::timeline::impact_diff(self.graph, id, start, end, known, limits).ok()?,
        ))
    }
    pub fn impact(&self, id: &str, limits: Limits) -> Option<Response<QueryResult>> {
        Some(self.response(self.traversal.impact(id, limits).ok()?))
    }
    pub fn plan(&self, id: &str, change: Change, limits: Limits) -> Option<Response<Assessment>> {
        Some(self.response(ds_lineage::plan::assess(self.graph, id, change, limits)?))
    }
    pub fn review(&self, at: &str) -> Option<Response<ds_governance::Review>> {
        Some(self.response(ds_governance::evaluate(self.graph, at, Default::default()).ok()?))
    }
    pub fn identity(&self, id: &str) -> Option<Response<ds_lineage::identity::Membership<'a>>> {
        Some(self.response(ds_lineage::identity::inspect(self.graph, id)?))
    }
    pub fn overview(&self) -> Response<&Overview> {
        self.response(
            self.overview
                .get_or_init(|| Overview::summarize(self.graph)),
        )
    }
    pub fn coverage(&self) -> Response<&'a [ScanRun]> {
        self.response(&self.graph.graph().scan_runs)
    }
}
