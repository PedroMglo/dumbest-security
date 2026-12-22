//! Portable commands for the synthetic membership journal.
pub mod asset_history;
pub mod asset_timeline;
pub mod audit;
pub mod capture_comparison;
pub mod formats;
mod occurrence;
pub mod occurrence_comparison;
pub mod occurrence_snapshot;

pub use occurrence::{
    Decision, DecisionQuery, History, HistoryQuery, RecordedEvent, HISTORY_PAGE_SIZE,
};

use super::snapshot::{
    comparison::{
        ComparisonSnapshot, MembershipDecisionQuery, MembershipReceipt, MAX_IMPACT_LINKS, MAX_PAGES,
    },
    IdentitySnapshot, VerifiedOccurrences,
};
use crate::wire::Object;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const MAX_COMMAND_BYTES: usize = 1024;

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    if bytes.len() > MAX_COMMAND_BYTES {
        return None;
    }
    let Object(command) = serde_json::from_slice(bytes).ok()?;
    Some(command)
}

fn omitted(enabled: &bool) -> bool {
    !enabled
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema_version: u8,
    pub event: u32,
    pub prior: Option<u32>,
    pub run: u32,
    pub ordinal: u32,
    pub asset: u32,
    pub version: u32,
    pub effective_ns: i64,
}

impl Event {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let event: Self = decode(bytes)?;
        event.valid().then_some(event)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && occurrence::valid_occurrence(self.run, self.ordinal)
            && self.effective_ns >= 0
            && valid_assignment(self.event, self.prior, self.asset, self.version)
    }

    pub fn effective_at(self) -> String {
        super::snapshot::date(self.effective_ns)
    }
}

pub fn valid_assignment(event: u32, prior: Option<u32>, asset: u32, version: u32) -> bool {
    event > 0
        && prior != Some(0)
        && prior != Some(event)
        && (asset == 0) == (version == 0)
        && (asset > 0 || prior.is_some())
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema_version: u8,
    pub asset: u32,
    pub effective_ns: i64,
    pub through: Option<i64>,
    #[serde(default)]
    pub after: i64,
    #[serde(default, skip_serializing_if = "omitted")]
    pub with_references: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub references_through: Option<i64>,
    #[serde(default, skip_serializing_if = "omitted")]
    pub with_format_evidence: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formats_through: Option<i64>,
    #[serde(default, skip_serializing_if = "omitted")]
    pub with_verified_formats: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_formats_through: Option<i64>,
}

impl Query {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = decode(bytes)?;
        query.valid().then_some(query)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && self.asset > 0
            && self.effective_ns >= 0
            && self.after >= 0
            && self.through.is_none_or(|through| through >= self.after)
            && self.references_through.is_none_or(|through| through >= 0)
            && self.formats_through.is_none_or(|through| through >= 0)
            && self
                .verified_formats_through
                .is_none_or(|through| through >= 0)
    }

    pub fn includes_references(self) -> bool {
        self.with_references || self.references_through.is_some()
    }

    pub fn includes_formats(self) -> bool {
        self.with_format_evidence || self.formats_through.is_some()
    }

    pub fn includes_verified_formats(self) -> bool {
        self.with_verified_formats || self.verified_formats_through.is_some()
    }

    pub fn effective_at(self) -> String {
        super::snapshot::date(self.effective_ns)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComparisonQuery {
    pub schema_version: u8,
    pub asset: u32,
    pub earlier_ns: i64,
    pub later_ns: i64,
    pub through: Option<i64>,
    #[serde(default, skip_serializing_if = "omitted")]
    pub with_membership_decisions: bool,
    #[serde(default, skip_serializing_if = "omitted")]
    pub with_references: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub references_through: Option<i64>,
    #[serde(default, skip_serializing_if = "omitted")]
    pub with_format_evidence: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formats_through: Option<i64>,
    #[serde(default, skip_serializing_if = "omitted")]
    pub with_verified_formats: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_formats_through: Option<i64>,
}

impl ComparisonQuery {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = decode(bytes)?;
        query.valid().then_some(query)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && self.asset > 0
            && self.earlier_ns >= 0
            && self.earlier_ns < self.later_ns
            && self.through.is_none_or(|through| through >= 0)
            && self.references_through.is_none_or(|through| through >= 0)
            && self.formats_through.is_none_or(|through| through >= 0)
            && self
                .verified_formats_through
                .is_none_or(|through| through >= 0)
    }

    pub fn includes_references(self) -> bool {
        self.with_references || self.references_through.is_some()
    }

    pub fn includes_formats(self) -> bool {
        self.with_format_evidence || self.formats_through.is_some()
    }

    pub fn includes_verified_formats(self) -> bool {
        self.with_verified_formats || self.verified_formats_through.is_some()
    }
}

pub trait Journal {
    type Error;

    fn append(&mut self, event: Event) -> Result<i64, Self::Error>;
    fn membership(&self, query: Query) -> Result<IdentitySnapshot, Self::Error>;
    fn decision(&self, query: DecisionQuery) -> Result<Decision, Self::Error>;
    fn occurrence_history(&self, query: HistoryQuery) -> Result<History, Self::Error>;
    fn asset_history(
        &self,
        query: asset_history::Query,
    ) -> Result<asset_history::Page, Self::Error>;
    fn asset_timeline(
        &self,
        query: asset_timeline::Query,
    ) -> Result<asset_timeline::Page, Self::Error>;
}

impl ComparisonQuery {
    /// Resolve both dates under fixed cutoffs and the viewer's budgets.
    pub fn compare<E>(
        self,
        membership: impl FnMut(Query) -> Result<IdentitySnapshot, E>,
    ) -> Result<Option<ComparisonSnapshot>, E> {
        if self.with_membership_decisions {
            return Ok(None);
        }
        self.compare_endpoints(membership, Vec::new())
    }

    pub fn compare_with_decisions<E>(
        self,
        membership: impl FnMut(Query) -> Result<IdentitySnapshot, E>,
        read: impl FnOnce(&[MembershipDecisionQuery]) -> Result<Vec<Option<MembershipReceipt>>, E>,
    ) -> Result<Option<ComparisonSnapshot>, E> {
        self.compare_with_reviews(membership, read, Vec::new())
    }

    pub fn compare_with_reviews<E>(
        self,
        membership: impl FnMut(Query) -> Result<IdentitySnapshot, E>,
        read: impl FnOnce(&[MembershipDecisionQuery]) -> Result<Vec<Option<MembershipReceipt>>, E>,
        reviews: Vec<super::snapshot::comparison::WorkloadReview>,
    ) -> Result<Option<ComparisonSnapshot>, E> {
        let Some(snapshot) = self.compare_endpoints(membership, reviews)? else {
            return Ok(None);
        };
        if !self.with_membership_decisions {
            return Ok(Some(snapshot));
        }
        let Some(decisions) = snapshot.project_membership_decisions(read)? else {
            return Ok(None);
        };
        Ok(snapshot.with_membership_decisions(decisions))
    }

    fn compare_endpoints<E>(
        self,
        mut membership: impl FnMut(Query) -> Result<IdentitySnapshot, E>,
        reviews: Vec<super::snapshot::comparison::WorkloadReview>,
    ) -> Result<Option<ComparisonSnapshot>, E> {
        if !self.valid() {
            return Ok(None);
        }
        let mut through = self.through;
        let mut references_through = self.references_through;
        let mut formats_through = self.formats_through;
        let mut verified_formats_through = self.verified_formats_through;
        let mut endpoint = |effective_ns| {
            let mut query = Query {
                schema_version: 1,
                asset: self.asset,
                effective_ns,
                through,
                after: 0,
                with_references: self.includes_references(),
                references_through,
                with_format_evidence: self.includes_formats(),
                formats_through,
                with_verified_formats: self.includes_verified_formats(),
                verified_formats_through,
            };
            let mut pages = Vec::new();
            let mut links = 0;
            for _ in 0..MAX_PAGES {
                let page = membership(query)?;
                links += page.impact_links();
                if links > MAX_IMPACT_LINKS {
                    break;
                }
                let context = page.context();
                query.through = Some(context.through);
                query.references_through = context.references_through;
                query.formats_through = page.formats_through();
                query.verified_formats_through =
                    page.verified_formats().map(VerifiedOccurrences::through);
                through = query.through;
                references_through = query.references_through;
                formats_through = query.formats_through;
                verified_formats_through = query.verified_formats_through;
                pages.push(page);
                let Some(after) = context.next_after else {
                    break;
                };
                query.after = after;
            }
            Ok(pages)
        };
        Ok(ComparisonSnapshot::with_workload_reviews(
            endpoint(self.earlier_ns)?,
            endpoint(self.later_ns)?,
            reviews,
        ))
    }
}
