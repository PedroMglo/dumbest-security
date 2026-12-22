//! A bounded identity page with explicit provenance for a sealed local reader.
pub mod comparison;
mod formats;
#[cfg(test)]
mod source_tests;
mod verified_formats;
pub use formats::{
    FormatChange, FormatChangeKind, FormatChanges, FormatDeclaration, FormatDeclarations,
    FormatSourceVerification, VisibleFormatEvidence,
};
pub use verified_formats::VerifiedOccurrences;

use super::{membership_graph, project_with_references, Capture, CaptureReferences, Member};
use crate::{
    graph::{self, Coverage, ScanRun, ValidatedGraph, ValidationMode},
    scan_lineage::MAX_REFERENCES,
    snapshot::{DOMAIN, MAX_PROFILES},
    wire::{self, Object},
    PROFILE_REGISTRY_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = 768 * 1024;
/// Projection namespace only; never the private catalog's domain identifier.
pub const LOCAL_DOMAIN: &str = "domain.local";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    LocalCatalog,
}

fn read_source<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Source>, D::Error> {
    Source::deserialize(d).map(Some)
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub asset: u32,
    pub effective_ns: i64,
    pub through: i64,
    pub after: i64,
    pub next_after: Option<i64>,
    pub references_through: Option<i64>,
}

impl Context {
    pub fn effective_at(&self) -> String {
        date(self.effective_ns)
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRecord {
    sequence: i64,
    started_ns: i64,
    completed_ns: i64,
    coverage: Coverage,
    #[serde(deserialize_with = "wire::records")]
    members: Vec<Member>,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySnapshot {
    schema_version: u8,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_source"
    )]
    source: Option<Source>,
    #[serde(deserialize_with = "wire::record")]
    context: Context,
    #[serde(deserialize_with = "wire::records")]
    captures: Vec<CaptureRecord>,
    #[serde(deserialize_with = "wire::records")]
    references: Vec<CaptureReferences>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "formats::read_page"
    )]
    formats: Option<FormatDeclarations>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "verified_formats::read_page"
    )]
    verified_formats: Option<VerifiedOccurrences>,
}

pub struct DecodedPage {
    pub context: Context,
    pub graph: ValidatedGraph,
    pub formats: Option<VisibleFormatEvidence>,
    pub verified_formats: Option<VerifiedOccurrences>,
}

pub(super) fn date(ns: i64) -> String {
    chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339()
}

impl IdentitySnapshot {
    pub fn new(
        context: Context,
        captures: Vec<Capture>,
        mut references: Vec<CaptureReferences>,
    ) -> Option<Self> {
        // Emit only references and completed capture metadata used in this
        // page. Other occurrences in the same scan stay inside the catalog.
        let members: BTreeMap<_, BTreeSet<_>> = captures
            .iter()
            .map(|capture| {
                (
                    capture.sequence,
                    capture
                        .members
                        .iter()
                        .map(|member| member.ordinal)
                        .collect(),
                )
            })
            .collect();
        for batch in &mut references {
            let ordinals = members.get(&batch.sequence)?;
            batch.declarations.retain(|declaration| {
                ordinals.contains(&u32::from(declaration.occurrence()))
                    && declaration.active_at(context.effective_ns)
            });
        }
        references.retain(|batch| !batch.declarations.is_empty());
        let mut captures = captures
            .into_iter()
            .map(|capture| {
                Some(CaptureRecord {
                    sequence: capture.sequence,
                    started_ns: graph::timestamp(&capture.run.started_at)
                        .ok()?
                        .timestamp_nanos_opt()?,
                    completed_ns: graph::timestamp(capture.run.completed_at.as_deref()?)
                        .ok()?
                        .timestamp_nanos_opt()?,
                    coverage: capture.run.coverage,
                    members: capture.members,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        captures.sort_unstable_by_key(|capture| capture.sequence);
        references.sort_unstable_by_key(|capture| capture.sequence);
        let snapshot = Self {
            schema_version: 1,
            source: None,
            context,
            captures,
            references,
            formats: None,
            verified_formats: None,
        };
        snapshot.graph()?;
        // Reserve a byte for the newline the CLI writes.
        (serde_json::to_vec(&snapshot).ok()?.len() < MAX_BYTES).then_some(snapshot)
    }

    pub fn decode(bytes: &[u8]) -> Option<(Context, ValidatedGraph)> {
        let page = Self::decode_page(bytes)?;
        Some((page.context, page.graph))
    }

    pub fn is_synthetic(&self) -> bool {
        self.source.is_none()
    }

    pub fn with_local_catalog(mut self) -> Option<Self> {
        self.source = Some(Source::LocalCatalog);
        self.schema_version = self.expected_version();
        self.validate()?;
        (serde_json::to_vec(&self).ok()?.len() < MAX_BYTES).then_some(self)
    }

    pub fn with_formats(mut self, formats: FormatDeclarations) -> Option<Self> {
        if self.formats.is_some() {
            return None;
        }
        self.formats = Some(formats);
        self.schema_version = self.expected_version();
        self.validate()?;
        (serde_json::to_vec(&self).ok()?.len() < MAX_BYTES).then_some(self)
    }

    pub fn with_verified_formats(mut self, formats: VerifiedOccurrences) -> Option<Self> {
        if self.verified_formats.is_some() {
            return None;
        }
        self.verified_formats = Some(formats);
        self.schema_version = self.expected_version();
        self.validate()?;
        (serde_json::to_vec(&self).ok()?.len() < MAX_BYTES).then_some(self)
    }

    pub fn decode_page(bytes: &[u8]) -> Option<DecodedPage> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(snapshot): Object<Self> = serde_json::from_slice(bytes).ok()?;
        let graph = snapshot.graph()?;
        let formats = match snapshot.formats {
            Some(formats) => Some(formats.visible(&snapshot.captures)?),
            None => None,
        };
        Some(DecodedPage {
            context: snapshot.context,
            graph,
            formats,
            verified_formats: snapshot.verified_formats,
        })
    }

    pub fn context(&self) -> Context {
        self.context
    }

    pub fn formats_through(&self) -> Option<i64> {
        self.formats.as_ref().map(|formats| formats.through)
    }

    pub fn format_evidence(&self) -> Option<VisibleFormatEvidence> {
        self.formats.clone()?.visible(&self.captures)
    }

    pub fn verified_formats(&self) -> Option<&VerifiedOccurrences> {
        self.verified_formats.as_ref()
    }

    pub fn impact_links(&self) -> usize {
        2 * self
            .captures
            .iter()
            .map(|capture| capture.members.len())
            .sum::<usize>()
            + self
                .references
                .iter()
                .map(|batch| batch.declarations.len())
                .sum::<usize>()
    }

    fn expected_version(&self) -> u8 {
        if !self.is_synthetic() {
            return 5;
        }
        if self.verified_formats.is_some() {
            return 4;
        }
        match &self.formats {
            None => 1,
            Some(formats) if formats.has_source_verification() => 3,
            Some(_) => 2,
        }
    }

    fn validate(&self) -> Option<()> {
        let page = self.context;
        let limit = if page.references_through.is_some() {
            super::MAX_REFERENCED_MEMBERS
        } else {
            super::MAX_MEMBERS
        };
        if self.schema_version != self.expected_version()
            || (!self.is_synthetic()
                && (page.references_through.is_some()
                    || !self.references.is_empty()
                    || self.formats.as_ref().is_some_and(|formats| {
                        formats.declarations.iter().any(|declaration| {
                            declaration.sample.is_some()
                                && declaration.source_verification.is_none()
                        })
                    })))
            || page.asset == 0
            || page.effective_ns < 0
            || !(0..=page.through).contains(&page.after)
            || page.references_through.is_some_and(|cutoff| cutoff < 0)
            || (page.references_through.unwrap_or(0) == 0 && !self.references.is_empty())
            || self.captures.len() > limit
            || self.references.len() > self.captures.len()
        {
            return None;
        }
        let mut sources = BTreeMap::new();
        let mut sequences = BTreeSet::new();
        for capture in &self.captures {
            let registry = capture.members.first()?.registry_version;
            if capture.sequence <= 0
                || capture.started_ns < 0
                || capture.started_ns > capture.completed_ns
                || capture.coverage == Coverage::Unknown
                || !(1..=PROFILE_REGISTRY_VERSION).contains(&registry)
                || sequences.len() + capture.members.len() > limit
            {
                return None;
            }
            let mut ordinals = BTreeSet::new();
            for member in &capture.members {
                if member.sequence <= page.after
                    || member.sequence > page.through
                    || !sequences.insert(member.sequence)
                    || member.version == 0
                    || member.ordinal as usize >= MAX_PROFILES
                    || !ordinals.insert(member.ordinal)
                    || member.effective_ns < 0
                    || member.effective_ns > page.effective_ns
                    || member.recorded_ns < 0
                    || member.registry_version != registry
                    || !member.profile.available_in(registry)
                {
                    return None;
                }
            }
            if sources
                .insert(capture.sequence, (capture.completed_ns, ordinals))
                .is_some()
            {
                return None;
            }
        }
        if page.next_after.is_some_and(|cursor| {
            sequences.len() != limit || sequences.last() != Some(&cursor) || cursor >= page.through
        }) {
            return None;
        }
        let mut batches = BTreeSet::new();
        for batch in &self.references {
            let (completed, ordinals) = sources.get(&batch.sequence)?;
            if !(1..=MAX_REFERENCES).contains(&batch.declarations.len())
                || !batches.insert(batch.sequence)
            {
                return None;
            }
            let mut endpoints = BTreeSet::new();
            if batch.declarations.iter().any(|declaration| {
                !declaration.valid_interval()
                    || !declaration.active_at(page.effective_ns)
                    || declaration.observed_ns() < *completed
                    || !ordinals.contains(&u32::from(declaration.occurrence()))
                    || !endpoints.insert((declaration.workload(), declaration.occurrence()))
            }) {
                return None;
            }
        }
        if let Some(formats) = &self.formats {
            formats.validate(&self.captures, page.effective_ns)?;
        }
        if let Some(formats) = &self.verified_formats {
            formats.validate(&self.captures)?;
        }
        Some(())
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        self.validate()?;
        let page = self.context;
        let captures: Vec<_> = self
            .captures
            .iter()
            .map(|capture| Capture {
                sequence: capture.sequence,
                run: ScanRun {
                    id: format!("scan.{}", capture.sequence),
                    source_id: format!("source.{}", capture.sequence),
                    started_at: date(capture.started_ns),
                    completed_at: Some(date(capture.completed_ns)),
                    coverage: capture.coverage,
                },
                members: capture.members.clone(),
            })
            .collect();
        if page.references_through.is_some() {
            project_with_references(
                DOMAIN,
                page.asset,
                captures,
                self.references.clone(),
                page.effective_ns,
            )
            .ok()
        } else {
            let (domain, mode) = if self.is_synthetic() {
                (DOMAIN, ValidationMode::Synthetic)
            } else {
                (LOCAL_DOMAIN, ValidationMode::Catalog)
            };
            let graph = membership_graph(domain, page.asset, &captures, super::MAX_MEMBERS).ok()?;
            graph::validate(graph, domain, mode).ok()
        }
    }
}
