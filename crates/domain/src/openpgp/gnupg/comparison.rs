//! Compare observed public keys in the GnuPG keyrings declared in each capture.
pub mod storage;

use super::{append_graph, Contents, Report};
use crate::{
    formats::lineage::{self, scoped_graph, FormatLineage},
    graph::{self, capture_order, ValidatedGraph, ValidationMode},
    openpgp::{OpenPgpSnapshot, Payload, RecordedOpenPgpPair, MAX_SNAPSHOT_BYTES},
    snapshot::DOMAIN,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_BYTES: usize = 2 * lineage::MAX_BYTES + MAX_SNAPSHOT_BYTES + 128;
pub const MAX_REQUEST_BYTES: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompareRequest {
    schema_version: u8,
    pub later_configuration_run: u32,
    pub key_pair_run: u32,
}

impl CompareRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (request.schema_version == 1
            && request.later_configuration_run != 0
            && request.key_pair_run != 0)
            .then_some(request)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    earlier_configuration: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    later_configuration: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    key_pair: OpenPgpSnapshot,
}

#[derive(Serialize)]
pub struct ComparisonReport<'a> {
    pub compared_at: String,
    pub earlier: Report<'a>,
    pub later: Report<'a>,
    pub observed_in_both: Vec<String>,
    pub observed_earlier_only: Vec<String>,
    pub observed_later_only: Vec<String>,
    pub absence_is_not_proof: bool,
}

impl Comparison {
    pub fn new(
        earlier_configuration: FormatLineage,
        later_configuration: FormatLineage,
        key_pair: OpenPgpSnapshot,
    ) -> Option<Self> {
        let comparison = Self {
            schema_version: 1,
            earlier_configuration,
            later_configuration,
            key_pair,
        };
        comparison.checked_pair()?;
        Some(comparison)
    }

    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let mut lines = bytes.splitn(3, |&byte| byte == b'\n');
        Self::new(
            FormatLineage::decode(lines.next()?)?,
            FormatLineage::decode(lines.next()?)?,
            OpenPgpSnapshot::decode(lines.next()?)?,
        )
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.checked_pair()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked_pair()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    fn checked_pair(&self) -> Option<RecordedOpenPgpPair> {
        let pair = self.key_pair.recorded_pair_inventory()?;
        if self.schema_version != 1
            || self.earlier_configuration.gnupg_files().is_none()
            || self.later_configuration.gnupg_files().is_none()
            || self.earlier_configuration.recorded_sources()?.capture != pair.earlier.capture
            || self.later_configuration.recorded_sources()?.capture != pair.later.capture
        {
            return None;
        }
        capture_order(
            self.earlier_configuration.format().observed_at(),
            self.later_configuration.format().observed_at(),
            &pair.compared_at,
        )?;
        Some(pair)
    }

    fn projection(&self) -> Option<(ComparisonReport<'_>, Option<OpenPgpSnapshot>)> {
        let pair = self.checked_pair()?;
        let mut earlier = Report::select(&self.earlier_configuration, pair.earlier)?;
        let mut later = Report::select(&self.later_configuration, pair.later)?;
        let earlier_ordinals = earlier.inventoried_ordinals();
        let later_ordinals = later.inventoried_ordinals();
        let Payload::RecordedPair(source) = &self.key_pair.0 else {
            return None;
        };
        let scoped = source.select_files(&earlier_ordinals, &later_ordinals)?;
        if let Some(scoped) = &scoped {
            if let Some(selected) = scoped.recorded_pair_inventory() {
                earlier.replace_inventory(selected.earlier)?;
                later.replace_inventory(selected.later)?;
            } else {
                let report = if earlier_ordinals.is_empty() {
                    &mut later
                } else {
                    &mut earlier
                };
                report.replace_inventory(scoped.recorded_inventory()?)?;
            }
        }
        let earlier_keys = keys(&earlier);
        let later_keys = keys(&later);
        let report = ComparisonReport {
            compared_at: pair.compared_at,
            observed_in_both: earlier_keys
                .intersection(&later_keys)
                .map(|key| (*key).into())
                .collect(),
            observed_earlier_only: earlier_keys
                .difference(&later_keys)
                .map(|key| (*key).into())
                .collect(),
            observed_later_only: later_keys
                .difference(&earlier_keys)
                .map(|key| (*key).into())
                .collect(),
            earlier,
            later,
            absence_is_not_proof: true,
        };
        Some((report, scoped))
    }

    pub fn report(&self) -> Option<ComparisonReport<'_>> {
        self.projection().map(|(report, _)| report)
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let (report, scoped) = self.projection()?;
        let mut graph = scoped_graph(
            "earlier.",
            self.earlier_configuration.graph().ok()?.into_graph(),
        )?;
        let later = scoped_graph(
            "later.",
            self.later_configuration.graph().ok()?.into_graph(),
        )?;
        append_graph(&mut graph, later);
        if let Some(scoped) = scoped {
            append_graph(&mut graph, scoped.graph()?.into_graph());
            report.earlier.append_key_links(&mut graph, "earlier.")?;
            report.later.append_key_links(&mut graph, "later.")?;
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

fn keys<'a>(report: &'a Report<'_>) -> BTreeSet<&'a str> {
    report
        .keyrings
        .iter()
        .filter_map(|row| match &row.contents {
            Contents::Inventoried { inventory } => Some(&inventory.entries),
            _ => None,
        })
        .flatten()
        .map(|entry| entry.asset.as_str())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                gnupg_files::{Declaration, FileRole, GnuPgFiles},
                FileReference, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
    };

    fn configuration(capture: Capture, at: &str, format: Format, disabled: bool) -> FormatLineage {
        let snapshot = FormatSnapshot::with_credential_values(
            at,
            vec![
                (Format::GnuPgConfig, CredentialValueKind::Reference.into()),
                (format, Default::default()),
            ],
            None,
        )
        .unwrap();
        let report = FormatLineage::from_gnupg_files(
            snapshot,
            GnuPgFiles {
                no_keyring: disabled,
                no_default_keyring: true,
                declarations: vec![Declaration {
                    role: FileRole::Keyring,
                    file: FileReference::Selected { occurrence: 1 },
                }],
            },
        )
        .unwrap();
        report
            .with_recorded_sources(RecordedFormatSources {
                capture,
                ordinals: vec![1, 0],
            })
            .unwrap()
    }

    #[test]
    fn retains_pair_verified_key_identity_inside_the_two_declared_selections() {
        let inventory = || {
            OpenPgpSnapshot::decode(include_bytes!(
                "../../../../../fixtures/openpgp-recorded-pair-v5.json"
            ))
            .unwrap()
        };
        let pair = inventory().recorded_pair_inventory().unwrap();
        let earlier = || {
            configuration(
                pair.earlier.capture.clone(),
                "2026-03-01T00:00:00Z",
                Format::GnuPgKeyboxHeader,
                false,
            )
        };
        let later = |disabled| {
            configuration(
                pair.later.capture.clone(),
                "2026-03-02T03:00:00Z",
                Format::OpenPgpPublicKeyHeader,
                disabled,
            )
        };
        let comparison = Comparison::new(earlier(), later(false), inventory()).unwrap();
        let encoded = comparison.encode().unwrap();
        assert_eq!(Comparison::decode(&encoded).unwrap(), comparison);
        let report = comparison.report().unwrap();
        assert_eq!(report.observed_in_both, ["key.00"]);
        assert_eq!(report.observed_earlier_only, ["key.01"]);
        assert_eq!(report.observed_later_only, ["key.02"]);
        assert_eq!(report.earlier.keyrings.len(), 1);
        assert_eq!(report.later.keyrings.len(), 1);

        let graph = comparison.graph().unwrap();
        assert!(graph.node("earlier.sample.00").is_some());
        assert!(graph.node("later.sample.00").is_some());
        assert!(graph.node("key.03").is_none());
        assert!(graph.node("entry.04").is_none());
        let relation = graph
            .graph()
            .relationships
            .iter()
            .find(|edge| edge.id == "later.reference.gnupg-keyring.02")
            .unwrap();
        assert_eq!(relation.from_id, "later.sample.01");
        assert_eq!(relation.to_id, "entry.02");
        assert_eq!(relation.observed_at, "2026-03-02T03:00:00Z");
        assert!(graph
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.id == "binding.01"));

        let one_side = Comparison::new(earlier(), later(true), inventory()).unwrap();
        let report = one_side.report().unwrap();
        assert!(report.later.keyrings.is_empty());
        assert_eq!(report.observed_earlier_only, ["key.00", "key.01"]);
        assert!(report.observed_in_both.is_empty());
        let graph = one_side.graph().unwrap();
        assert!(graph.node("later.sample.00").is_some());
        assert!(graph.node("entry.02").is_none());

        let one_side = Comparison::new(
            configuration(
                pair.earlier.capture.clone(),
                "2026-03-01T00:00:00Z",
                Format::GnuPgKeyboxHeader,
                true,
            ),
            later(false),
            inventory(),
        )
        .unwrap();
        assert_eq!(
            one_side.report().unwrap().observed_later_only,
            ["key.00", "key.01"]
        );
        assert!(one_side.graph().unwrap().node("entry.00").is_some());
        let later_too_late = configuration(
            pair.later.capture.clone(),
            "2026-03-04T00:00:00Z",
            Format::OpenPgpPublicKeyHeader,
            false,
        );
        assert!(Comparison::new(earlier(), later_too_late, inventory()).is_none());
        assert!(Comparison::new(later(false), earlier(), inventory()).is_none());
    }
}
