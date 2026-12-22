//! Compare declared ownertrust using public-key identity observed in one worker.
pub mod archive;
pub mod transfer;

use super::{append_review, DeclaredOwnertrust, RecordedSources, Report, Review};
use crate::{
    graph::{self, capture_order, ValidatedGraph, ValidationMode},
    openpgp::{
        comparison::{metadata, paired_graph, paired_inventories, KeyMapping},
        Role, SingleSnapshot,
    },
    snapshot::DOMAIN,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = 2 * super::MAX_BYTES + 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    compared_at: String,
    #[serde(deserialize_with = "wire::record")]
    earlier: Review,
    #[serde(deserialize_with = "wire::record")]
    later: Review,
    matches: Vec<[u8; 2]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Changed,
    Unchanged,
    EarlierDeclarationOnly,
    LaterDeclarationOnly,
    EarlierPrimaryOnly,
    LaterPrimaryOnly,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Changed => "Declaration changed",
            Self::Unchanged => "Declaration unchanged",
            Self::EarlierDeclarationOnly => "Declared in the earlier export",
            Self::LaterDeclarationOnly => "Declared in the later export",
            Self::EarlierPrimaryOnly => "Earlier primary key only",
            Self::LaterPrimaryOnly => "Later primary key only",
        }
    }
}

#[derive(Serialize)]
pub struct Change {
    pub key: String,
    pub outcome: Outcome,
    pub earlier: Option<DeclaredOwnertrust>,
    pub later: Option<DeclaredOwnertrust>,
}

#[derive(Serialize)]
pub struct ComparisonReport<'a> {
    pub compared_at: &'a str,
    pub earlier: Report<'a>,
    pub later: Report<'a>,
    pub changes: Vec<Change>,
    pub absence_is_not_proof: bool,
}

impl Comparison {
    pub fn new(
        earlier: Review,
        later: Review,
        compared_at: &str,
        matches: Vec<[u8; 2]>,
    ) -> Option<Self> {
        let comparison = Self {
            schema_version: 1,
            compared_at: compared_at.into(),
            earlier,
            later,
            matches,
        };
        comparison.checked()?;
        Some(comparison)
    }

    pub fn with_recorded_sources(self, [earlier, later]: [RecordedSources; 2]) -> Option<Self> {
        Self::new(
            self.earlier.with_recorded_sources(earlier)?,
            self.later.with_recorded_sources(later)?,
            &self.compared_at,
            self.matches,
        )
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.checked()?;
        Some(comparison)
    }

    pub fn dates(&self) -> Option<[&str; 3]> {
        Some([
            self.earlier.observed_at()?,
            self.later.observed_at()?,
            &self.compared_at,
        ])
    }

    pub fn recorded_sources(&self) -> Option<[&RecordedSources; 2]> {
        Some([
            self.earlier.recorded_sources()?,
            self.later.recorded_sources()?,
        ])
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.checked()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    fn checked(&self) -> Option<([&SingleSnapshot; 2], KeyMapping)> {
        if self.schema_version != 1 || self.compared_at.len() > 64 {
            return None;
        }
        let (earlier, _) = self.earlier.checked()?;
        let (later, _) = self.later.checked()?;
        capture_order(&earlier.observed_at, &later.observed_at, &self.compared_at)?;
        match (
            self.earlier.recorded_sources(),
            self.later.recorded_sources(),
        ) {
            (None, None) => {}
            (Some(before), Some(after)) if before.capture.sequence < after.capture.sequence => {
                capture_order(
                    &before.capture.completed_at,
                    &after.capture.completed_at,
                    &later.observed_at,
                )?;
            }
            _ => return None,
        }
        let mapping = KeyMapping::new(&metadata(earlier), &metadata(later), &self.matches)?;
        Some(([earlier, later], mapping))
    }

    fn reports(
        &self,
        [earlier, later]: [&SingleSnapshot; 2],
        mapping: &KeyMapping,
    ) -> Option<[Report<'_>; 2]> {
        let [before, after] = paired_inventories(earlier, later, mapping);
        Some([
            self.earlier.report_with_inventory(before, "earlier.")?,
            self.later.report_with_inventory(after, "later.")?,
        ])
    }

    pub fn report(&self) -> Option<ComparisonReport<'_>> {
        let (snapshots, mapping) = self.checked()?;
        let [earlier, later] = self.reports(snapshots, &mapping)?;
        let changes = changes(&earlier, &later);
        Some(ComparisonReport {
            compared_at: &self.compared_at,
            earlier,
            later,
            changes,
            absence_is_not_proof: true,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let ([earlier, later], mapping) = self.checked()?;
        let reports = self.reports([earlier, later], &mapping)?;
        let mut graph = paired_graph(earlier, later, &mapping)?.into_graph();
        append_review(&mut graph, &reports[0], "earlier.")?;
        append_review(&mut graph, &reports[1], "later.")?;
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}

fn changes(earlier: &Report<'_>, later: &Report<'_>) -> Vec<Change> {
    let [before, after] = [earlier, later].map(|report| {
        report
            .assignments
            .iter()
            .map(|row| (row.key.as_str(), row))
            .collect::<BTreeMap<_, _>>()
    });
    let [earlier_keys, later_keys] = [earlier, later].map(|report| {
        report
            .inventory
            .entries
            .iter()
            .filter(|key| key.role == Role::Primary && key.version == 4)
            .map(|entry| entry.asset.as_str())
            .collect::<BTreeSet<_>>()
    });
    let ids = before
        .keys()
        .chain(after.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    ids.into_iter()
        .map(|key| {
            let earlier = before.get(key).copied();
            let later = after.get(key).copied();
            let outcome = match (earlier, later) {
                (Some(a), Some(b)) if a.level == b.level && a.disabled == b.disabled => {
                    Outcome::Unchanged
                }
                (Some(_), Some(_)) => Outcome::Changed,
                (Some(_), None) if later_keys.contains(key) => Outcome::EarlierDeclarationOnly,
                (Some(_), None) => Outcome::EarlierPrimaryOnly,
                (None, Some(_)) if earlier_keys.contains(key) => Outcome::LaterDeclarationOnly,
                (None, Some(_)) => Outcome::LaterPrimaryOnly,
                (None, None) => unreachable!("key came from a declaration"),
            };
            Change {
                key: key.into(),
                outcome,
                earlier: earlier.cloned(),
                later: later.cloned(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        file_objects::history::Capture,
        openpgp::{
            gnupg::ownertrust::{Assignment, Coverage, Level},
            Algorithm, Encoding, OpenPgpSnapshot, PacketObservation,
        },
    };
    use serde_json::json;

    #[test]
    fn aligns_reordered_keys_and_preserves_declaration_and_file_origins() {
        let earlier_at = "2026-03-01T00:00:00Z";
        let later_at = "2026-03-02T00:00:00Z";
        let make = |at, times: [u32; 3], declarations: &[(u8, Level, bool)]| {
            let entries = times
                .into_iter()
                .enumerate()
                .map(|(index, created_unix_seconds)| PacketObservation {
                    key: index as u8,
                    blob: None,
                    packet: index as u8,
                    role: Role::Primary,
                    version: 4,
                    algorithm: Algorithm::Rsa,
                    created_unix_seconds,
                })
                .collect();
            let inventory = OpenPgpSnapshot::new(at, Encoding::Binary, entries, None).unwrap();
            let records = declarations
                .iter()
                .enumerate()
                .map(|(record, &(key, level, disabled))| Assignment {
                    record: record as u16,
                    key,
                    level,
                    disabled,
                })
                .collect();
            Review::new(inventory, records, Coverage::default()).unwrap()
        };
        let capture = |sequence, completed_at: &str| RecordedSources {
            capture: Capture {
                sequence,
                completed_at: completed_at.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 2,
            },
            keyring_ordinal: 1,
            export_ordinal: 0,
        };
        let comparison = Comparison::new(
            make(
                earlier_at,
                [1, 2, 3],
                &[
                    (0, Level::Ultimate, true),
                    (1, Level::Full, false),
                    (2, Level::Marginal, false),
                ],
            ),
            make(
                later_at,
                [3, 1, 4],
                &[(1, Level::Full, false), (2, Level::Never, false)],
            ),
            later_at,
            vec![[0, 1], [2, 0]],
        )
        .unwrap()
        .with_recorded_sources([capture(1, earlier_at), capture(2, later_at)])
        .unwrap();
        let bytes = comparison.encode().unwrap();
        assert_eq!(Comparison::decode(&bytes).as_ref(), Some(&comparison));
        let report = serde_json::to_value(comparison.report().unwrap()).unwrap();
        assert_eq!(report["changes"][0]["key"], "key.00");
        assert_eq!(report["changes"][0]["outcome"], "changed");
        assert_eq!(report["changes"][0]["earlier"]["disabled"], true);
        assert_eq!(report["changes"][0]["later"]["primary_packet"], "entry.04");
        assert_eq!(report["changes"][1]["outcome"], "earlier_primary_only");
        assert_eq!(report["changes"][2]["outcome"], "earlier_declaration_only");
        assert_eq!(report["changes"][3]["outcome"], "later_primary_only");
        assert_eq!(report["absence_is_not_proof"], true);
        let summary =
            archive::Summary::new(&crate::RunId::parse("comparison-7").unwrap(), &comparison)
                .unwrap();
        let summary = serde_json::to_value(summary).unwrap();
        assert_eq!(summary["changed"], 1);
        assert_eq!(summary["unchanged"], 0);
        assert_eq!(summary["one_sided"], 3);
        let graph = comparison.graph().unwrap();
        for (from, to) in [
            ("earlier.ownertrust.000", "entry.00"),
            ("later.ownertrust.000", "entry.04"),
            ("entry.04", "occ.2.00001"),
            ("later.ownertrust.000", "occ.2.00000"),
        ] {
            assert!(graph
                .graph()
                .relationships
                .iter()
                .any(|edge| edge.from_id == from && edge.to_id == to));
        }
        let original: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for (field, value) in [
            ("/matches", json!([[0, 0]])),
            ("/matches", json!([[0, 1], [0, 1]])),
            ("/later/sources/capture/sequence", json!(1)),
            ("/compared_at", json!(earlier_at)),
        ] {
            let mut invalid = original.clone();
            *invalid.pointer_mut(field).unwrap() = value;
            assert!(
                Comparison::decode(&serde_json::to_vec(&invalid).unwrap()).is_none(),
                "{field}"
            );
        }
    }
}
