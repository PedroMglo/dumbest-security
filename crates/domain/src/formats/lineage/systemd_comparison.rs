//! Compare static references with an explicit alignment of capture positions.
pub use super::paired_references::{
    Alignment, Page, PositionPair, ReferenceStatus, Summary, MAX_BYTES, PAGE_SIZE,
};
use super::{
    environment_files::{EnvironmentFileCoverage, EnvironmentFileRequirement},
    paired_references::{read_records, schema_version, target_evidence_views, Key},
    FormatLineage, RecordedFormatSources, SystemdNameBinding, SystemdNameCoverage,
    SystemdServiceCoverage,
};
use crate::{
    formats::comparison::ComparisonSnapshot,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Wire")]
pub struct Comparison {
    schema_version: u8,
    earlier: FormatLineage,
    later: FormatLineage,
    alignment: Alignment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    earlier: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    later: FormatLineage,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ReferencePosition {
    pub service: u8,
    pub target: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_ordinal: Option<u32>,
    pub recorded: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub matched_by_name: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment_file: Option<EnvironmentFileRequirement>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub environment_file_only: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ReferenceChange {
    pub status: ReferenceStatus,
    pub earlier: Option<ReferencePosition>,
    pub later: Option<ReferencePosition>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub usage_changed: bool,
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub observed_at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_sources: Option<&'a RecordedFormatSources>,
    pub services: &'a [SystemdServiceCoverage],
    pub matched_references: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_coverage: Option<&'a [SystemdNameCoverage]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment_coverage: Option<&'a [EnvironmentFileCoverage]>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub alignment: &'a Alignment,
    pub references: Vec<ReferenceChange>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "target_evidence_views"
    )]
    pub target_evidence: Vec<ComparisonSnapshot>,
    pub incomplete_source_coverage: bool,
    pub absence_is_not_proof: bool,
}

impl TryFrom<Wire> for Comparison {
    type Error = &'static str;

    fn try_from(wire: Wire) -> Result<Self, Self::Error> {
        let pair = Self::new(wire.earlier, wire.later, wire.alignment)
            .ok_or("invalid systemd comparison")?;
        (pair.schema_version == wire.schema_version)
            .then_some(pair)
            .ok_or("invalid systemd comparison version")
    }
}

impl Comparison {
    pub fn new(
        earlier: FormatLineage,
        later: FormatLineage,
        mut alignment: Alignment,
    ) -> Option<Self> {
        let before = earlier.systemd_coverage()?.len();
        let after = later.systemd_coverage()?.len();
        let schema_version = schema_version(&earlier, &later)?;
        alignment.validate(
            [&earlier, &later],
            [0..before, 0..after],
            [
                before..earlier.format.samples.len(),
                after..later.format.samples.len(),
            ],
        )?;
        Some(Self {
            schema_version,
            earlier,
            later,
            alignment,
        })
    }

    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        let (earlier, later, alignment) = read_records(bytes)?;
        Self::new(earlier, later, alignment)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(pair): Object<Self> = serde_json::from_slice(bytes).ok()?;
        Some(pair)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let pair = Self::decode(bytes)?;
        (pair.encode()? == bytes).then_some(pair)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        let pair = Self::decode_stored(bytes)?;
        Some(Summary::comparison(
            run,
            &pair.earlier,
            &pair.later,
            &pair.alignment,
        ))
    }

    pub fn endpoints(&self) -> [&FormatLineage; 2] {
        [&self.earlier, &self.later]
    }

    pub fn report(&self) -> Option<Report<'_>> {
        fn endpoint(capture: &FormatLineage) -> Option<Endpoint<'_>> {
            Some(Endpoint {
                observed_at: capture.format().observed_at(),
                recorded_sources: capture.recorded_sources(),
                services: capture.systemd_coverage()?,
                matched_references: capture.reference_count(),
                name_coverage: capture
                    .systemd_names()
                    .map(|names| names.services.as_slice()),
                environment_coverage: capture
                    .environment_files()
                    .map(|files| files.services.as_slice()),
            })
        }
        let references = self
            .alignment
            .changes(positions(&self.earlier), positions(&self.later))
            .into_iter()
            .map(|pair| {
                let earlier = pair
                    .earlier
                    .map(|key| locate(&self.earlier, key, pair.status.earlier_recorded()));
                let later = pair
                    .later
                    .map(|key| locate(&self.later, key, pair.status.later_recorded()));
                let usage_changed = pair.status == ReferenceStatus::RecordedAtBoth
                    && earlier
                        .zip(later)
                        .is_some_and(|(earlier, later)| earlier.usage() != later.usage());
                ReferenceChange {
                    status: pair.status,
                    earlier,
                    later,
                    usage_changed,
                }
            })
            .collect();
        Some(Report {
            earlier: endpoint(&self.earlier)?,
            later: endpoint(&self.later)?,
            alignment: &self.alignment,
            references,
            target_evidence: self.alignment.target_evidence(&self.earlier, &self.later)?,
            incomplete_source_coverage: true,
            absence_is_not_proof: true,
        })
    }
}

pub trait Store {
    type Error;

    fn put_systemd_comparison(&mut self, run: &RunId, pair: &Comparison)
        -> Result<(), Self::Error>;
    fn read_systemd_comparison(&self, run: &RunId) -> Result<Option<Comparison>, Self::Error>;
    fn list_systemd_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}

fn position((service, target): Key, recorded: bool) -> ReferencePosition {
    ReferencePosition {
        service,
        target,
        unit_ordinal: None,
        target_ordinal: None,
        recorded,
        matched_by_name: false,
        environment_file: None,
        environment_file_only: false,
    }
}

impl ReferencePosition {
    fn usage(self) -> (bool, Option<EnvironmentFileRequirement>, bool) {
        (
            self.matched_by_name,
            self.environment_file,
            self.environment_file_only,
        )
    }
}

fn locate(capture: &FormatLineage, key: Key, recorded: bool) -> ReferencePosition {
    let mut position = if recorded {
        recorded_position(capture, key)
    } else {
        position(key, false)
    };
    if let Some(sources) = capture.recorded_sources() {
        position.unit_ordinal = sources.ordinal(u16::from(position.service));
        position.target_ordinal = sources.ordinal(u16::from(position.target));
    }
    position
}

pub(super) fn recorded_position(capture: &FormatLineage, key: Key) -> ReferencePosition {
    let mut position = position(key, true);
    let workload = u16::from(position.service) + 1;
    let occurrence = u16::from(position.target);
    position.matched_by_name = capture.systemd_names().is_some_and(|names| {
        names
            .bindings
            .binary_search(&SystemdNameBinding {
                workload,
                occurrence,
            })
            .is_ok()
    });
    if let Some(file) = capture
        .environment_files()
        .and_then(|files| files.binding((workload, occurrence)))
    {
        position.environment_file = Some(file.requirement);
        position.environment_file_only = file.environment_only;
    }
    position
}

pub(super) fn positions(capture: &FormatLineage) -> impl Iterator<Item = Key> + '_ {
    // The lineage constructor validates both positions within its 64 samples.
    capture.references.iter().map(|reference| {
        (
            (reference.workload() - 1) as u8,
            reference.occurrence() as u8,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::{CredentialValueKind, Format, FormatSnapshot};

    fn capture(date: &str, references: Vec<(u16, u16)>) -> FormatLineage {
        let mut samples = vec![
            (
                Format::SystemdService,
                CredentialValueKind::Reference.into()
            );
            2
        ];
        samples.extend([(Format::OtherText, Default::default()); 5]);
        let format = FormatSnapshot::with_credential_values(date, samples, None).unwrap();
        FormatLineage::from_systemd_capture(
            format,
            vec![SystemdServiceCoverage::default(); 2],
            references,
        )
        .unwrap()
    }

    #[test]
    fn compares_reordered_bindings_and_preserves_unpaired_positions() {
        let earlier = capture("2026-03-01T00:00:00Z", vec![(1, 2), (1, 3), (2, 5)]);
        let later = capture("2026-03-02T00:00:00Z", vec![(2, 4), (2, 2), (2, 5)]);
        // The aligned service moves from sample 0 to sample 1. Sample 5
        // is supplied at each date, but the caller has made no pairing for it.
        let pair = Comparison::new(
            earlier,
            later,
            Alignment {
                services: vec![PositionPair {
                    earlier: 0,
                    later: 1,
                }],
                targets: vec![
                    PositionPair {
                        earlier: 4,
                        later: 2,
                    },
                    PositionPair {
                        earlier: 2,
                        later: 4,
                    },
                    PositionPair {
                        earlier: 3,
                        later: 3,
                    },
                    PositionPair {
                        earlier: 6,
                        later: 6,
                    },
                ],
            },
        )
        .unwrap();
        let encoded = serde_json::to_vec(&pair).unwrap();
        assert_eq!(Comparison::decode(&encoded), Some(pair));
        let rebuilt = Comparison::decode(&encoded).unwrap();
        let report = rebuilt.report().unwrap();
        assert_eq!(
            report
                .references
                .iter()
                .map(|change| change.status)
                .collect::<Vec<_>>(),
            [
                ReferenceStatus::RecordedAtBoth,
                ReferenceStatus::RecordedEarlierOnly,
                ReferenceStatus::UnpairedEarlier,
                ReferenceStatus::RecordedLaterOnly,
                ReferenceStatus::UnpairedLater,
            ]
        );
        assert_eq!(report.references[0].later, Some(position((1, 4), true)));
        assert_eq!(report.references[1].later, Some(position((1, 3), false)));
        assert_eq!(report.references[3].earlier, Some(position((0, 4), false)));
        assert_eq!(report.references[4].earlier, None);
        assert_eq!(
            report
                .target_evidence
                .iter()
                .map(ComparisonSnapshot::positions)
                .collect::<Vec<_>>(),
            [[2, 4], [3, 3], [4, 2]]
        );
        let derived = serde_json::to_value(report).unwrap();
        assert_eq!(
            derived["target_evidence"][0]["observed_in_both"],
            serde_json::json!(["other-text"])
        );

        let original: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let mut injected = original.clone();
        injected["target_evidence"] = derived["target_evidence"].clone();
        assert!(Comparison::decode(&serde_json::to_vec(&injected).unwrap()).is_none());
        for (field, invalid) in [
            ("/alignment/services/0/later", serde_json::json!(4)),
            ("/alignment/targets/0/earlier", serde_json::json!(0)),
            (
                "/alignment/targets/0/later",
                original["alignment"]["targets"][1]["later"].clone(),
            ),
            ("/alignment/targets/0", serde_json::json!([2, 4])),
            ("/alignment/targets/0/earlier", serde_json::json!(65)),
        ] {
            let mut corrupted = original.clone();
            *corrupted.pointer_mut(field).unwrap() = invalid;
            assert!(
                Comparison::decode(&serde_json::to_vec(&corrupted).unwrap()).is_none(),
                "{field}"
            );
        }
        let mut reversed = original.clone();
        reversed["earlier"] = original["later"].clone();
        reversed["later"] = original["earlier"].clone();
        assert!(Comparison::decode(&serde_json::to_vec(&reversed).unwrap()).is_none());
    }
}
