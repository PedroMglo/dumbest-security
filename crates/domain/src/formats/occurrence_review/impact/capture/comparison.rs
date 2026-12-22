//! Compare recorded support for explicitly paired workloads in two captures.
pub mod storage;

use super::{nanos, read_profile, read_second_label, Query, Snapshot, Target};
use crate::{
    file_objects::history::{Capture, Position, VerifiedFormatObservation},
    formats::{
        credential_coverage::{Status, UnassessedReason},
        read_label,
        sops_providers::Provider,
        Format, FormatEvidence, SampleEvidence,
    },
    scan_lineage::{
        reference_date, reference_page::ReferenceSummary,
        workload_alignment::MAX_BYTES as MAX_ALIGNMENT_BYTES, Declaration,
    },
    snapshot::Profile,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::scan_lineage::workload_alignment::{Alignment, WorkloadPair};
pub const MAX_BYTES: usize = 2 * super::MAX_BYTES + MAX_ALIGNMENT_BYTES + 128;
pub const MAX_REQUEST_BYTES: usize = MAX_ALIGNMENT_BYTES + 1024;

/// Compare two captures from one catalog at shared journal cutoffs.
#[derive(PartialEq, Eq)]
pub struct Request {
    pub earlier: (RunId, Query),
    pub later: (RunId, Query),
    pub through: Option<i64>,
    pub references_through: Option<i64>,
    pub alignment: Alignment,
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Capture {
            run: String,
            as_of: String,
            known_at: Option<String>,
        }

        impl Capture {
            fn query(
                self,
                label: FormatEvidence,
                second_label: Option<FormatEvidence>,
                profile: Option<Profile>,
            ) -> Option<(RunId, Query)> {
                Some((
                    RunId::parse(&self.run)?,
                    Query::with_labels(label, second_label, &self.as_of, self.known_at.as_deref())?
                        .with_profile(profile),
                ))
            }
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Record {
            schema_version: u8,
            #[serde(deserialize_with = "read_label")]
            label: FormatEvidence,
            #[serde(default, deserialize_with = "read_second_label")]
            second_label: Option<FormatEvidence>,
            #[serde(default, deserialize_with = "read_profile")]
            profile: Option<Profile>,
            #[serde(deserialize_with = "wire::record")]
            earlier: Capture,
            #[serde(deserialize_with = "wire::record")]
            later: Capture,
            through: Option<i64>,
            references_through: Option<i64>,
            #[serde(deserialize_with = "wire::record")]
            alignment: Alignment,
        }

        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(mut record): Object<Record> = serde_json::from_slice(bytes).ok()?;
        if record.schema_version != 1
            || record.through.is_some_and(|cutoff| cutoff < 0)
            || record.references_through.is_some_and(|cutoff| cutoff < 0)
        {
            return None;
        }
        let earlier = record
            .earlier
            .query(record.label, record.second_label, record.profile)?;
        let later = record
            .later
            .query(record.label, record.second_label, record.profile)?;
        record.alignment.sort();
        if earlier.0 == later.0
            || earlier.1.times.effective_ns > later.1.times.effective_ns
            || !record.alignment.valid_pairs()
        {
            return None;
        }
        Some(Self {
            earlier,
            later,
            through: record.through,
            references_through: record.references_through,
            alignment: record.alignment,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    earlier: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    later: Snapshot,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TargetStatus {
    RecordedMatch,
    NoMatchRecorded,
    Unobserved,
    ObservedAfterKnownAt,
    Unassessed { reason: UnassessedReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    RecordedMatch,
    NoActiveReference,
    NoMatchRecorded,
    Inconclusive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    RecordedAtBoth,
    RecordedEarlierOnly,
    RecordedLaterOnly,
    NoMatchRecorded,
    Inconclusive,
    UnpairedEarlier,
    UnpairedLater,
}

#[derive(Serialize)]
pub struct ActiveTarget<'a> {
    pub position: Position,
    pub reference: &'a Declaration,
    #[serde(flatten)]
    pub status: TargetStatus,
    pub observation: Option<&'a VerifiedFormatObservation>,
}

#[derive(Default, Serialize)]
pub struct WorkloadEvidence<'a> {
    pub workload: u16,
    pub not_yet_effective: usize,
    pub ended: usize,
    pub active: Vec<ActiveTarget<'a>>,
}

impl WorkloadEvidence<'_> {
    pub fn support(&self) -> Support {
        support_from_statuses(self.active.iter().map(|target| target.status))
    }

    fn recipient_support(&self, provider: Provider) -> RecipientSupport {
        let label = FormatEvidence::SopsProvider(provider);
        let mut matched_occurrences = Vec::new();
        let statuses = self.active.iter().map(|target| {
            let Some(observation) = target.observation else {
                return target.status;
            };
            if observation.sample.observations.contains(&label.label()) {
                matched_occurrences.push(target.position.ordinal);
                TargetStatus::RecordedMatch
            } else {
                missing_label_status(label, &observation.sample)
            }
        });
        let support = support_from_statuses(statuses);
        RecipientSupport {
            support,
            matched_occurrences,
        }
    }
}

fn support_from_statuses(statuses: impl Iterator<Item = TargetStatus>) -> Support {
    let mut matched = false;
    let mut assessed_without_match = false;
    let mut incomplete = false;
    for status in statuses {
        match status {
            TargetStatus::RecordedMatch => matched = true,
            TargetStatus::NoMatchRecorded => assessed_without_match = true,
            _ => incomplete = true,
        }
    }
    if matched {
        Support::RecordedMatch
    } else if incomplete {
        Support::Inconclusive
    } else if assessed_without_match {
        Support::NoMatchRecorded
    } else {
        Support::NoActiveReference
    }
}

#[derive(Serialize)]
pub struct RecipientSupport {
    pub support: Support,
    pub matched_occurrences: Vec<u32>,
}

#[derive(Serialize)]
pub struct RecipientChange {
    pub label: &'static str,
    pub outcome: Outcome,
    pub earlier: Option<RecipientSupport>,
    pub later: Option<RecipientSupport>,
}

#[derive(Serialize)]
pub struct WorkloadChange<'a> {
    pub outcome: Outcome,
    pub detector_versions_differ: bool,
    pub earlier_support: Option<Support>,
    pub later_support: Option<Support>,
    pub earlier: Option<WorkloadEvidence<'a>>,
    pub later: Option<WorkloadEvidence<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sops_recipients: Vec<RecipientChange>,
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub capture: &'a Capture,
    pub effective_at: String,
    pub known_at: String,
    pub through: i64,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_label: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    pub workloads: Vec<WorkloadChange<'a>>,
    pub absence_is_not_proof: bool,
}

impl Comparison {
    pub fn new(earlier: Snapshot, later: Snapshot, mut alignment: Alignment) -> Option<Self> {
        alignment.sort();
        let pair = Self {
            schema_version: earlier.query.schema_version(),
            earlier,
            later,
            alignment,
        };
        pair.valid().then_some(pair)
    }

    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let mut lines = bytes.splitn(3, |&byte| byte == b'\n');
        let earlier = Snapshot::decode(lines.next()?)?;
        let later = Snapshot::decode(lines.next()?)?;
        let alignment = lines.next()?;
        if alignment.len() > MAX_ALIGNMENT_BYTES {
            return None;
        }
        let Object(alignment) = serde_json::from_slice(alignment).ok()?;
        Self::new(earlier, later, alignment)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(pair): Object<Self> = serde_json::from_slice(bytes).ok()?;
        pair.valid().then_some(pair)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    /// Recover a single-catalog request only when both archived endpoints
    /// used the same observation and reference cutoffs.
    pub fn replay_request(
        &self,
        mut identify: impl FnMut(&Capture) -> Option<RunId>,
    ) -> Option<Request> {
        let [earlier, later] = [&self.earlier, &self.later];
        if earlier.through != later.through
            || earlier.references.through != later.references.through
            || !self.valid()
        {
            return None;
        }
        let earlier_run = identify(&earlier.capture)?;
        let later_run = identify(&later.capture)?;
        (earlier_run != later_run).then(|| Request {
            earlier: (earlier_run, earlier.query),
            later: (later_run, later.query),
            through: Some(earlier.through),
            references_through: Some(earlier.references.through),
            alignment: self.alignment.clone(),
        })
    }

    fn valid(&self) -> bool {
        let [earlier, later] = [&self.earlier, &self.later];
        if self.schema_version != earlier.query.schema_version()
            || !earlier.valid()
            || !later.valid()
            || !earlier.query.same_selection(later.query)
            || nanos(&earlier.capture.completed_at) >= nanos(&later.capture.completed_at)
            || earlier.query.times.effective_ns > later.query.times.effective_ns
        {
            return false;
        }
        let known_workloads = |snapshot: &Snapshot| -> BTreeSet<u16> {
            snapshot
                .selected_targets()
                .flat_map(|target| snapshot.references.for_ordinal(target.position.ordinal))
                .filter(|item| item.observed_ns() <= snapshot.query.times.known_ns)
                .map(Declaration::workload)
                .collect()
        };
        self.alignment
            .valid(&known_workloads(earlier), known_workloads(later))
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if !self.valid() {
            return None;
        }
        let mut earlier = collect_workloads(&self.earlier);
        let mut later = collect_workloads(&self.later);
        let compare_recipients = self.earlier.query.label
            == FormatEvidence::Detected(Format::SopsDocument)
            && self.earlier.query.second_label.is_none();
        let mut workloads = Vec::new();
        for pair in &self.alignment.workloads {
            workloads.push(workload_change(
                Some(earlier.remove(&pair.earlier)?),
                Some(later.remove(&pair.later)?),
                compare_recipients,
            ));
        }
        workloads.extend(
            earlier
                .into_values()
                .map(|earlier| workload_change(Some(earlier), None, compare_recipients)),
        );
        workloads.extend(
            later
                .into_values()
                .map(|later| workload_change(None, Some(later), compare_recipients)),
        );
        Some(Report {
            label: self.earlier.query.label.label(),
            second_label: self.earlier.query.second_label.map(FormatEvidence::label),
            profile: self.earlier.query.profile,
            earlier: endpoint(&self.earlier),
            later: endpoint(&self.later),
            workloads,
            absence_is_not_proof: true,
        })
    }
}

fn endpoint(snapshot: &Snapshot) -> Endpoint<'_> {
    Endpoint {
        capture: &snapshot.capture,
        effective_at: reference_date(snapshot.query.times.effective_ns),
        known_at: reference_date(snapshot.query.times.known_ns),
        through: snapshot.through,
        references_through: snapshot.references.through,
        reference_coverage: snapshot.references.summary(),
    }
}

fn collect_workloads(snapshot: &Snapshot) -> BTreeMap<u16, WorkloadEvidence<'_>> {
    let mut workloads = BTreeMap::new();
    let times = snapshot.query.times;
    for target in snapshot.selected_targets() {
        let (status, observation) = assess_target(snapshot.query, target);
        for reference in snapshot.references.for_ordinal(target.position.ordinal) {
            if reference.observed_ns() > times.known_ns {
                continue;
            }
            let workload = reference.workload();
            let evidence = workloads
                .entry(workload)
                .or_insert_with(|| WorkloadEvidence {
                    workload,
                    ..Default::default()
                });
            if reference.active_at(times.effective_ns) {
                evidence.active.push(ActiveTarget {
                    position: target.position,
                    reference,
                    status,
                    observation,
                });
            } else if reference.starts_after(times.effective_ns) {
                evidence.not_yet_effective += 1;
            } else {
                evidence.ended += 1;
            }
        }
    }
    workloads
}

fn assess_target(
    query: Query,
    target: &Target,
) -> (TargetStatus, Option<&VerifiedFormatObservation>) {
    let Some(observation) = &target.observation else {
        return (TargetStatus::Unobserved, None);
    };
    if nanos(&observation.sample.observed_at).is_none_or(|date| date > query.times.known_ns) {
        return (TargetStatus::ObservedAfterKnownAt, None);
    }
    let sample = &observation.sample;
    let mut status = TargetStatus::RecordedMatch;
    for label in std::iter::once(query.label)
        .chain(query.second_label)
        .filter(|label| !sample.observations.contains(&label.label()))
    {
        status = missing_label_status(label, sample);
        if matches!(status, TargetStatus::Unassessed { .. }) {
            break;
        }
    }
    (status, Some(observation))
}

fn missing_label_status(label: FormatEvidence, sample: &SampleEvidence) -> TargetStatus {
    if let Some(Status::Unassessed { reason }) = sample.credential_status(label) {
        return TargetStatus::Unassessed { reason };
    }
    if let Some(reason) = unavailable_format(label, sample) {
        return TargetStatus::Unassessed { reason };
    }
    TargetStatus::NoMatchRecorded
}

fn unavailable_format(label: FormatEvidence, sample: &SampleEvidence) -> Option<UnassessedReason> {
    if label.is_credential_observation() {
        return None;
    }
    if sample.rule_version < label.available_since() {
        return Some(UnassessedReason::RuleVersion);
    }
    if sample.prefix_only {
        return Some(UnassessedReason::PrefixOnly);
    }
    match FormatEvidence::from_label(sample.observations[0]) {
        Some(FormatEvidence::Detected(Format::Opaque | Format::UnrecognizedHeader)) => {
            Some(UnassessedReason::Opaque)
        }
        Some(FormatEvidence::Detected(Format::Malformed)) => Some(UnassessedReason::Malformed),
        Some(FormatEvidence::Detected(Format::DocumentLimit | Format::Limit)) => {
            Some(UnassessedReason::DocumentLimit)
        }
        _ => None,
    }
}

fn workload_change<'a>(
    earlier: Option<WorkloadEvidence<'a>>,
    later: Option<WorkloadEvidence<'a>>,
    compare_recipients: bool,
) -> WorkloadChange<'a> {
    let earlier_support = earlier.as_ref().map(WorkloadEvidence::support);
    let later_support = later.as_ref().map(WorkloadEvidence::support);
    let mut versions = earlier
        .iter()
        .chain(later.iter())
        .flat_map(|workload| &workload.active)
        .filter_map(|target| {
            target
                .observation
                .map(|observation| observation.sample.rule_version)
        });
    let detector_versions_differ = versions
        .next()
        .is_some_and(|first| versions.any(|version| version != first));
    let mut sops_recipients = Vec::new();
    if compare_recipients {
        for provider in Provider::ALL {
            let earlier = earlier
                .as_ref()
                .map(|evidence| evidence.recipient_support(provider));
            let later = later
                .as_ref()
                .map(|evidence| evidence.recipient_support(provider));
            sops_recipients.push(RecipientChange {
                label: provider.label(),
                outcome: support_outcome(
                    earlier.as_ref().map(|endpoint| endpoint.support),
                    later.as_ref().map(|endpoint| endpoint.support),
                    detector_versions_differ,
                ),
                earlier,
                later,
            });
        }
    }
    WorkloadChange {
        outcome: support_outcome(earlier_support, later_support, detector_versions_differ),
        detector_versions_differ,
        earlier_support,
        later_support,
        earlier,
        later,
        sops_recipients,
    }
}

fn support_outcome(
    earlier: Option<Support>,
    later: Option<Support>,
    detector_versions_differ: bool,
) -> Outcome {
    use Support::{Inconclusive, NoActiveReference, RecordedMatch};
    match (earlier, later) {
        (None, _) => Outcome::UnpairedLater,
        (_, None) => Outcome::UnpairedEarlier,
        (Some(RecordedMatch), Some(RecordedMatch)) => Outcome::RecordedAtBoth,
        (Some(Inconclusive), _) | (_, Some(Inconclusive)) => Outcome::Inconclusive,
        (Some(RecordedMatch), Some(NoActiveReference)) => Outcome::RecordedEarlierOnly,
        (Some(NoActiveReference), Some(RecordedMatch)) => Outcome::RecordedLaterOnly,
        _ if detector_versions_differ => Outcome::Inconclusive,
        (Some(RecordedMatch), _) => Outcome::RecordedEarlierOnly,
        (_, Some(RecordedMatch)) => Outcome::RecordedLaterOnly,
        _ => Outcome::NoMatchRecorded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::FormatSnapshot,
        scan_lineage::{ReferenceReceipt, MAX_REFERENCES},
        snapshot::Profile,
    };

    fn snapshot(
        at: &str,
        sample: SampleEvidence,
        workloads: impl Iterator<Item = u16>,
    ) -> Snapshot {
        let (targets, declarations): (Vec<_>, Vec<_>) = workloads
            .enumerate()
            .map(|(ordinal, workload)| {
                let position = Position {
                    ordinal: ordinal as u32,
                    profile: Profile::UnprofiledFile,
                };
                (
                    Target {
                        position,
                        observation: Some(VerifiedFormatObservation {
                            capture: 1,
                            sequence: ordinal as i64 + 1,
                            ordinal: position.ordinal,
                            sample: sample.clone(),
                        }),
                    },
                    Declaration::at_capture(workload, ordinal as u16, nanos(at).unwrap()).unwrap(),
                )
            })
            .unzip();
        Snapshot::new(
            Capture {
                sequence: 1,
                completed_at: at.into(),
                complete: true,
                profile_registry_version: 4,
                candidates: targets.len() as u32,
            },
            super::super::Query::new(FormatEvidence::Detected(Format::JsonObject), at, None)
                .unwrap(),
            targets.len() as i64,
            1,
            Some(ReferenceReceipt {
                sequence: 1,
                declarations,
            }),
            targets,
        )
        .unwrap()
    }

    #[test]
    fn paired_impact_requires_both_labels_in_one_supported_observation() {
        use crate::formats::CredentialValueKind::{Empty, Literal};
        use serde_json::json;

        let earlier_at = "2026-03-01T00:00:00Z";
        let later_at = "2026-03-02T00:00:00Z";
        let cargo = FormatEvidence::Detected(Format::CargoRegistryCredentials);
        let literal = FormatEvidence::CredentialValue(Literal);
        let sample = |at, format, kind: crate::formats::CredentialValueKind| {
            FormatSnapshot::with_credential_values(at, vec![(format, kind.into())], None)
                .unwrap()
                .sample_evidence(0)
                .unwrap()
        };
        let make = |at: &str, capture, workload, query, samples: Vec<SampleEvidence>| {
            let (targets, declarations): (Vec<_>, Vec<_>) = samples
                .into_iter()
                .enumerate()
                .map(|(ordinal, sample)| {
                    let position = Position {
                        ordinal: ordinal as u32,
                        profile: Profile::UnprofiledFile,
                    };
                    (
                        Target {
                            position,
                            observation: Some(VerifiedFormatObservation {
                                capture,
                                sequence: capture + ordinal as i64,
                                ordinal: position.ordinal,
                                sample,
                            }),
                        },
                        Declaration::at_capture(workload, ordinal as u16, nanos(at).unwrap())
                            .unwrap(),
                    )
                })
                .unzip();
            Snapshot::new(
                Capture {
                    sequence: capture,
                    completed_at: at.into(),
                    complete: true,
                    profile_registry_version: 4,
                    candidates: targets.len() as u32,
                },
                query,
                10,
                2,
                Some(ReferenceReceipt {
                    sequence: capture,
                    declarations,
                }),
                targets,
            )
            .unwrap()
        };
        let earlier = || {
            make(
                earlier_at,
                1,
                7,
                Query::with_labels(cargo, Some(literal), earlier_at, None).unwrap(),
                vec![sample(
                    earlier_at,
                    Format::CargoRegistryCredentials,
                    Literal,
                )],
            )
        };
        let later = |samples| {
            make(
                later_at,
                2,
                12,
                Query::with_labels(literal, Some(cargo), later_at, None).unwrap(),
                samples,
            )
        };
        let alignment = Alignment {
            workloads: vec![WorkloadPair {
                earlier: 7,
                later: 12,
            }],
        };
        let literal_json = sample(later_at, Format::JsonObject, Literal);
        let empty_cargo = sample(later_at, Format::CargoRegistryCredentials, Empty);
        let split = later(vec![literal_json.clone(), empty_cargo.clone()]);
        assert!(split.report().unwrap().workloads.is_empty());
        let pair = Comparison::new(earlier(), split, alignment.clone()).unwrap();
        let bytes = pair.encode().unwrap();
        assert_eq!(Comparison::decode_stored(&bytes), Some(pair));
        let pair = Comparison::decode(&bytes).unwrap();
        let report = pair.report().unwrap();
        assert_eq!(report.second_label, Some(literal.label()));
        assert_eq!(report.workloads[0].outcome, Outcome::RecordedEarlierOnly);
        assert_eq!(
            report.workloads[0].later_support,
            Some(Support::NoMatchRecorded)
        );
        let summary = Comparison::stored_summary(&RunId::parse("test").unwrap(), &bytes).unwrap();
        assert_eq!(summary.second_label.as_deref(), Some(literal.label()));
        assert_eq!(
            storage::Page::from_window(vec![summary])
                .unwrap()
                .schema_version,
            2
        );

        let mut old_json = literal_json;
        old_json.rule_version = cargo.available_since() - 1;
        let pair =
            Comparison::new(earlier(), later(vec![old_json, empty_cargo]), alignment).unwrap();
        let report = pair.report().unwrap();
        assert_eq!(report.workloads[0].outcome, Outcome::Inconclusive);
        assert_eq!(
            report.workloads[0].later.as_ref().unwrap().active[0].status,
            TargetStatus::Unassessed {
                reason: UnassessedReason::RuleVersion
            }
        );

        let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for (field, value) in [
            ("/schema_version", json!(1)),
            ("/earlier/schema_version", json!(1)),
            ("/later/query/second_label", json!(literal.label())),
            ("/later/query/second_label", json!("json-object")),
            ("/later/query/second_label", json!(null)),
        ] {
            let mut altered = saved.clone();
            *altered.pointer_mut(field).unwrap() = value;
            assert!(
                Comparison::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
                "{field}"
            );
        }
    }

    #[test]
    fn replay_request_requires_shared_cutoffs_and_distinct_resolved_captures() {
        let endpoint = |sequence, at: &str, through, references_through| {
            Snapshot::new(
                Capture {
                    sequence,
                    completed_at: at.into(),
                    complete: true,
                    profile_registry_version: 4,
                    candidates: 0,
                },
                Query::new(FormatEvidence::Detected(Format::JsonObject), at, None).unwrap(),
                through,
                references_through,
                None,
                Vec::new(),
            )
            .unwrap()
        };
        let pair = |through, references_through| {
            Comparison::new(
                endpoint(17, "2026-03-01T00:00:00Z", 5, 3),
                endpoint(11, "2026-03-02T00:00:00Z", through, references_through),
                Alignment { workloads: vec![] },
            )
            .unwrap()
        };
        let resolve = |capture: &Capture| RunId::parse(&capture.sequence.to_string());
        let request = pair(5, 3).replay_request(resolve).unwrap();
        assert_eq!(request.earlier.0.as_str(), "17");
        assert_eq!(request.later.0.as_str(), "11");
        assert_eq!(
            (request.through, request.references_through),
            (Some(5), Some(3))
        );
        assert!(request.alignment.workloads.is_empty());
        assert!(pair(6, 3).replay_request(resolve).is_none());
        assert!(pair(5, 4).replay_request(resolve).is_none());
        assert!(pair(5, 3).replay_request(|_| RunId::parse("17")).is_none());
        assert!(pair(5, 3).replay_request(|_| None).is_none());
    }

    #[test]
    fn sops_comparison_follows_each_family_at_the_aligned_workloads() {
        use crate::formats::{sops_providers::Providers, SOPS_PROVIDER_RULE_VERSION};

        let earlier_at = "2026-03-01T00:00:00Z";
        let later_at = "2026-03-02T00:00:00Z";
        let sample = |at, first, second| {
            let mut providers = Providers::default();
            providers.insert(first);
            providers.insert(second);
            FormatSnapshot::with_credential_values(
                at,
                vec![(Format::SopsDocument, Default::default())],
                None,
            )
            .unwrap()
            .with_sops_providers(vec![providers])
            .unwrap()
            .sample_evidence(0)
            .unwrap()
        };
        let earlier_sample = sample(earlier_at, Provider::Age, Provider::OpenPgp);
        let later_sample = sample(later_at, Provider::AwsKms, Provider::OpenPgp);
        let make = |at, sample, workloads: [u16; 3]| {
            let mut view = snapshot(at, sample, workloads.into_iter());
            view.query =
                Query::new(FormatEvidence::Detected(Format::SopsDocument), at, None).unwrap();
            view
        };
        let compare = |later_sample| {
            Comparison::new(
                make(earlier_at, earlier_sample.clone(), [7, 7, 8]),
                make(later_at, later_sample, [12, 12, 13]),
                Alignment {
                    workloads: vec![WorkloadPair {
                        earlier: 7,
                        later: 12,
                    }],
                },
            )
            .unwrap()
        };
        let pair = compare(later_sample.clone());
        let reopened = Comparison::decode_stored(&pair.encode().unwrap()).unwrap();
        let report = reopened.report().unwrap();
        assert_eq!(report.workloads.len(), 3);
        let matched = &report.workloads[0];
        assert_eq!(matched.outcome, Outcome::RecordedAtBoth);
        assert_eq!(matched.sops_recipients.len(), 6);
        let [age, pgp, aws, gcp, ..] = matched.sops_recipients.as_slice() else {
            panic!("missing recipient families");
        };
        assert_eq!(age.label, Provider::Age.label());
        assert_eq!(age.outcome, Outcome::RecordedEarlierOnly);
        assert_eq!(age.earlier.as_ref().unwrap().matched_occurrences, [0, 1]);
        assert_eq!(
            age.later.as_ref().unwrap().support,
            Support::NoMatchRecorded
        );
        assert_eq!(pgp.outcome, Outcome::RecordedAtBoth);
        assert_eq!(aws.label, Provider::AwsKms.label());
        assert_eq!(aws.outcome, Outcome::RecordedLaterOnly);
        assert_eq!(aws.later.as_ref().unwrap().matched_occurrences, [0, 1]);
        assert_eq!(gcp.outcome, Outcome::NoMatchRecorded);
        assert!(report.workloads[1]
            .sops_recipients
            .iter()
            .all(|family| family.outcome == Outcome::UnpairedEarlier));
        assert!(report.workloads[2]
            .sops_recipients
            .iter()
            .all(|family| family.outcome == Outcome::UnpairedLater));

        let mut previous_rule = later_sample.clone();
        previous_rule.rule_version = SOPS_PROVIDER_RULE_VERSION - 1;
        previous_rule
            .observations
            .retain(|label| *label == Format::SopsDocument.label());
        let pair = compare(previous_rule);
        let report = pair.report().unwrap();
        let per_family = &report.workloads[0].sops_recipients;
        assert!(per_family.iter().all(|family| {
            family.outcome == Outcome::Inconclusive
                && family.later.as_ref().unwrap().support == Support::Inconclusive
        }));

        let mut learned_later = later_sample;
        learned_later.observed_at = "2026-03-03T00:00:00Z".into();
        let pair = compare(learned_later);
        let report = pair.report().unwrap();
        assert!(report.workloads[0].sops_recipients.iter().all(|family| {
            let later = family.later.as_ref().unwrap();
            family.outcome == Outcome::Inconclusive && later.matched_occurrences.is_empty()
        }));
    }

    #[test]
    fn preserves_every_explicit_pair_and_qualifies_different_detector_versions() {
        let first = "2026-03-01T00:00:00Z";
        let second = "2026-03-02T00:00:00Z";
        let sample = |at, format| {
            FormatSnapshot::new(at, vec![(format, false)])
                .unwrap()
                .sample_evidence(0)
                .unwrap()
        };
        let positive = sample(first, Format::JsonObject);
        let mut negative = sample(second, Format::JsonArray);
        negative.rule_version -= 1;

        let width = MAX_REFERENCES as u16;
        let pair = Comparison::new(
            snapshot(first, positive, 1..=width),
            snapshot(second, negative, (u16::MAX - width + 1)..=u16::MAX),
            Alignment {
                workloads: (1..=width)
                    .rev()
                    .map(|earlier| WorkloadPair {
                        earlier,
                        later: u16::MAX - (earlier - 1),
                    })
                    .collect(),
            },
        )
        .unwrap();
        let reopened = Comparison::decode(&pair.encode().unwrap()).unwrap();
        assert_eq!(pair, reopened);
        let report = reopened.report().unwrap();
        assert_eq!(report.workloads.len(), MAX_REFERENCES);
        assert_eq!(
            report.workloads[0].later.as_ref().unwrap().workload,
            u16::MAX
        );
        assert_eq!(
            report
                .workloads
                .last()
                .unwrap()
                .earlier
                .as_ref()
                .unwrap()
                .workload,
            width
        );
        for change in report.workloads {
            assert_eq!(change.earlier_support, Some(Support::RecordedMatch));
            assert_eq!(change.later_support, Some(Support::NoMatchRecorded));
            assert!(change.detector_versions_differ);
            assert_eq!(change.outcome, Outcome::Inconclusive);
        }
    }
}
