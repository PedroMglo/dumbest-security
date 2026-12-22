//! Portable reconciliation of verified observations in two captures.
mod references;

use super::{
    comparison::View, credential_coverage::Status, read_label, write_label, FormatEvidence,
    SampleEvidence,
};
use crate::{
    file_objects::history::{
        compare_verified_formats, Capture, FormatComparison, Position, VerifiedFormatObservation,
    },
    graph::timestamp,
    scan_lineage::ReferenceReceipt,
    snapshot::{Profile, MAX_PROFILES},
    wire::{self, Object},
};
pub use references::{
    EffectiveReferences, ReferenceCoverage, ReferenceImpact, ReferencePage, ReferenceTimes,
    RowReferences,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeSet;

pub const PAGE_SIZE: usize = 32;
pub const MAX_EXAMINED: usize = 256;
const MAX_FORMAT_PAGE_BYTES: usize = 64 * 1024;
pub const MAX_BYTES: usize = 96 * 1024;
const SECOND_CURSOR_BASE: u32 = MAX_PROFILES as u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationStatus {
    MetadataChanged,
    MetadataEqual,
    OnlyInFirst,
    OnlyInSecond,
    UnknownInFirst,
    UnknownInSecond,
}

impl LocationStatus {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "metadata_changed" => Self::MetadataChanged,
            "metadata_equal" => Self::MetadataEqual,
            "only_in_first" => Self::OnlyInFirst,
            "only_in_second" => Self::OnlyInSecond,
            "unknown_in_first" => Self::UnknownInFirst,
            "unknown_in_second" => Self::UnknownInSecond,
            _ => return None,
        })
    }

    pub fn from_observations(
        present: [bool; 2],
        changed: Option<bool>,
        complete: [bool; 2],
    ) -> Option<Self> {
        Some(match (present, changed) {
            ([true, true], Some(true)) => Self::MetadataChanged,
            ([true, true], Some(false)) => Self::MetadataEqual,
            ([true, false], None) if complete[1] => Self::OnlyInFirst,
            ([false, true], None) if complete[0] => Self::OnlyInSecond,
            ([true, false], None) => Self::UnknownInSecond,
            ([false, true], None) => Self::UnknownInFirst,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    Changed,
    SameObservations,
    Incomparable,
    MissingObservation,
    UnpairedLocation,
    UnpairedObject,
}

impl EvidenceStatus {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "changed" => Self::Changed,
            "same_observations" => Self::SameObservations,
            "incomparable" => Self::Incomparable,
            "missing_observation" => Self::MissingObservation,
            "unpaired_location" => Self::UnpairedLocation,
            "unpaired_object" => Self::UnpairedObject,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectEvidence {
    MatchedAtSameLocation,
    MatchedAtDifferentLocation,
    NoMatchingTag,
    AmbiguousTag,
    Untracked,
}

impl ObjectEvidence {
    fn matched(self) -> bool {
        matches!(
            self,
            Self::MatchedAtSameLocation | Self::MatchedAtDifferentLocation
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectCoverage {
    pub first_tagged: u32,
    pub second_tagged: u32,
    pub moved_only: bool,
}

impl ObjectCoverage {
    fn covers(self, page: &Page) -> bool {
        let mut tagged = [0; 2];
        let mut untracked = [0; 2];
        for entry in &page.items {
            let counts = if entry.object_evidence == Some(ObjectEvidence::Untracked) {
                &mut untracked
            } else {
                &mut tagged
            };
            counts[0] += u32::from(entry.first.is_some());
            counts[1] += u32::from(entry.second.is_some());
        }
        tagged[0] <= self.first_tagged
            && tagged[1] <= self.second_tagged
            && untracked[0] <= page.first.candidates - self.first_tagged
            && untracked[1] <= page.second.candidates - self.second_tagged
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub profile: Option<Profile>,
    pub status: Option<LocationStatus>,
    pub evidence: Option<EvidenceStatus>,
    #[serde(
        default,
        deserialize_with = "read_credential_filter",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential: Option<CredentialFilter>,
}

impl Filter {
    pub fn supports_pairing(self, by_object: bool) -> bool {
        if self
            .credential
            .is_some_and(|filter| !filter.label.is_credential_observation())
        {
            return false;
        }
        if by_object {
            self.evidence != Some(EvidenceStatus::UnpairedLocation)
                && self.status.is_none_or(|status| {
                    matches!(
                        status,
                        LocationStatus::MetadataEqual | LocationStatus::MetadataChanged
                    )
                })
        } else {
            self.evidence != Some(EvidenceStatus::UnpairedObject)
        }
    }

    pub fn includes_evidence(self, entry: &Entry) -> bool {
        self.evidence
            .is_none_or(|status| status == entry.evidence_status())
            && self.credential.is_none_or(|filter| {
                filter.transition.is_none_or(|transition| {
                    entry
                        .credential_review(filter.label)
                        .is_some_and(|review| review.transition == transition)
                })
            })
    }

    pub fn includes_location(
        self,
        positions: [Option<Position>; 2],
        status: Option<LocationStatus>,
    ) -> bool {
        self.status.is_none_or(|selected| Some(selected) == status)
            && self.profile.is_none_or(|profile| {
                positions
                    .into_iter()
                    .flatten()
                    .any(|position| position.profile == profile)
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialTransition {
    ObservedOnlyInFirst,
    ObservedOnlyInSecond,
    ObservedInBoth,
    NoMatchInEither,
    Incomparable,
}

impl CredentialTransition {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "observed_only_in_first" => Self::ObservedOnlyInFirst,
            "observed_only_in_second" => Self::ObservedOnlyInSecond,
            "observed_in_both" => Self::ObservedInBoth,
            "no_match_in_either" => Self::NoMatchInEither,
            "incomparable" => Self::Incomparable,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialFilter {
    #[serde(deserialize_with = "read_label", serialize_with = "write_label")]
    label: FormatEvidence,
    #[serde(
        default,
        deserialize_with = "super::decode_present",
        skip_serializing_if = "Option::is_none"
    )]
    transition: Option<CredentialTransition>,
}

impl CredentialFilter {
    pub fn new(label: FormatEvidence, transition: Option<CredentialTransition>) -> Option<Self> {
        label
            .is_credential_observation()
            .then_some(Self { label, transition })
    }

    pub fn label(self) -> FormatEvidence {
        self.label
    }
}

fn read_credential_filter<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<CredentialFilter>, D::Error> {
    let filter: CredentialFilter = wire::record(d)?;
    CredentialFilter::new(filter.label, filter.transition)
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("expected a credential rule"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionLimit {
    UnpairedOccurrence,
    MissingObservation,
    DifferentRuleVersions,
    ObservationOrder,
    UnassessedSample,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CredentialReview {
    pub first: Option<Status>,
    pub second: Option<Status>,
    pub transition: CredentialTransition,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitation: Option<TransitionLimit>,
}

pub(crate) fn classify_paired(
    comparison: Option<&FormatComparison>,
    observed: bool,
) -> EvidenceStatus {
    if !observed {
        return EvidenceStatus::MissingObservation;
    }
    let changed = match comparison {
        Some(FormatComparison::Headers(headers)) => headers.label_changed,
        Some(pair @ FormatComparison::Observations(_)) => match pair.view() {
            Some(View::Comparable(changes)) => Some(
                !changes.observed_earlier_only.is_empty()
                    || !changes.observed_later_only.is_empty(),
            ),
            _ => None,
        },
        _ => None,
    };
    match changed {
        Some(true) => EvidenceStatus::Changed,
        Some(false) => EvidenceStatus::SameObservations,
        None => EvidenceStatus::Incomparable,
    }
}

fn optional<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Ok(Option::<Object<T>>::deserialize(d)?.map(|Object(record)| record))
}

fn object_coverage<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ObjectCoverage>, D::Error> {
    wire::record(d).map(Some)
}

fn reference_page<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ReferencePage>, D::Error> {
    wire::record(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    #[serde(deserialize_with = "wire::record")]
    pub position: Position,
    #[serde(deserialize_with = "optional")]
    pub observation: Option<VerifiedFormatObservation>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(deserialize_with = "optional")]
    pub first: Option<Endpoint>,
    #[serde(deserialize_with = "optional")]
    pub second: Option<Endpoint>,
    pub status: Option<LocationStatus>,
    #[serde(
        default,
        deserialize_with = "super::decode_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub object_evidence: Option<ObjectEvidence>,
}

impl Entry {
    /// Assess each archived sample for one rule before evaluating any change.
    pub fn credential_review(&self, label: FormatEvidence) -> Option<CredentialReview> {
        let [first, second] = [&self.first, &self.second];
        let samples = [first, second].map(|endpoint| {
            endpoint
                .as_ref()
                .and_then(|endpoint| endpoint.observation.as_ref())
                .map(|observation| &observation.sample)
        });
        CredentialReview::for_samples(label, samples, first.is_some() && second.is_some())
    }
}

impl CredentialReview {
    pub(crate) fn for_samples(
        label: FormatEvidence,
        [earlier, later]: [Option<&SampleEvidence>; 2],
        paired: bool,
    ) -> Option<Self> {
        if !label.is_credential_observation() {
            return None;
        }
        let assessment = [earlier, later]
            .map(|sample| sample.and_then(|sample| sample.credential_status(label)));
        let limitation = match (earlier, later) {
            _ if !paired => Some(TransitionLimit::UnpairedOccurrence),
            (Some(earlier), Some(later)) => {
                if earlier.rule_version != later.rule_version {
                    Some(TransitionLimit::DifferentRuleVersions)
                } else if timestamp(&earlier.observed_at).ok()?
                    >= timestamp(&later.observed_at).ok()?
                {
                    Some(TransitionLimit::ObservationOrder)
                } else {
                    None
                }
            }
            _ => Some(TransitionLimit::MissingObservation),
        };
        let transition = match (limitation, assessment) {
            (None, [Some(Status::Observed), Some(Status::Observed)]) => {
                CredentialTransition::ObservedInBoth
            }
            (None, [Some(Status::Observed), Some(Status::NoMatch)]) => {
                CredentialTransition::ObservedOnlyInFirst
            }
            (None, [Some(Status::NoMatch), Some(Status::Observed)]) => {
                CredentialTransition::ObservedOnlyInSecond
            }
            (None, [Some(Status::NoMatch), Some(Status::NoMatch)]) => {
                CredentialTransition::NoMatchInEither
            }
            _ => CredentialTransition::Incomparable,
        };
        let limitation = limitation.or((transition == CredentialTransition::Incomparable)
            .then_some(TransitionLimit::UnassessedSample));
        Some(CredentialReview {
            first: assessment[0],
            second: assessment[1],
            transition,
            limitation,
        })
    }
}

impl Entry {
    fn comparison(&self) -> Option<FormatComparison> {
        Some(compare_verified_formats(
            self.first.as_ref()?.observation.as_ref(),
            self.second.as_ref()?.observation.as_ref(),
        ))
    }

    fn classify(&self, comparison: Option<&FormatComparison>) -> EvidenceStatus {
        let [Some(first), Some(second)] = [&self.first, &self.second] else {
            return if self.object_evidence.is_some() {
                EvidenceStatus::UnpairedObject
            } else {
                EvidenceStatus::UnpairedLocation
            };
        };
        classify_paired(
            comparison,
            first.observation.is_some() && second.observation.is_some(),
        )
    }

    pub fn evidence_status(&self) -> EvidenceStatus {
        self.review().0
    }

    pub fn review(&self) -> (EvidenceStatus, Option<FormatComparison>) {
        let comparison = self.comparison();
        (self.classify(comparison.as_ref()), comparison)
    }

    pub fn comparison_view<'a>(&self, comparison: &'a FormatComparison) -> Option<View<'a>> {
        comparison.view_paired_by(if self.object_evidence.is_some() {
            "unique_file_object_tag"
        } else {
            "same_recorded_location"
        })
    }

    fn cursor(&self) -> Option<u32> {
        self.first
            .as_ref()
            .map(|end| end.position.ordinal)
            .or_else(|| {
                self.second
                    .as_ref()
                    .map(|end| SECOND_CURSOR_BASE + end.position.ordinal)
            })
    }

    fn valid_pairing(&self, page: &Page, positions: [Option<Position>; 2]) -> bool {
        let present = positions.map(|position| position.is_some());
        let complete = [page.first.complete, page.second.complete];
        let matched = present == [true, true];
        let metadata_status = matched.then(|| {
            if self.status == Some(LocationStatus::MetadataChanged) {
                LocationStatus::MetadataChanged
            } else {
                LocationStatus::MetadataEqual
            }
        });
        match (page.object_coverage, self.object_evidence) {
            (None, None) => {
                self.status.is_some()
                    && self.status
                        == LocationStatus::from_observations(
                            present,
                            metadata_status.map(|status| status == LocationStatus::MetadataChanged),
                            complete,
                        )
            }
            (Some(coverage), Some(evidence)) => {
                if evidence.matched() != matched
                    || present == [false, false]
                    || self.status != metadata_status
                    || (coverage.moved_only
                        && evidence != ObjectEvidence::MatchedAtDifferentLocation)
                {
                    return false;
                }
                if matched {
                    return coverage.first_tagged > 0 && coverage.second_tagged > 0;
                }
                match evidence {
                    ObjectEvidence::Untracked => [&self.first, &self.second]
                        .into_iter()
                        .flatten()
                        .all(|endpoint| endpoint.observation.is_none()),
                    ObjectEvidence::NoMatchingTag => true,
                    ObjectEvidence::AmbiguousTag => {
                        coverage.first_tagged > 1 || coverage.second_tagged > 1
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn valid(
        &self,
        page: &Page,
        sequences: &mut BTreeSet<i64>,
        ordinals: &mut [BTreeSet<u32>; 2],
    ) -> bool {
        let endpoints = [&self.first, &self.second];
        let positions = endpoints.map(|end| end.as_ref().map(|end| end.position));
        self.valid_pairing(page, positions)
            && (self.status != Some(LocationStatus::MetadataEqual)
                || positions[0].map(|p| p.profile) == positions[1].map(|p| p.profile))
            && page.window.filter.includes_location(positions, self.status)
            && page.window.filter.includes_evidence(self)
            && endpoints
                .into_iter()
                .zip([&page.first, &page.second].into_iter().zip(ordinals))
                .all(|(end, (capture, seen))| {
                    end.as_ref().is_none_or(|end| {
                        end.position.ordinal < capture.candidates
                            && seen.insert(end.position.ordinal)
                            && end
                                .position
                                .profile
                                .available_in(capture.profile_registry_version)
                            && end.observation.as_ref().is_none_or(|observation| {
                                observation.valid_at(capture, end.position, page.window.through)
                                    && sequences.insert(observation.sequence)
                            })
                    })
                })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub through: i64,
    pub after: Option<u32>,
    pub next_after: Option<u32>,
    pub examined: usize,
    #[serde(deserialize_with = "wire::record")]
    pub filter: Filter,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    pub first: Capture,
    #[serde(deserialize_with = "wire::record")]
    pub second: Capture,
    #[serde(
        default,
        deserialize_with = "object_coverage",
        skip_serializing_if = "Option::is_none"
    )]
    pub object_coverage: Option<ObjectCoverage>,
    #[serde(deserialize_with = "wire::record")]
    pub window: Window,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<Entry>,
    #[serde(
        default,
        deserialize_with = "reference_page",
        skip_serializing_if = "Option::is_none"
    )]
    references: Option<ReferencePage>,
}

#[derive(Serialize)]
pub struct PageView<'a> {
    first: &'a Capture,
    second: &'a Capture,
    #[serde(skip_serializing_if = "Option::is_none")]
    object_coverage: Option<ObjectCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_coverage: Option<ReferenceCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_times: Option<ReferenceTimes>,
    window: Window,
    items: Vec<EntryView<'a>>,
}

#[derive(Serialize)]
struct EntryView<'a> {
    #[serde(flatten)]
    entry: &'a Entry,
    evidence_status: EvidenceStatus,
    comparison: Option<EntryComparison<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_review: Option<CredentialReview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workload_references: Option<RowReferences<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workload_impact: Option<ReferenceImpact<'a>>,
}

struct EntryComparison<'a> {
    entry: &'a Entry,
    comparison: FormatComparison,
}

impl Serialize for EntryComparison<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.entry.comparison_view(&self.comparison) {
            Some(view) => view.serialize(serializer),
            None => self.comparison.serialize(serializer),
        }
    }
}

impl Page {
    pub fn new(first: Capture, second: Capture, window: Window, items: Vec<Entry>) -> Option<Self> {
        Self::with_object_coverage(first, second, window, items, None)
    }

    pub fn with_object_coverage(
        first: Capture,
        second: Capture,
        window: Window,
        items: Vec<Entry>,
        object_coverage: Option<ObjectCoverage>,
    ) -> Option<Self> {
        let page = Self {
            schema_version: schema_for(window.filter, object_coverage),
            first,
            second,
            object_coverage,
            window,
            items,
            references: None,
        };
        page.checked()
    }

    pub fn with_workload_references(
        mut self,
        through: i64,
        receipts: [Option<ReferenceReceipt>; 2],
    ) -> Option<Self> {
        self.references = Some(ReferencePage::from_receipts(through, &self.items, receipts));
        self.schema_version = 4;
        self.checked()
    }

    pub fn workload_references(&self) -> Option<&ReferencePage> {
        self.references.as_ref()
    }

    fn max_bytes(&self) -> usize {
        if self.references.is_some() {
            MAX_BYTES
        } else {
            MAX_FORMAT_PAGE_BYTES
        }
    }

    fn checked(self) -> Option<Self> {
        (self.valid() && serde_json::to_vec(&self).ok()?.len() <= self.max_bytes()).then_some(self)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(page): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (bytes.len() <= page.max_bytes() && page.valid()).then_some(page)
    }

    pub fn view(&self) -> PageView<'_> {
        self.view_with_times(None)
    }

    pub fn reference_times(
        &self,
        first: &str,
        second: &str,
        known_at: Option<&str>,
    ) -> Option<ReferenceTimes> {
        self.workload_references()?;
        ReferenceTimes::for_captures([&self.first, &self.second], [first, second], known_at)
    }

    pub fn view_at_reference_times(&self, times: ReferenceTimes) -> Option<PageView<'_>> {
        self.workload_references()?;
        times
            .valid_for(&self.first, &self.second)
            .then(|| self.view_with_times(Some(times)))
    }

    fn view_with_times(&self, reference_times: Option<ReferenceTimes>) -> PageView<'_> {
        let references = self.workload_references();
        PageView {
            first: &self.first,
            second: &self.second,
            object_coverage: self.object_coverage,
            reference_coverage: references.map(ReferencePage::coverage),
            reference_times,
            window: self.window,
            items: self
                .items
                .iter()
                .map(|entry| {
                    let (evidence_status, comparison) = entry.review();
                    EntryView {
                        entry,
                        evidence_status,
                        comparison: comparison
                            .map(|comparison| EntryComparison { entry, comparison }),
                        credential_review: self
                            .window
                            .filter
                            .credential
                            .and_then(|filter| entry.credential_review(filter.label)),
                        workload_references: self
                            .workload_references()
                            .filter(|_| reference_times.is_none())
                            .map(|references| references.for_entry(entry)),
                        workload_impact: references
                            .zip(reference_times)
                            .map(|(references, times)| references.impact_for_entry(entry, times)),
                    }
                })
                .collect(),
        }
    }

    fn valid_cursor(&self, cursor: u32) -> bool {
        if cursor < SECOND_CURSOR_BASE {
            cursor < self.first.candidates
        } else {
            cursor - SECOND_CURSOR_BASE < self.second.candidates
        }
    }

    fn valid(&self) -> bool {
        let window = self.window;
        let pairing_valid = match self.object_coverage {
            None => window.filter.supports_pairing(false),
            Some(coverage) => {
                coverage.first_tagged <= self.first.candidates
                    && coverage.second_tagged <= self.second.candidates
                    && coverage.covers(self)
                    && timestamp(&self.first.completed_at).ok()
                        < timestamp(&self.second.completed_at).ok()
                    && window.filter.supports_pairing(true)
            }
        };
        let expected_schema = if self.references.is_some() {
            4
        } else {
            schema_for(window.filter, self.object_coverage)
        };
        if self.schema_version != expected_schema
            || !pairing_valid
            || !self.first.valid()
            || !self.second.valid()
            || self.first.sequence >= self.second.sequence
            || self.first.profile_registry_version != self.second.profile_registry_version
            || window.through < 0
            || window.examined > MAX_EXAMINED
            || self.items.len() > PAGE_SIZE
            || self.items.len() > window.examined
            || window.after.is_some_and(|after| !self.valid_cursor(after))
            || window.next_after.is_some_and(|next| {
                !self.valid_cursor(next)
                    || window.after.is_some_and(|after| next <= after)
                    || (window.examined < MAX_EXAMINED && self.items.len() < PAGE_SIZE)
            })
        {
            return false;
        }
        let mut previous = window.after;
        let mut sequences = BTreeSet::new();
        let mut ordinals = [BTreeSet::new(), BTreeSet::new()];
        let items_valid = self.items.iter().all(|entry| {
            if !entry.valid(self, &mut sequences, &mut ordinals) {
                return false;
            }
            let Some(cursor) = entry.cursor() else {
                return false;
            };
            if previous.is_some_and(|after| cursor <= after)
                || window.next_after.is_some_and(|next| cursor > next)
            {
                return false;
            }
            previous = Some(cursor);
            true
        });
        items_valid
            && self
                .references
                .as_ref()
                .is_none_or(|references| references.valid(&self.first, &self.second, &ordinals))
    }
}

fn schema_for(filter: Filter, object_coverage: Option<ObjectCoverage>) -> u8 {
    match (filter.credential, object_coverage) {
        (Some(_), _) => 3,
        (None, Some(_)) => 2,
        (None, None) => 1,
    }
}
