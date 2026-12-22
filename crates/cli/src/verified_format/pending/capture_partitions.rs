//! Replay a bound plan using the ordinary confined, resumable capture path.
pub mod location_comparison;

use super::{
    capture, catalog_location, coverage, locate, prepare_selection, receive, OfflineGuard,
    Registry, Reply, SqliteGraphCatalog, DOMAIN,
};
use ds_discovery::partitions::{
    Plan, MAX_PLAN_BYTES, MAX_PLAN_PARTITIONS, MAX_PLAN_STREAM_BYTES, MAX_PLAN_STREAM_PAGES,
    MAX_PLAN_STREAM_PARTITIONS,
};
use ds_domain::{
    coverage::{
        partition_review::{self, readiness_summary::ProfileReadiness, ReadinessClass},
        PlanPage, Summary,
    },
    file_objects::VersionTracking,
    formats::{
        occurrence_review::{
            capture_coverage::{ReadCoverage, Snapshot},
            partition_credential_survey,
            partition_read_gaps::{self, Cutoffs, Partition},
            transfer::ReviewRequest,
            Coverage, Filter, ReadGap,
        },
        FormatEvidence,
    },
    snapshot::{Profile, MAX_PROFILES},
    RunId, SkipReason,
};
use ds_storage::graph::{
    identities::WorkloadReferences,
    partition_capture::{PartitionBinding, TrackedPartition, MAX_PREFIX},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{self, BufRead, BufReader, IsTerminal, Read, Write},
    ops::Range,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub const WORKER: &str = "__bind-partition-capture";
pub const METADATA_RESUME_WORKER: &str = "__probe-metadata-partitions";
const MAX_METADATA_RESUME_BYTES: usize = 96 * MAX_PLAN_PARTITIONS;
// Ten decimal digits for a registry number, one separator and the output newline.
const BOUND_PLAN_OVERHEAD: usize = 12;
// A scope conflict, a missing partition, or its saved completeness and count.
type MetadataResume = Result<Option<(bool, u64)>, ()>;
type SavedMetadata = Result<Option<Summary>, ()>;

struct ImpactSelection {
    page: Option<usize>,
    query_args: Vec<OsString>,
}

struct EvidenceSelection {
    request: ReviewRequest,
    partition: Option<usize>,
    locate: Option<bool>,
    snapshot_page: Option<usize>,
}

enum EvidenceFilter {
    Labels,
    ReadGaps,
    CredentialSurvey,
}

impl EvidenceSelection {
    fn parse(
        args: impl Iterator<Item = OsString>,
        position: Option<usize>,
        query: EvidenceFilter,
        locate: bool,
        snapshot_page: Option<usize>,
    ) -> Option<Self> {
        let mut args = args.peekable();
        let filter = match query {
            EvidenceFilter::Labels => {
                let first = FormatEvidence::from_label(args.next()?.to_str()?)?;
                match super::super::second_evidence_label(&mut args)? {
                    Some(second) => Filter::EvidencePair { first, second },
                    None => Filter::Evidence { label: first },
                }
            }
            EvidenceFilter::ReadGaps => Filter::ReadGap {
                gap: ReadGap::parse(args.next()?.to_str()?)?,
            },
            EvidenceFilter::CredentialSurvey => Filter::All,
        };
        let mut request = ReviewRequest {
            filter,
            assess_all: matches!(query, EvidenceFilter::CredentialSurvey),
            ..Default::default()
        };
        let mut include_location_only = false;
        while let Some(flag) = args.next() {
            match flag.to_str()? {
                "--include-location-only" if locate && !include_location_only => {
                    include_location_only = true;
                }
                "--through" if request.through.is_none() => {
                    request.through = Some(args.next()?.to_str()?.parse().ok()?)
                }
                "--profile" if request.filter.profile().is_none() => {
                    request.filter = request
                        .filter
                        .with_profile(Profile::parse(args.next()?.to_str()?)?);
                }
                "--count-matches" if !locate && position.is_some() && !request.count_matches => {
                    request.count_matches = true;
                }
                "--after" if position.is_some() && request.after.is_none() => {
                    request.after = Some(args.next()?.to_str()?.parse().ok()?)
                }
                "--with-references"
                    if !locate && position.is_some() && !request.with_references =>
                {
                    request.with_references = true;
                }
                "--references-through"
                    if !locate && position.is_some() && !request.with_references =>
                {
                    request.with_references = true;
                    request.references_through = Some(args.next()?.to_str()?.parse().ok()?);
                }
                _ => return None,
            }
        }
        request.valid().then_some(Self {
            request,
            partition: position,
            locate: locate.then_some(include_location_only),
            snapshot_page,
        })
    }
}

struct Selection {
    dir: PathBuf,
    keys: PathBuf,
    domain: String,
    prefix: RunId,
    registry: Registry,
    requested_registry: Option<Registry>,
    headers: bool,
    metadata_only: bool,
    until: Option<usize>,
    plan_stream: bool,
    from_page: Option<usize>,
    until_page: Option<usize>,
    from_partition: Option<usize>,
    until_partition: Option<usize>,
    plan_source: PlanSource,
    review: bool,
    metadata_details: bool,
    metadata_page: Option<usize>,
    readiness: bool,
    readiness_summary: bool,
    all_profiles: bool,
    occurrences: Option<OccurrenceSelection>,
    scans_through: Option<i64>,
    review_through: Option<i64>,
    observe_pending: bool,
    execution_time: Option<Duration>,
    profile: Option<Profile>,
    impact: Option<ImpactSelection>,
    evidence: Option<EvidenceSelection>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlanSource {
    Pipe,
    ArchiveOnCapture,
    Archived,
}

struct OccurrenceSelection {
    partition: usize,
    class: Option<ReadinessClass>,
    after: Option<u32>,
    location: Option<OccurrenceLocationOptions>,
}

struct OccurrenceLocationOptions {
    include_location_only: bool,
    max_entries: Option<u64>,
}

enum ExecutionBudget {
    Metadata(Duration),
    Observation(Duration),
}

struct CaptureWindow {
    pages: Range<usize>,
    positions: Range<usize>,
}

struct PlanEncoding {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for PlanEncoding {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.bytes
            .try_reserve(bytes.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Selection {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let (dir, keys, domain) = catalog_location(&mut args)?;
        let prefix = RunId::parse(args.next()?.to_str()?)?;
        if prefix.as_str().len() > MAX_PREFIX {
            return None;
        }
        let (mut registry, mut headers, mut until) = (None, false, None);
        let (mut plan_stream, mut from_page, mut until_page) = (false, None, None);
        let (mut from_partition, mut until_partition) = (None, None);
        let mut plan_source = PlanSource::Pipe;
        let mut metadata_only = false;
        let mut review = false;
        let mut metadata_details = false;
        let mut metadata_page = None;
        let mut readiness = false;
        let mut readiness_summary = false;
        let mut all_profiles = false;
        let (mut occurrence_partition, mut readiness_class, mut after_ordinal) = (None, None, None);
        let (mut locate, mut include_location_only, mut location_max_entries) =
            (false, false, None);
        let (mut scans_through, mut review_through) = (None, None);
        let mut observe_pending = false;
        let mut budget = None;
        let mut profile = None;
        let mut impact = None;
        let mut evidence = None;
        while let Some(flag) = args.next() {
            match flag.to_str()? {
                "--profile-registry" if registry.is_none() => {
                    registry = Some(crate::parse_profile_registry(&args.next()?)?);
                }
                "--with-headers" if !headers && !metadata_only => headers = true,
                "--metadata-only" if !metadata_only && !headers => metadata_only = true,
                "--plan-stream" if !plan_stream => plan_stream = true,
                "--archive-plan" if plan_source == PlanSource::Pipe => {
                    plan_source = PlanSource::ArchiveOnCapture;
                }
                "--archived-plan" if plan_source == PlanSource::Pipe => {
                    plan_source = PlanSource::Archived;
                }
                "--review" if !review => review = true,
                "--metadata-details" if !metadata_details => metadata_details = true,
                "--readiness" if !readiness => readiness = true,
                "--readiness-summary" if !readiness_summary => readiness_summary = true,
                "--all-profiles" if !all_profiles => all_profiles = true,
                "--locate" if !locate => locate = true,
                "--include-location-only" if !include_location_only => include_location_only = true,
                "--max-entries" if location_max_entries.is_none() => {
                    location_max_entries = Some(args.next()?.to_str()?.parse().ok()?);
                }
                "--occurrences" if occurrence_partition.is_none() => {
                    let partition = args.next()?.to_str()?.parse().ok()?;
                    if !(1..=MAX_PLAN_STREAM_PARTITIONS).contains(&partition) {
                        return None;
                    }
                    occurrence_partition = Some(partition);
                }
                "--readiness-class" if readiness_class.is_none() => {
                    readiness_class = Some(ReadinessClass::parse(args.next()?.to_str()?)?);
                }
                "--after" if after_ordinal.is_none() => {
                    let ordinal: u32 = args.next()?.to_str()?.parse().ok()?;
                    if ordinal as usize >= MAX_PROFILES {
                        return None;
                    }
                    after_ordinal = Some(ordinal);
                }
                "--metadata-page" if metadata_page.is_none() => {
                    let page = args.next()?.to_str()?.parse().ok()?;
                    if !(1..=MAX_PLAN_STREAM_PAGES).contains(&page) {
                        return None;
                    }
                    metadata_page = Some(page);
                }
                "--scans-through" if scans_through.is_none() => {
                    scans_through = Some(args.next()?.to_str()?.parse().ok()?);
                }
                "--through" if review_through.is_none() => {
                    review_through = Some(args.next()?.to_str()?.parse().ok()?);
                }
                "--observe-pending" if !observe_pending => observe_pending = true,
                mode @ ("--metadata-max-seconds" | "--observe-max-seconds") if budget.is_none() => {
                    let seconds = args.next()?.to_str()?.parse().ok()?;
                    if !(1..=3600).contains(&seconds) {
                        return None;
                    }
                    let duration = Duration::from_secs(seconds);
                    budget = Some(if mode == "--metadata-max-seconds" {
                        ExecutionBudget::Metadata(duration)
                    } else {
                        ExecutionBudget::Observation(duration)
                    });
                }
                "--profile" if profile.is_none() => {
                    profile = Some(Profile::parse(args.next()?.to_str()?)?);
                }
                mode @ ("--evidence-all"
                | "--evidence-partition"
                | "--locate-evidence-partition"
                | "--locate-read-gap-partition"
                | "--credential-survey-all"
                | "--credential-survey-page"
                | "--read-gap-all"
                | "--read-gap-partition"
                | "--read-gap-snapshot") => {
                    let mut snapshot_page = None;
                    let position =
                        if matches!(mode, "--read-gap-snapshot" | "--credential-survey-page") {
                            let number = args.next()?.to_str()?.parse().ok()?;
                            if !(1..=MAX_PLAN_STREAM_PAGES).contains(&number) {
                                return None;
                            }
                            snapshot_page = Some(number);
                            None
                        } else if matches!(
                            mode,
                            "--evidence-all" | "--read-gap-all" | "--credential-survey-all"
                        ) {
                            None
                        } else {
                            let number = args.next()?.to_str()?.parse().ok()?;
                            if !(1..=MAX_PLAN_STREAM_PARTITIONS).contains(&number) {
                                return None;
                            }
                            Some(number)
                        };
                    if !matches!(mode, "--credential-survey-all" | "--credential-survey-page")
                        && args.next()? != "--"
                    {
                        return None;
                    }
                    let query = match mode {
                        "--read-gap-all"
                        | "--read-gap-partition"
                        | "--read-gap-snapshot"
                        | "--locate-read-gap-partition" => EvidenceFilter::ReadGaps,
                        "--credential-survey-all" | "--credential-survey-page" => {
                            EvidenceFilter::CredentialSurvey
                        }
                        _ => EvidenceFilter::Labels,
                    };
                    let locate = matches!(
                        mode,
                        "--locate-evidence-partition" | "--locate-read-gap-partition"
                    );
                    evidence = Some(EvidenceSelection::parse(
                        args,
                        position,
                        query,
                        locate,
                        snapshot_page,
                    )?);
                    break;
                }
                mode @ ("--impact-page" | "--impact-all") => {
                    let page = if mode == "--impact-page" {
                        let number = args.next()?.to_str()?.parse().ok()?;
                        if !(1..=MAX_PLAN_STREAM_PAGES).contains(&number) {
                            return None;
                        }
                        Some(number)
                    } else {
                        None
                    };
                    if args.next()? != "--" {
                        return None;
                    }
                    let query_args: Vec<_> = args.collect();
                    if query_args.is_empty() || query_args.iter().any(|arg| arg == "--scan") {
                        return None;
                    }
                    impact = Some(ImpactSelection { page, query_args });
                    break;
                }
                "--until-page" if until_page.is_none() => {
                    let count = args.next()?.to_str()?.parse().ok()?;
                    if !(1..=MAX_PLAN_STREAM_PAGES).contains(&count) {
                        return None;
                    }
                    until_page = Some(count);
                }
                "--from-page" if from_page.is_none() => {
                    let start = args.next()?.to_str()?.parse().ok()?;
                    if !(1..=MAX_PLAN_STREAM_PAGES).contains(&start) {
                        return None;
                    }
                    from_page = Some(start);
                }
                "--from-partition" if from_partition.is_none() => {
                    let start = args.next()?.to_str()?.parse().ok()?;
                    if !(1..=MAX_PLAN_STREAM_PARTITIONS).contains(&start) {
                        return None;
                    }
                    from_partition = Some(start);
                }
                "--until-partition" if until_partition.is_none() => {
                    let end = args.next()?.to_str()?.parse().ok()?;
                    if !(1..=MAX_PLAN_STREAM_PARTITIONS).contains(&end) {
                        return None;
                    }
                    until_partition = Some(end);
                }
                "--until" if until.is_none() => {
                    let count = args.next()?.to_str()?.parse().ok()?;
                    if !(1..=MAX_PLAN_PARTITIONS).contains(&count) {
                        return None;
                    }
                    until = Some(count);
                }
                _ => return None,
            }
        }
        let page_limits = from_page.is_some() || until_page.is_some();
        let partition_limits = from_partition.is_some() || until_partition.is_some();
        let execution_limits = until.is_some() || page_limits || partition_limits;
        let requested_registry = registry;
        let registry = registry.unwrap_or_default();
        let execution_time = match budget {
            None => None,
            Some(ExecutionBudget::Metadata(time))
                if metadata_only && !review && impact.is_none() && evidence.is_none() =>
            {
                Some(time)
            }
            Some(ExecutionBudget::Observation(time)) if observe_pending => Some(time),
            Some(_) => return None,
        };
        if (domain != DOMAIN
            && (!metadata_only
                || impact.is_some()
                || evidence.is_some()
                || review_through.is_some()))
            || (plan_stream && until.is_some())
            || (!plan_stream && page_limits)
            || (partition_limits && (!metadata_only || page_limits || until.is_some()))
            || (plan_source != PlanSource::Pipe && !metadata_only)
            || (plan_source == PlanSource::ArchiveOnCapture
                && (review || impact.is_some() || evidence.is_some()))
            || (review && execution_limits)
            || (metadata_details && (!review || !metadata_only))
            || metadata_page.is_some_and(|page| {
                !review
                    || !metadata_only
                    || metadata_details
                    || review_through.is_some()
                    || (!plan_stream && page != 1)
            })
            || (review_through.is_some() && !review)
            || (scans_through.is_some() && !(review || evidence.is_some() || impact.is_some()))
            || scans_through.is_some_and(|through| through < 0)
            || review_through.is_some_and(|through| through < 0)
            || (observe_pending && (review || metadata_only))
            || (readiness && metadata_page.is_none())
            || (readiness_summary
                && (!review
                    || !metadata_only
                    || metadata_details
                    || metadata_page.is_some()
                    || review_through.is_some()))
            || (all_profiles && (!readiness_summary || profile.is_some()))
            || (occurrence_partition.is_some() && !readiness)
            || ((readiness_class.is_some() || after_ordinal.is_some())
                && occurrence_partition.is_none())
            || (after_ordinal.is_some() && scans_through.is_none())
            || (locate && occurrence_partition.is_none())
            || ((include_location_only || location_max_entries.is_some()) && !locate)
            || profile.is_some_and(|profile| {
                !(observe_pending || readiness || readiness_summary)
                    || !profile.available_in(registry.version())
            })
            || (evidence.is_some() && (review || observe_pending || execution_limits))
            || evidence.as_ref().is_some_and(|evidence| {
                evidence
                    .snapshot_page
                    .is_some_and(|page| !plan_stream && page != 1)
                    || (evidence.locate.is_some()
                        && evidence.request.after.is_some()
                        && (scans_through.is_none() || evidence.request.through.is_none()))
                    || (evidence.request.assess_all
                        && evidence
                            .request
                            .filter
                            .profile()
                            .is_some_and(|profile| !profile.available_in(registry.version())))
            })
            || impact.as_ref().is_some_and(|impact| {
                review
                    || observe_pending
                    || execution_limits
                    || (!plan_stream && impact.page.is_some_and(|page| page != 1))
            })
        {
            return None;
        }
        Some(Self {
            dir,
            keys,
            domain,
            prefix,
            registry,
            requested_registry,
            headers,
            metadata_only,
            until,
            plan_stream,
            from_page,
            until_page,
            from_partition,
            until_partition,
            plan_source,
            review,
            metadata_details,
            metadata_page,
            readiness,
            readiness_summary,
            all_profiles,
            occurrences: occurrence_partition.map(|partition| OccurrenceSelection {
                partition,
                class: readiness_class,
                after: after_ordinal,
                location: locate.then_some(OccurrenceLocationOptions {
                    include_location_only,
                    max_entries: location_max_entries,
                }),
            }),
            scans_through,
            review_through,
            observe_pending,
            execution_time,
            profile,
            impact,
            evidence,
        })
    }

    fn existing_binding_only(&self) -> bool {
        self.plan_source == PlanSource::Archived
            || self.review
            || self.observe_pending
            || self.impact.is_some()
            || self.evidence.is_some()
    }

    fn use_bound_registry(&mut self, registry: Registry) -> Option<()> {
        let version = registry.version();
        if self
            .requested_registry
            .is_some_and(|requested| requested != registry)
            || self
                .profile
                .is_some_and(|profile| !profile.available_in(version))
            || self.evidence.as_ref().is_some_and(|evidence| {
                evidence
                    .request
                    .filter
                    .profile()
                    .is_some_and(|profile| !profile.available_in(version))
            })
        {
            return None;
        }
        self.registry = registry;
        Some(())
    }

    fn terminal_locations(&self) -> bool {
        self.occurrences
            .as_ref()
            .is_some_and(|selection| selection.location.is_some())
            || self
                .evidence
                .as_ref()
                .is_some_and(|evidence| evidence.locate.is_some())
    }

    fn input_limit(&self) -> usize {
        if self.plan_stream {
            MAX_PLAN_STREAM_BYTES
        } else {
            MAX_PLAN_BYTES
        }
    }

    fn decode_plans(&self, bytes: &[u8]) -> Option<Vec<Plan>> {
        if self.plan_stream {
            Plan::decode_stream(bytes)
        } else {
            Some(vec![Plan::decode(bytes)?])
        }
    }

    fn canonical_plans(&self, plans: &[Plan], input_bytes: usize) -> Option<String> {
        let limit = self.input_limit();
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(input_bytes.min(limit)).ok()?;
        let mut canonical = PlanEncoding { bytes, limit };
        for (index, plan) in plans.iter().enumerate() {
            if index != 0 {
                canonical.write_all(b"\n").ok()?;
            }
            serde_json::to_writer(&mut canonical, plan).ok()?;
        }
        String::from_utf8(canonical.bytes).ok()
    }

    fn selected_window(&self, plans: &[Plan]) -> Option<CaptureWindow> {
        if self.exact_partition_window() {
            let total = plans.iter().map(|plan| plan.entries().len()).sum();
            let positions =
                self.from_partition.unwrap_or(1) - 1..self.until_partition.unwrap_or(total);
            if positions.is_empty() || positions.end > total {
                return None;
            }
            let mut first_page = None;
            let mut offset = 0;
            for (index, plan) in plans.iter().enumerate() {
                offset += plan.entries().len();
                if offset > positions.start {
                    first_page.get_or_insert(index);
                }
                if offset >= positions.end {
                    return Some(CaptureWindow {
                        pages: first_page?..index + 1,
                        positions,
                    });
                }
            }
            return None;
        }
        let start = self.from_page.unwrap_or(1) - 1;
        let end = self.until_page.unwrap_or(plans.len());
        if start >= end {
            return None;
        }
        let total = plans
            .get(start..end)?
            .iter()
            .map(|plan| plan.entries().len())
            .sum();
        let offset: usize = plans[..start].iter().map(|plan| plan.entries().len()).sum();
        let count = self.until.unwrap_or(total);
        (count <= total).then_some(CaptureWindow {
            pages: start..end,
            positions: offset..offset + count,
        })
    }

    fn exact_partition_window(&self) -> bool {
        self.from_partition.is_some() || self.until_partition.is_some()
    }

    fn page_positions(&self, offset: usize, total: usize) -> Option<Range<usize>> {
        if !self.exact_partition_window() {
            let count = self.until.unwrap_or(total);
            return (count <= total).then_some(0..count);
        }
        let start = (self.from_partition.unwrap_or(1) - 1).saturating_sub(offset);
        let end = self
            .until_partition
            .map_or(total, |end| end.saturating_sub(offset).min(total));
        (start < end).then_some(start..end)
    }

    fn scan_name(&self, position: usize) -> String {
        format!("{}-scan-{position:05}", self.prefix.as_str())
    }

    fn capture_args(
        &self,
        position: usize,
        entry: String,
        entry_budget: Option<u64>,
    ) -> Vec<OsString> {
        let mut args = vec![
            self.dir.clone().into_os_string(),
            self.keys.clone().into_os_string(),
            self.domain.as_str().into(),
            self.scan_name(position).into(),
            format!("{}-format-{position:05}", self.prefix.as_str()).into(),
            "--profile-registry".into(),
            self.registry.version().to_string().into(),
            "--partition-json".into(),
            entry.into(),
        ];
        if self.headers {
            args.push("--with-headers".into());
        }
        if let Some(profile) = self.profile.filter(|_| self.observe_pending) {
            args.extend(["--profile".into(), profile.label().into()]);
        }
        if let Some(budget) = entry_budget {
            args.extend(["--max-entries".into(), budget.to_string().into()]);
        }
        args
    }
}

fn read_bound_plan(output: &[u8]) -> Option<(Registry, &[u8])> {
    let output = output.strip_suffix(b"\n")?;
    let boundary = output.iter().position(|&byte| byte == b'\n')?;
    let (registry, canonical) = output.split_at(boundary);
    Some((parse_bound_registry(registry)?, canonical.get(1..)?))
}

fn parse_bound_registry(registry: &[u8]) -> Option<Registry> {
    if registry.is_empty()
        || registry.len() > BOUND_PLAN_OVERHEAD - 2
        || registry.first() == Some(&b'0')
        || !registry.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    Registry::from_version(std::str::from_utf8(registry).ok()?.parse().ok()?)
}

fn read_bound_stream(child: &mut std::process::Child) -> Option<(Registry, Vec<Plan>)> {
    let result = (|| {
        let mut reader = BufReader::new(child.stdout.take()?);
        let mut header = Vec::new();
        reader
            .by_ref()
            .take(BOUND_PLAN_OVERHEAD as u64)
            .read_until(b'\n', &mut header)
            .ok()?;
        let registry = parse_bound_registry(header.strip_suffix(b"\n")?)?;
        let plans = Plan::read_stream(reader)?;
        child.wait().ok()?.success().then_some((registry, plans))
    })();
    if result.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub fn worker(args: impl Iterator<Item = OsString>) -> Option<(u32, String)> {
    let mut selection = Selection::parse(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let cancel = ds_isolation::cancellation_flag().ok()?;
    let (bytes, archived_registry) = if selection.plan_source == PlanSource::Archived {
        guard
            .restrict_catalog(&selection.dir, &selection.keys, false)
            .ok()?;
        // The launcher closes an empty private input pipe. This also installs
        // the worker limits used when authenticating a supplied plan.
        guard.read_local_selection(0)?;
        let catalog = SqliteGraphCatalog::local(
            &guard,
            &selection.dir,
            &selection.keys,
            &selection.domain,
            false,
        )
        .ok()?;
        let (version, bytes) = catalog
            .read_archived_partition_plan(
                &selection.prefix,
                selection.plan_stream,
                selection.requested_registry.map(Registry::version),
            )
            .ok()?;
        selection.use_bound_registry(Registry::from_version(version)?)?;
        (bytes, Some(version))
    } else if selection.existing_binding_only() {
        guard
            .restrict_catalog(&selection.dir, &selection.keys, false)
            .ok()?;
        (guard.read_local_selection(selection.input_limit())?, None)
    } else {
        (
            guard.read_catalog_update(&selection.dir, &selection.keys, selection.input_limit())?,
            None,
        )
    };
    let input_bytes = bytes.len();
    let plans = selection.decode_plans(&bytes)?;
    let archived_bytes = archived_registry.map(|_| bytes);
    selection.selected_window(&plans)?;
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let entries = plans.iter().flat_map(|plan| {
        plan.entries()
            .map(move |entry| (entry, plan.entry_budget()))
    });
    for (index, (entry, budget)) in entries.enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        capture::parse(
            selection
                .capture_args(index + 1, entry.ok()?, budget)
                .into_iter(),
            selection.metadata_only,
        )?;
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    if let Some((registry, bytes)) = archived_registry.zip(archived_bytes) {
        return Some((registry, String::from_utf8(bytes).ok()?));
    }
    let canonical = selection.canonical_plans(&plans, input_bytes)?;
    drop(plans);
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut catalog = SqliteGraphCatalog::local(
        &guard,
        &selection.dir,
        &selection.keys,
        &selection.domain,
        !selection.existing_binding_only(),
    )
    .ok()?;
    let request = PartitionBinding {
        prefix: &selection.prefix,
        canonical_plan: canonical.as_bytes(),
        profile_registry: selection.requested_registry.map(Registry::version),
        stream: selection.plan_stream,
        metadata_only: selection.metadata_only || selection.observe_pending,
        with_headers: selection.headers && !selection.observe_pending,
    };
    let registry = if selection.plan_source == PlanSource::ArchiveOnCapture {
        catalog.archive_partition_plan(request)
    } else if selection.existing_binding_only() {
        catalog.bound_partition_registry(request)
    } else {
        catalog.bind_partition_registry(request)
    }
    .ok()?;
    selection.use_bound_registry(Registry::from_version(registry)?)?;
    Some((registry, canonical))
}

pub fn metadata_resume_worker(args: impl Iterator<Item = OsString>) -> Option<String> {
    let selection = Selection::parse(args)?;
    if !selection.metadata_only {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let plan = Plan::decode(&guard.read_local_selection(MAX_PLAN_BYTES)?)?;
    let offset = if selection.plan_stream {
        plan.page()?.partition_offset()?
    } else {
        0
    };
    let total = plan.entries().len();
    let positions = selection.page_positions(offset, total)?;
    if offset.checked_add(positions.end)? > MAX_PLAN_STREAM_PARTITIONS {
        return None;
    }
    let catalog = SqliteGraphCatalog::local(
        &guard,
        &selection.dir,
        &selection.keys,
        &selection.domain,
        false,
    )
    .ok()?;
    let rows: Vec<MetadataResume> =
        saved_metadata_page(&selection, &plan, offset, positions, &catalog, None)?
            .into_iter()
            .map(|row| {
                row.map(|saved| {
                    saved.map(|summary| {
                        (
                            summary.complete_within_requested_scope,
                            summary.unique_candidates,
                        )
                    })
                })
            })
            .collect();
    let response = serde_json::to_string(&rows).ok()?;
    (response.len() < MAX_METADATA_RESUME_BYTES).then_some(response)
}

fn saved_metadata_page(
    selection: &Selection,
    plan: &Plan,
    offset: usize,
    positions: Range<usize>,
    catalog: &SqliteGraphCatalog,
    scans_through: Option<i64>,
) -> Option<Vec<SavedMetadata>> {
    let mut scopes = Vec::with_capacity(positions.len());
    for (index, entry) in positions.clone().zip(plan.entries().skip(positions.start)) {
        let (request, _, _) = capture::parse(
            selection
                .capture_args(offset + index + 1, entry.ok()?, plan.entry_budget())
                .into_iter(),
            selection.metadata_only,
        )?;
        scopes.push((request.scan, request.roots, request.scope));
    }
    let saved = catalog
        .tracked_partition_page_at(
            scopes
                .iter()
                .map(|(scan, roots, scope)| (scan, roots.as_slice(), *scope)),
            scans_through,
        )
        .ok()?;
    Some(
        saved
            .into_iter()
            .map(|row| match row {
                TrackedPartition::Missing => Ok(None),
                TrackedPartition::Saved(summary)
                    if summary.profile_registry_version == selection.registry.version() =>
                {
                    Ok(Some(summary))
                }
                TrackedPartition::Saved(_) | TrackedPartition::Conflict => Err(()),
            })
            .collect(),
    )
}

fn probe_metadata_page(
    selection: &Selection,
    plan: &Plan,
    count: usize,
) -> Option<Vec<MetadataResume>> {
    let frame = serde_json::to_vec(plan).ok()?;
    if frame.len() > MAX_PLAN_BYTES {
        return None;
    }
    let mut command = Command::new("/proc/self/exe");
    command
        .env_clear()
        .arg(METADATA_RESUME_WORKER)
        .arg(&selection.dir)
        .arg(&selection.keys)
        .arg(&selection.domain)
        .arg(selection.prefix.as_str())
        .args(["--metadata-only", "--profile-registry"])
        .arg(selection.registry.version().to_string());
    if selection.plan_stream {
        command.arg("--plan-stream");
    } else if let Some(until) = selection.until {
        command.arg("--until").arg(until.to_string());
    }
    if let Some(start) = selection.from_partition {
        command.arg("--from-partition").arg(start.to_string());
    }
    if let Some(end) = selection.until_partition {
        command.arg("--until-partition").arg(end.to_string());
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(&frame).is_ok());
    if !sent {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let rows: Vec<MetadataResume> =
        serde_json::from_slice(&receive(&mut child, MAX_METADATA_RESUME_BYTES)?).ok()?;
    if rows.len() != count
        || rows.iter().any(
            |row| matches!(row, Ok(Some((_, candidates))) if *candidates > MAX_PROFILES as u64),
        )
    {
        return None;
    }
    Some(rows)
}

fn read_coverage(
    selection: &Selection,
    mut scans: impl Iterator<Item = OsString>,
) -> Option<Snapshot> {
    let mut args = vec![
        selection.dir.clone().into_os_string(),
        selection.keys.clone().into_os_string(),
        DOMAIN.into(),
        scans.next()?,
        "--snapshot".into(),
    ];
    for scan in scans {
        args.extend([OsString::from("--scan"), scan]);
    }
    if let Some(profile) = selection.profile {
        args.extend(["--profile".into(), profile.label().into()]);
    }
    let snapshot = Snapshot::decode(&prepare_selection(
        coverage::COMMAND,
        &args,
        coverage::MAX_REPLY,
    )?)?;
    (snapshot.profile() == selection.profile).then_some(snapshot)
}

fn observation_coverage(
    selection: &Selection,
    rows: &[MetadataResume],
    offset: usize,
) -> Option<Snapshot> {
    // Capture can fill missing scopes. Observation stops there.
    let rows = rows
        .iter()
        .enumerate()
        .take_while(|(_, row)| {
            row.as_ref()
                .is_ok_and(|saved| !selection.observe_pending || saved.is_some())
        })
        .filter_map(|(index, row)| Some((index, row.as_ref().ok()?.as_ref()?)));
    let scans = rows
        .clone()
        .map(|(index, _)| selection.scan_name(offset + index + 1).into());
    let snapshot = read_coverage(selection, scans)?;
    let count = rows.clone().count();
    (snapshot.captures().len() == count
        && rows
            .zip(snapshot.captures())
            .all(|((_, &(complete, count)), capture)| {
                capture.capture.complete == complete
                    && u64::from(capture.capture.candidates) == count
            }))
    .then_some(snapshot)
}

struct ReceiptCoverage {
    through: i64,
    complete: bool,
    profile: Option<PlanCoverage>,
}

fn attach_coverage(
    selection: &Selection,
    receipts: &mut [Value],
    previous: Option<Snapshot>,
) -> Option<ReceiptCoverage> {
    let saved = receipts
        .iter_mut()
        .filter(|receipt| receipt["reused"].is_boolean())
        .collect::<Vec<_>>();
    let result = match previous.filter(|snapshot| {
        snapshot.captures().len() == saved.len() && snapshot.profile() == selection.profile
    }) {
        Some(snapshot) => snapshot,
        None => {
            let scans = saved
                .iter()
                .map(|receipt| receipt["scan"].as_str().map(OsString::from))
                .collect::<Option<Vec<_>>>()?;
            read_coverage(selection, scans.into_iter())?
        }
    };
    if result.captures().len() != saved.len()
        || !saved.iter().zip(result.captures()).all(|(receipt, row)| {
            receipt["metadata_complete"] == row.capture.complete
                && receipt["candidates"] == row.capture.candidates
        })
    {
        return None;
    }
    let mut complete = true;
    let mut profile = result.profile().map(|_| PlanCoverage::default());
    for (index, (receipt, capture)) in saved.into_iter().zip(result.captures()).enumerate() {
        receipt["format_coverage"] = json!(capture.coverage);
        receipt["prefix_observed"] = json!(capture.prefix_observed);
        receipt["content_complete"] = json!(capture.content_complete());
        let content_complete = if let Some(counts) = &mut profile {
            let reads = result.profile_reads(index)?;
            counts.add(reads.coverage, reads.prefix_observed);
            receipt["profile_coverage"] = coverage::profile_receipt(reads);
            reads.content_complete()
        } else {
            capture.content_complete()
        };
        receipt["partial"] =
            json!(receipt["partial"].as_bool()? || (!selection.metadata_only && !content_complete));
        complete &= content_complete;
    }
    Some(ReceiptCoverage {
        through: result.through(),
        complete,
        profile,
    })
}

pub fn run(args: impl Iterator<Item = OsString>) -> Option<Reply> {
    let args = args.collect::<Vec<_>>();
    let mut selection = Selection::parse(args.iter().cloned())?;
    if selection.terminal_locations() && !std::io::stdout().is_terminal() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    if selection.readiness_summary
        || (selection.metadata_page.is_some() && !selection.terminal_locations())
        || selection
            .evidence
            .as_ref()
            .is_some_and(|evidence| evidence.snapshot_page.is_some())
    {
        guard.require_snapshot_output().ok()?;
    }
    let cancel = ds_isolation::cancellation_flag().ok()?;
    let input = if selection.plan_source == PlanSource::Archived {
        Stdio::piped()
    } else {
        Stdio::inherit()
    };
    let mut child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(WORKER)
        .args(args)
        .stdin(input)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    drop(child.stdin.take());
    let (registry, plans) = if selection.plan_stream {
        read_bound_stream(&mut child)?
    } else {
        let output = receive(&mut child, selection.input_limit() + BOUND_PLAN_OVERHEAD)?;
        let (registry, canonical) = read_bound_plan(&output)?;
        (registry, selection.decode_plans(canonical)?)
    };
    selection.use_bound_registry(registry)?;
    if let Some(page) = selection.metadata_page {
        if let Some(occurrences) = &selection.occurrences {
            if let Some(options) = &occurrences.location {
                return locate_metadata_occurrences(
                    &guard,
                    &selection,
                    &plans,
                    page,
                    occurrences,
                    options,
                    cancel,
                );
            }
        }
    }
    if selection.metadata_page.is_some() || selection.readiness_summary {
        return partition_metadata_review(&guard, &selection, &plans, cancel);
    }
    let window = selection.selected_window(&plans)?;
    if selection.review {
        return review_plan(&guard, &selection, &plans, cancel);
    }
    if let Some(impact) = &selection.impact {
        return match impact.page {
            Some(page) => page_impact(&guard, &selection, plans.get(page - 1)?, impact, cancel),
            None => plan_impact(&guard, &selection, &plans, impact, cancel),
        };
    }
    if let Some(evidence) = &selection.evidence {
        if let Some(page) = evidence.snapshot_page {
            return partition_snapshot(&guard, &selection, &plans, page, evidence, cancel);
        }
        if evidence.request.assess_all {
            return plan_credential_survey(&guard, &selection, &plans, evidence.request, cancel);
        }
        return match evidence.partition {
            Some(position) => {
                partition_evidence(&guard, &selection, &plans, position, evidence, cancel)
            }
            None => plan_evidence(
                &guard,
                &selection,
                &plans,
                evidence.request.filter,
                evidence.request.through,
                cancel,
            ),
        };
    }
    let deadline = selection.execution_time.map(|time| Instant::now() + time);
    if selection.plan_stream {
        execute_stream(&selection, &plans, window, cancel, deadline)
    } else {
        execute_page(
            &selection,
            plans.first()?,
            0,
            window.positions,
            cancel,
            deadline,
        )
    }
}

fn selected_plan_page(
    plans: &[Plan],
    page: usize,
    registry: Registry,
) -> Option<(&Plan, PlanPage)> {
    let plan = plans.get(page - 1)?;
    let count = |plans: &[Plan]| plans.iter().map(|plan| plan.entries().len()).sum::<usize>();
    Some((
        plan,
        PlanPage {
            index: page,
            pages: plans.len(),
            first_partition: count(&plans[..page - 1]) + 1,
            total_partitions: count(plans),
            profile_registry_version: registry.version(),
            complete_directory_listing: plan.complete_directory_listing,
        },
    ))
}

fn locate_metadata_occurrences(
    guard: &OfflineGuard,
    selection: &Selection,
    plans: &[Plan],
    page_number: usize,
    selected: &OccurrenceSelection,
    options: &OccurrenceLocationOptions,
    cancel: &AtomicBool,
) -> Option<Reply> {
    let (plan, page) = selected_plan_page(plans, page_number, selection.registry)?;
    let index = selected.partition.checked_sub(page.first_partition)?;
    let entry = plan.entries().nth(index)?.ok()?;
    let (request, _, _) = capture::parse(
        selection
            .capture_args(selected.partition, entry, plan.entry_budget())
            .into_iter(),
        true,
    )?;
    let mut limits = request.limits;
    if let Some(entries) = options.max_entries {
        limits.entries = entries;
    }
    if !limits.valid() || cancel.load(Ordering::Relaxed) {
        return None;
    }
    let search = locate::Search {
        roots: &request.roots,
        scope: request.scope,
        limits,
        include_location_only: options.include_location_only,
    };
    let boot_id = search.confine(guard, &selection.dir, &selection.keys)?;
    let catalog = SqliteGraphCatalog::local(
        guard,
        &selection.dir,
        &selection.keys,
        &selection.domain,
        false,
    )
    .ok()?;
    let cutoff = catalog
        .tracked_partition_watermark(selection.scans_through)
        .ok()?;
    let scopes = std::iter::once((&request.scan, request.roots.as_slice(), request.scope));
    let saved = catalog
        .tracked_partition_page_at(scopes, Some(cutoff))
        .ok()?;
    let [TrackedPartition::Saved(summary)] = saved.as_slice() else {
        return None;
    };
    if summary.profile_registry_version != selection.registry.version() {
        return None;
    }
    let occurrences = saved_occurrences(&catalog, selection, selected, &request.scan, cutoff)?;
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut reply = if occurrences.items.is_empty() {
        Reply {
            output: json!({"metadata_complete":null,"items":[]}),
            partial: false,
        }
    } else {
        let ordinals = occurrences.items.iter().map(|item| item.ordinal).collect();
        search.reply(
            guard,
            boot_id,
            catalog,
            &request.scan,
            locate::Lookup::Occurrences(ordinals),
        )?
    };
    reply.partial |= !page.complete_directory_listing || !summary.complete_within_requested_scope;
    reply.output["page"] = json!(page.index);
    reply.output["scans_through"] = json!(cutoff);
    reply.output["complete_directory_listing"] = json!(page.complete_directory_listing);
    reply.output["capture_metadata_complete"] = json!(summary.complete_within_requested_scope);
    reply.output["profile"] = json!(selection.profile);
    reply.output["occurrences"] = serde_json::to_value(occurrences).ok()?;
    Some(reply)
}

fn partition_metadata_review(
    guard: &OfflineGuard,
    selection: &Selection,
    plans: &[Plan],
    cancel: &AtomicBool,
) -> Option<Reply> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog = SqliteGraphCatalog::local(
        guard,
        &selection.dir,
        &selection.keys,
        &selection.domain,
        false,
    )
    .ok()?;
    let scans_through = catalog
        .tracked_partition_watermark(selection.scans_through)
        .ok()?;
    if selection.readiness_summary {
        return partition_readiness_summary(&catalog, selection, plans, scans_through, cancel);
    }
    let (plan, page) = selected_plan_page(plans, selection.metadata_page?, selection.registry)?;
    let mut snapshot = saved_metadata_snapshot(&catalog, selection, plan, page, scans_through)?;
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    if selection.readiness {
        let (readiness, _) = partition_readiness(&catalog, selection, &snapshot)?;
        snapshot = snapshot.with_readiness(readiness)?;
    }
    if let Some(selected) = &selection.occurrences {
        snapshot.readiness()?.at(selected.partition)?;
        let scan = RunId::parse(&selection.scan_name(selected.partition))?;
        let occurrences = saved_occurrences(&catalog, selection, selected, &scan, scans_through)?;
        snapshot = snapshot.with_occurrences(occurrences)?;
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    Some(Reply {
        partial: !snapshot.complete(),
        output: serde_json::from_slice(&snapshot.encode()?).ok()?,
    })
}

fn saved_metadata_snapshot(
    catalog: &SqliteGraphCatalog,
    selection: &Selection,
    plan: &Plan,
    page: PlanPage,
    scans_through: i64,
) -> Option<partition_review::Snapshot> {
    use partition_review::Partition;

    let partitions = saved_metadata_page(
        selection,
        plan,
        page.first_partition - 1,
        0..plan.entries().len(),
        catalog,
        Some(scans_through),
    )?
    .into_iter()
    .map(|row| match row {
        Ok(Some(summary)) => Partition::Saved { summary },
        Ok(None) => Partition::Missing {},
        Err(()) => Partition::ScopeConflict {},
    })
    .collect();
    partition_review::Snapshot::new(
        page,
        scans_through,
        plan.listing_skips().clone(),
        plan.listing_stopped_by(),
        partitions,
    )
}

fn partition_readiness_summary(
    catalog: &SqliteGraphCatalog,
    selection: &Selection,
    plans: &[Plan],
    scans_through: i64,
    cancel: &AtomicBool,
) -> Option<Reply> {
    let total_partitions = plans.iter().map(|plan| plan.entries().len()).sum();
    let mut first_partition = 1;
    let pages = plans.iter().enumerate().map(|(index, plan)| {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let page = PlanPage {
            index: index + 1,
            pages: plans.len(),
            first_partition,
            total_partitions,
            profile_registry_version: selection.registry.version(),
            complete_directory_listing: plan.complete_directory_listing,
        };
        first_partition += plan.entries().len();
        let snapshot = saved_metadata_snapshot(catalog, selection, plan, page, scans_through)?;
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let (readiness, profiles) = partition_readiness(catalog, selection, &snapshot)?;
        Some((snapshot.with_readiness(readiness)?, profiles))
    });
    let summary = partition_review::readiness_summary::Summary::from_profile_pages(pages)?;
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    Some(Reply {
        partial: !summary.complete(),
        output: serde_json::from_slice(&summary.encode()?).ok()?,
    })
}

fn saved_occurrences(
    catalog: &SqliteGraphCatalog,
    selection: &Selection,
    selected: &OccurrenceSelection,
    scan: &RunId,
    cutoff: i64,
) -> Option<partition_review::OccurrencePage> {
    catalog
        .readiness_occurrences(
            scan,
            cutoff,
            selected.partition,
            selection.profile,
            selected.class,
            selected.after,
        )
        .ok()
}

fn partition_readiness(
    catalog: &SqliteGraphCatalog,
    selection: &Selection,
    snapshot: &partition_review::Snapshot,
) -> Option<(partition_review::Readiness, Option<ProfileReadiness>)> {
    use partition_review::{Partition, PartitionReadiness, Readiness, ReadinessCounts};

    let saved: Vec<_> = snapshot
        .partitions
        .iter()
        .enumerate()
        .filter_map(|(index, row)| match row {
            Partition::Saved { summary } => Some((snapshot.page.first_partition + index, summary)),
            _ => None,
        })
        .collect();
    let mut rows = Vec::with_capacity(saved.len());
    let mut profiles = selection.all_profiles.then(ProfileReadiness::default);
    if !saved.is_empty() {
        let scans = saved
            .iter()
            .map(|(partition, _)| RunId::parse(&selection.scan_name(*partition)))
            .collect::<Option<Vec<_>>>()?;
        let matches = |capture: &ds_domain::file_objects::history::Capture, summary: &Summary| {
            capture.sequence <= snapshot.scans_through
                && capture.profile_registry_version == summary.profile_registry_version
                && capture.complete == summary.complete_within_requested_scope
        };
        if let Some(aggregate) = &mut profiles {
            let readiness = catalog
                .capture_readiness_by_profile(&scans, snapshot.scans_through)
                .ok()?;
            for ((partition, summary), (capture, breakdown)) in saved.into_iter().zip(readiness) {
                if !matches(&capture, summary) {
                    return None;
                }
                rows.push(PartitionReadiness {
                    partition,
                    counts: breakdown.totals()?,
                    profile_counts: None,
                });
                aggregate.merge(&breakdown)?;
            }
        } else {
            let readiness = catalog
                .capture_format_readiness(&scans, selection.profile)
                .ok()?;
            let counts = |coverage: Coverage| ReadinessCounts {
                within_read_limit: coverage.awaiting_observation,
                above_read_limit: coverage.above_read_limit,
                untracked: coverage.untracked,
            };
            for (index, ((partition, summary), coverage)) in
                saved.into_iter().zip(readiness.captures()).enumerate()
            {
                if !matches(&coverage.capture, summary) {
                    return None;
                }
                rows.push(PartitionReadiness {
                    partition,
                    counts: counts(coverage.coverage),
                    profile_counts: readiness
                        .profile_reads(index)
                        .map(|row| counts(row.coverage)),
                });
            }
        }
    }
    Some((
        Readiness {
            profile: selection.profile,
            rows,
        },
        profiles,
    ))
}

fn partition_snapshot(
    guard: &OfflineGuard,
    selection: &Selection,
    plans: &[Plan],
    page: usize,
    evidence: &EvidenceSelection,
    cancel: &AtomicBool,
) -> Option<Reply> {
    let (plan, page) = selected_plan_page(plans, page, selection.registry)?;
    let offset = page.first_partition - 1;
    let profile = evidence.request.filter.profile();
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog =
        SqliteGraphCatalog::local(guard, &selection.dir, &selection.keys, DOMAIN, false).ok()?;
    let cutoffs = catalog
        .partition_review_cutoffs(
            selection.scans_through,
            evidence.request.through,
            &WorkloadReferences::Omit,
        )
        .ok()?;
    let rows = saved_metadata_page(
        selection,
        plan,
        offset,
        0..plan.entries().len(),
        &catalog,
        Some(cutoffs.scans),
    )?;
    let mut scans = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if matches!(row, Ok(Some(_))) {
            scans.push(RunId::parse(&selection.scan_name(offset + index + 1))?);
        }
    }
    let coverage = if scans.is_empty() {
        None
    } else {
        Some(
            catalog
                .capture_format_coverage_with_profile(&scans, Some(cutoffs.observations), profile)
                .ok()?,
        )
    };
    let mut saved = 0;
    let mut partitions = Vec::with_capacity(rows.len());
    for row in rows {
        partitions.push(match row {
            Ok(None) => Partition::Missing {},
            Err(()) => Partition::ScopeConflict {},
            Ok(Some(summary)) => {
                let coverage_snapshot = coverage.as_ref()?;
                let counts = coverage_snapshot.captures().get(saved)?;
                if summary.complete_within_requested_scope != counts.capture.complete
                    || summary.unique_candidates != u64::from(counts.capture.candidates)
                {
                    return None;
                }
                let partition = Partition::Saved {
                    coverage: counts.clone(),
                    profile_reads: coverage_snapshot.profile_reads(saved),
                };
                saved += 1;
                partition
            }
        });
    }
    if cancel.load(Ordering::Relaxed) || saved != scans.len() {
        return None;
    }
    let cutoffs = Cutoffs {
        scans: cutoffs.scans,
        observations: cutoffs.observations,
    };
    let (complete, bytes) = if evidence.request.assess_all {
        let survey = catalog
            .survey_capture_pages(&[scans], cutoffs.observations, profile, || {
                cancel.load(Ordering::Relaxed)
            })
            .ok()?
            .pop()?;
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let snapshot =
            partition_credential_survey::Snapshot::new(page, cutoffs, profile, partitions, survey)?;
        (snapshot.complete(), snapshot.encode()?)
    } else {
        let snapshot = partition_read_gaps::Snapshot::new(
            page,
            cutoffs,
            evidence.request.filter.read_gap()?,
            profile,
            partitions,
        )?;
        (snapshot.complete(), snapshot.encode()?)
    };
    Some(Reply {
        partial: !complete,
        output: serde_json::from_slice(&bytes).ok()?,
    })
}

fn partition_evidence(
    guard: &OfflineGuard,
    selection: &Selection,
    plans: &[Plan],
    position: usize,
    evidence: &EvidenceSelection,
    cancel: &AtomicBool,
) -> Option<Reply> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut index = position - 1;
    let plan = plans.iter().find(|plan| {
        let count = plan.entries().len();
        if index < count {
            true
        } else {
            index -= count;
            false
        }
    })?;
    let entry = plan.entries().nth(index)?.ok()?;
    let (request, _, _) = capture::parse(
        selection
            .capture_args(position, entry, plan.entry_budget())
            .into_iter(),
        selection.metadata_only,
    )?;
    let search = evidence.locate.map(|include_location_only| locate::Search {
        roots: &request.roots,
        scope: request.scope,
        limits: request.limits,
        include_location_only,
    });
    let boot_id = if let Some(search) = &search {
        Some(search.confine(guard, &selection.dir, &selection.keys)?)
    } else {
        guard.require_snapshot_output().ok()?;
        guard
            .restrict_catalog(&selection.dir, &selection.keys, false)
            .ok()?;
        None
    };
    let catalog =
        SqliteGraphCatalog::local(guard, &selection.dir, &selection.keys, DOMAIN, false).ok()?;
    let review = evidence.request;
    let references = if review.with_references {
        WorkloadReferences::Through(review.references_through)
    } else {
        WorkloadReferences::Omit
    };
    let cutoffs = catalog
        .partition_review_cutoffs(selection.scans_through, review.through, &references)
        .ok()?;
    let scopes = std::iter::once((&request.scan, request.roots.as_slice(), request.scope));
    let tracked = catalog
        .tracked_partition_page_at(scopes, Some(cutoffs.scans))
        .ok()?;
    let [TrackedPartition::Saved(summary)] = tracked.as_slice() else {
        return None;
    };
    if summary.profile_registry_version != selection.registry.version()
        || cancel.load(Ordering::Relaxed)
    {
        return None;
    }
    if let Some((search, boot_id)) = search.zip(boot_id) {
        let lookup = locate::Lookup::Filtered {
            filter: review.filter,
            through: Some(cutoffs.observations),
            after: review.after,
        };
        let mut reply = search.reply(guard, boot_id, catalog, &request.scan, lookup)?;
        reply.partial |= !plan.complete_directory_listing;
        reply.output["partition"] = json!(position);
        reply.output["scans_through"] = json!(cutoffs.scans);
        reply.output["complete_directory_listing"] = json!(plan.complete_directory_listing);
        return Some(reply);
    }
    let page = catalog
        .review_occurrence_request(
            &request.scan,
            ReviewRequest {
                through: Some(cutoffs.observations),
                references_through: cutoffs.references,
                ..review
            },
        )
        .ok()?;
    Some(Reply {
        partial: !plan.complete_directory_listing || !page.capture.complete,
        output: serde_json::to_value(page).ok()?,
    })
}

fn page_impact(
    guard: &OfflineGuard,
    selection: &Selection,
    plan: &Plan,
    impact: &ImpactSelection,
    cancel: &AtomicBool,
) -> Option<Reply> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut options =
        super::super::parse_capture_impact_query(impact.query_args.iter().cloned(), None)?;
    if options.export {
        guard.require_snapshot_output().ok()?;
    }
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog =
        SqliteGraphCatalog::local(guard, &selection.dir, &selection.keys, DOMAIN, false).ok()?;
    let cutoffs = catalog
        .partition_review_cutoffs(
            selection.scans_through,
            options.through,
            &WorkloadReferences::Through(options.references_through),
        )
        .ok()?;
    let offset = if selection.plan_stream {
        plan.page()?.partition_offset()?
    } else {
        0
    };
    let rows = saved_metadata_page(
        selection,
        plan,
        offset,
        0..plan.entries().len(),
        &catalog,
        Some(cutoffs.scans),
    )?;
    let mut complete = plan.complete_directory_listing;
    let mut scans = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        let summary = row.as_ref().ok()?.as_ref()?;
        complete &= summary.complete_within_requested_scope;
        scans.push(RunId::parse(&selection.scan_name(offset + index + 1))?);
    }
    if scans.is_empty() || cancel.load(Ordering::Relaxed) {
        return None;
    }
    options.through = Some(cutoffs.observations);
    options.references_through = cutoffs.references;
    let result = super::super::query_capture_impact(&catalog, &scans, options)?;
    Some(Reply {
        output: serde_json::from_str(&result).ok()?,
        partial: !complete,
    })
}

fn plan_impact(
    guard: &OfflineGuard,
    selection: &Selection,
    plans: &[Plan],
    impact: &ImpactSelection,
    cancel: &AtomicBool,
) -> Option<Reply> {
    let options =
        super::super::parse_capture_impact_query(impact.query_args.iter().cloned(), None)?;
    if options.export || cancel.load(Ordering::Relaxed) {
        return None;
    }
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog =
        SqliteGraphCatalog::local(guard, &selection.dir, &selection.keys, DOMAIN, false).ok()?;
    let cutoffs = catalog
        .partition_review_cutoffs(
            selection.scans_through,
            options.through,
            &WorkloadReferences::Through(options.references_through),
        )
        .ok()?;
    let PlanScopes {
        mut pages,
        scan_pages,
        saved_positions,
        listing_complete,
        partial,
        planned_partitions,
        saved_count,
        ..
    } = plan_scopes(&catalog, selection, plans, cutoffs.scans, cancel)?;
    let summary = catalog
        .capture_format_impact_counts(
            &scan_pages,
            options.query,
            Some(cutoffs.observations),
            cutoffs.references,
            || cancel.load(Ordering::Relaxed),
        )
        .ok()?;
    let affected_captures: usize = summary
        .pages
        .iter()
        .map(|counts| counts.affected_captures)
        .sum();
    let workload_matches: usize = summary
        .pages
        .iter()
        .map(|counts| counts.workload_matches)
        .sum();
    for ((page, counts), positions) in pages.iter_mut().zip(summary.pages).zip(saved_positions) {
        let affected = counts
            .affected_indices
            .iter()
            .map(|&index| positions.get(index).copied())
            .collect::<Option<Vec<_>>>()?;
        page["affected_partitions"] = json!(affected);
        page["impact"] = serde_json::to_value(counts).ok()?;
    }
    Some(Reply {
        output: json!({
            "mode":"partition_plan_impact", "query":options.query,
            "prefix":selection.prefix.as_str(), "scans_through":cutoffs.scans,
            "through":summary.through,
            "references_through":summary.references_through,
            "complete_directory_listing":listing_complete, "planned_pages":plans.len(),
            "planned_partitions":planned_partitions, "saved_partitions":saved_count,
            "affected_captures":affected_captures, "workload_matches":workload_matches,
            "absence_is_not_proof":true, "pages":pages, "partial":partial,
        }),
        partial,
    })
}

struct PlanScopes {
    pages: Vec<Value>,
    scan_pages: Vec<Vec<RunId>>,
    saved_positions: Vec<Vec<usize>>,
    listing_complete: bool,
    partial: bool,
    planned_partitions: usize,
    saved_count: usize,
    metadata_details: Option<MetadataDetails>,
}

#[derive(Default)]
struct MetadataDetails {
    saved_candidates: u64,
    gap_reasons: BTreeMap<SkipReason, MetadataGapReason>,
    filename_profiles: BTreeMap<&'static str, u64>,
    tracking: TrackingSummary,
}

#[derive(Default)]
struct TrackingSummary {
    captures: usize,
    counts: VersionTracking,
}

impl TrackingSummary {
    fn add(&mut self, counts: &VersionTracking) {
        self.captures += 1;
        self.counts.tracked += counts.tracked;
        for (&reason, &count) in &counts.untracked {
            *self.counts.untracked.entry(reason).or_default() += count;
        }
    }
}

#[derive(Default)]
struct MetadataGapReason {
    partitions: usize,
    skipped: u64,
}

fn plan_scopes(
    catalog: &SqliteGraphCatalog,
    selection: &Selection,
    plans: &[Plan],
    scans_through: i64,
    cancel: &AtomicBool,
) -> Option<PlanScopes> {
    let listing_complete = plans.first()?.complete_directory_listing;
    let mut partial = !listing_complete;
    let mut scan_pages = Vec::with_capacity(plans.len());
    let mut saved_positions = Vec::with_capacity(plans.len());
    let mut pages = Vec::with_capacity(plans.len());
    let mut offset = 0;
    let mut saved_count = 0;
    let mut metadata_details = selection.metadata_details.then(MetadataDetails::default);
    for (index, plan) in plans.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let rows = saved_metadata_page(
            selection,
            plan,
            offset,
            0..plan.entries().len(),
            catalog,
            Some(scans_through),
        )?;
        let mut scans = Vec::new();
        let mut positions = Vec::new();
        let mut missing = Vec::new();
        let mut conflicting = Vec::new();
        let mut incomplete = Vec::new();
        let mut incomplete_details = Vec::new();
        let mut saved_summaries = Vec::new();
        let mut page_candidates = 0;
        for (index, row) in rows.iter().enumerate() {
            let position = offset + index + 1;
            match row {
                Ok(Some(summary)) => {
                    scans.push(RunId::parse(&selection.scan_name(position))?);
                    positions.push(position);
                    if !summary.complete_within_requested_scope {
                        incomplete.push(position);
                    }
                    if let Some(details) = &mut metadata_details {
                        saved_summaries.push(summary);
                        page_candidates += summary.unique_candidates;
                        if let Some(tracking) = &summary.version_tracking {
                            details.tracking.add(tracking);
                        }
                        if !summary.skipped.is_empty() {
                            let mut detail = json!({
                                "partition":position, "candidates":summary.unique_candidates,
                                "skipped":summary.skipped,
                            });
                            if let Some(stop) = summary.stopped_by {
                                detail["stopped_by"] = json!(stop);
                            }
                            incomplete_details.push(detail);
                            for (&reason, count) in &summary.skipped {
                                let total = details.gap_reasons.entry(reason).or_default();
                                total.partitions += 1;
                                total.skipped += count;
                            }
                        }
                    }
                }
                Ok(None) => missing.push(position),
                Err(()) => conflicting.push(position),
            }
        }
        partial |= !missing.is_empty() || !conflicting.is_empty() || !incomplete.is_empty();
        let mut page = json!({
            "page":index+1,
            "first_partition":(!rows.is_empty()).then_some(offset+1),
            "planned_partitions":rows.len(),
            "saved_partitions":scans.len(),
            "missing_partitions":missing,
            "conflicting_partitions":conflicting,
            "incomplete_metadata_partitions":incomplete,
        });
        if let Some(details) = &mut metadata_details {
            let profiles = catalog
                .tracked_partition_profile_counts(scans.iter().zip(saved_summaries), scans_through)
                .ok()?;
            details.saved_candidates += page_candidates;
            for (&profile, &count) in &profiles {
                *details.filename_profiles.entry(profile).or_default() += count;
            }
            page["saved_candidates"] = json!(page_candidates);
            page["incomplete_metadata_details"] = Value::Array(incomplete_details);
            page["filename_profiles"] = json!(profiles);
        }
        pages.push(page);
        saved_count += scans.len();
        offset += rows.len();
        scan_pages.push(scans);
        saved_positions.push(positions);
    }
    Some(PlanScopes {
        pages,
        scan_pages,
        saved_positions,
        listing_complete,
        partial,
        planned_partitions: offset,
        saved_count,
        metadata_details,
    })
}

fn plan_credential_survey(
    guard: &OfflineGuard,
    selection: &Selection,
    plans: &[Plan],
    request: ReviewRequest,
    cancel: &AtomicBool,
) -> Option<Reply> {
    use ds_domain::formats::occurrence_review::CredentialSurvey;

    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog =
        SqliteGraphCatalog::local(guard, &selection.dir, &selection.keys, DOMAIN, false).ok()?;
    let cutoffs = catalog
        .partition_review_cutoffs(
            selection.scans_through,
            request.through,
            &WorkloadReferences::Omit,
        )
        .ok()?;
    let PlanScopes {
        mut pages,
        scan_pages,
        listing_complete,
        mut partial,
        planned_partitions,
        saved_count,
        ..
    } = plan_scopes(&catalog, selection, plans, cutoffs.scans, cancel)?;
    let profile = request.filter.profile();
    let surveys = catalog
        .survey_capture_pages(&scan_pages, cutoffs.observations, profile, || {
            cancel.load(Ordering::Relaxed)
        })
        .ok()?;
    let mut total = CredentialSurvey::new(profile.is_some());
    for (page, survey) in pages.iter_mut().zip(surveys) {
        total = total.combined(&survey)?;
        page["credential_survey"] = serde_json::to_value(survey).ok()?;
    }
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    partial |= total.has_unassessed();
    Some(Reply {
        output: json!({
            "mode":"partition_credential_survey",
            "prefix":selection.prefix.as_str(),
            "profile":profile.map(Profile::label),
            "scans_through":cutoffs.scans,
            "through":cutoffs.observations,
            "complete_directory_listing":listing_complete,
            "planned_pages":plans.len(),
            "planned_partitions":planned_partitions,
            "saved_partitions":saved_count,
            "credential_survey":total,
            "absence_is_not_proof":true,
            "pages":pages,
            "partial":partial,
        }),
        partial,
    })
}

#[derive(Default)]
struct PlanCoverage {
    observed: u64,
    awaiting_observation: u64,
    above_read_limit: u64,
    untracked: u64,
    prefix_observed: u64,
}

impl PlanCoverage {
    fn add(&mut self, coverage: Coverage, prefix_observed: u32) {
        self.observed += u64::from(coverage.observed);
        self.awaiting_observation += u64::from(coverage.awaiting_observation);
        self.above_read_limit += u64::from(coverage.above_read_limit);
        self.untracked += u64::from(coverage.untracked);
        self.prefix_observed += u64::from(prefix_observed);
    }

    fn has_gaps(&self) -> bool {
        self.awaiting_observation != 0
            || self.above_read_limit != 0
            || self.untracked != 0
            || self.prefix_observed != 0
    }

    fn report(&self) -> Value {
        json!({
            "observed":self.observed,
            "awaiting_observation":self.awaiting_observation,
            "above_read_limit":self.above_read_limit,
            "untracked":self.untracked,
            "prefix_observed":self.prefix_observed,
        })
    }
}

fn plan_evidence(
    guard: &OfflineGuard,
    selection: &Selection,
    plans: &[Plan],
    filter: Filter,
    through: Option<i64>,
    cancel: &AtomicBool,
) -> Option<Reply> {
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog =
        SqliteGraphCatalog::local(guard, &selection.dir, &selection.keys, DOMAIN, false).ok()?;
    let cutoffs = catalog
        .partition_review_cutoffs(selection.scans_through, through, &WorkloadReferences::Omit)
        .ok()?;
    let PlanScopes {
        mut pages,
        scan_pages,
        saved_positions,
        listing_complete,
        mut partial,
        planned_partitions,
        saved_count,
        ..
    } = plan_scopes(&catalog, selection, plans, cutoffs.scans, cancel)?;
    let scans: Vec<_> = scan_pages.into_iter().flatten().collect();
    let (through, counts) = catalog
        .count_capture_evidence(&scans, Some(cutoffs.observations), filter, || {
            cancel.load(Ordering::Relaxed)
        })
        .ok()?;
    let matching_occurrences: usize = counts
        .iter()
        .map(|counts| counts.matching_occurrences)
        .sum();
    let read_gaps = filter.read_gap().is_some();
    let profile = filter.profile().is_some();
    let mut total_coverage = PlanCoverage::default();
    let mut total_profile_coverage = PlanCoverage::default();
    let mut matching_partitions = 0;
    let mut counts = counts.into_iter();
    for (page, positions) in pages.iter_mut().zip(saved_positions) {
        let mut hits = Vec::new();
        let mut coverage = PlanCoverage::default();
        let mut profile_coverage = PlanCoverage::default();
        for position in positions {
            let result = counts.next()?;
            coverage.add(result.reads.coverage, result.reads.prefix_observed);
            total_coverage.add(result.reads.coverage, result.reads.prefix_observed);
            if let Some(reads) = result.profile_reads {
                profile_coverage.add(reads.coverage, reads.prefix_observed);
                total_profile_coverage.add(reads.coverage, reads.prefix_observed);
            }
            if result.matching_occurrences != 0 {
                let mut hit = json!({
                    "partition":position,
                    "occurrences":result.matching_occurrences,
                    "prefixes":result.matching_prefixes,
                });
                if read_gaps {
                    hit["coverage"] = json!(result.reads.coverage);
                    hit["prefix_observed"] = json!(result.reads.prefix_observed);
                    if let Some(reads) = result.profile_reads {
                        let mut coverage = PlanCoverage::default();
                        coverage.add(reads.coverage, reads.prefix_observed);
                        hit["profile_coverage"] = coverage.report();
                    }
                }
                hits.push(hit);
            }
        }
        matching_partitions += hits.len();
        if profile {
            partial |= profile_coverage.has_gaps();
            page["profile_coverage"] = profile_coverage.report();
        } else {
            partial |= coverage.has_gaps();
        }
        page["matches"] = json!(hits);
        page["coverage"] = coverage.report();
    }
    let mode = if read_gaps {
        "partition_plan_read_gaps"
    } else {
        "partition_plan_evidence"
    };
    let mut output = json!({
            "mode":mode,
            "filter":filter,
            "prefix":selection.prefix.as_str(),
            "scans_through":cutoffs.scans,
            "through":through,
            "complete_directory_listing":listing_complete,
            "planned_pages":plans.len(),
            "planned_partitions":planned_partitions,
            "saved_partitions":saved_count,
            "matching_occurrences":matching_occurrences,
            "absence_is_not_proof":true,
            "pages":pages,
            "partial":partial,
    });
    if read_gaps {
        output["matching_partitions"] = json!(matching_partitions);
    }
    if read_gaps || profile {
        output["coverage"] = total_coverage.report();
    }
    if profile {
        output["profile_coverage"] = total_profile_coverage.report();
    }
    Some(Reply { output, partial })
}

fn review_plan(
    guard: &OfflineGuard,
    selection: &Selection,
    plans: &[Plan],
    cancel: &AtomicBool,
) -> Option<Reply> {
    guard
        .restrict_catalog(&selection.dir, &selection.keys, false)
        .ok()?;
    let catalog = SqliteGraphCatalog::local(
        guard,
        &selection.dir,
        &selection.keys,
        &selection.domain,
        false,
    )
    .ok()?;
    let (scans_through, through) = if selection.domain == DOMAIN {
        let cutoffs = catalog
            .partition_review_cutoffs(
                selection.scans_through,
                selection.review_through,
                &WorkloadReferences::Omit,
            )
            .ok()?;
        (cutoffs.scans, Some(cutoffs.observations))
    } else {
        (
            catalog
                .tracked_partition_watermark(selection.scans_through)
                .ok()?,
            None,
        )
    };
    let PlanScopes {
        mut pages,
        scan_pages,
        saved_positions,
        listing_complete,
        planned_partitions,
        saved_count,
        metadata_details,
        ..
    } = plan_scopes(&catalog, selection, plans, scans_through, cancel)?;
    let mut missing_count = 0;
    let mut conflict_count = 0;
    let mut metadata_complete = listing_complete;
    let mut content_complete = listing_complete && through.is_some();
    for (((page, scans), positions), plan) in pages
        .iter_mut()
        .zip(scan_pages)
        .zip(saved_positions)
        .zip(plans)
    {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let missing = page["missing_partitions"].as_array()?.len();
        let conflicts = page["conflicting_partitions"].as_array()?.len();
        let metadata_incomplete = page["incomplete_metadata_partitions"].as_array()?.len();
        missing_count += missing;
        conflict_count += conflicts;
        let page_metadata_complete = missing == 0 && conflicts == 0 && metadata_incomplete == 0;
        page["format_coverage_through"] = json!(through.filter(|_| !positions.is_empty()));
        let mut content_incomplete = Vec::new();
        if let Some(through) = through.filter(|_| !scans.is_empty()) {
            let coverage = catalog
                .capture_format_coverage(&scans, Some(through))
                .ok()?;
            if coverage.captures().len() != positions.len() {
                return None;
            }
            for (position, row) in positions.into_iter().zip(coverage.captures()) {
                if !row.content_complete() {
                    content_incomplete.push(position);
                }
            }
        }
        let page_content_complete =
            through.is_some() && page_metadata_complete && content_incomplete.is_empty();
        page["incomplete_content_partitions"] = json!(through.map(|_| content_incomplete));
        page["metadata_complete"] = json!(page_metadata_complete);
        page["content_complete"] = json!(page_content_complete);
        if let Some(plan_page) = plan.page() {
            page["plan_page"] = serde_json::to_value(plan_page).ok()?;
        }
        metadata_complete &= page_metadata_complete;
        content_complete &= page_content_complete;
    }
    let partial = !metadata_complete || (!selection.metadata_only && !content_complete);
    let mut output = json!({
        "status":"reviewed",
        "prefix":selection.prefix.as_str(),
        "scans_through":scans_through,
        "through":through,
        "profile_registry_version":selection.registry.version(),
        "metadata_only":selection.metadata_only,
        "with_headers":selection.headers,
        "complete_directory_listing":listing_complete,
        "planned_pages":plans.len(),
        "planned_partitions":planned_partitions,
        "saved_partitions":saved_count,
        "missing_partitions":missing_count,
        "conflicting_partitions":conflict_count,
        "metadata_complete":metadata_complete,
        "content_complete":content_complete,
        "pages":pages,
        "partial":partial,
    });
    if let Some(details) = metadata_details {
        output["saved_candidates"] = json!(details.saved_candidates);
        output["filename_profiles"] = json!(details.filename_profiles);
        if details.tracking.captures > 0 {
            output["version_tracking"] = json!({
                "captures": details.tracking.captures,
                "tracked": details.tracking.counts.tracked,
                "untracked": details.tracking.counts.untracked,
            });
        }
        output["metadata_gap_reasons"] = Value::Object(
            details
                .gap_reasons
                .into_iter()
                .map(|(reason, counts)| {
                    (
                        reason.as_str().to_owned(),
                        json!({"partitions":counts.partitions,"skipped":counts.skipped}),
                    )
                })
                .collect(),
        );
        output["listing_skips"] = json!(plans.first()?.listing_skips());
    }
    Some(Reply { output, partial })
}

fn no_reads_pending(reads: ReadCoverage, with_headers: bool) -> bool {
    reads.coverage.awaiting_observation == 0
        && (!with_headers || reads.coverage.above_read_limit == 0)
}

fn execute_page(
    selection: &Selection,
    plan: &Plan,
    offset: usize,
    positions: Range<usize>,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
) -> Option<Reply> {
    let partitions = plan.entries().len();
    let mut receipts = Vec::new();
    let mut refusal = None;
    let stopped = super::observation_stop(cancel, deadline);
    let mut status = stopped.unwrap_or(if !selection.plan_stream && positions.len() < partitions {
        "partition_limit"
    } else {
        "completed"
    });
    let mut complete = plan.complete_directory_listing;
    let metadata_page = if stopped.is_none() {
        probe_metadata_page(selection, plan, positions.len())
    } else {
        None
    };
    let preflight = metadata_page
        .as_deref()
        .filter(|_| !selection.metadata_only)
        .and_then(|rows| observation_coverage(selection, rows, offset + positions.start));
    let mut saved_coverage = preflight.as_ref().map(|snapshot| {
        snapshot
            .captures()
            .iter()
            .enumerate()
            .map(|(index, row)| snapshot.profile_reads(index).unwrap_or_else(|| row.reads()))
    });
    let mut source_started = false;
    for (row, entry) in plan
        .entries()
        .skip(positions.start)
        .take(positions.len())
        .enumerate()
    {
        if let Some(reason) = super::observation_stop(cancel, deadline) {
            status = reason;
            break;
        }
        let position = offset + positions.start + row + 1;
        let from_catalog = match metadata_page.as_ref().and_then(|rows| rows.get(row)) {
            Some(Ok(Some(summary))) => Some(*summary),
            Some(Ok(None)) if selection.observe_pending => {
                status = "missing_capture";
                break;
            }
            Some(Ok(None)) => None,
            Some(Err(())) => {
                status = "capture_refused";
                refusal = Some((position, json!({"kind":"scope_conflict"})));
                break;
            }
            None => {
                status = "catalog_check_refused";
                refusal = Some((position, json!({"kind":"catalog_check"})));
                break;
            }
        };
        let reused_without_source = from_catalog.is_some()
            && (selection.metadata_only
                || saved_coverage
                    .as_mut()
                    .and_then(Iterator::next)
                    .is_some_and(|reads| no_reads_pending(reads, selection.headers)));
        let entry = entry.ok()?;
        let reply = if let Some((metadata_complete, candidates)) =
            from_catalog.filter(|_| reused_without_source || selection.observe_pending)
        {
            let observation = if selection.observe_pending && !reused_without_source {
                source_started = true;
                let args = selection.capture_args(position, entry, plan.entry_budget());
                let Some(reply) = capture::observe_saved_partition(&args, cancel, deadline) else {
                    status = "observation_refused";
                    break;
                };
                reply
            } else {
                let phase = if selection.metadata_only {
                    "not_requested"
                } else {
                    "completed"
                };
                Reply {
                    output: json!({"status":phase,"items":[]}),
                    partial: false,
                }
            };
            Reply {
                output: json!({"capture":{"coverage":{"complete_within_requested_scope":metadata_complete,
                    "unique_candidates":candidates},"reused":true},
                    "observation":observation.output}),
                partial: !metadata_complete || observation.partial,
            }
        } else {
            source_started = true;
            let args = selection.capture_args(position, entry, plan.entry_budget());
            match capture::execute(&args, cancel, selection.metadata_only) {
                Ok(reply) => reply,
                Err(error) => {
                    status = "capture_refused";
                    refusal = Some((position, error.report()));
                    break;
                }
            }
        };
        complete &= !reply.partial;
        let capture = &reply.output["capture"];
        let observation = &reply.output["observation"];
        let items = observation["items"].as_array()?;
        let mut observed = 0;
        let mut unresolved_reasons = BTreeMap::new();
        for item in items {
            match item["status"].as_str()? {
                "observed" => observed += 1,
                "unresolved" => {
                    *unresolved_reasons
                        .entry(item["reason"].as_str()?)
                        .or_insert(0) += 1;
                }
                _ => return None,
            }
        }
        let phase = observation["status"].as_str()?;
        receipts.push(json!({
            "partition":position,
            "scan":selection.scan_name(position),
            "metadata_complete":capture["coverage"]["complete_within_requested_scope"],
            "candidates":capture["coverage"]["unique_candidates"],
            "reused":capture["reused"],
            "reused_without_source_access":reused_without_source,
            "recorded_observations":observed,
            "unresolved_observations":items.len() - observed,
            "unresolved_reasons":unresolved_reasons,
            "format_coverage":null,
            "prefix_observed":null,
            "content_complete":null,
            "observation_status":phase,
            "partial":reply.partial
        }));
        if !matches!(phase, "completed" | "not_requested") {
            status = match phase {
                "cancelled" => "cancelled",
                "deadline" => "deadline",
                _ => "observation_stopped",
            };
            break;
        }
    }
    let saved = receipts
        .iter()
        .any(|receipt| receipt["reused"].is_boolean());
    let previous = if source_started { None } else { preflight };
    let coverage = (selection.domain == DOMAIN)
        .then(|| attach_coverage(selection, &mut receipts, previous))
        .flatten();
    if coverage.is_none() && !selection.metadata_only {
        for receipt in &mut receipts {
            receipt["partial"] = json!(true);
        }
    }
    let partial = !complete
        || status != "completed"
        || (!selection.metadata_only
            && saved
            && !coverage.as_ref().is_some_and(|coverage| coverage.complete));
    let mut output = json!({"status":status,"prefix":selection.prefix.as_str(),
        "profile_registry_version":selection.registry.version(),"with_headers":selection.headers,
        "complete_directory_listing":plan.complete_directory_listing,
        "format_coverage_through":coverage.as_ref().map(|coverage| coverage.through),
        "planned_partitions":partitions,"receipts":receipts,"partial":partial});
    if selection.metadata_only {
        output["metadata_only"] = json!(true);
        if status == "deadline" && receipts.len() < positions.len() {
            output["resume_partition"] = json!(offset + positions.start + receipts.len() + 1);
        } else if status == "partition_limit" && positions.end < partitions {
            output["resume_partition"] = json!(offset + positions.end + 1);
        }
        if selection.exact_partition_window() && !selection.plan_stream {
            output["partition_window"] =
                json!({"first":offset+positions.start+1,"last":offset+positions.end});
            output["selected_partitions"] = json!(positions.len());
        }
    }
    if selection.observe_pending {
        output["observe_pending"] = json!(true);
    }
    if let Some(profile) = selection.profile {
        output["profile"] = json!(profile.label());
        output["profile_content_complete"] = json!(
            status == "completed"
                && complete
                && (!saved || coverage.as_ref().is_some_and(|coverage| coverage.complete))
        );
        output["profile_coverage"] =
            coverage
                .and_then(|coverage| coverage.profile)
                .map_or(Value::Null, |counts| {
                    let mut report = counts.report();
                    report["candidates"] = json!(
                        counts.observed
                            + counts.awaiting_observation
                            + counts.above_read_limit
                            + counts.untracked
                    );
                    report
                });
    }
    if status == "missing_capture" {
        output["missing_partition"] = json!(offset + receipts.len() + 1);
    }
    if let Some((position, reason)) = refusal {
        output["refused_partition"] = json!(position);
        output["capture_failure"] = reason;
    }
    if let Some(page) = plan.page() {
        output["plan_page"] = serde_json::to_value(page).ok()?;
    }
    if let Some(budget) = plan.entry_budget() {
        output["entry_budget"] = json!(budget);
    }
    Some(Reply { output, partial })
}

fn execute_stream(
    selection: &Selection,
    plans: &[Plan],
    window: CaptureWindow,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
) -> Option<Reply> {
    let mut receipts = Vec::new();
    let mut offset = plans[..window.pages.start]
        .iter()
        .map(|plan| plan.entries().len())
        .sum();
    let mut saved_partitions = 0;
    let mut resume_page = None;
    let mut resume_partition = None;
    let planned_partitions = plans.iter().map(|plan| plan.entries().len()).sum::<usize>();
    let mut status =
        if selection.exact_partition_window() && window.positions.len() < planned_partitions {
            "partition_limit"
        } else if window.pages.start != 0 || window.pages.end < plans.len() {
            "page_limit"
        } else {
            "completed"
        }
        .to_owned();
    let listing_complete = plans.first()?.complete_directory_listing;
    let mut partial = !listing_complete;
    for index in window.pages.clone() {
        if cancel.load(Ordering::Relaxed) {
            status = "cancelled".into();
            break;
        }
        let plan = &plans[index];
        let count = plan.entries().len();
        let positions = selection.page_positions(offset, count)?;
        let selected = positions.len();
        let selected_start = offset + positions.start + 1;
        let reply = execute_page(selection, plan, offset, positions, cancel, deadline)?;
        let page_status = reply.output["status"].as_str()?;
        let rows = reply.output["receipts"].as_array()?;
        let saved = rows.iter().filter(|row| row["reused"].is_boolean()).count();
        let reused = rows
            .iter()
            .filter(|row| row["reused_without_source_access"] == true)
            .count();
        let selected_metadata_complete =
            saved == selected && rows.iter().all(|row| row["metadata_complete"] == true);
        let metadata_complete = selected == count && selected_metadata_complete;
        let content_complete =
            metadata_complete && rows.iter().all(|row| row["content_complete"] == true);
        saved_partitions += saved;
        partial |= reply.partial;
        let mut page = json!({
            "page": index + 1,
            "first_partition": (count != 0).then_some(offset + 1),
            "planned_partitions": count,
            "saved_partitions": saved,
            "reused_without_source_access": reused,
            "metadata_complete": metadata_complete,
            "content_complete": content_complete,
            "format_coverage_through": reply.output["format_coverage_through"],
            "status": page_status,
            "partial": reply.partial || selected < count
        });
        if selection.exact_partition_window() {
            page["first_selected_partition"] = json!(selected_start);
            page["selected_partitions"] = json!(selected);
            page["selected_metadata_complete"] = json!(selected_metadata_complete);
        }
        if page_status == "missing_capture" {
            page["missing_partition"] = reply.output["missing_partition"].clone();
        }
        if let Some(position) = reply.output.get("refused_partition") {
            page["refused_partition"] = position.clone();
            page["capture_failure"] = reply.output["capture_failure"].clone();
        }
        if selection.observe_pending {
            for key in ["recorded_observations", "unresolved_observations"] {
                let count = rows
                    .iter()
                    .map(|row| row[key].as_u64())
                    .sum::<Option<u64>>()?;
                page[key] = json!(count);
            }
            let mut unresolved_reasons = BTreeMap::new();
            for row in rows {
                for (reason, count) in row["unresolved_reasons"].as_object()? {
                    *unresolved_reasons.entry(reason).or_insert(0) += count.as_u64()?;
                }
            }
            page["unresolved_reasons"] = json!(unresolved_reasons);
        }
        if selection.profile.is_some() {
            page["profile_coverage"] = reply.output["profile_coverage"].clone();
            page["profile_content_complete"] = reply.output["profile_content_complete"].clone();
        }
        receipts.push(page);
        offset += count;
        if page_status != "completed" {
            if selection.metadata_only && page_status == "deadline" {
                resume_page = Some(index + 1);
                resume_partition = reply.output["resume_partition"].as_u64();
            }
            status = page_status.to_owned();
            break;
        }
    }
    let partial = partial || status != "completed";
    let mut output = json!({
        "status": status,
        "prefix": selection.prefix.as_str(),
        "profile_registry_version": selection.registry.version(),
        "with_headers": selection.headers,
        "metadata_only": selection.metadata_only,
        "complete_directory_listing": listing_complete,
        "planned_pages": plans.len(),
        "planned_partitions": planned_partitions,
        "saved_partitions": saved_partitions,
        "pages": receipts,
        "partial": partial,
    });
    if let Some(budget) = plans.first()?.entry_budget() {
        output["entry_budget"] = json!(budget);
    }
    if selection.observe_pending {
        output["observe_pending"] = json!(true);
    }
    if let Some(profile) = selection.profile {
        output["profile"] = json!(profile.label());
    }
    if let Some(page) = resume_page {
        output["resume_page"] = json!(page);
    }
    if status == "partition_limit" && window.positions.end < planned_partitions {
        resume_partition = Some(window.positions.end as u64 + 1);
    }
    if let Some(partition) = resume_partition {
        output["resume_partition"] = json!(partition);
    }
    if selection.exact_partition_window() {
        output["partition_window"] =
            json!({"first":window.positions.start+1,"last":window.positions.end});
        output["selected_partitions"] = json!(window.positions.len());
    }
    if selection.from_page.is_some() {
        output["page_window"] = json!({"first":window.pages.start+1,"last":window.pages.end});
        output["selected_partitions"] = json!(window.positions.len());
    }
    Some(Reply { output, partial })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        file_objects::history::Capture,
        formats::occurrence_review::capture_coverage::CaptureCoverage,
    };

    #[test]
    fn execution_budgets_stop_the_plan_before_starting_a_partition() {
        let parse = |flags: &[&str]| {
            Selection::parse(
                ["/synthetic/db", "/synthetic/keys", DOMAIN, "batch"]
                    .into_iter()
                    .chain(flags.iter().copied())
                    .map(OsString::from),
            )
        };
        let selection = parse(&[
            "--plan-stream",
            "--observe-pending",
            "--observe-max-seconds",
            "1",
        ])
        .unwrap();
        assert_eq!(selection.execution_time, Some(Duration::from_secs(1)));
        let metadata = parse(&[
            "--plan-stream",
            "--metadata-only",
            "--metadata-max-seconds",
            "1",
            "--from-page",
            "2",
        ])
        .unwrap();
        assert_eq!(metadata.execution_time, Some(Duration::from_secs(1)));
        for invalid in [
            &["--observe-max-seconds", "1"][..],
            &["--observe-pending", "--observe-max-seconds", "0"],
            &["--observe-pending", "--observe-max-seconds", "3601"],
            &[
                "--observe-pending",
                "--observe-max-seconds",
                "1",
                "--observe-max-seconds",
                "2",
            ],
            &["--metadata-max-seconds", "1"],
            &["--metadata-only", "--metadata-max-seconds", "0"],
            &["--metadata-only", "--metadata-max-seconds", "3601"],
            &["--metadata-only", "--review", "--metadata-max-seconds", "1"],
            &["--observe-pending", "--metadata-max-seconds", "1"],
            &[
                "--metadata-only",
                "--metadata-max-seconds",
                "1",
                "--metadata-max-seconds",
                "2",
            ],
        ] {
            assert!(parse(invalid).is_none());
        }
        let mut pages = Vec::new();
        for (index, path) in ["/synthetic/root/a", "/synthetic/root/b"]
            .into_iter()
            .enumerate()
        {
            let page = json!({
                "mode": "scan_partitions",
                "schema_version": 3,
                "visited": 2,
                "skipped": {},
                "complete_directory_listing": true,
                "split": {"root_hex": ds_domain::path_hex(b"/synthetic/root"), "depth": 1},
                "page": {"index": index + 1, "size": 1, "total_partitions": 2},
                "partitions": [{"recursive": true, "targets_hex": [ds_domain::path_hex(path.as_bytes())]}],
            });
            let page = serde_json::to_vec(&page).unwrap();
            pages.push(Plan::decode(&page).unwrap());
        }
        let window = selection.selected_window(&pages).unwrap();
        let reply = execute_stream(
            &selection,
            &pages,
            window,
            &AtomicBool::new(false),
            Some(Instant::now()),
        )
        .unwrap();
        assert!(reply.partial);
        assert_eq!(reply.output["status"], "deadline");
        assert_eq!(reply.output["saved_partitions"], 0);
        let receipts = reply.output["pages"].as_array().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0]["status"], "deadline");
        assert_eq!(receipts[0]["recorded_observations"], 0);
        assert_eq!(receipts[0]["format_coverage_through"], Value::Null);

        let window = metadata.selected_window(&pages).unwrap();
        let reply = execute_stream(
            &metadata,
            &pages,
            window,
            &AtomicBool::new(false),
            Some(Instant::now()),
        )
        .unwrap();
        assert!(reply.partial);
        assert_eq!(reply.output["status"], "deadline");
        assert_eq!(reply.output["saved_partitions"], 0);
        assert_eq!(reply.output["resume_page"], 2);
        assert_eq!(reply.output["resume_partition"], 2);
    }

    #[test]
    fn observation_profile_limits_pending_reads_and_preserves_whole_capture_counts() {
        let parse = |flags: &[&str]| {
            Selection::parse(
                ["/synthetic/db", "/synthetic/keys", DOMAIN, "batch"]
                    .into_iter()
                    .chain(flags.iter().copied())
                    .map(OsString::from),
            )
        };
        let selection = parse(&["--observe-pending", "--profile", "dotenv"]).unwrap();
        assert!(selection.existing_binding_only());
        assert!(selection
            .capture_args(1, "{}".into(), None)
            .windows(2)
            .any(|pair| pair[0] == "--profile" && pair[1] == "dotenv"));
        for invalid in [
            &["--profile", "dotenv"][..],
            &[
                "--observe-pending",
                "--profile",
                "dotenv",
                "--profile",
                "dotenv",
            ],
            &[
                "--observe-pending",
                "--profile",
                "unprofiled-file",
                "--profile-registry",
                "3",
            ],
        ] {
            assert!(parse(invalid).is_none());
        }
        let headers = ReadCoverage {
            coverage: Coverage {
                above_read_limit: 1,
                ..Coverage::default()
            },
            prefix_observed: 0,
        };
        assert!(no_reads_pending(headers, false));
        assert!(!no_reads_pending(headers, true));

        let snapshot = Snapshot::new(
            0,
            vec![CaptureCoverage {
                capture: Capture {
                    sequence: 1,
                    completed_at: "2026-03-01T10:00:00Z".into(),
                    complete: true,
                    profile_registry_version: selection.registry.version(),
                    candidates: 1,
                },
                coverage: Coverage {
                    awaiting_observation: 1,
                    ..Coverage::default()
                },
                prefix_observed: 0,
            }],
        )
        .unwrap()
        .with_profile(Profile::Dotenv, vec![ReadCoverage::default()])
        .unwrap();
        let mut receipts =
            [json!({"reused":true,"metadata_complete":true,"candidates":1,"partial":false})];
        let coverage = attach_coverage(&selection, &mut receipts, Some(snapshot)).unwrap();
        assert!(coverage.complete);
        assert_eq!(receipts[0]["partial"], false);
        assert_eq!(receipts[0]["content_complete"], false);
        assert_eq!(receipts[0]["profile_coverage"]["content_complete"], true);
        assert_eq!(receipts[0]["format_coverage"]["awaiting_observation"], 1);
    }

    #[test]
    fn partition_location_mode_requires_a_bound_selection_and_both_replay_cutoffs() {
        let parse = |before: &[&str], after: &[&str]| {
            Selection::parse(
                ["/synthetic/db", "/synthetic/keys", DOMAIN, "batch"]
                    .into_iter()
                    .chain(before.iter().copied())
                    .chain(["--locate-evidence-partition", "3", "--", "json-object"])
                    .chain(after.iter().copied())
                    .map(OsString::from),
            )
        };
        let default = parse(&[], &[]).unwrap();
        assert!(default.existing_binding_only());
        assert_eq!(default.evidence.unwrap().locate, Some(false));

        let continuation = ["--through", "9", "--after", "15", "--include-location-only"];
        let replay = parse(&["--scans-through", "4"], &continuation).unwrap();
        assert!(replay.existing_binding_only());
        assert_eq!(replay.scans_through, Some(4));
        let detail = replay.evidence.unwrap();
        assert_eq!(detail.partition, Some(3));
        assert_eq!(detail.request.through, Some(9));
        assert_eq!(detail.request.after, Some(15));
        assert_eq!(detail.locate, Some(true));

        assert!(parse(&[], &continuation).is_none());
        assert!(parse(&["--scans-through", "4"], &["--after", "15"]).is_none());
        assert!(parse(&["--review"], &[]).is_none());
        assert!(parse(&["--observe-pending"], &[]).is_none());
        for flag in ["--with-references", "--count-matches"] {
            assert!(parse(&[], &[flag]).is_none());
        }
    }

    #[test]
    fn read_gap_modes_require_saved_bindings_and_pinned_pagination() {
        let parse = |flags: &[&str]| {
            Selection::parse(
                ["/synthetic/db", "/synthetic/keys", DOMAIN, "batch"]
                    .into_iter()
                    .chain(flags.iter().copied())
                    .map(OsString::from),
            )
        };
        let summary = parse(&[
            "--plan-stream",
            "--metadata-only",
            "--read-gap-all",
            "--",
            "any",
        ])
        .unwrap();
        assert!(summary.existing_binding_only());
        assert!(summary.plan_stream && summary.metadata_only);
        let filter = summary.evidence.unwrap();
        assert_eq!(filter.request.filter.read_gap(), Some(ReadGap::Any));
        assert!(filter.partition.is_none());

        let detail = parse(&[
            "--read-gap-partition",
            "3",
            "--",
            "prefix-only",
            "--through",
            "7",
            "--after",
            "15",
            "--references-through",
            "4",
            "--profile",
            "dotenv",
        ])
        .unwrap();
        assert!(detail.existing_binding_only());
        let filter = detail.evidence.unwrap();
        assert_eq!(filter.request.filter.read_gap(), Some(ReadGap::PrefixOnly));
        assert_eq!(filter.request.filter.profile(), Some(Profile::Dotenv));
        assert_eq!(filter.request.through, Some(7));
        assert_eq!(filter.partition, Some(3));
        assert_eq!(filter.request.after, Some(15));
        assert!(filter.request.with_references);
        assert_eq!(filter.request.references_through, Some(4));

        let detail = parse(&[
            "--evidence-partition",
            "3",
            "--",
            "age-header",
            "prefix-sample",
            "--profile",
            "unprofiled-file",
            "--count-matches",
        ])
        .unwrap()
        .evidence
        .unwrap();
        assert!(detail.request.count_matches);
        assert!(detail.request.filter.is_evidence());
        assert_eq!(
            detail.request.filter.profile(),
            Some(Profile::UnprofiledFile)
        );

        for invalid in [
            &["--read-gap-all", "--", "json-object"][..],
            &["--read-gap-all", "--", "any", "--through", "-1"],
            &["--read-gap-all", "--", "any", "--after", "0"],
            &[
                "--read-gap-all",
                "--",
                "any",
                "--profile",
                "unknown-profile",
            ],
            &[
                "--read-gap-all",
                "--",
                "any",
                "--profile",
                "dotenv",
                "--profile",
                "dotenv",
            ],
            &["--read-gap-partition", "1", "--", "any", "--count-matches"],
            &["--evidence-all", "--", "age-header", "--count-matches"],
            &["--review", "--read-gap-all", "--", "any"],
            &["--until", "1", "--read-gap-all", "--", "any"],
            &["--read-gap-partition", "0", "--", "any"],
            &["--read-gap-partition", "1", "--", "any", "--after", "0"],
            &["--scans-through", "0"],
            &["--scans-through", "-1", "--review"],
            &["--through", "0", "--read-gap-all", "--", "any"],
            &[
                "--read-gap-partition",
                "1",
                "--",
                "any",
                "--after",
                "0",
                "--through",
                "7",
                "--with-references",
            ],
        ] {
            assert!(parse(invalid).is_none(), "{invalid:?}");
        }

        let review = parse(&["--scans-through", "3", "--review", "--through", "7"]).unwrap();
        assert!(review.existing_binding_only());
        assert_eq!(review.scans_through, Some(3));
        assert_eq!(review.review_through, Some(7));
    }
}
