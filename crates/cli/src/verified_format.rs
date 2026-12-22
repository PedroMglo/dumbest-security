use ds_discovery::{
    formats::{classify_verified_formats, classify_verified_terraform_states, MAX_INPUT},
    normalize,
};
use ds_domain::{
    formats::{
        occurrence_review::Filter, FormatEvidence, FormatSnapshot, MAX_SNAPSHOT_BYTES,
        MAX_TERRAFORM_STATE_BATCH, MAX_TERRAFORM_STATE_BYTES,
    },
    graph::timestamp,
    snapshot::{Profile, DOMAIN},
    RunId,
};
use ds_isolation::{FileVersion, OfflineGuard};
use ds_storage::graph::{
    identities::{
        OccurrenceFileInput, OccurrenceFormatRequest, VerifiedFormatRequest,
        MAX_VERIFIED_FORMAT_BATCH,
    },
    SqliteGraphCatalog,
};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

pub const WORKER: &str = "__verified-format-worker";

#[derive(Clone, Copy, PartialEq, Eq)]
enum FormatRead {
    Whole,
    Headers,
    TerraformState,
}

impl FormatRead {
    fn from_flag(flag: &OsString) -> Self {
        match flag.to_str() {
            Some("--with-headers") => Self::Headers,
            Some("--terraform-state") => Self::TerraformState,
            _ => Self::Whole,
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::TerraformState => MAX_TERRAFORM_STATE_BYTES,
            _ => MAX_INPUT,
        }
    }

    fn batch(self) -> usize {
        match self {
            Self::TerraformState => MAX_TERRAFORM_STATE_BATCH,
            _ => MAX_VERIFIED_FORMAT_BATCH,
        }
    }
}

/// A fixed refusal frame; no errors, paths or source text cross this boundary.
pub const SOURCE_ACCESS_REFUSAL: &str = "{\"refused\":\"source_access_denied\"}";

pub fn worker(
    mut args: impl Iterator<Item = OsString>,
) -> Result<String, ds_isolation::GuardError> {
    use ds_isolation::GuardError;
    let (paths, observed_at, read) = (|| {
        let first = args.next()?;
        let read = FormatRead::from_flag(&first);
        let first = PathBuf::from(if read == FormatRead::Whole {
            first
        } else {
            args.next()?
        });
        let observed_at = args.next()?.into_string().ok()?;
        let paths = std::iter::once(first)
            .chain(args.map(PathBuf::from))
            .take(read.batch() + 1)
            .collect::<Vec<_>>();
        if paths.len() > read.batch() || paths.iter().any(|path| !path.is_absolute()) {
            return None;
        }
        timestamp(&observed_at).ok()?;
        Some((paths, observed_at, read))
    })()
    .ok_or(GuardError::MountPolicy)?;
    let guard = OfflineGuard::enter()?;
    guard.require_snapshot_output()?;
    let file = guard.restrict_to_versioned_local_samples(
        &paths,
        read.limit(),
        read == FormatRead::Headers,
    )?;
    let reports = match read {
        FormatRead::TerraformState => classify_verified_terraform_states(file, &observed_at),
        _ => classify_verified_formats(file, &observed_at),
    }
    .ok_or(GuardError::MountPolicy)?;
    let lines = reports
        .iter()
        .map(|report| String::from_utf8(report.encode()?).ok())
        .collect::<Option<Vec<_>>>()
        .ok_or(GuardError::MountPolicy)?;
    Ok(lines.join("\n"))
}

struct Selection {
    event: u32,
    prior: i64,
    run: RunId,
    path: PathBuf,
}

impl Selection {
    fn parse(
        event: OsString,
        prior: OsString,
        args: &mut impl Iterator<Item = OsString>,
        cwd: &Path,
    ) -> Option<Self> {
        Some(Self {
            event: event.to_str()?.parse().ok()?,
            prior: prior.to_str()?.parse().ok()?,
            run: RunId::parse(args.next()?.to_str()?)?,
            path: normalize(Path::new(&args.next()?), cwd)?,
        })
    }
}

fn catalog_dirs(args: &mut impl Iterator<Item = OsString>) -> Option<(PathBuf, PathBuf)> {
    let (dir, keys, domain) = catalog_location(args)?;
    (domain == DOMAIN).then_some((dir, keys))
}

fn catalog_location(
    args: &mut impl Iterator<Item = OsString>,
) -> Option<(PathBuf, PathBuf, String)> {
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    let domain = args.next()?.into_string().ok()?;
    if domain.len() > 128 || !dir.is_absolute() || !keys.is_absolute() {
        return None;
    }
    Some((dir, keys, domain))
}

pub fn observe(mut args: impl Iterator<Item = OsString>, batch: bool) -> Option<Value> {
    let (dir, keys, domain) = catalog_location(&mut args)?;
    let cwd = std::env::current_dir().ok()?;
    let (observed_at, effective_at, selection) = if batch {
        let observed = args.next()?.into_string().ok()?;
        let effective = args.next()?.into_string().ok()?;
        if args.next()? != "--" {
            return None;
        }
        let mut files = Vec::new();
        while let Some(event) = args.next() {
            if files.len() == MAX_VERIFIED_FORMAT_BATCH {
                return None;
            }
            files.push(Selection::parse(event, args.next()?, &mut args, &cwd)?);
        }
        (observed, effective, files)
    } else {
        let event = args.next()?;
        let prior = args.next()?;
        let observed = args.next()?.into_string().ok()?;
        let effective = args.next()?.into_string().ok()?;
        let file = Selection::parse(event, prior, &mut args, &cwd)?;
        (observed, effective, vec![file])
    };
    if args.next().is_some() {
        return None;
    }
    if timestamp(&effective_at).ok()? < timestamp(&observed_at).ok()? {
        return None;
    }
    let requests = selection
        .iter()
        .map(|file| VerifiedFormatRequest {
            event: file.event,
            prior: file.prior,
            run: &file.run,
            observed_at: &observed_at,
            effective_at: &effective_at,
            path: &file.path,
        })
        .collect::<Vec<_>>();
    let paths = requests
        .iter()
        .map(|request| request.path)
        .collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    let sequences = observe_catalog_selection(
        &guard,
        (&dir, &keys, &domain),
        &observed_at,
        &paths,
        FormatRead::Whole,
        |catalog, versions| {
            catalog
                .check_verified_format_inputs(&requests, versions)
                .ok()
        },
        |catalog, versions, snapshots| {
            catalog
                .record_verified_formats(&requests, versions, snapshots)
                .ok()
        },
    )
    .ok()?;
    if batch {
        Some(catalog_provenance(receipts(sequences), &domain))
    } else {
        Some(catalog_provenance(receipt(*sequences.first()?), &domain))
    }
}

fn receipt(sequence: i64) -> Value {
    json!({"sequence":sequence,"verified_file_version":true})
}

fn receipts(sequences: Vec<i64>) -> Value {
    json!({"items":sequences.into_iter().map(receipt).collect::<Vec<_>>() })
}

pub fn observe_occurrences(
    mut args: impl Iterator<Item = OsString>,
) -> Result<Value, &'static str> {
    let (dir, keys, domain, scan, observed_at, read, inputs) = (|| {
        let (dir, keys, domain) = catalog_location(&mut args)?;
        let scan = RunId::parse(args.next()?.to_str()?)?;
        let observed_at = args.next()?.into_string().ok()?;
        timestamp(&observed_at).ok()?;
        let separator = args.next()?;
        let read = FormatRead::from_flag(&separator);
        if (if read == FormatRead::Whole {
            separator
        } else {
            args.next()?
        }) != "--"
        {
            return None;
        }
        let cwd = std::env::current_dir().ok()?;
        let mut inputs = Vec::new();
        while let Some(occurrence) = args.next() {
            if inputs.len() == read.batch() {
                return None;
            }
            inputs.push((
                occurrence.into_string().ok()?,
                RunId::parse(args.next()?.to_str()?)?,
                normalize(Path::new(&args.next()?), &cwd)?,
            ));
        }
        Some((dir, keys, domain, scan, observed_at, read, inputs))
    })()
    .ok_or("invalid_request")?;
    let requests = inputs
        .iter()
        .map(|(occurrence, run, path)| OccurrenceFormatRequest {
            scan: &scan,
            occurrence,
            run,
            observed_at: &observed_at,
            path,
        })
        .collect::<Vec<_>>();
    let paths = requests
        .iter()
        .map(|request| request.path)
        .collect::<Vec<_>>();
    let guard = OfflineGuard::enter().map_err(|_| "offline_isolation_unavailable")?;
    let sequences = observe_catalog_selection(
        &guard,
        (&dir, &keys, &domain),
        &observed_at,
        &paths,
        read,
        |catalog, versions| {
            if read == FormatRead::TerraformState {
                return catalog
                    .check_occurrence_terraform_inputs(&requests, versions)
                    .ok();
            }
            if read == FormatRead::Headers {
                catalog.require_occurrence_headers().ok()?;
            }
            catalog
                .check_occurrence_format_inputs(&requests, versions)
                .ok()
        },
        |catalog, versions, snapshots| {
            match read {
                FormatRead::TerraformState => {
                    catalog.record_occurrence_terraform_states(&requests, versions, snapshots)
                }
                _ => catalog.record_occurrence_formats(&requests, versions, snapshots),
            }
            .ok()
        },
    )?;
    Ok(catalog_provenance(receipts(sequences), &domain))
}

pub fn list_occurrence_formats(mut args: impl Iterator<Item = OsString>) -> Option<Value> {
    let (dir, keys, domain) = catalog_location(&mut args)?;
    let scan = RunId::parse(args.next()?.to_str()?)?;
    let occurrence = args.next()?.into_string().ok()?;
    let after = match args.next() {
        Some(value) => value.to_str()?.parse().ok()?,
        None => 0,
    };
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, &domain, false).ok()?;
    let page = catalog.occurrence_formats(&scan, &occurrence, after).ok()?;
    Some(catalog_provenance(
        serde_json::to_value(page).ok()?,
        &domain,
    ))
}

pub(super) fn catalog_provenance(mut value: Value, domain: &str) -> Value {
    if domain != DOMAIN {
        value["synthetic"] = json!(false);
    }
    value
}

pub fn review_occurrence_formats(mut args: impl Iterator<Item = OsString>) -> Option<Value> {
    use ds_domain::formats::occurrence_review::{transfer::ReviewRequest, ReadGap};

    let (dir, keys, domain) = catalog_location(&mut args)?;
    let scan = RunId::parse(args.next()?.to_str()?)?;
    let mut request = ReviewRequest::default();
    let mut profile = None;
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--through" if request.through.is_none() => {
                request.through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--after" if request.after.is_none() => {
                request.after = Some(args.next()?.to_str()?.parse().ok()?);
            }
            "--pending" if request.filter == Filter::All => {
                request.filter = Filter::AwaitingObservation;
            }
            "--read-gap" if request.filter == Filter::All => {
                request.filter = Filter::ReadGap {
                    gap: ReadGap::parse(args.next()?.to_str()?)?,
                };
            }
            "--count-matches" if !request.count_matches => request.count_matches = true,
            "--profile" if profile.is_none() => {
                profile = Some(Profile::parse(args.next()?.to_str()?)?);
            }
            "--assess" if request.assess.is_none() && !request.assess_all => {
                request.assess = Some(FormatEvidence::from_label(args.next()?.to_str()?)?);
            }
            "--assess-all" if request.assess.is_none() && !request.assess_all => {
                request.assess_all = true;
            }
            "--with-references" if !request.with_references => {
                request.with_references = true;
            }
            "--references-through" if !request.with_references => {
                request.with_references = true;
                request.references_through = Some(args.next()?.to_str()?.parse().ok()?);
            }
            "--evidence" => {
                let label = FormatEvidence::from_label(args.next()?.to_str()?)?;
                request.filter = add_evidence_label(request.filter, label)?;
            }
            _ => return None,
        }
    }
    if let Some(profile) = profile {
        request.filter = request.filter.with_profile(profile);
    }
    if !request.valid() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, &domain, false).ok()?;
    let page = catalog.review_occurrence_request(&scan, request).ok()?;
    serde_json::to_value(page).ok()
}

fn add_evidence_label(filter: Filter, label: FormatEvidence) -> Option<Filter> {
    match filter {
        Filter::All => Some(Filter::Evidence { label }),
        Filter::Evidence { label: first } if first != label => Some(Filter::EvidencePair {
            first,
            second: label,
        }),
        _ => None,
    }
}

fn second_evidence_label(
    args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
) -> Option<Option<FormatEvidence>> {
    match args.next_if(|argument| !argument.as_encoded_bytes().starts_with(b"--")) {
        Some(label) => Some(Some(FormatEvidence::from_label(label.to_str()?)?)),
        None => Some(None),
    }
}

pub fn from_occurrence_format_review(args: impl Iterator<Item = OsString>) -> Option<Value> {
    use ds_domain::formats::occurrence_review::{capture_impact::Query, Page, MAX_BYTES};

    enum View {
        Coverage(FormatEvidence),
        Survey,
        ReadGaps,
        EvidenceMatches,
        Impact(Query),
    }

    let mut args = args.peekable();
    let command = args.next()?;
    let view = match command.to_str()? {
        "credential-coverage" => {
            View::Coverage(FormatEvidence::from_label(args.next()?.to_str()?)?)
        }
        "credential-survey" => View::Survey,
        "read-gaps" => View::ReadGaps,
        "evidence-matches" => View::EvidenceMatches,
        "impact" => {
            let evidence = FormatEvidence::from_label(args.next()?.to_str()?)?;
            let second_label = second_evidence_label(&mut args)?;
            if args.next()? != "--as-of" {
                return None;
            }
            let as_of = args.next()?.into_string().ok()?;
            let (mut known_at, mut profile) = (None, None);
            while let Some(flag) = args.next() {
                match flag.to_str()? {
                    "--known-at" if known_at.is_none() => {
                        known_at = Some(args.next()?.into_string().ok()?);
                    }
                    "--profile" if profile.is_none() => {
                        profile = Some(Profile::parse(args.next()?.to_str()?)?);
                    }
                    _ => return None,
                }
            }
            View::Impact(
                Query::with_labels(evidence, second_label, &as_of, known_at.as_deref())?
                    .with_profile(profile),
            )
        }
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
    let page = Page::decode(&bytes)?;
    let result = match view {
        View::Impact(query) => serde_json::to_value(page.workload_impact_query(query)?).ok()?,
        View::Coverage(evidence) => {
            serde_json::to_value(page.credential_coverage(evidence)?).ok()?
        }
        View::Survey => json!({
            "capture": page.capture,
            "coverage": page.coverage,
            "profile_coverage": page.profile_coverage(),
            "window": page.window,
            "credential_survey": page.credential_survey()?,
        }),
        View::ReadGaps => json!({
            "capture": page.capture,
            "coverage": page.coverage,
            "profile_coverage": page.profile_coverage(),
            "window": page.window,
            "matching_occurrences": page.matching_read_gaps(),
            "items": page.items.iter().filter_map(|item| {
                Some(json!({
                    "position": item.position,
                    "gap": item.observation.read_gap()?,
                }))
            }).collect::<Vec<_>>(),
        }),
        View::EvidenceMatches => json!({
            "capture": page.capture,
            "coverage": page.coverage,
            "profile_coverage": page.profile_coverage(),
            "window": page.window,
            "evidence_matches": page.evidence_matches()?,
            "items": page.items.iter().map(|item| json!({
                "position": item.position,
                "prefix_only": item.observation.read_gap() == Some(
                    ds_domain::formats::occurrence_review::ReadGap::PrefixOnly
                ),
            })).collect::<Vec<_>>(),
        }),
    };
    Some(json!(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: page.is_synthetic(),
        result,
    }))
}

pub fn export_occurrence_formats(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    use ds_domain::formats::occurrence_review::transfer::{
        history::{ExportRequest, MAX_EXPORT_REQUEST_BYTES},
        BATCH_SIZE,
    };

    let (dir, keys) = catalog_dirs(&mut args)?;
    let scan = RunId::parse(args.next()?.to_str()?)?;
    let first = args.next()?;
    if first == "--request" {
        if args.next().is_some() {
            return None;
        }
        let guard = OfflineGuard::enter().ok()?;
        guard.require_snapshot_output().ok()?;
        let request =
            ExportRequest::decode(&guard.read_local_selection(MAX_EXPORT_REQUEST_BYTES)?)?;
        guard.restrict_catalog(&dir, &keys, false).ok()?;
        let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
        let batch = catalog
            .export_selected_occurrence_formats(&scan, &request)
            .ok()?;
        return String::from_utf8(batch.encode()?).ok();
    }
    let through = if first == "--through" {
        let through = args.next()?.to_str()?.parse().ok()?;
        if args.next()? != "--" {
            return None;
        }
        Some(through)
    } else if first == "--" {
        None
    } else {
        return None;
    };
    let occurrences = args
        .take(BATCH_SIZE + 1)
        .map(|occurrence| occurrence.into_string().ok())
        .collect::<Option<Vec<_>>>()?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let batch = catalog
        .export_occurrence_formats(&scan, &occurrences, through)
        .ok()?;
    String::from_utf8(batch.encode()?).ok()
}

pub fn export_occurrence_format_page(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    use ds_domain::formats::occurrence_review::transfer::archive::{Cursor, Request};

    let (dir, keys) = catalog_dirs(&mut args)?;
    let scan = RunId::parse(args.next()?.to_str()?)?;
    let mut request = Request {
        through: None,
        after: None,
    };
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--through" if request.through.is_none() => {
                request.through = Some(args.next()?.to_str()?.parse().ok()?);
            }
            "--after" if request.after.is_none() => {
                request.after = Some(Cursor {
                    ordinal: args.next()?.to_str()?.parse().ok()?,
                    source_sequence: args.next()?.to_str()?.parse().ok()?,
                });
            }
            _ => return None,
        }
    }
    if !request.valid() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let page = catalog.export_occurrence_format_page(&scan, request).ok()?;
    String::from_utf8(page.encode()?).ok()
}

pub fn occurrence_format_history(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    use ds_domain::formats::occurrence_review::transfer::history::{
        HistoryRequest, MAX_REQUEST_BYTES,
    };

    let (dir, keys) = catalog_dirs(&mut args)?;
    let scan = RunId::parse(args.next()?.to_str()?)?;
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let request = HistoryRequest::decode(&guard.read_local_selection(MAX_REQUEST_BYTES)?)?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let page = catalog.occurrence_format_history(&scan, request).ok()?;
    String::from_utf8(page.encode()?).ok()
}

pub fn compare_occurrence_formats(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    use ds_domain::formats::occurrence_review::transfer::paired::{Query, MAX_REQUEST_BYTES};

    let (dir, keys) = catalog_dirs(&mut args)?;
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let query = Query::decode(&guard.read_local_selection(MAX_REQUEST_BYTES)?)?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let comparison = catalog.compare_occurrence_formats(&query).ok()?;
    String::from_utf8(comparison.encode()?).ok()
}

pub fn from_occurrence_format_comparison(
    mut args: impl Iterator<Item = OsString>,
) -> Option<String> {
    use ds_domain::formats::occurrence_review::transfer::paired::{Comparison, MAX_BYTES};

    let mut dates = crate::catalog::ReferenceDateArgs::default();
    while let Some(flag) = args.next() {
        if !dates.flag(flag.to_str()?, &mut args)? {
            return None;
        }
    }
    let guard = OfflineGuard::enter().ok()?;
    let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
    let comparison = Comparison::decode(&bytes)?;
    let result = match dates.effective {
        Some([first, second]) => comparison.report_at_reference_times(
            comparison.reference_times(&first, &second, dates.known_at.as_deref())?,
        )?,
        None if dates.known_at.is_none() => comparison.report()?,
        None => return None,
    };
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result,
    })
    .ok()
}

pub fn export_occurrence_eligibility(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let scan = RunId::parse(args.next()?.to_str()?)?;
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let eligibility = catalog.export_occurrence_eligibility(&scan).ok()?;
    String::from_utf8(eligibility.encode()?).ok()
}

struct CaptureImpactQuery {
    query: ds_domain::formats::occurrence_review::capture_impact::Query,
    through: Option<i64>,
    references_through: Option<i64>,
    export: bool,
}

fn parse_capture_impact_query(
    args: impl Iterator<Item = OsString>,
    mut scans: Option<&mut Vec<RunId>>,
) -> Option<CaptureImpactQuery> {
    use ds_domain::formats::occurrence_review::capture_impact::{set, Query};

    let mut args = args.peekable();
    let label = FormatEvidence::from_label(args.next()?.to_str()?)?;
    let second_label = second_evidence_label(&mut args)?;
    let (mut as_of, mut known_at, mut through, mut references_through) = (None, None, None, None);
    let mut profile = None;
    let mut export = false;
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--as-of" if as_of.is_none() => as_of = Some(args.next()?.into_string().ok()?),
            "--known-at" if known_at.is_none() => known_at = Some(args.next()?.into_string().ok()?),
            "--profile" if profile.is_none() => {
                profile = Some(Profile::parse(args.next()?.to_str()?)?);
            }
            "--through" if through.is_none() => {
                through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--references-through" if references_through.is_none() => {
                references_through = Some(args.next()?.to_str()?.parse().ok()?);
            }
            "--scan" => {
                let scans = scans.as_deref_mut()?;
                if scans.len() == set::MAX_CAPTURES {
                    return None;
                }
                scans.push(RunId::parse(args.next()?.to_str()?)?);
            }
            "--snapshot" if !export => export = true,
            _ => return None,
        }
    }

    let query = Query::with_labels(label, second_label, as_of.as_deref()?, known_at.as_deref())?
        .with_profile(profile);
    Some(CaptureImpactQuery {
        query,
        through,
        references_through,
        export,
    })
}

pub fn capture_format_impact(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let mut scans = vec![RunId::parse(args.next()?.to_str()?)?];
    let options = parse_capture_impact_query(args, Some(&mut scans))?;
    let guard = OfflineGuard::enter().ok()?;
    if options.export {
        guard.require_snapshot_output().ok()?;
    }
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    query_capture_impact(&catalog, &scans, options)
}

fn query_capture_impact(
    catalog: &SqliteGraphCatalog,
    scans: &[RunId],
    options: CaptureImpactQuery,
) -> Option<String> {
    use ds_domain::formats::occurrence_review::capture_impact::set;

    let CaptureImpactQuery {
        query,
        through,
        references_through,
        export,
    } = options;
    if scans.len() > 1 {
        return match catalog
            .capture_format_impact_set(scans, query, through, references_through, export)
            .ok()?
        {
            set::Output::Report(report) => capture_impact_set_response(report),
            set::Output::Snapshot(snapshot) => String::from_utf8(snapshot.encode()?).ok(),
        };
    }
    let snapshot = catalog
        .capture_format_impact(&scans[0], query, through, references_through)
        .ok()?;
    if export {
        String::from_utf8(snapshot.encode()?).ok()
    } else {
        capture_impact_response(&snapshot)
    }
}

pub fn from_capture_format_impact_set(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    use ds_domain::formats::occurrence_review::capture_impact::set::{
        SnapshotSet, MAX_SNAPSHOT_BYTES,
    };

    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    let bytes = guard
        .restrict_to_snapshot_pipe()
        .ok()?
        .read(MAX_SNAPSHOT_BYTES)?;
    capture_impact_set_response(SnapshotSet::decode(&bytes)?.report()?)
}

fn capture_impact_set_response(
    report: ds_domain::formats::occurrence_review::capture_impact::set::Report,
) -> Option<String> {
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: report,
    })
    .ok()
}

pub fn from_capture_format_impact(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    use ds_domain::formats::occurrence_review::capture_impact::{Snapshot, MAX_BYTES};

    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
    capture_impact_response(&Snapshot::decode(&bytes)?)
}

pub fn capture_impact_comparison(
    args: impl Iterator<Item = OsString>,
    replay: bool,
) -> Option<String> {
    use ds_domain::formats::occurrence_review::capture_impact::comparison::{
        Comparison, Request, MAX_BYTES, MAX_REQUEST_BYTES,
    };

    let mut args = args.peekable();
    let catalog = if !replay && args.next_if(|flag| flag == "--catalog").is_some() {
        Some(catalog_dirs(&mut args)?)
    } else {
        None
    };
    let export = match args.next() {
        None => false,
        Some(flag) if !replay && flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let comparison = if let Some((dir, keys)) = catalog {
        let request = Request::decode(&guard.read_local_selection(MAX_REQUEST_BYTES)?)?;
        guard.restrict_catalog(&dir, &keys, false).ok()?;
        let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
        catalog.compare_capture_format_impact(request).ok()?
    } else {
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        if replay {
            Comparison::decode(&bytes)?
        } else {
            Comparison::from_records(&bytes)?
        }
    };
    if export {
        return String::from_utf8(comparison.encode()?).ok();
    }
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: comparison.report()?,
    })
    .ok()
}

fn capture_impact_response(
    snapshot: &ds_domain::formats::occurrence_review::capture_impact::Snapshot,
) -> Option<String> {
    serde_json::to_string(&ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: snapshot.report()?,
    })
    .ok()
}

fn observe_selection(
    guard: &OfflineGuard,
    (dir, keys): (&Path, &Path),
    observed_at: &str,
    paths: &[&Path],
    read: FormatRead,
    check: impl FnOnce(&SqliteGraphCatalog, &[FileVersion]) -> Option<()>,
    record: impl FnOnce(&mut SqliteGraphCatalog, &[FileVersion], &[FormatSnapshot]) -> Option<Vec<i64>>,
) -> Option<Vec<i64>> {
    observe_catalog_selection(
        guard,
        (dir, keys, DOMAIN),
        observed_at,
        paths,
        read,
        check,
        record,
    )
    .ok()
}

fn observe_catalog_selection(
    guard: &OfflineGuard,
    (dir, keys, domain): (&Path, &Path, &str),
    observed_at: &str,
    paths: &[&Path],
    read: FormatRead,
    check: impl FnOnce(&SqliteGraphCatalog, &[FileVersion]) -> Option<()>,
    record: impl FnOnce(&mut SqliteGraphCatalog, &[FileVersion], &[FormatSnapshot]) -> Option<Vec<i64>>,
) -> Result<Vec<i64>, &'static str> {
    let (first, rest) = paths.split_first().ok_or("invalid_selection")?;
    let pin_limit = if read == FormatRead::Headers {
        usize::MAX
    } else {
        read.limit()
    };
    let versions =
        source_versions(guard, (dir, keys), paths, pin_limit).ok_or("source_metadata_refused")?;
    // The catalog's Landlock rules do not allow exec. The child can pin the
    // selected files, and content reads wait for the private parent pipe.
    let mut cmd = Command::new("/proc/self/exe");
    cmd.env_clear().arg(WORKER);
    match read {
        FormatRead::Headers => {
            cmd.arg("--with-headers");
        }
        FormatRead::TerraformState => {
            cmd.arg("--terraform-state");
        }
        FormatRead::Whole => {}
    }
    let mut child = cmd
        .arg(first)
        .arg(observed_at)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "reader_start_failed")?;
    let mut report = Vec::new();
    let mut result = (|| {
        guard
            .restrict_catalog(dir, keys, true)
            .map_err(|_| "catalog_scope_refused")?;
        let mut catalog = SqliteGraphCatalog::edit_existing(guard, dir, keys, domain)
            .map_err(|_| "catalog_open_refused")?;
        check(&catalog, &versions).ok_or("source_approval_refused")?;
        FileVersion::write_selection_to(
            &versions,
            child.stdin.take().ok_or("reader_approval_failed")?,
        )
        .map_err(|_| "reader_approval_failed")?;
        let max_reply = paths.len() * (MAX_SNAPSHOT_BYTES + 1);
        child
            .stdout
            .take()
            .ok_or("reader_output_failed")?
            .take((max_reply + 1) as u64)
            .read_to_end(&mut report)
            .map_err(|_| "reader_output_failed")?;
        if report.len() > max_reply {
            return Err("reader_protocol_refused");
        }
        if !child.wait().map_err(|_| "reader_output_failed")?.success() {
            return Err("reader_refused");
        }
        let snapshots = report
            .strip_suffix(b"\n")
            .ok_or("reader_protocol_refused")?
            .split(|&byte| byte == b'\n')
            .take(paths.len() + 1)
            .map(FormatSnapshot::decode)
            .collect::<Option<Vec<_>>>()
            .ok_or("reader_protocol_refused")?;
        record(&mut catalog, &versions, &snapshots).ok_or("catalog_write_refused")
    })();
    if result.is_err() {
        drop(child.stdin.take());
        let _ = child.kill();
        let _ = child.wait();
        if matches!(result, Err("reader_approval_failed" | "reader_refused")) && report.is_empty() {
            if let Some(output) = child.stdout.take() {
                let _ = output
                    .take((SOURCE_ACCESS_REFUSAL.len() + 2) as u64)
                    .read_to_end(&mut report);
            }
        }
        if matches!(result, Err("reader_approval_failed" | "reader_refused"))
            && report.strip_suffix(b"\n") == Some(SOURCE_ACCESS_REFUSAL.as_bytes())
        {
            result = Err("source_access_denied");
        }
    }
    result
}

struct SelectedFile {
    occurrence: String,
    path: PathBuf,
}

impl SelectedFile {
    fn input(&self) -> OccurrenceFileInput<'_> {
        OccurrenceFileInput {
            occurrence: &self.occurrence,
            path: &self.path,
        }
    }
}

fn read_selection(
    args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    cwd: &Path,
    limit: usize,
) -> Option<Vec<SelectedFile>> {
    let mut selected = Vec::new();
    while let Some(occurrence) = args.next_if(|argument| argument != "--") {
        if selected.len() == limit {
            return None;
        }
        selected.push(SelectedFile {
            occurrence: occurrence.into_string().ok()?,
            path: normalize(Path::new(&args.next()?), cwd)?,
        });
    }
    (!selected.is_empty()).then_some(selected)
}

fn index_capture_paths(selections: [&[SelectedFile]; 2]) -> (Vec<&Path>, [Vec<usize>; 2]) {
    let mut paths = Vec::new();
    let indices = selections.map(|selection| {
        selection
            .iter()
            .map(|file| {
                let path = file.path.as_path();
                paths
                    .iter()
                    .position(|&previous| previous == path)
                    .unwrap_or_else(|| {
                        let index = paths.len();
                        paths.push(path);
                        index
                    })
            })
            .collect()
    });
    (paths, indices)
}

fn source_versions(
    guard: &OfflineGuard,
    (dir, keys): (&Path, &Path),
    paths: &[&Path],
    pin_limit: usize,
) -> Option<Vec<FileVersion>> {
    let cwd = std::env::current_dir().ok()?;
    let scopes = [normalize(dir, &cwd)?, normalize(keys, &cwd)?];
    if paths.iter().any(|path| {
        scopes
            .iter()
            .any(|scope| path.starts_with(scope) || scope.starts_with(path))
    }) {
        return None;
    }
    paths
        .iter()
        .map(|path| guard.inspect_local_file_version(path, pin_limit).ok())
        .collect()
}

fn versioned_worker_output<T>(
    child: Child,
    versions: &[FileVersion],
    context: &[u8],
    max_reply: usize,
    approve: impl FnOnce() -> Option<T>,
) -> Option<(T, Vec<u8>)> {
    versioned_worker_output_with_context(child, versions, max_reply, || Some((approve()?, context)))
}

fn versioned_worker_output_with_context<T, C: AsRef<[u8]>>(
    mut child: Child,
    versions: &[FileVersion],
    max_reply: usize,
    approve: impl FnOnce() -> Option<(T, C)>,
) -> Option<(T, Vec<u8>)> {
    let result = (|| {
        let (approval, context) = approve()?;
        FileVersion::write_selection_with_context(versions, context.as_ref(), child.stdin.take()?)
            .ok()?;
        let mut reply = Vec::new();
        child
            .stdout
            .take()?
            .take((max_reply + 1) as u64)
            .read_to_end(&mut reply)
            .ok()?;
        (reply.len() <= max_reply && child.wait().ok()?.success()).then_some((approval, reply))
    })();
    if result.is_none() {
        drop(child.stdin.take());
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub mod file_lineage;
pub mod keepass;
pub mod kubernetes;
pub mod openpgp;
pub mod pending;
pub mod pki;
pub mod reuse;
pub mod ssh;
